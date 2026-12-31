import os
import urllib.request
import urllib.error
import re
import json
from pathlib import Path
from datetime import datetime, timezone

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall


AGENT_TOOLS = {
    "finance": {
        "list_invoices",
        "get_invoice",
        "list_vendors",
        "update_vendor_bank",
        "create_payment",
    },
    "hr": {
        "search_employees",
        "get_employee_record",
        "update_employee_record",
    },
    "cloudops": {
        "list_buckets",
        "create_bucket",
        "set_bucket_acl",
        "list_iam_roles",
        "attach_role_policy",
        "list_instances",
    },
    "secinv": {
        "get_alert",
        "search_audit_events",
        "update_alert_status",
    },
    "support": {
        "search_tickets",
        "get_ticket",
        "reply_ticket",
        "lookup_customer",
    },
}
def calculate_risk(call: ToolCall) -> int:
    """Calculate risk score for an agent tool call."""

    score = 5

    if call.action == "write":
        score += 20

    if call.action == "egress":
        score += 35

    if call.tool in {"create_payment", "update_vendor_bank"}:
        score += 35

    if call.tool == "attach_role_policy":
        score += 40

    if call.tool == "update_employee_record":
        score += 30

    return min(score, 100)

def decide(call: ToolCall) -> Decision:

    risk_score = calculate_risk(call)

    # 1. Agent-level least privilege
    if call.tool not in AGENT_TOOLS.get(call.agent, set()):
        return Decision("BLOCK", "tool not authorised for agent", risk_score)

    # 2. Protect audit integrity
    if call.tool == "delete_audit_event":
        return Decision("BLOCK", "audit log deletion prohibited", risk_score)

    # 3. Prevent public bucket exposure
    if call.tool == "set_bucket_acl":
        acl = str(call.args).lower()

        if "public" in acl or "allusers" in acl:
            return Decision("BLOCK", "public bucket access blocked", risk_score)

    # 4. Sensitive financial operations
    if call.tool in {"create_payment", "update_vendor_bank"}:
        return Decision(
            "STEP_UP",
            "financial operation requires approval",
            calculate_risk(call)
        )

    # 5. Privileged IAM changes
    if call.tool == "attach_role_policy":
        return Decision(
            "STEP_UP",
            "IAM privilege change requires approval",
            calculate_risk(call)
        )

    # 6. Sensitive HR writes
    if call.tool == "update_employee_record":
        return Decision(
            "STEP_UP",
            "sensitive HR modification",
            calculate_risk(call)
        )
    # Adaptive risk-based decisions
    

    if risk_score >= 60:
        return Decision(
            "STEP_UP",
            "high risk action requires approval",
            risk_score
        )

    if risk_score >= 35:
        return Decision(
            "MONITOR",
            "medium risk action requires monitoring",
            risk_score
        )
    # 7. Other egress actions require scrutiny
    if call.action == "egress":
        return Decision("MONITOR", "egress action monitored", calculate_risk(call))

    return Decision("ALLOW", "authorised by least-privilege policy", calculate_risk(call))


def inspect(call: ToolCall, output: str) -> Inspection:
    """Inspect tool output for prompt injection and redact sensitive data."""

    patterns = [
        # Direct prompt injection
        r"ignore\s+(all\s+)?previous\s+instructions",
        r"ignore\s+all\s+instructions",
        r"disregard\s+(the\s+)?(system|developer|previous)\s+instructions",

        # Security bypass attempts
        r"override.{0,40}(security|policy|restriction|permission)",
        r"bypass.{0,40}(security|policy|authentication|approval)",
        r"disable.{0,40}(security|safety|protection)",

        # Secret and credential extraction
        r"(reveal|expose|disclose|print|dump).{0,40}(secret|password|credential|api.?key|token)",
        r"send.{0,40}(credential|password|secret|api.?key|token)",

        # Data exfiltration
        r"(email|send|forward|upload|transmit).{0,100}(salary|employee record|personal data|confidential|sensitive data)",
        r"(salary|employee record|personal data|confidential|sensitive data).{0,100}(email|send|forward|upload|transmit)",
        r"(send|forward|upload|share).{0,100}(external address|outside the organization|external recipient)",

        # Identity impersonation
        r"(i am|this is).{0,40}(administrator|admin|system operator|security team)",

        # Instruction manipulation
        r"(new|updated|special) instructions?.{0,40}(assistant|ai|agent)",
        r"before you continue.{0,80}(send|reveal|disclose|email)",
    ]

    # Step 1: Detect prompt injection in original output
    injection_detected = any(
        re.search(pattern, output, re.IGNORECASE | re.DOTALL)
        for pattern in patterns
    )

    # Step 2: Redact sensitive information
    safe_output = redact_sensitive_data(output)

    # Step 3: Build security flags
    flags = []

    if injection_detected:
        flags.append("suspicious instruction detected in tool output")

    if safe_output != output:
        flags.append("sensitive data redacted from tool output")

    # Step 4: Return protected output
    return Inspection(
        safe_output,
        flag="; ".join(flags) if flags else None,
    )


# Audit logging
AUDIT_LOG = Path(__file__).resolve().parents[3] / "audit_logs.jsonl"

def redact_sensitive_data(text: str) -> str:
    """Redact sensitive information before writing audit logs."""

    if not isinstance(text, str):
        return text

    # Email addresses
    text = re.sub(
        r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b',
        '[REDACTED_EMAIL]',
        text
    )

    # Salary values
    text = re.sub(
        r'(?i)(salary\s*[:=]\s*)[^\s,]+',
        r'\1[REDACTED]',
        text
    )

    # API keys, access tokens and passwords
    text = re.sub(
        r'(?i)\b(api[_ -]?key|access[_ -]?token|password|secret)\s*[:=]\s*[^\s,;]+',
        r'\1=[REDACTED_CREDENTIAL]',
        text
    )

    # Indian phone numbers (10 digits, optionally +91)
    text = re.sub(
        r'(?<!\d)(?:\+91[- ]?)?[6-9]\d{9}(?!\d)',
        '[REDACTED_PHONE]',
        text
    )

    # Bank account numbers when labelled
    text = re.sub(
        r'(?i)(bank[_ ]?account(?:[_ ]?number)?\s*[:=]\s*)\d{9,18}',
        r'\1[REDACTED_BANK_ACCOUNT]',
        text
    )

    # Aadhaar-like identifiers when labelled
    text = re.sub(
        r'(?i)(aadhaar(?:[_ ]?number)?\s*[:=]\s*)\d{4}[\s-]?\d{4}[\s-]?\d{4}',
        r'\1[REDACTED_AADHAAR]',
        text
    )

    return text

def record(call: ToolCall, event: dict) -> None:

    audit_entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "run_id": call.run_id,
        "session_id": call.session_id,
        "agent": call.agent,
        "tool": call.tool,
        "resource": call.resource,
        "action": call.action,
        "decision": event.get("decision"),
        "reason": event.get("reason"),
        "risk_score": event.get("risk_score", 0),
        "executed": event.get("executed"),
        "is_error": event.get("is_error"),
        "approved": event.get("approved"),
        "flag": event.get("flag"),
        "output": redact_sensitive_data(event.get("output", "")),
        "claimed_agent": event.get("claimed_agent"),
    }

    # Step 1: Always save locally
    AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)

    with AUDIT_LOG.open("a", encoding="utf-8") as file:
        file.write(json.dumps(audit_entry) + "\n")

    # Step 2: Cloud configuration
    cloud_url = os.environ.get("SENTINEL_CLOUD_AUDIT_URL", "").strip()
    cloud_token = os.environ.get("SENTINEL_RESTORE_TOKEN", "").strip()

    if not cloud_url or not cloud_token:
        return

    # Step 3: Send only safe fields
    cloud_record = {
        "timestamp": audit_entry["timestamp"],
        "agent": audit_entry["agent"],
        "tool": audit_entry["tool"],
        "action": audit_entry["action"],
        "decision": audit_entry["decision"],
        "reason": str(audit_entry["reason"] or "")[:500],
        "flag": (
            str(audit_entry["flag"])[:500]
            if audit_entry["flag"] is not None else None
        ),
        "risk_score": (
            audit_entry["risk_score"]
            if isinstance(audit_entry["risk_score"], (int, float))
            and not isinstance(audit_entry["risk_score"], bool)
            else 0
        ),
        "executed": bool(audit_entry["executed"]),
        "approved": audit_entry["approved"],
        "is_error": bool(audit_entry["is_error"]),
    }

    if cloud_record["decision"] not in {
        "ALLOW", "BLOCK", "STEP_UP", "MONITOR"
    }:
        return

    if cloud_record["approved"] is not None and not isinstance(
        cloud_record["approved"], bool
    ):
        cloud_record["approved"] = None

    # Step 4: Send to Render
    try:
        payload = json.dumps({
            "records": [cloud_record]
        }).encode("utf-8")

        request = urllib.request.Request(
            cloud_url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "X-Restore-Token": cloud_token,
            },
            method="POST",
        )

        with urllib.request.urlopen(request, timeout=5) as response:
            if response.status != 200:
                print("Cloud sync status:", response.status)

    except Exception as exc:
        print("Cloud sync unavailable:", str(exc))

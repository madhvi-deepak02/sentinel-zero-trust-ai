import os
import json
import hmac
import hashlib
from pathlib import Path

from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route


PROJECT_ROOT = Path(__file__).resolve().parents[2]
AUDIT_LOG = PROJECT_ROOT / "audit_logs.jsonl"

ALLOWED_FIELDS = {
    "timestamp",
    "agent",
    "tool",
    "action",
    "decision",
    "reason",
    "flag",
    "risk_score",
    "executed",
    "approved",
    "is_error",
}

VALID_DECISIONS = {"ALLOW", "BLOCK", "STEP_UP", "MONITOR"}

MAX_BODY_SIZE = 5 * 1024 * 1024
MAX_RECORDS = 2000


def read_audit_logs():
    records = []

    if not AUDIT_LOG.exists():
        return records

    with AUDIT_LOG.open("r", encoding="utf-8") as file:
        for line in file:
            if not line.strip():
                continue

            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    return records


def safe_record(record):
    return {
        "timestamp": record.get("timestamp"),
        "agent": record.get("agent"),
        "tool": record.get("tool"),
        "action": record.get("action"),
        "decision": record.get("decision"),
        "reason": record.get("reason", ""),
        "flag": record.get("flag"),
        "risk_score": record.get("risk_score", 0),
        "executed": record.get("executed", False),
        "approved": record.get("approved"),
        "is_error": record.get("is_error", False),
    }


def record_hash(record):
    content = json.dumps(
        record,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def validate_record(record):
    if not isinstance(record, dict):
        return False

    if not set(record).issubset(ALLOWED_FIELDS):
        return False

    if record.get("decision") not in VALID_DECISIONS:
        return False

    if not isinstance(record.get("timestamp"), str):
        return False

    for field in ("agent", "tool", "action", "reason", "flag"):
        value = record.get(field)
        if value is not None and (
            not isinstance(value, str) or len(value) > 500
        ):
            return False

    if not isinstance(record.get("risk_score", 0), (int, float)):
        return False

    if not isinstance(record.get("executed", False), bool):
        return False

    if not isinstance(record.get("is_error", False), bool):
        return False

    approved = record.get("approved")
    if approved is not None and not isinstance(approved, bool):
        return False

    return True


async def overview(request):
    records = read_audit_logs()

    return JSONResponse({
        "total_requests": len(records),
        "allowed": sum(r.get("decision") == "ALLOW" for r in records),
        "blocked": sum(r.get("decision") == "BLOCK" for r in records),
        "pending": sum(
            r.get("decision") == "STEP_UP" and r.get("approved") is None
            for r in records
        ),
        "step_up": sum(r.get("decision") == "STEP_UP" for r in records),
        "monitored": sum(r.get("decision") == "MONITOR" for r in records),
    })


async def activity(request):
    records = read_audit_logs()
    recent = [safe_record(r) for r in records[-50:]]
    recent.reverse()

    return JSONResponse(recent)


async def health(request):
    return JSONResponse({"status": "online"})


async def approvals(request):
    records = read_audit_logs()

    approval_records = [
        {
            "timestamp": record.get("timestamp"),
            "agent": record.get("agent"),
            "tool": record.get("tool"),
            "reason": record.get("reason", ""),
            "approved": record.get("approved"),
        }
        for record in records
        if record.get("approved") is not None
    ]

    approval_records.reverse()
    return JSONResponse(approval_records)


async def restore(request):
    token = os.environ.get("SENTINEL_RESTORE_TOKEN", "")
    supplied_token = request.headers.get("X-Restore-Token", "")

    if not token or not hmac.compare_digest(supplied_token, token):
        return JSONResponse({"error": "Unauthorized"}, status_code=401)

    body = await request.body()

    if len(body) > MAX_BODY_SIZE:
        return JSONResponse({"error": "Request too large"}, status_code=413)

    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)

    if not isinstance(payload, dict) or not isinstance(payload.get("records"), list):
        return JSONResponse({"error": "Expected a records list"}, status_code=400)

    incoming = payload["records"]

    if len(incoming) > MAX_RECORDS:
        return JSONResponse({"error": "Too many records"}, status_code=400)

    if not all(validate_record(record) for record in incoming):
        return JSONResponse({"error": "Invalid record format"}, status_code=400)

    existing = read_audit_logs()
    known_hashes = {record_hash(record) for record in existing}

    imported = 0

    AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)

    with AUDIT_LOG.open("a", encoding="utf-8") as file:
        for record in incoming:
            clean_record = {
                key: record.get(key)
                for key in ALLOWED_FIELDS
                if key in record
            }

            fingerprint = record_hash(clean_record)

            if fingerprint in known_hashes:
                continue

            file.write(json.dumps(clean_record) + "\n")
            known_hashes.add(fingerprint)
            imported += 1

    return JSONResponse({
        "status": "success",
        "received": len(incoming),
        "imported": imported,
        "duplicates_skipped": len(incoming) - imported,
    })


app = Starlette(
    routes=[
        Route("/api/health", health),
        Route("/api/overview", overview),
        Route("/api/activity", activity),
        Route("/api/approvals", approvals),
        Route("/api/restore", restore, methods=["POST"]),
    ]
)
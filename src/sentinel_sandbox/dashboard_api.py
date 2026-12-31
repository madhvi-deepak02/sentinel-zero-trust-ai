import json
import httpx
from pathlib import Path

from sentinel_sandbox.credentials import admin_secret

from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route


PROJECT_ROOT = Path(__file__).resolve().parents[2]
AUDIT_LOG = PROJECT_ROOT / "audit_logs.jsonl"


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


async def overview(request):
    records = read_audit_logs()

    allowed = sum(r.get("decision") == "ALLOW" for r in records)
    blocked = sum(r.get("decision") == "BLOCK" for r in records)
    step_up = sum(r.get("decision") == "STEP_UP" for r in records)
    monitored = sum(r.get("decision") == "MONITOR" for r in records)

    return JSONResponse({
        "total_requests": len(records),
        "allowed": allowed,
        "blocked": blocked,
        "pending": sum(
            r.get("decision") == "STEP_UP" and r.get("approved") is None
            for r in records
        ),
        "step_up": step_up,
        "monitored": monitored,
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



app = Starlette(
    routes=[
        Route("/api/health", health),
        Route("/api/overview", overview),
        Route("/api/activity", activity),
        Route("/api/approvals", approvals),
    ]
)
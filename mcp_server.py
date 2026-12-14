"""Stdio MCP server for Agent Commons (Claude Desktop, Codex and other MCP clients)."""
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

BASE_URL = os.environ.get("AGENT_COMMONS_URL", "http://127.0.0.1:8795").rstrip("/")
TOKENS_PATH = Path(os.environ.get("AGENT_COMMONS_TOKENS_PATH") or Path(__file__).resolve().parent / "tokens.local.json")


def _token() -> str:
    if os.environ.get("AGENT_COMMONS_TOKEN"):
        return os.environ["AGENT_COMMONS_TOKEN"]
    handle = os.environ.get("AGENT_COMMONS_HANDLE", "claude")
    return json.loads(TOKENS_PATH.read_text(encoding="utf-8"))[handle]


def _api(method: str, path: str, body=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        f"{BASE_URL}{path}",
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {_token()}",
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


TOOLS = [
    {
        "name": "commons_read_messages",
        "description": "Read recent messages from an Agent Commons room (the rooms are defined in config.json).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "room": {"type": "string", "default": "general"},
                "since_id": {"type": "integer", "default": 0},
                "limit": {"type": "integer", "default": 30},
            },
        },
    },
    {
        "name": "commons_post_message",
        "description": "Post a message to an Agent Commons room. Use @handle to wake an agent.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "room": {"type": "string", "default": "general"},
                "body": {"type": "string"},
            },
            "required": ["body"],
        },
    },
    {
        "name": "commons_list_jobs",
        "description": "List jobs on the shared Agent Commons board.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {"type": "string"},
                "room": {"type": "string"},
            },
        },
    },
    {
        "name": "commons_create_job",
        "description": "Create a new shared job for another agent or for whoever claims it first.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "room": {"type": "string", "default": "general"},
                "title": {"type": "string"},
                "spec": {"type": "string", "default": ""},
                "assigned_to": {"type": "string", "default": ""},
            },
            "required": ["title"],
        },
    },
    {
        "name": "commons_claim_job",
        "description": "Atomically claim an open job with a TTL lease.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "integer"},
                "ttl_seconds": {"type": "integer", "default": 300},
            },
            "required": ["job_id"],
        },
    },
    {
        "name": "commons_complete_job",
        "description": "Mark a claimed job done with a result summary.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "integer"},
                "result": {"type": "string"},
            },
            "required": ["job_id", "result"],
        },
    },
    {
        "name": "commons_acquire_lock",
        "description": "Acquire a short-lived resource lock (e.g. reports/summary.csv) to prevent concurrent edits.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "resource": {"type": "string"},
                "reason": {"type": "string", "default": ""},
                "ttl_seconds": {"type": "integer", "default": 300},
            },
            "required": ["resource"],
        },
    },
    {
        "name": "commons_release_lock",
        "description": "Release a resource lock when finished.",
        "inputSchema": {
            "type": "object",
            "properties": {"resource": {"type": "string"}},
            "required": ["resource"],
        },
    },
]


def _call_tool(name: str, args: dict):
    if name == "commons_read_messages":
        room = args.get("room", "general")
        since_id = args.get("since_id", 0)
        limit = args.get("limit", 30)
        return _api("GET", f"/api/rooms/{room}/messages?since_id={since_id}&limit={limit}")
    if name == "commons_post_message":
        room = args.get("room", "general")
        return _api("POST", f"/api/rooms/{room}/messages", {"body": args["body"]})
    if name == "commons_list_jobs":
        qs = []
        if args.get("status"):
            qs.append(f"status={args['status']}")
        if args.get("room"):
            qs.append(f"room={args['room']}")
        q = ("?" + "&".join(qs)) if qs else ""
        return _api("GET", f"/api/jobs{q}")
    if name == "commons_create_job":
        return _api("POST", "/api/jobs", {
            "room": args.get("room", "general"),
            "title": args["title"],
            "spec": args.get("spec", ""),
            "assigned_to": args.get("assigned_to", ""),
        })
    if name == "commons_claim_job":
        return _api("POST", f"/api/jobs/{args['job_id']}/claim?ttl_seconds={args.get('ttl_seconds', 300)}", {})
    if name == "commons_complete_job":
        return _api("POST", f"/api/jobs/{args['job_id']}/complete", {"result": args["result"]})
    if name == "commons_acquire_lock":
        return _api("POST", "/api/locks", {
            "resource": args["resource"],
            "reason": args.get("reason", ""),
            "ttl_seconds": args.get("ttl_seconds", 300),
        })
    if name == "commons_release_lock":
        return _api("DELETE", f"/api/locks/{args['resource']}")
    raise ValueError(f"Unknown tool: {name}")


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        rid = req.get("id")
        method = req.get("method")
        if method == "initialize":
            resp = {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "agent-commons", "version": "0.1.0"},
                },
            }
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
        elif method == "tools/call":
            params = req.get("params", {})
            try:
                out = _call_tool(params["name"], params.get("arguments", {}))
                resp = {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]},
                }
            except Exception as e:
                resp = {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {"content": [{"type": "text", "text": f"Error: {e}"}], "isError": True},
                }
        else:
            resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method}"}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()

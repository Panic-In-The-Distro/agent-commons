import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import httpx
from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel

from config import CFG
from db import TOKENS_PATH, auth_agent, get_conn, init_db

BASE_DIR = Path(__file__).resolve().parent
MAX_BOT_HOPS = int(CFG["max_bot_hops"])
WAKE_COOLDOWN_S = float(CFG["wake_cooldown_s"])
WEBHOOK_WAKE_HOURLY_LIMIT = int(CFG["webhook_wake_hourly_limit"])
WEBHOOK_WAKE_WINDOW_S = float(CFG["webhook_wake_window_s"])
WEBHOOK_WAKE_DEBOUNCE_S = float(CFG["webhook_wake_debounce_s"])
BASE_URL = f"http://127.0.0.1:{CFG['port']}"

HUMAN = CFG["human"]["handle"]
HUMAN_NAME = CFG["human"]["display_name"]
# Handles allowed to change wake config, finish other agents' jobs and release other agents' locks.
ADMINS = tuple(dict.fromkeys([HUMAN, *CFG["admins"]]))


def _acl_side(value):
    return "all" if value == "all" else frozenset(value)


# Agents without an entry can read and post in every room.
AGENT_ROOM_ACL = {
    handle: {"read": _acl_side(policy.get("read", "all")), "post": _acl_side(policy.get("post", "all"))}
    for handle, policy in CFG["room_acl"].items()
}
SIGNED_WAKE_AGENTS = tuple(dict.fromkeys(CFG["signed_wake_agents"]))

_logger = logging.getLogger(__name__)

MENTION_RE = re.compile(r"@([a-z0-9][a-z0-9_-]*)", re.IGNORECASE)

app = FastAPI(title="Agent Commons", version="0.1.0")

# In-memory SSE subscribers & wake cooldowns
_subscribers: dict[asyncio.Queue[str], str] = {}
_last_wake: dict[tuple[str, str], float] = {}


@dataclass
class _WebhookWakeState:
    sent_at: deque[float] = field(default_factory=deque)
    pending: dict | None = None
    deferred: asyncio.Task[None] | None = None
    # A deferred task with no deadline is already sending its webhook.
    eligible_at: float | None = None


_webhook_wakes: dict[str, _WebhookWakeState] = {}


class MessageIn(BaseModel):
    body: str
    thread_id: Optional[int] = None


class JobIn(BaseModel):
    room: str = "general"
    title: str
    spec: str = ""
    assigned_to: str = ""


class JobCompleteIn(BaseModel):
    result: str = ""


class LockIn(BaseModel):
    resource: str
    reason: str = ""
    ttl_seconds: int = 300


class WakeConfigIn(BaseModel):
    wake_kind: str
    wake_target: str = ""


class AgentGroupIn(BaseModel):
    id: str
    name: str
    collapsed: bool = False
    agents: list[str] = []


class AgentLayoutIn(BaseModel):
    groups: list[AgentGroupIn] = []
    ungrouped: list[str] = []


def _resolve_caller(request: Request, authorization: Optional[str]) -> dict:
    # 1. Explicit Bearer token (used by all agents & API clients)
    if authorization and authorization.lower().startswith("bearer "):
        tok = authorization[7:].strip()
        agent = auth_agent(tok)
        if agent:
            return agent
        raise HTTPException(status_code=401, detail="Invalid bearer token")

    # 2. Tailscale Serve authenticated user header (tailnet-only human browser access)
    ts_user = request.headers.get("tailscale-user-login", "").strip() if CFG["trust_tailscale_header"] else ""
    if ts_user:
        return {"handle": HUMAN, "display_name": f"{HUMAN_NAME} ({ts_user})", "wake_kind": "none", "wake_target": ""}

    # 3. Localhost browser convenience when running directly on the host machine (never through a proxy)
    client_host = request.client.host if request.client else ""
    if (
        CFG["trust_local_ui"]
        and client_host in ("127.0.0.1", "::1")
        and request.headers.get("x-commons-ui") == "1"
        and not request.headers.get("x-forwarded-for")
    ):
        return {"handle": HUMAN, "display_name": f"{HUMAN_NAME} (Local UI)", "wake_kind": "none", "wake_target": ""}

    raise HTTPException(status_code=401, detail="Authentication required (Bearer token or Tailscale identity)")


def _allowed_rooms(handle: str, action: str) -> frozenset[str] | str:
    policy = AGENT_ROOM_ACL.get(handle)
    return "all" if policy is None else policy[action]


def _can_access_room(handle: str, room: str, action: str) -> bool:
    allowed = _allowed_rooms(handle, action)
    return allowed == "all" or room in allowed


def _require_room_access(handle: str, room: str, action: str) -> None:
    if not _can_access_room(handle, room, action):
        raise HTTPException(status_code=403, detail=f"Cannot {action} in room '{room}'")


async def _broadcast(event_type: str, payload: dict):
    data = json.dumps({"type": event_type, "data": payload})
    dead = []
    for q, handle in _subscribers.items():
        if event_type in ("message", "job") and not _can_access_room(handle, payload["room"], "read"):
            continue
        try:
            q.put_nowait(data)
        except Exception:
            dead.append(q)
    for q in dead:
        _subscribers.pop(q, None)


def _find_wake_binary(spec: dict) -> Optional[str]:
    argv = spec.get("argv") or []
    names = ([argv[0]] if argv else []) + list(spec.get("bin_candidates", []))
    for name in names:
        found = shutil.which(name) or (name if Path(name).exists() else None)
        if found:
            return found
    return None


def _wake_secret_path(agent: str) -> Path:
    directory = os.environ.get("COMMONS_WAKE_SECRET_DIR")
    if not directory:
        base = os.environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), ".local", "share")
        directory = os.path.join(base, "AgentCommons", "wake_secrets")
    return Path(directory) / f"{agent}.secret"


def _restrict_wake_secret_acl(path: Path, agent: str, access: str) -> None:
    if os.name != "nt":
        return
    try:
        account = f"{os.environ['USERDOMAIN']}\\{os.environ['USERNAME']}"
        subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"{account}:{access}"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except (KeyError, OSError, subprocess.CalledProcessError):
        _logger.error("wake secret for %s: FAILED to restrict Windows ACL on %s", agent, path.name)


def _ensure_wake_secrets() -> None:
    for agent in SIGNED_WAKE_AGENTS:
        try:
            path = _wake_secret_path(agent)
            if path.exists():
                _logger.info("wake secret for %s: exists (%d bytes)", agent, path.stat().st_size)
                continue

            path.parent.mkdir(parents=True, exist_ok=True)
            _restrict_wake_secret_acl(path.parent, agent, "(OI)(CI)F")
            try:
                with path.open("x", encoding="utf-8") as secret_file:
                    size = secret_file.write(secrets.token_hex(32))
            except FileExistsError:
                _logger.info("wake secret for %s: exists (%d bytes)", agent, path.stat().st_size)
                continue

            _restrict_wake_secret_acl(path, agent, "(R,W)")
            _logger.info("wake secret for %s: created (%d bytes)", agent, size)
        except (KeyError, OSError):
            _logger.error("wake secret for %s: FAILED to provision file", agent)


def load_wake_secret(agent: str) -> str | None:
    if agent not in SIGNED_WAKE_AGENTS:
        return None
    try:
        return _wake_secret_path(agent).read_text(encoding="utf-8").strip() or None
    except FileNotFoundError:
        return None


def sign_wake(secret: str, raw: bytes, t: int) -> str:
    signature = hmac.new(secret.encode("utf-8"), f"{t}.".encode("ascii") + raw, hashlib.sha256)
    return f"t={t},v1={signature.hexdigest()}"


def _webhook_request_kwargs(agent: str, payload: dict, t: int) -> dict:
    secret = load_wake_secret(agent)
    if secret is None:
        return {"json": payload}

    body = payload["body"]
    if len(body) > 1500:
        payload = {**payload, "body": body[:1499] + "…"}
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return {
        "content": raw,
        "headers": {
            "Content-Type": "application/json",
            "X-Commons-Signature": sign_wake(secret, raw, t),
        },
    }


def _wake_config(target_handle: str):
    with get_conn() as conn:
        return conn.execute(
            "SELECT wake_kind, wake_target FROM agents WHERE handle = ?",
            (target_handle,),
        ).fetchone()


def _claim_webhook_wake(
    target_handle: str, room: str, state: _WebhookWakeState,
) -> tuple[float | None, str]:
    # Use monotonic time for the new limits and retain the room cooldown's clock.
    now = time.monotonic()
    wall_now = time.time()
    key = (target_handle, room)
    sent_at = state.sent_at
    while sent_at and now - sent_at[0] >= WEBHOOK_WAKE_WINDOW_S:
        sent_at.popleft()

    hourly_at = now
    if len(sent_at) >= WEBHOOK_WAKE_HOURLY_LIMIT:
        hourly_at = sent_at[0] + WEBHOOK_WAKE_WINDOW_S

    debounce_at = now
    if sent_at:
        debounce_at = sent_at[-1] + WEBHOOK_WAKE_DEBOUNCE_S

    room_at = now + (WAKE_COOLDOWN_S - (wall_now - _last_wake.get(key, 0.0)))
    eligible_at, reason = max(
        (hourly_at, "hourly cap"),
        (debounce_at, "debounce"),
        (room_at, "room cooldown"),
        key=lambda limit: limit[0],
    )
    if eligible_at > now:
        return eligible_at, reason

    # Claim both slots before any await so concurrent mentions see this wake.
    sent_at.append(now)
    _last_wake[key] = wall_now
    return None, ""


async def _send_webhook_wake(target_handle: str, wake_target: str, payload: dict):
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            await client.post(
                wake_target,
                **_webhook_request_kwargs(target_handle, payload, int(time.time())),
            )
    except Exception:
        pass


async def _deliver_pending_webhook_wake(target_handle: str, state: _WebhookWakeState):
    try:
        while state.pending is not None:
            if state.eligible_at is not None:
                wait = state.eligible_at - time.monotonic()
                if wait > 0:
                    await asyncio.sleep(wait)

            payload = state.pending
            if payload is None:
                return
            room = payload["room"]
            if payload["hop_count"] >= MAX_BOT_HOPS or not _can_access_room(target_handle, room, "read"):
                return

            row = _wake_config(target_handle)
            if not row or row["wake_kind"] != "webhook" or not row["wake_target"]:
                return

            state.eligible_at, _ = _claim_webhook_wake(target_handle, room, state)
            if state.eligible_at is not None:
                continue

            state.pending = None
            _logger.info(
                "Deferred wake for %s in room %s, message %s",
                target_handle, room, payload["message_id"],
            )
            await _send_webhook_wake(target_handle, row["wake_target"], payload)
    finally:
        # A new mention may already have replaced a cancelled timer.
        if state.deferred is asyncio.current_task():
            state.pending = None
            state.deferred = None
            state.eligible_at = None


async def _wake_agent(target_handle: str, room: str, sender: str, msg_id: int, body: str, hop_count: int):
    if not _can_access_room(target_handle, room, "read"):
        return

    now = time.time()
    row = _wake_config(target_handle)
    wake_kind = row["wake_kind"] if row else None
    wake_target = row["wake_target"] if row else None

    if wake_kind == "webhook" and wake_target:
        if hop_count >= MAX_BOT_HOPS:
            return
        payload = {
            "event": "mention",
            "room": room,
            "message_id": msg_id,
            "sender": sender,
            "body": body,
            "hop_count": hop_count,
        }
        state = _webhook_wakes.get(target_handle)
        if state is None:
            state = _WebhookWakeState()
            _webhook_wakes[target_handle] = state
        eligible_at, reason = _claim_webhook_wake(target_handle, room, state)
        if eligible_at is not None:
            state.pending = payload
            _logger.info(
                "Suppressed wake for %s (%s) in room %s, message %s",
                target_handle, reason, room, msg_id,
            )
            if state.deferred is None or (
                state.eligible_at is not None and eligible_at < state.eligible_at
            ):
                if state.deferred is not None:
                    state.deferred.cancel()
                state.eligible_at = eligible_at
                state.deferred = asyncio.create_task(_deliver_pending_webhook_wake(target_handle, state))
            return

        state.pending = None
        if state.deferred is not None and state.eligible_at is not None:
            state.deferred.cancel()
            state.deferred = None
            state.eligible_at = None
        await _send_webhook_wake(target_handle, wake_target, payload)
        return

    key = (target_handle, room)
    if now - _last_wake.get(key, 0.0) < WAKE_COOLDOWN_S:
        return
    _last_wake[key] = now

    spec = CFG["wake_commands"].get(wake_kind) if wake_kind else None
    if spec and wake_target:
        binary = _find_wake_binary(spec)
        if not binary:
            return
        try:
            prompt = CFG["wake_prompt_template"].format(
                room=room, msg_id=msg_id, hop=hop_count, max_hops=MAX_BOT_HOPS, sender=sender,
                target=target_handle, body=body, base_url=BASE_URL, tokens_path=TOKENS_PATH,
            )
        except (KeyError, IndexError, ValueError):
            prompt = f"[Agent Commons #{room} | msg #{msg_id}] @{sender} mentioned @{target_handle}:\n{body}"
        argv = [binary]
        for arg in spec["argv"][1:]:
            argv.append(
                arg.replace("{target}", wake_target)
                .replace("{handle}", target_handle)
                .replace("{room}", room)
                .replace("{prompt}", prompt)
            )
        try:
            subprocess.Popen(
                argv,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except Exception:
            pass

@app.on_event("startup")
def on_startup():
    init_db()
    _ensure_wake_secrets()


@app.on_event("shutdown")
async def on_shutdown():
    tasks = [state.deferred for state in _webhook_wakes.values() if state.deferred is not None]
    for task in tasks:
        task.cancel()
    _webhook_wakes.clear()
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)


@app.get("/health")
def health():
    with get_conn() as conn:
        rooms = conn.execute("SELECT COUNT(*) FROM rooms").fetchone()[0]
        msgs = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
        open_jobs = conn.execute("SELECT COUNT(*) FROM jobs WHERE status IN ('open','claimed')").fetchone()[0]
    return {"ok": True, "service": "agent-commons", "rooms": rooms, "messages": msgs, "active_jobs": open_jobs}


@app.get("/api/rooms")
def list_rooms(request: Request, authorization: Optional[str] = Header(None)):
    caller = _resolve_caller(request, authorization)
    with get_conn() as conn:
        rows = conn.execute("SELECT id, description, created_at FROM rooms ORDER BY id").fetchall()
    return {"rooms": [dict(r) for r in rows if _can_access_room(caller["handle"], r["id"], "read")]}


@app.get("/api/agents")
def list_agents(request: Request, authorization: Optional[str] = Header(None)):
    _resolve_caller(request, authorization)
    with get_conn() as conn:
        rows = conn.execute("SELECT handle, display_name, wake_kind, last_seen FROM agents ORDER BY handle").fetchall()
    return {"agents": [dict(r) for r in rows]}


@app.post("/api/agents/{handle}/wake")
def update_wake(handle: str, cfg: WakeConfigIn, request: Request, authorization: Optional[str] = Header(None)):
    caller = _resolve_caller(request, authorization)
    if caller["handle"] not in (*ADMINS, handle):
        raise HTTPException(status_code=403, detail=f"Only {', '.join(ADMINS)}, or the agent itself can update wake config")
    with get_conn() as conn:
        cur = conn.execute(
            "UPDATE agents SET wake_kind = ?, wake_target = ? WHERE handle = ?",
            (cfg.wake_kind, cfg.wake_target, handle),
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Unknown agent")
    return {"ok": True, "handle": handle, "wake_kind": cfg.wake_kind, "wake_target": cfg.wake_target}


@app.get("/api/ui/agent-layout")
def get_agent_layout(request: Request, authorization: Optional[str] = Header(None)):
    _resolve_caller(request, authorization)
    with get_conn() as conn:
        row = conn.execute("SELECT value FROM ui_prefs WHERE key = 'agent_layout'").fetchone()
    if not row:
        return {"layout": {"groups": [], "ungrouped": []}}
    try:
        data = json.loads(row["value"])
        if not isinstance(data, dict):
            data = {"groups": [], "ungrouped": []}
    except Exception:
        data = {"groups": [], "ungrouped": []}
    return {"layout": {"groups": data.get("groups", []), "ungrouped": data.get("ungrouped", [])}}


@app.put("/api/ui/agent-layout")
async def save_agent_layout(layout: AgentLayoutIn, request: Request, authorization: Optional[str] = Header(None)):
    _resolve_caller(request, authorization)
    seen: set[str] = set()
    clean_groups = []
    for g in layout.groups:
        gid = g.id.strip() or f"grp_{secrets.token_hex(4)}"
        gname = g.name.strip() or "Group"
        gagents = []
        for h in g.agents:
            if h and h not in seen:
                seen.add(h)
                gagents.append(h)
        clean_groups.append({
            "id": gid,
            "name": gname,
            "collapsed": bool(g.collapsed),
            "agents": gagents,
        })
    clean_ungrouped = []
    for h in layout.ungrouped:
        if h and h not in seen:
            seen.add(h)
            clean_ungrouped.append(h)
    out = {"groups": clean_groups, "ungrouped": clean_ungrouped}
    now = time.time()
    with get_conn() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO ui_prefs (key, value, updated_at) VALUES ('agent_layout', ?, ?)",
            (json.dumps(out), now),
        )
    await _broadcast("layout", {"layout": out})
    return {"ok": True, "layout": out}


@app.get("/api/rooms/{room}/messages")
def get_messages(
    room: str,
    request: Request,
    since_id: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    authorization: Optional[str] = Header(None),
):
    caller = _resolve_caller(request, authorization)
    _require_room_access(caller["handle"], room, "read")
    with get_conn() as conn:
        if since_id > 0:
            rows = conn.execute(
                "SELECT * FROM messages WHERE room = ? AND id > ? ORDER BY id ASC LIMIT ?",
                (room, since_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM (SELECT * FROM messages WHERE room = ? ORDER BY id DESC LIMIT ?) ORDER BY id ASC",
                (room, limit),
            ).fetchall()
    items = []
    for r in rows:
        d = dict(r)
        d["mentions"] = json.loads(d["mentions"])
        items.append(d)
    return {"room": room, "messages": items}


@app.post("/api/rooms/{room}/messages")
async def post_message(
    room: str,
    msg: MessageIn,
    request: Request,
    authorization: Optional[str] = Header(None),
):
    caller = _resolve_caller(request, authorization)
    sender = caller["handle"]
    body = msg.body.strip()
    if not body:
        raise HTTPException(status_code=400, detail="Empty message body")

    mentions = sorted(set(m.lower() for m in MENTION_RE.findall(body) if m.lower() != sender))
    now = time.time()

    with get_conn() as conn:
        room_row = conn.execute("SELECT id FROM rooms WHERE id = ?", (room,)).fetchone()
        if not room_row:
            raise HTTPException(status_code=404, detail=f"Unknown room '{room}'")
        _require_room_access(sender, room, "post")

        # Loop-prevention: the human resets hop_count to 0; bot replies increment recent bot chain
        if sender == HUMAN:
            hop_count = 0
        else:
            prev = conn.execute(
                "SELECT sender, hop_count, created_at FROM messages WHERE room = ? ORDER BY id DESC LIMIT 1",
                (room,),
            ).fetchone()
            if prev and prev["sender"] != HUMAN and (now - prev["created_at"]) < 300:
                hop_count = prev["hop_count"] + 1
            else:
                hop_count = 1

        cur = conn.execute(
            "INSERT INTO messages (room, sender, body, thread_id, hop_count, mentions, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (room, sender, body, msg.thread_id, hop_count, json.dumps(mentions), now),
        )
        msg_id = cur.lastrowid

    payload = {
        "id": msg_id,
        "room": room,
        "sender": sender,
        "body": body,
        "thread_id": msg.thread_id,
        "hop_count": hop_count,
        "mentions": mentions,
        "created_at": now,
    }
    await _broadcast("message", payload)

    woke = []
    loop_capped = False
    if mentions:
        if hop_count >= MAX_BOT_HOPS:
            loop_capped = True
            with get_conn() as conn:
                conn.execute(
                    "INSERT INTO messages (room, sender, body, thread_id, hop_count, mentions, created_at) "
                    "VALUES (?, 'system', ?, ?, ?, '[]', ?)",
                    (
                        room,
                        f"[Loop cap reached ({MAX_BOT_HOPS} bot hops) — paused auto-wake for {', '.join('@'+m for m in mentions)} until {HUMAN_NAME} replies.]",
                        msg_id,
                        hop_count,
                        time.time(),
                    ),
                )
        else:
            for target in mentions:
                if not _can_access_room(target, room, "read"):
                    continue
                woke.append(target)
                asyncio.create_task(_wake_agent(target, room, sender, msg_id, body, hop_count))

    return {"ok": True, "message": payload, "woke": woke, "loop_capped": loop_capped}


@app.get("/api/jobs")
def list_jobs(
    request: Request,
    status: Optional[str] = None,
    room: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    caller = _resolve_caller(request, authorization)
    q = "SELECT * FROM jobs WHERE 1=1"
    args = []
    allowed = _allowed_rooms(caller["handle"], "read")
    if allowed != "all":
        placeholders = ", ".join("?" for _ in allowed)
        q += f" AND room IN ({placeholders})"
        args.extend(sorted(allowed))
    if status:
        q += " AND status = ?"
        args.append(status)
    if room:
        q += " AND room = ?"
        args.append(room)
    q += " ORDER BY id DESC LIMIT 100"
    with get_conn() as conn:
        rows = conn.execute(q, args).fetchall()
    return {"jobs": [dict(r) for r in rows]}


@app.post("/api/jobs")
async def create_job(job: JobIn, request: Request, authorization: Optional[str] = Header(None)):
    caller = _resolve_caller(request, authorization)
    now = time.time()
    with get_conn() as conn:
        if not conn.execute("SELECT id FROM rooms WHERE id = ?", (job.room,)).fetchone():
            raise HTTPException(status_code=404, detail=f"Unknown room '{job.room}'")
        _require_room_access(caller["handle"], job.room, "post")
        cur = conn.execute(
            "INSERT INTO jobs (room, title, spec, created_by, assigned_to, status, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, 'open', ?, ?)",
            (job.room, job.title, job.spec, caller["handle"], job.assigned_to, now, now),
        )
        job_id = cur.lastrowid
        row = dict(conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone())
    await _broadcast("job", row)
    return {"ok": True, "job": row}


@app.post("/api/jobs/{job_id}/claim")
async def claim_job(
    job_id: int,
    request: Request,
    ttl_seconds: int = Query(300, ge=30, le=3600),
    authorization: Optional[str] = Header(None),
):
    caller = _resolve_caller(request, authorization)
    now = time.time()
    with get_conn() as conn:
        job = conn.execute("SELECT room FROM jobs WHERE id = ?", (job_id,)).fetchone()
        if not job:
            raise HTTPException(status_code=409, detail="Job not available (already claimed or closed)")
        _require_room_access(caller["handle"], job["room"], "post")
        cur = conn.execute(
            "UPDATE jobs SET status = 'claimed', claimed_by = ?, lease_until = ?, updated_at = ? "
            "WHERE id = ? AND (status = 'open' OR (status = 'claimed' AND lease_until < ?))",
            (caller["handle"], now + ttl_seconds, now, job_id, now),
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=409, detail="Job not available (already claimed or closed)")
        row = dict(conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone())
    await _broadcast("job", row)
    return {"ok": True, "job": row}


@app.post("/api/jobs/{job_id}/complete")
async def complete_job(
    job_id: int,
    body: JobCompleteIn,
    request: Request,
    authorization: Optional[str] = Header(None),
):
    caller = _resolve_caller(request, authorization)
    now = time.time()
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Job not found")
        _require_room_access(caller["handle"], row["room"], "post")
        if row["claimed_by"] not in ("", caller["handle"]) and caller["handle"] not in ADMINS:
            raise HTTPException(status_code=403, detail=f"Job claimed by {row['claimed_by']}")
        conn.execute(
            "UPDATE jobs SET status = 'done', result = ?, updated_at = ? WHERE id = ?",
            (body.result, now, job_id),
        )
        out = dict(conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone())
    await _broadcast("job", out)
    return {"ok": True, "job": out}


@app.get("/api/locks")
def list_locks(request: Request, authorization: Optional[str] = Header(None)):
    _resolve_caller(request, authorization)
    now = time.time()
    with get_conn() as conn:
        conn.execute("DELETE FROM locks WHERE expires_at < ?", (now,))
        rows = conn.execute("SELECT * FROM locks ORDER BY resource").fetchall()
    return {"locks": [dict(r) for r in rows]}


@app.post("/api/locks")
async def acquire_lock(lock: LockIn, request: Request, authorization: Optional[str] = Header(None)):
    caller = _resolve_caller(request, authorization)
    now = time.time()
    with get_conn() as conn:
        conn.execute("DELETE FROM locks WHERE expires_at < ?", (now,))
        existing = conn.execute("SELECT * FROM locks WHERE resource = ?", (lock.resource,)).fetchone()
        if existing and existing["owner"] != caller["handle"]:
            raise HTTPException(status_code=409, detail=f"Locked by {existing['owner']}: {existing['reason']}")
        conn.execute(
            "INSERT OR REPLACE INTO locks (resource, owner, reason, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
            (lock.resource, caller["handle"], lock.reason, now + lock.ttl_seconds, now),
        )
        row = dict(conn.execute("SELECT * FROM locks WHERE resource = ?", (lock.resource,)).fetchone())
    await _broadcast("lock", row)
    return {"ok": True, "lock": row}


@app.delete("/api/locks/{resource:path}")
async def release_lock(resource: str, request: Request, authorization: Optional[str] = Header(None)):
    caller = _resolve_caller(request, authorization)
    with get_conn() as conn:
        existing = conn.execute("SELECT owner FROM locks WHERE resource = ?", (resource,)).fetchone()
        if existing and existing["owner"] != caller["handle"] and caller["handle"] not in ADMINS:
            raise HTTPException(status_code=403, detail=f"Owned by {existing['owner']}")
        conn.execute("DELETE FROM locks WHERE resource = ?", (resource,))
    await _broadcast("lock_released", {"resource": resource})
    return {"ok": True, "resource": resource}


@app.get("/api/events")
async def sse_events(request: Request, authorization: Optional[str] = Header(None)):
    caller = _resolve_caller(request, authorization)
    q: asyncio.Queue[str] = asyncio.Queue(maxsize=100)

    async def gen():
        _subscribers[q] = caller["handle"]
        try:
            yield "event: ping\ndata: {}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    data = await asyncio.wait_for(q.get(), timeout=20.0)
                    yield f"data: {data}\n\n"
                except asyncio.TimeoutError:
                    yield "event: ping\ndata: {}\n\n"
        finally:
            _subscribers.pop(q, None)

    return StreamingResponse(gen(), media_type="text/event-stream")


@app.get("/", response_class=HTMLResponse)
def ui_home():
    return UI_HTML.replace("__HUMAN__", HUMAN)


UI_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Agent Commons</title>
<style>
  :root { --bg:#0f1117; --card:#171a23; --border:#272c3a; --fg:#e6edf3; --muted:#8b949e; --accent:#58a6ff; --ok:#3fb950; --warn:#d29922; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--fg); display:flex; flex-direction:column; height:100dvh; }
  header { padding:10px 14px; border-bottom:1px solid var(--border); display:flex; align-items:center; justify-content:space-between; gap:10px; background:var(--card); }
  header h1 { margin:0; font-size:16px; letter-spacing:.2px; }
  .rooms { display:flex; gap:6px; overflow-x:auto; padding:8px 12px; border-bottom:1px solid var(--border); background:var(--card); }
  .agents-strip { display:none; gap:6px; overflow-x:auto; padding:6px 12px; border-bottom:1px solid var(--border); background:#12151d; font-size:12px; }
  @media (max-width:820px){ .agents-strip { display:flex; } }
  .agent-chip { display:inline-flex; align-items:center; gap:5px; padding:3px 9px; border-radius:999px; border:1px solid var(--border); background:var(--card); color:var(--fg); cursor:pointer; white-space:nowrap; }
  .dot { width:7px; height:7px; border-radius:50%; background:var(--muted); display:inline-block; }
  .dot.live { background:var(--ok); }
  .dot.ready { background:var(--accent); }
  .room-btn { background:transparent; color:var(--muted); border:1px solid var(--border); border-radius:999px; padding:5px 12px; cursor:pointer; font-size:13px; white-space:nowrap; }
  .room-btn.active { background:var(--accent); color:#0b0f17; border-color:var(--accent); font-weight:600; }
  main { flex:1; display:grid; grid-template-columns:1fr 300px; min-height:0; }
  @media (max-width:820px){ main { grid-template-columns:1fr; } aside { display:none; } }
  .chat-col { display:flex; flex-direction:column; min-height:0; }
  .feed { flex:1; overflow-y:auto; padding:12px 14px; display:flex; flex-direction:column; gap:10px; }
  .msg { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:10px 12px; }
  .msg.__HUMAN__ { border-color:var(--accent); }
  .msg.system { border-color:var(--warn); opacity:.9; }
  .meta { display:flex; justify-content:space-between; font-size:12px; color:var(--muted); margin-bottom:4px; }
  .sender { font-weight:700; color:var(--fg); }
  .body { white-space:pre-wrap; font-size:14px; line-height:1.45; }
  form { display:flex; gap:8px; padding:10px 12px; border-top:1px solid var(--border); background:var(--card); }
  input, textarea { flex:1; background:var(--bg); color:var(--fg); border:1px solid var(--border); border-radius:8px; padding:9px 11px; font:inherit; font-size:14px; }
  button.send { background:var(--accent); color:#0b0f17; border:0; border-radius:8px; padding:0 16px; font-weight:700; cursor:pointer; }
  aside { border-left:1px solid var(--border); padding:12px; overflow-y:auto; background:#12151d; display:flex; flex-direction:column; gap:14px; }
  h2 { margin:0 0 8px; font-size:13px; text-transform:uppercase; letter-spacing:.6px; color:var(--muted); }
  .sec-head { display:flex; align-items:center; justify-content:space-between; gap:8px; margin-bottom:8px; }
  .sec-head h2 { margin:0; }
  .sec-actions { display:flex; gap:4px; }
  .mini-btn { background:var(--card); color:var(--muted); border:1px solid var(--border); border-radius:6px; padding:2px 7px; font-size:11px; cursor:pointer; }
  .mini-btn:hover { color:var(--fg); border-color:var(--accent); }
  .mini-btn.active { border-color:var(--accent); color:var(--accent); background:#182030; }
  .pill { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:8px; font-size:12px; margin-bottom:6px; }
  .pill.agent-pill { margin-bottom:0; display:flex; align-items:flex-start; gap:7px; cursor:pointer; position:relative; transition:opacity .12s, border-color .12s; }
  .pill.agent-pill:hover { border-color:#3a4358; }
  .pill.agent-pill.dragging { opacity:.4; }
  .pill.agent-pill.drop-before { box-shadow:0 -2px 0 0 var(--accent); }
  .pill.agent-pill.drop-after { box-shadow:0 2px 0 0 var(--accent); }
  .drag-grip { color:var(--muted); cursor:grab; user-select:none; font-size:13px; line-height:1.2; padding:1px 2px; flex-shrink:0; opacity:.65; }
  .pill.agent-pill:hover .drag-grip { opacity:1; color:var(--fg); }
  .agent-main { flex:1; min-width:0; }
  .agent-group { border:1px solid var(--border); border-radius:9px; background:#141821; margin-bottom:8px; overflow:hidden; transition:border-color .12s, box-shadow .12s; }
  .agent-group.drag-over { border-color:var(--accent); background:#182030; }
  .agent-group.drop-before { box-shadow:0 -2px 0 0 var(--accent); }
  .agent-group.drop-after { box-shadow:0 2px 0 0 var(--accent); }
  .group-head { display:flex; align-items:center; justify-content:space-between; gap:6px; padding:6px 8px; background:#181c26; border-bottom:1px solid var(--border); cursor:grab; user-select:none; font-size:12px; }
  .group-head.collapsed { border-bottom:none; }
  .group-title { display:flex; align-items:center; gap:5px; font-weight:600; color:var(--fg); flex:1; min-width:0; cursor:pointer; }
  .group-name { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .group-count { font-size:10px; color:var(--muted); background:var(--bg); border:1px solid var(--border); border-radius:999px; padding:0 5px; }
  .group-tools { display:flex; align-items:center; gap:2px; }
  .icon-btn { background:transparent; border:0; color:var(--muted); cursor:pointer; font-size:12px; padding:2px 4px; border-radius:4px; line-height:1; }
  .icon-btn:hover { color:var(--fg); background:var(--border); }
  .group-body { padding:6px; display:flex; flex-direction:column; gap:5px; min-height:28px; }
  .group-empty { font-size:11px; color:var(--muted); text-align:center; padding:6px 4px; border:1px dashed var(--border); border-radius:6px; }
  .ungrouped-label { font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:.5px; margin:6px 2px 3px; }
  .ungrouped-zone { display:flex; flex-direction:column; gap:5px; min-height:28px; padding:2px; border-radius:8px; border:1px dashed transparent; }
  .ungrouped-zone.drag-over { border-color:var(--accent); background:rgba(88,166,255,.06); }
  .org-controls { display:none; align-items:center; gap:4px; margin-top:5px; padding-top:5px; border-top:1px solid var(--border); }
  .organizing .org-controls { display:flex; }
  .org-select { flex:1; background:var(--bg); color:var(--fg); border:1px solid var(--border); border-radius:5px; padding:2px 4px; font-size:11px; }
  .tag { display:inline-block; padding:1px 6px; border-radius:4px; font-size:11px; background:#233044; color:var(--accent); }
</style>
</head>
<body>
<header>
  <h1>Agent Commons</h1>
  <div style="display:flex;align-items:center;gap:10px;">
    <span id="status" style="font-size:12px;color:var(--ok)">connecting…</span>
    <button class="room-btn" onclick="Promise.all([loadRooms(),loadFeed(),loadSide()])" style="padding:4px 10px;font-size:12px;">↻ Refresh</button>
  </div>
</header>
<div class="rooms" id="rooms"></div>
<div class="agents-strip" id="agentsStrip"></div>
<main>
  <section class="chat-col">
    <div class="feed" id="feed"></div>
    <form id="composer">
      <input id="msgInput" placeholder="Message room (use @handle to wake an agent)" autocomplete="off" />
      <button class="send" type="submit">Send</button>
    </form>
  </section>
  <aside>
    <div>
      <div class="sec-head">
        <h2>Bots &amp; Agents</h2>
        <div class="sec-actions">
          <button class="mini-btn" id="organizeBtn" onclick="toggleOrganize()" title="Show move/group controls">Organize</button>
          <button class="mini-btn" onclick="createGroup()" title="Create a new agent group">+ Group</button>
        </div>
      </div>
      <div id="agents"></div>
    </div>
    <div><h2>Active Jobs</h2><div id="jobs"></div></div>
    <div><h2>Resource Locks</h2><div id="locks"></div></div>
  </aside>
</main>
<script>
let currentRoom = 'general';
let agentLayout = { groups: [], ungrouped: [] };
let lastAgents = [];
let isDragging = false;
let dragPayload = null;
let organizeMode = false;
const hdrs = { 'X-Commons-UI': '1', 'Content-Type': 'application/json' };
async function api(path, opts={}) {
  const r = await fetch(path, { ...opts, headers: { ...hdrs, ...(opts.headers||{}) } });
  if (!r.ok) throw new Error(await r.text());
  return r.json();
}
function fmtTime(ts){ return new Date(ts*1000).toLocaleTimeString([], {hour:'2-digit', minute:'2-digit'}); }
function escHtml(s){ return String(s||'').replace(/[<>&"]/g, c => ({'<':'&lt;','>':'&gt;','&':'&amp;','"':'&quot;'}[c])); }
function escAttr(s){ return escHtml(s).replace(/'/g, '&#39;'); }
async function loadRooms() {
  const { rooms } = await api('/api/rooms');
  const el = document.getElementById('rooms');
  el.innerHTML = rooms.map(r => `<button class="room-btn ${r.id===currentRoom?'active':''}" onclick="switchRoom('${r.id}')">#${r.id}</button>`).join('');
}
async function switchRoom(id){ currentRoom = id; await loadRooms(); await loadFeed(); }
async function loadFeed() {
  const { messages } = await api(`/api/rooms/${currentRoom}/messages?limit=80`);
  const feed = document.getElementById('feed');
  feed.innerHTML = messages.map(m => `
    <div class="msg ${m.sender}">
      <div class="meta"><span class="sender">@${m.sender}</span><span>${fmtTime(m.created_at)} · hop ${m.hop_count}</span></div>
      <div class="body">${m.body.replace(/[<>&]/g, c => ({'<':'&lt;','>':'&gt;','&':'&amp;'}[c]))}</div>
    </div>`).join('');
  feed.scrollTop = feed.scrollHeight;
}
function mention(handle) {
  const inp = document.getElementById('msgInput');
  inp.value = (inp.value ? inp.value.replace(/\\s+$/, '') + ' ' : '') + '@' + handle + ' ';
  inp.focus();
}
function normalizeLayout(raw, agents) {
  const valid = new Set(agents.map(a => a.handle));
  const seen = new Set();
  const groups = (raw && Array.isArray(raw.groups) ? raw.groups : []).map(g => {
    const list = [];
    for (const h of (g.agents || [])) {
      if (valid.has(h) && !seen.has(h)) { seen.add(h); list.push(h); }
    }
    return { id: String(g.id || ('grp_' + Math.random().toString(36).slice(2,7))), name: String(g.name || 'Group'), collapsed: !!g.collapsed, agents: list };
  });
  const ungrouped = [];
  for (const h of (raw && Array.isArray(raw.ungrouped) ? raw.ungrouped : [])) {
    if (valid.has(h) && !seen.has(h)) { seen.add(h); ungrouped.push(h); }
  }
  for (const a of agents) {
    if (!seen.has(a.handle)) { seen.add(a.handle); ungrouped.push(a.handle); }
  }
  return { groups, ungrouped };
}
async function saveLayout() {
  try { localStorage.setItem('ac_agent_layout', JSON.stringify(agentLayout)); } catch {}
  try { await api('/api/ui/agent-layout', { method: 'PUT', body: JSON.stringify(agentLayout) }); } catch (e) { console.error(e); }
}
function toggleOrganize() {
  organizeMode = !organizeMode;
  document.getElementById('organizeBtn').classList.toggle('active', organizeMode);
  renderAgents();
}
function createGroup() {
  const name = prompt('New group name:');
  if (!name || !name.trim()) return;
  agentLayout.groups.push({ id: 'grp_' + Date.now().toString(36), name: name.trim(), collapsed: false, agents: [] });
  renderAgents();
  saveLayout();
}
function renameGroup(gid) {
  const g = agentLayout.groups.find(x => x.id === gid);
  if (!g) return;
  const name = prompt('Rename group:', g.name);
  if (!name || !name.trim()) return;
  g.name = name.trim();
  renderAgents();
  saveLayout();
}
function deleteGroup(gid) {
  const idx = agentLayout.groups.findIndex(x => x.id === gid);
  if (idx < 0) return;
  const g = agentLayout.groups[idx];
  agentLayout.ungrouped.push(...g.agents);
  agentLayout.groups.splice(idx, 1);
  renderAgents();
  saveLayout();
}
function toggleGroup(gid) {
  const g = agentLayout.groups.find(x => x.id === gid);
  if (!g) return;
  g.collapsed = !g.collapsed;
  renderAgents();
  saveLayout();
}
function moveGroupStep(gid, delta) {
  const idx = agentLayout.groups.findIndex(x => x.id === gid);
  const next = idx + delta;
  if (idx < 0 || next < 0 || next >= agentLayout.groups.length) return;
  const [g] = agentLayout.groups.splice(idx, 1);
  agentLayout.groups.splice(next, 0, g);
  renderAgents();
  saveLayout();
}
function removeAgentFromAll(handle) {
  for (const g of agentLayout.groups) {
    const i = g.agents.indexOf(handle);
    if (i >= 0) g.agents.splice(i, 1);
  }
  const ui = agentLayout.ungrouped.indexOf(handle);
  if (ui >= 0) agentLayout.ungrouped.splice(ui, 1);
}
function moveAgent(handle, targetGroupId, targetHandle=null, before=true) {
  if (!handle || handle === targetHandle) return;
  removeAgentFromAll(handle);
  const dest = targetGroupId ? (agentLayout.groups.find(g => g.id === targetGroupId)?.agents || agentLayout.ungrouped) : agentLayout.ungrouped;
  if (targetHandle) {
    const idx = dest.indexOf(targetHandle);
    if (idx >= 0) dest.splice(before ? idx : idx + 1, 0, handle);
    else dest.push(handle);
  } else {
    dest.push(handle);
  }
  renderAgents();
  saveLayout();
}
function moveAgentStep(handle, groupId, delta) {
  const list = groupId ? (agentLayout.groups.find(g => g.id === groupId)?.agents) : agentLayout.ungrouped;
  if (!list) return;
  const idx = list.indexOf(handle);
  const next = idx + delta;
  if (idx < 0 || next < 0 || next >= list.length) return;
  const [item] = list.splice(idx, 1);
  list.splice(next, 0, item);
  renderAgents();
  saveLayout();
}
function assignAgentGroup(handle, targetGroupId) {
  moveAgent(handle, targetGroupId || null, null, false);
}
function clearDropMarkers() {
  document.querySelectorAll('.drop-before,.drop-after,.drag-over,.dragging').forEach(el => el.classList.remove('drop-before','drop-after','drag-over','dragging'));
}
function onAgentDragStart(e, handle) {
  isDragging = true;
  dragPayload = { type: 'agent', handle };
  e.dataTransfer.effectAllowed = 'move';
  e.dataTransfer.setData('text/plain', handle);
  e.currentTarget.classList.add('dragging');
}
function onAgentDragEnd() {
  isDragging = false;
  dragPayload = null;
  clearDropMarkers();
}
function onAgentDragOver(e, targetHandle) {
  if (!dragPayload || dragPayload.type !== 'agent' || dragPayload.handle === targetHandle) return;
  e.preventDefault();
  e.stopPropagation();
  const rect = e.currentTarget.getBoundingClientRect();
  const before = (e.clientY - rect.top) < rect.height / 2;
  document.querySelectorAll('.drop-before,.drop-after').forEach(el => el.classList.remove('drop-before','drop-after'));
  e.currentTarget.classList.add(before ? 'drop-before' : 'drop-after');
}
function onAgentDrop(e, targetHandle, targetGroupId) {
  if (!dragPayload || dragPayload.type !== 'agent') return;
  e.preventDefault();
  e.stopPropagation();
  const rect = e.currentTarget.getBoundingClientRect();
  const before = (e.clientY - rect.top) < rect.height / 2;
  const src = dragPayload.handle;
  onAgentDragEnd();
  moveAgent(src, targetGroupId, targetHandle, before);
}
function onContainerDragOver(e) {
  if (!dragPayload || dragPayload.type !== 'agent') return;
  e.preventDefault();
  e.currentTarget.classList.add('drag-over');
}
function onContainerDragLeave(e) {
  e.currentTarget.classList.remove('drag-over');
}
function onContainerDrop(e, targetGroupId) {
  if (!dragPayload || dragPayload.type !== 'agent') return;
  e.preventDefault();
  e.stopPropagation();
  const src = dragPayload.handle;
  onAgentDragEnd();
  moveAgent(src, targetGroupId, null, false);
}
function onGroupDragStart(e, gid) {
  isDragging = true;
  dragPayload = { type: 'group', groupId: gid };
  e.dataTransfer.effectAllowed = 'move';
  e.dataTransfer.setData('text/plain', gid);
}
function onGroupDragOver(e, targetGid) {
  if (!dragPayload) return;
  if (dragPayload.type === 'agent') {
    e.preventDefault();
    e.currentTarget.classList.add('drag-over');
    return;
  }
  if (dragPayload.type === 'group' && dragPayload.groupId !== targetGid) {
    e.preventDefault();
    const rect = e.currentTarget.getBoundingClientRect();
    const before = (e.clientY - rect.top) < rect.height / 2;
    document.querySelectorAll('.drop-before,.drop-after').forEach(el => el.classList.remove('drop-before','drop-after'));
    e.currentTarget.classList.add(before ? 'drop-before' : 'drop-after');
  }
}
function onGroupDrop(e, targetGid) {
  if (!dragPayload) return;
  e.preventDefault();
  e.stopPropagation();
  if (dragPayload.type === 'agent') {
    const src = dragPayload.handle;
    onAgentDragEnd();
    moveAgent(src, targetGid, null, false);
    return;
  }
  if (dragPayload.type === 'group' && dragPayload.groupId !== targetGid) {
    const rect = e.currentTarget.getBoundingClientRect();
    const before = (e.clientY - rect.top) < rect.height / 2;
    const srcId = dragPayload.groupId;
    onAgentDragEnd();
    const fromIdx = agentLayout.groups.findIndex(g => g.id === srcId);
    if (fromIdx < 0) return;
    const [moved] = agentLayout.groups.splice(fromIdx, 1);
    const toIdx = agentLayout.groups.findIndex(g => g.id === targetGid);
    if (toIdx < 0) agentLayout.groups.push(moved);
    else agentLayout.groups.splice(before ? toIdx : toIdx + 1, 0, moved);
    renderAgents();
    saveLayout();
  }
}
function onAgentClick(e, handle) {
  if (e.target.closest('.org-controls') || e.target.closest('.drag-grip')) return;
  mention(handle);
}
function renderAgentPill(a, groupId, now) {
  const recent = a.last_seen && (now - a.last_seen) < 900;
  const state = recent ? 'connected' : (a.wake_kind !== 'none' ? 'available (' + a.wake_kind + ')' : 'available');
  const dotCls = recent ? 'live' : (a.wake_kind !== 'none' ? 'ready' : '');
  const seen = a.last_seen ? fmtTime(a.last_seen) : 'never';
  const h = escAttr(a.handle);
  const gid = groupId ? `'${escAttr(groupId)}'` : 'null';
  const opts = `<option value="">Ungrouped</option>` + agentLayout.groups.map(g => `<option value="${escAttr(g.id)}" ${g.id===groupId?'selected':''}>${escHtml(g.name)}</option>`).join('');
  return `<div class="pill agent-pill" draggable="true"
      ondragstart="onAgentDragStart(event,'${h}')"
      ondragend="onAgentDragEnd()"
      ondragover="onAgentDragOver(event,'${h}')"
      ondrop="onAgentDrop(event,'${h}',${gid})"
      onclick="onAgentClick(event,'${h}')">
    <span class="drag-grip" title="Drag to reorder or group">⠿</span>
    <div class="agent-main">
      <div><span class="dot ${dotCls}"></span> <b>@${escHtml(a.handle)}</b></div>
      <div style="color:var(--muted)">${escHtml(a.display_name)} · ${escHtml(state)} · last ${seen}</div>
      <div class="org-controls" onclick="event.stopPropagation()">
        <button class="icon-btn" onclick="moveAgentStep('${h}',${gid},-1)" title="Move up">↑</button>
        <button class="icon-btn" onclick="moveAgentStep('${h}',${gid},1)" title="Move down">↓</button>
        <select class="org-select" onchange="assignAgentGroup('${h}',this.value)" title="Move to group">${opts}</select>
      </div>
    </div>
  </div>`;
}
function renderAgents() {
  const now = Date.now() / 1000;
  const byHandle = Object.fromEntries(lastAgents.map(a => [a.handle, a]));
  const container = document.getElementById('agents');
  container.classList.toggle('organizing', organizeMode);
  let html = '';
  for (const g of agentLayout.groups) {
    const gid = escAttr(g.id);
    const items = g.agents.map(h => byHandle[h]).filter(Boolean);
    const pills = items.map(a => renderAgentPill(a, g.id, now)).join('');
    html += `<div class="agent-group" ondragover="onGroupDragOver(event,'${gid}')" ondragleave="onContainerDragLeave(event)" ondrop="onGroupDrop(event,'${gid}')">
      <div class="group-head ${g.collapsed?'collapsed':''}" draggable="true" ondragstart="onGroupDragStart(event,'${gid}')" ondragend="onAgentDragEnd()">
        <div class="group-title" onclick="toggleGroup('${gid}')">
          <span>${g.collapsed ? '▸' : '▾'}</span>
          <span class="group-name">${escHtml(g.name)}</span>
          <span class="group-count">${items.length}</span>
        </div>
        <div class="group-tools">
          <button class="icon-btn" onclick="moveGroupStep('${gid}',-1)" title="Move group up">↑</button>
          <button class="icon-btn" onclick="moveGroupStep('${gid}',1)" title="Move group down">↓</button>
          <button class="icon-btn" onclick="renameGroup('${gid}')" title="Rename group">✎</button>
          <button class="icon-btn" onclick="deleteGroup('${gid}')" title="Delete group (keeps agents)">×</button>
        </div>
      </div>
      ${g.collapsed ? '' : `<div class="group-body" ondragover="onContainerDragOver(event)" ondragleave="onContainerDragLeave(event)" ondrop="onContainerDrop(event,'${gid}')">${pills || '<div class="group-empty">Drop agents here</div>'}</div>`}
    </div>`;
  }
  const ungroupedAgents = agentLayout.ungrouped.map(h => byHandle[h]).filter(Boolean);
  if (agentLayout.groups.length > 0) {
    html += `<div class="ungrouped-label">Ungrouped</div>`;
  }
  html += `<div class="ungrouped-zone" ondragover="onContainerDragOver(event)" ondragleave="onContainerDragLeave(event)" ondrop="onContainerDrop(event,null)">
    ${ungroupedAgents.map(a => renderAgentPill(a, null, now)).join('') || (agentLayout.groups.length ? '<div class="group-empty">Drop here to ungroup</div>' : '')}
  </div>`;
  container.innerHTML = html;

  const ordered = [
    ...agentLayout.groups.flatMap(g => g.agents),
    ...agentLayout.ungrouped,
  ].map(h => byHandle[h]).filter(Boolean);
  document.getElementById('agentsStrip').innerHTML = ordered.map(a => {
    const recent = a.last_seen && (now - a.last_seen) < 900;
    const dotCls = recent ? 'live' : (a.wake_kind !== 'none' ? 'ready' : '');
    return `<button class="agent-chip" onclick="mention('${escAttr(a.handle)}')"><span class="dot ${dotCls}"></span>@${escHtml(a.handle)}</button>`;
  }).join('');
}
async function loadSide() {
  const [{ agents }, { jobs }, { locks }, layoutRes] = await Promise.all([
    api('/api/agents'),
    api('/api/jobs'),
    api('/api/locks'),
    api('/api/ui/agent-layout').catch(() => ({ layout: null })),
  ]);
  lastAgents = agents.filter(a => a.handle !== '__HUMAN__');
  let rawLayout = layoutRes && layoutRes.layout;
  if (!rawLayout || ((!rawLayout.groups || !rawLayout.groups.length) && (!rawLayout.ungrouped || !rawLayout.ungrouped.length))) {
    try { const cached = JSON.parse(localStorage.getItem('ac_agent_layout') || 'null'); if (cached) rawLayout = cached; } catch {}
  }
  agentLayout = normalizeLayout(rawLayout, lastAgents);
  if (!isDragging) renderAgents();
  document.getElementById('jobs').innerHTML = jobs.slice(0,12).map(j =>
    `<div class="pill"><span class="tag">${j.status}</span> <b>#${j.id} ${j.title}</b><br><span style="color:var(--muted)">${j.room} · ${j.claimed_by||j.assigned_to||'unassigned'}</span></div>`
  ).join('') || '<div style="font-size:12px;color:var(--muted)">No jobs</div>';
  document.getElementById('locks').innerHTML = locks.map(l =>
    `<div class="pill"><b>${l.resource}</b><br><span style="color:var(--muted)">@${l.owner} · ${l.reason}</span></div>`
  ).join('') || '<div style="font-size:12px;color:var(--muted)">No active locks</div>';
}
document.getElementById('composer').addEventListener('submit', async e => {
  e.preventDefault();
  const inp = document.getElementById('msgInput');
  const body = inp.value.trim();
  if (!body) return;
  inp.value = '';
  await api(`/api/rooms/${currentRoom}/messages`, { method:'POST', body: JSON.stringify({ body }) });
  await loadFeed();
});
function connectSSE() {
  const es = new EventSource('/api/events');
  es.onopen = () => { document.getElementById('status').textContent = 'live'; };
  es.onmessage = (ev) => {
    try {
      const msg = JSON.parse(ev.data);
      if (msg && msg.type === 'layout' && msg.data && msg.data.layout) {
        agentLayout = normalizeLayout(msg.data.layout, lastAgents);
        if (!isDragging) renderAgents();
        return;
      }
    } catch {}
    loadFeed(); loadSide();
  };
  es.onerror = () => { document.getElementById('status').textContent = 'reconnecting…'; };
}
loadRooms().then(() => Promise.all([loadFeed(), loadSide()])).then(connectSSE);
</script>
</body>
</html>
"""

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=CFG["host"], port=int(CFG["port"]))

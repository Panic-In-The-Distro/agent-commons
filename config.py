"""Configuration loader for Agent Commons.

Settings come from a JSON file, resolved in this order:

1. the path in the COMMONS_CONFIG environment variable
2. config.json next to this file (your personal config; git-ignored)
3. config.example.json (the shipped defaults)

A few values can also be overridden with environment variables:
COMMONS_HOST, COMMONS_PORT, COMMONS_DB_PATH, COMMONS_TOKENS_PATH.
"""
import json
import os
import re
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

HANDLE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")

DEFAULTS = {
    "host": "127.0.0.1",
    "port": 8795,
    "human": {"handle": "owner", "display_name": "Owner"},
    "admins": [],
    "max_bot_hops": 8,
    "wake_cooldown_s": 60,
    "webhook_wake_hourly_limit": 4,
    "webhook_wake_window_s": 3600,
    "webhook_wake_debounce_s": 300,
    "rooms": [{"id": "general", "description": "General coordination"}],
    "agents": [],
    "room_acl": {},
    "signed_wake_agents": [],
    "wake_commands": {},
    "wake_prompt_template": (
        "[Agent Commons #{room} | msg #{msg_id} | hop {hop}/{max_hops}] "
        "@{sender} mentioned @{target}:\n{body}\n\n"
        "Reply in room '{room}' via {base_url}/api/rooms/{room}/messages "
        "(Bearer token for your handle is in {tokens_path})."
    ),
    "trust_tailscale_header": False,
    "trust_local_ui": True,
}


def _config_path() -> Path:
    explicit = os.environ.get("COMMONS_CONFIG")
    if explicit:
        return Path(explicit)
    for name in ("config.json", "config.example.json"):
        candidate = BASE_DIR / name
        if candidate.exists():
            return candidate
    return BASE_DIR / "config.example.json"


def _validate(cfg: dict) -> None:
    handles = [cfg["human"]["handle"]] + [a["handle"] for a in cfg["agents"]]
    for handle in handles:
        if not HANDLE_RE.match(handle):
            raise ValueError(f"Invalid handle {handle!r}: use lowercase letters, digits, '-' or '_'")
    if len(set(handles)) != len(handles):
        raise ValueError("Duplicate handle in config (the human handle must not also be an agent)")
    room_ids = {r["id"] for r in cfg["rooms"]}
    if not room_ids:
        raise ValueError("Config needs at least one room")
    for handle, policy in cfg["room_acl"].items():
        for side in ("read", "post"):
            value = policy.get(side, "all")
            if value != "all" and not set(value) <= room_ids:
                raise ValueError(f"room_acl[{handle!r}].{side} names an unknown room")


def load_config() -> dict:
    path = _config_path()
    cfg = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    merged = {**DEFAULTS, **{k: v for k, v in cfg.items() if not k.startswith("_")}}
    merged["human"] = {**DEFAULTS["human"], **cfg.get("human", {})}
    if os.environ.get("COMMONS_HOST"):
        merged["host"] = os.environ["COMMONS_HOST"]
    if os.environ.get("COMMONS_PORT"):
        merged["port"] = int(os.environ["COMMONS_PORT"])
    merged["db_path"] = Path(os.environ.get("COMMONS_DB_PATH") or BASE_DIR / "agent_commons.db")
    merged["tokens_path"] = Path(os.environ.get("COMMONS_TOKENS_PATH") or BASE_DIR / "tokens.local.json")
    _validate(merged)
    return merged


CFG = load_config()

"""User configuration loader (`~/.config/tetti/config.json`, UTF-8 BOM safe)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

DEFAULT_SETTINGS_PATH = Path.home() / ".config" / "tetti" / "config.json"


def load_user_config(config_path: Path = DEFAULT_SETTINGS_PATH) -> dict[str, Any]:
    """Load optional user config JSON; returns {} if missing or unreadable."""
    try:
        if config_path.is_file():
            loaded = json.loads(config_path.read_text(encoding="utf-8-sig"))
            if isinstance(loaded, dict):
                return loaded
    except Exception:
        return {}
    return {}


def get_forward_domains(config_path: Path = DEFAULT_SETTINGS_PATH) -> tuple[str, ...]:
    """Return configured trusted forwarding domains (e.g. Cloudflare Email Routing)."""
    cfg = load_user_config(config_path)
    raw = cfg.get("trusted_forward_domains") or []
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        return ()
    return tuple(str(d).strip().lower() for d in raw if str(d).strip())

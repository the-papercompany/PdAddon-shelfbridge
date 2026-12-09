"""서재 발행소 (ShelfBridge) 상태 훅 (규격 v1: message 20자 이내)."""

from __future__ import annotations

import json
from typing import Any, Dict

from backend.addons.sdk import Sdk

def _count_list(sdk: Sdk, key: str) -> int:
    raw = sdk.settings.get(key, "[]")
    try:
        data = json.loads(raw)
        return len(data) if isinstance(data, list) else 0
    except Exception:
        return 0


def status(sdk: Sdk) -> Dict[str, Any]:
    sources = _count_list(sdk, "secret_sources_json")
    targets = _count_list(sdk, "secret_targets_json")
    if sources == 0 and targets == 0:
        return {"state": "needs_setup", "message": "발행소·대상 연결 필요"}
    return {"state": "ready", "message": f"발행소 {sources} · 대상 {targets}"}

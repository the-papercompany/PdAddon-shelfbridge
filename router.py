"""
서재 발행소 (ShelfBridge) — FastAPI 애드온 라우터 (/api/x/shelfbridge/...).

모든 라우트는 AddonRouter 규격에 따라 명시적 보안 등급(level) 및 capability를 선언한다.
지원 발행소/대상: Cloudflare R2 · HTTP/WebDAV(내부 IP·Basic Auth 포함) · FTP/FTPS · 로컬/공유 폴더.
자체 암호화(`PDFE0001`) 발행소는 서재 열람 키(`feed_password`)로 투명하게 복호화·Range 스트리밍한다.
"""

from __future__ import annotations

import ftplib
import json
import threading
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from fastapi import HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from backend.addons.sdk import Sdk, sanitize_error_message
from backend.routers.common import get_request_auth_role, is_local_same_pc, verify_system_admin

from .crypto_box import FeedCryptoError, clear_kdf_cache
from .feed_format import (
    FeedPasswordRequiredError,
    load_local_library_lookup,
    match_feed_paper_to_local,
)
from .importer import pull_papers_from_source
from .publisher import (
    _validate_local_publish_root,
    delete_papers_from_target,
    inspect_target_feed,
    publish_to_target,
)
from .s3_sigv4 import S3SigV4Client
from .sources import (
    clear_enc_header_cache,
    create_source_adapter,
    normalize_http_base_url,
    safe_http_request,
    validate_ftp_token,
)

sdk = Sdk("shelfbridge")
router = sdk.router()

_SETTINGS_SOURCES_KEY = "secret_sources_json"
_SETTINGS_TARGETS_KEY = "secret_targets_json"
_MAX_SAVED_ITEMS = 32
_MANIFEST_CACHE_TTL_SEC = 300.0

_config_lock = threading.Lock()
_manifest_cache_lock = threading.Lock()
_manifest_cache: Dict[str, Tuple[float, Dict[str, Any]]] = {}
_unlocked_pw_lock = threading.Lock()
_unlocked_passwords: Dict[str, str] = {}  # source_id -> runtime unlocked passphrase
_unlock_fail_lock = threading.Lock()
_unlock_failures: Dict[str, List[float]] = {}  # source_id -> failure timestamps (monotonic)
_UNLOCK_RATE_WINDOW_SEC = 60.0
_UNLOCK_MAX_FAILURES = 10


# ── 저장소 헬퍼 (secret_* 설정 키 사용, API 응답 시 비밀값 마스킹) ─────────────
def _load_list(setting_key: str) -> List[Dict[str, Any]]:
    raw = sdk.settings.get(setting_key, "[]")
    try:
        data = json.loads(raw)
        if isinstance(data, list):
            return [dict(x) for x in data if isinstance(x, dict)]
    except Exception:
        pass
    return []


def _save_list(setting_key: str, items: List[Dict[str, Any]]) -> None:
    sdk.settings.set(setting_key, json.dumps(items[:_MAX_SAVED_ITEMS], ensure_ascii=False))


def _effective_feed_password(source_cfg: Dict[str, Any]) -> str:
    sid = str(source_cfg.get("id") or "")
    if sid:
        with _unlocked_pw_lock:
            runtime_pw = _unlocked_passwords.get(sid, "")
        if runtime_pw:
            return runtime_pw.strip()
    return str(source_cfg.get("feed_password") or "").strip()


def _check_unlock_rate_limit(source_id: str) -> None:
    now = time.monotonic()
    with _unlock_fail_lock:
        recent = [t for t in _unlock_failures.get(source_id, []) if (now - t) < _UNLOCK_RATE_WINDOW_SEC]
        _unlock_failures[source_id] = recent
        if len(recent) >= _UNLOCK_MAX_FAILURES:
            raise HTTPException(
                status_code=429,
                detail="열람 키 입력 시도가 너무 많습니다. 잠시 후 다시 시도해 주세요.",
            )


def _record_unlock_failure(source_id: str) -> None:
    now = time.monotonic()
    with _unlock_fail_lock:
        recent = [t for t in _unlock_failures.get(source_id, []) if (now - t) < _UNLOCK_RATE_WINDOW_SEC]
        recent.append(now)
        _unlock_failures[source_id] = recent


def _clear_unlock_failures(source_id: str) -> None:
    with _unlock_fail_lock:
        _unlock_failures.pop(source_id, None)


def _norm_url_origin(raw_url: str) -> Tuple[str, str, int]:
    parsed = urllib.parse.urlparse(str(raw_url or "").strip())
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    return (scheme, host, port)


def _same_source_origin(existing: Optional[Dict[str, Any]], kind: str, url: str, host: str, port: int) -> bool:
    if not existing:
        return False
    if str(existing.get("kind") or "http").strip().lower() != kind:
        return False
    if kind in ("http", "webdav"):
        if not url:
            return True
        return _norm_url_origin(str(existing.get("url") or "")) == _norm_url_origin(url)
    if kind == "ftp":
        if not host:
            return True
        return (
            str(existing.get("host") or "").strip().lower() == host.strip().lower()
            and int(existing.get("port") or 21) == int(port or 21)
        )
    return True


def _same_target_origin(existing: Optional[Dict[str, Any]], kind: str, url: str, endpoint: str, host: str, port: int) -> bool:
    if not existing:
        return False
    if str(existing.get("kind") or "r2").strip().lower() != kind:
        return False
    if kind == "webdav":
        if not url:
            return True
        return _norm_url_origin(str(existing.get("url") or "")) == _norm_url_origin(url)
    if kind == "r2":
        if not endpoint:
            return True
        return _norm_url_origin(str(existing.get("endpoint") or "")) == _norm_url_origin(endpoint)
    if kind == "ftp":
        if not host:
            return True
        return (
            str(existing.get("host") or "").strip().lower() == host.strip().lower()
            and int(existing.get("port") or 21) == int(port or 21)
        )
    return True


def _public_source(item: Dict[str, Any], include_local_path: bool = True) -> Dict[str, Any]:
    kind = str(item.get("kind") or "http")
    sid = str(item.get("id") or "")
    with _unlocked_pw_lock:
        has_runtime_pw = bool(sid and _unlocked_passwords.get(sid))
    return {
        "id": sid,
        "name": str(item.get("name") or ""),
        "kind": kind,
        "url": str(item.get("url") or "") if kind in ("http", "webdav") else "",
        "path": str(item.get("path") or "") if (kind == "local_folder" and include_local_path) else "",
        "host": str(item.get("host") or "") if kind == "ftp" else "",
        "port": int(item.get("port") or 21) if kind == "ftp" else 0,
        "base_path": str(item.get("base_path") or "") if kind == "ftp" else "",
        "use_tls": bool(item.get("use_tls", False)) if kind == "ftp" else False,
        "username": str(item.get("username") or "") if (kind in ("http", "webdav", "ftp") and include_local_path) else "",
        "has_password": bool(str(item.get("password") or "").strip()),
        "has_bearer_token": bool(str(item.get("bearer_token") or "").strip()),
        "has_feed_password": bool(str(item.get("feed_password") or "").strip() or has_runtime_pw),
        "has_cf_access": bool(
            str(item.get("cf_access_client_id") or "").strip()
            and str(item.get("cf_access_client_secret") or "").strip()
        ),
        "cf_access_client_id": str(item.get("cf_access_client_id") or "") if include_local_path else "",
    }


def _public_target(item: Dict[str, Any], include_local_path: bool = True) -> Dict[str, Any]:
    kind = str(item.get("kind") or "local_folder")
    return {
        "id": str(item.get("id") or ""),
        "name": str(item.get("name") or ""),
        "kind": kind,
        "path": str(item.get("path") or "") if (kind == "local_folder" and include_local_path) else "",
        "url": str(item.get("url") or "") if kind == "webdav" else "",
        "host": str(item.get("host") or "") if kind == "ftp" else "",
        "port": int(item.get("port") or 21) if kind == "ftp" else 0,
        "base_path": str(item.get("base_path") or "") if kind == "ftp" else "",
        "use_tls": bool(item.get("use_tls", False)) if kind == "ftp" else False,
        "username": str(item.get("username") or "") if (kind in ("webdav", "ftp") and include_local_path) else "",
        "has_password": bool(str(item.get("password") or "").strip()),
        "endpoint": str(item.get("endpoint") or "") if kind == "r2" else "",
        "bucket": str(item.get("bucket") or "") if kind == "r2" else "",
        "prefix": str(item.get("prefix") or "") if kind == "r2" else "",
        "region": str(item.get("region") or "auto") if kind == "r2" else "",
        "public_url": str(item.get("public_url") or "") if kind == "r2" else "",
        "access_key_id": str(item.get("access_key_id") or "") if (kind == "r2" and include_local_path) else "",
        "has_secret_key": bool(str(item.get("secret_access_key") or "").strip()),
    }


def _find_source(source_id: str) -> Dict[str, Any]:
    sid = str(source_id or "").strip()
    for item in _load_list(_SETTINGS_SOURCES_KEY):
        if str(item.get("id") or "") == sid:
            return item
    raise HTTPException(status_code=404, detail="등록된 발행소를 찾을 수 없습니다.")


def _find_target(target_id: str) -> Dict[str, Any]:
    tid = str(target_id or "").strip()
    for item in _load_list(_SETTINGS_TARGETS_KEY):
        if str(item.get("id") or "") == tid:
            return item
    raise HTTPException(status_code=404, detail="등록된 발행 대상을 찾을 수 없습니다.")


def _invalidate_manifest_cache(source_id: Optional[str] = None) -> None:
    with _manifest_cache_lock:
        if source_id is None:
            _manifest_cache.clear()
        else:
            _manifest_cache.pop(str(source_id), None)
    clear_enc_header_cache(source_id)


def _get_cached_manifest(source_cfg: Dict[str, Any], force_refresh: bool = False) -> Dict[str, Any]:
    sid = str(source_cfg.get("id") or "")
    now = time.monotonic()
    if not force_refresh and sid:
        with _manifest_cache_lock:
            hit = _manifest_cache.get(sid)
            if hit and (now - hit[0]) < _MANIFEST_CACHE_TTL_SEC:
                return hit[1]
    adapter = create_source_adapter(source_cfg, override_feed_password=_effective_feed_password(source_cfg))
    manifest = adapter.fetch_manifest()
    if sid:
        with _manifest_cache_lock:
            _manifest_cache[sid] = (now, manifest)
    return manifest


# ── 요청 스키마 ──────────────────────────────────────────────────────────────
class SourceUpsertRequest(BaseModel):
    id: str = ""
    name: str = ""
    kind: str = "http"  # "http" | "webdav" | "local_folder" | "ftp"
    url: str = ""
    path: str = ""
    host: str = ""
    port: int = 21
    base_path: str = ""
    use_tls: bool = False
    username: str = ""
    password: str = ""
    clear_password: bool = False
    bearer_token: str = ""
    clear_bearer_token: bool = False
    feed_password: str = ""
    clear_feed_password: bool = False
    cf_access_client_id: str = ""
    cf_access_client_secret: str = ""
    clear_cf_access: bool = False


class SourceUnlockRequest(BaseModel):
    feed_password: str = ""
    remember: bool = True


class TargetUpsertRequest(BaseModel):
    id: str = ""
    name: str = ""
    kind: str = "r2"  # "r2" | "local_folder" | "webdav" | "ftp"
    path: str = ""
    url: str = ""
    host: str = ""
    port: int = 21
    base_path: str = ""
    use_tls: bool = False
    username: str = ""
    password: str = ""
    endpoint: str = ""
    bucket: str = ""
    prefix: str = ""
    region: str = "auto"
    public_url: str = ""
    access_key_id: str = ""
    secret_access_key: str = ""


class PullRequest(BaseModel):
    paper_keys: List[str] = Field(default_factory=list)
    pull_all_missing: bool = False
    collection_orig_id: Optional[int] = None
    duplicate_policy: str = "skip"        # "skip" | "merge" | "copy"
    collection_mode: str = "keep_source"  # "keep_source" | "target_collection" | "uncategorized"
    target_collection_id: Optional[int] = None


class PublishRequest(BaseModel):
    target_id: str
    scope: str = "all"  # "all" | "uncategorized" | "collection" | "selected"
    collection_id: Optional[int] = None
    include_subcollections: bool = True
    paper_ids: List[int] = Field(default_factory=list)
    include_hidden: bool = False
    include_notes: bool = False
    include_attachments: bool = True
    include_thumbnails: bool = True
    title: str = ""
    description: str = ""
    feed_password: str = ""
    password_hint: str = ""
    publish_mode: str = "merge"  # "merge" | "replace"


class TargetInspectRequest(BaseModel):
    feed_password: str = ""


class RemoteDeleteRequest(BaseModel):
    paper_keys: List[str] = Field(default_factory=list)
    target_id: str = ""


# ── 상태 조회 ────────────────────────────────────────────────────────────────
@router.get("/state", level=2)
def get_bridge_state(request: Request):
    is_local = is_local_same_pc(request)
    role = get_request_auth_role(request)
    can_manage = is_local or role in ("local", "admin")

    sources = [_public_source(x, include_local_path=can_manage) for x in _load_list(_SETTINGS_SOURCES_KEY)]
    targets = [_public_target(x, include_local_path=can_manage) for x in _load_list(_SETTINGS_TARGETS_KEY)] if can_manage else []
    running = sdk.jobs.running()
    latest = sdk.jobs.latest()
    return {
        "is_local": is_local,
        "can_manage": can_manage,
        "sources": sources,
        "targets": targets,
        "running_job": running,
        "latest_job": latest,
    }


# ── 발행소(열람·구독 소스) 관리 ──────────────────────────────────────────────
@router.post("/sources", level="3b")
def upsert_source(req: SourceUpsertRequest):
    kind = str(req.kind or "http").strip().lower()
    if kind not in ("http", "webdav", "local_folder", "ftp"):
        raise HTTPException(status_code=400, detail="지원하지 않는 발행소 유형입니다.")

    with _config_lock:
        items = _load_list(_SETTINGS_SOURCES_KEY)
        existing = next((x for x in items if req.id and x.get("id") == req.id), None)

        url_val = ""
        path_val = ""
        host_val = ""
        port_val = int(req.port or 21)
        base_path_val = str(req.base_path or "").strip().strip("/")
        use_tls_val = bool(req.use_tls)

        if kind in ("http", "webdav"):
            try:
                url_val = normalize_http_base_url(req.url)
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))
            default_name = url_val.split("//", 1)[-1][:48]
        elif kind == "local_folder":
            path_val = str(req.path or "").strip()
            if not path_val:
                raise HTTPException(status_code=400, detail="공유 폴더 경로를 입력해 주세요.")
            default_name = Path(path_val).name or path_val[:48]
        else:
            try:
                host_val = validate_ftp_token(str(req.host or "").strip(), "FTP 호스트")
                base_path_val = validate_ftp_token(base_path_val, "FTP 경로")
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))
            if not host_val:
                raise HTTPException(status_code=400, detail="FTP 호스트 주소(예: 192.168.0.50)를 입력해 주세요.")
            default_name = f"{host_val}/{base_path_val}" if base_path_val else host_val

        name_val = str(req.name or "").strip() or default_name

        username_val = str(req.username or "").strip()
        if not username_val and existing and kind in ("http", "webdav", "ftp"):
            username_val = str(existing.get("username") or "")

        password_val = str(req.password or "")
        if not password_val and not req.clear_password and existing:
            password_val = str(existing.get("password") or "")

        bearer = str(req.bearer_token or "").strip()
        if not bearer and not req.clear_bearer_token and existing:
            bearer = str(existing.get("bearer_token") or "")

        feed_pw = str(req.feed_password or "").strip()
        if not feed_pw and not req.clear_feed_password and existing:
            feed_pw = str(existing.get("feed_password") or "")

        cf_id = str(req.cf_access_client_id or "").strip()
        cf_sec = str(req.cf_access_client_secret or "").strip()
        if req.clear_cf_access:
            cf_id, cf_sec = "", ""
        elif existing:
            if not cf_id:
                cf_id = str(existing.get("cf_access_client_id") or "")
            if not cf_sec:
                cf_sec = str(existing.get("cf_access_client_secret") or "")

        sid = str(existing["id"]) if existing else f"src_{uuid.uuid4().hex[:8]}"
        record = {
            "id": sid,
            "name": name_val[:80],
            "kind": kind,
            "url": url_val,
            "path": path_val,
            "host": host_val,
            "port": port_val,
            "base_path": base_path_val,
            "use_tls": use_tls_val,
            "username": username_val,
            "password": password_val,
            "bearer_token": bearer,
            "feed_password": feed_pw,
            "cf_access_client_id": cf_id,
            "cf_access_client_secret": cf_sec,
        }
        if existing:
            items = [record if x.get("id") == sid else x for x in items]
        else:
            if len(items) >= _MAX_SAVED_ITEMS:
                raise HTTPException(status_code=400, detail=f"발행소는 최대 {_MAX_SAVED_ITEMS}개까지 등록할 수 있습니다.")
            items.append(record)
        _save_list(_SETTINGS_SOURCES_KEY, items)

    with _unlocked_pw_lock:
        if req.clear_feed_password:
            _unlocked_passwords.pop(sid, None)
        elif feed_pw:
            _unlocked_passwords[sid] = feed_pw
    _invalidate_manifest_cache(sid)
    return {"source": _public_source(record, include_local_path=True)}


@router.delete("/sources/{source_id}", level="3b")
def delete_source(source_id: str):
    with _config_lock:
        items = _load_list(_SETTINGS_SOURCES_KEY)
        new_items = [x for x in items if str(x.get("id") or "") != source_id]
        if len(new_items) == len(items):
            raise HTTPException(status_code=404, detail="등록된 발행소를 찾을 수 없습니다.")
        _save_list(_SETTINGS_SOURCES_KEY, new_items)
    with _unlocked_pw_lock:
        _unlocked_passwords.pop(source_id, None)
    _invalidate_manifest_cache(source_id)
    return {"deleted": True, "id": source_id}


@router.post("/sources/{source_id}/unlock", level="3b")
async def unlock_source(source_id: str, req: SourceUnlockRequest, request: Request):
    """Verifies a feed passphrase (`서재 열람 키`) against manifest.enc and unlocks the source (admin/local only)."""
    src_cfg = _find_source(source_id)
    _check_unlock_rate_limit(source_id)
    pw = str(req.feed_password or "").strip()
    if not pw:
        raise HTTPException(status_code=400, detail="서재 열람 키(비밀번호)를 입력해 주세요.")

    def _verify():
        adapter = create_source_adapter(src_cfg, override_feed_password=pw)
        return adapter.fetch_manifest()

    try:
        mf = await run_in_threadpool(_verify)
    except (FeedPasswordRequiredError, FeedCryptoError) as exc:
        _record_unlock_failure(source_id)
        # IMPORTANT: Do NOT return HTTP 401 here — core `paperdanaFetch` intercepts 401
        # on `/api/*` as Paperdana app session expiry and opens the host login modal.
        raise HTTPException(status_code=422, detail=str(exc) or "서재 열람 키가 올바르지 않습니다.")
    except Exception as exc:
        raise HTTPException(status_code=502, detail=sanitize_error_message(exc))

    _clear_unlock_failures(source_id)
    with _unlocked_pw_lock:
        _unlocked_passwords[source_id] = pw

    # Persist into addon secret settings if remember=True (already guarded by level="3b")
    is_local = is_local_same_pc(request)
    role = get_request_auth_role(request)
    if req.remember and (is_local or role in ("local", "admin")):
        with _config_lock:
            items = _load_list(_SETTINGS_SOURCES_KEY)
            for x in items:
                if str(x.get("id") or "") == source_id:
                    x["feed_password"] = pw
                    break
            _save_list(_SETTINGS_SOURCES_KEY, items)

    with _manifest_cache_lock:
        _manifest_cache[source_id] = (time.monotonic(), mf)
    clear_enc_header_cache(source_id)

    return {
        "unlocked": True,
        "title": (mf.get("feed") or {}).get("title") or "",
        "papers_count": len(mf.get("papers") or []),
    }


@router.post("/sources/{source_id}/lock", level="3b")
def lock_source(source_id: str):
    """Clears stored/runtime passphrase for an encrypted source."""
    _find_source(source_id)
    with _unlocked_pw_lock:
        _unlocked_passwords.pop(source_id, None)
    with _config_lock:
        items = _load_list(_SETTINGS_SOURCES_KEY)
        for x in items:
            if str(x.get("id") or "") == source_id:
                x["feed_password"] = ""
                break
        _save_list(_SETTINGS_SOURCES_KEY, items)
    _invalidate_manifest_cache(source_id)
    clear_kdf_cache()
    return {"locked": True, "id": source_id}


@router.post("/sources/test", level="3b")
async def test_source_connection(req: SourceUpsertRequest):
    cfg: Dict[str, Any]
    if req.id and not req.url and not req.path and not req.host:
        cfg = _find_source(req.id)
    else:
        existing = None
        if req.id:
            try:
                existing = _find_source(req.id)
            except HTTPException:
                existing = None
        kind_val = str(req.kind or "http").strip().lower()
        url_val = str(req.url or "").strip()
        host_val = str(req.host or "").strip()
        port_val = int(req.port or 21)
        can_inherit_secrets = _same_source_origin(existing, kind_val, url_val, host_val, port_val)
        inherit = existing if can_inherit_secrets else None
        cfg = {
            "kind": kind_val,
            "url": url_val,
            "path": str(req.path or "").strip(),
            "host": host_val,
            "port": port_val,
            "base_path": str(req.base_path or "").strip().strip("/"),
            "use_tls": bool(req.use_tls),
            "username": str(req.username or "").strip() or (str(inherit.get("username") or "") if inherit else ""),
            "password": str(req.password or "") or (str(inherit.get("password") or "") if inherit else ""),
            "bearer_token": str(req.bearer_token or "").strip() or (str(inherit.get("bearer_token") or "") if inherit else ""),
            "feed_password": str(req.feed_password or "").strip() or (str(inherit.get("feed_password") or "") if inherit else ""),
            "cf_access_client_id": str(req.cf_access_client_id or "").strip() or (str(inherit.get("cf_access_client_id") or "") if inherit else ""),
            "cf_access_client_secret": str(req.cf_access_client_secret or "").strip() or (str(inherit.get("cf_access_client_secret") or "") if inherit else ""),
        }

    def _run():
        pw = str(cfg.get("feed_password") or "") or _effective_feed_password(cfg)
        adapter = create_source_adapter(cfg, override_feed_password=pw)
        try:
            mf = adapter.fetch_manifest()
            return {
                "ok": True,
                "locked": False,
                "encrypted": bool(mf.get("encrypted", False)),
                "title": (mf.get("feed") or {}).get("title") or "",
                "papers_count": len(mf.get("papers") or []),
                "collections_count": len(mf.get("collections") or []),
                "published_at": mf.get("published_at") or "",
            }
        except FeedPasswordRequiredError as exc:
            if exc.wrong_password:
                raise
            return {
                "ok": True,
                "locked": True,
                "encrypted": True,
                "hint": exc.hint,
                "title": "암호화된 발행소 (열람 키 필요)",
                "papers_count": 0,
                "collections_count": 0,
                "published_at": "",
            }

    try:
        return await run_in_threadpool(_run)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=sanitize_error_message(exc))


def _target_resolved_public_url(tgt: Dict[str, Any]) -> str:
    kind = str(tgt.get("kind") or "").strip().lower()
    if kind == "webdav":
        return str(tgt.get("url") or "").strip().rstrip("/").lower()
    if kind == "r2":
        pub = str(tgt.get("public_url") or "").strip().rstrip("/")
        pfx = str(tgt.get("prefix") or "").strip().strip("/")
        if not pub:
            return ""
        return (f"{pub}/{pfx}" if pfx else pub).rstrip("/").lower()
    return ""


def _norm_local_path(p: str) -> str:
    s = str(p or "").strip()
    if not s:
        return ""
    try:
        return str(Path(s).expanduser().resolve()).rstrip("\\/").lower()
    except Exception:
        return s.rstrip("\\/").lower()


def _find_matching_target_for_source(src_cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Finds a registered writable target pointing to the same feed location as src_cfg."""
    skind = str(src_cfg.get("kind") or "http").strip().lower()
    targets = _load_list(_SETTINGS_TARGETS_KEY)
    if skind == "local_folder":
        sp = _norm_local_path(str(src_cfg.get("path") or ""))
        if not sp:
            return None
        for t in targets:
            if str(t.get("kind") or "").lower() == "local_folder" and _norm_local_path(str(t.get("path") or "")) == sp:
                return t
        return None
    if skind in ("http", "webdav"):
        surl = str(src_cfg.get("url") or "").strip().rstrip("/").lower()
        if not surl:
            return None
        for t in targets:
            if _target_resolved_public_url(t) == surl:
                return t
        return None
    if skind == "ftp":
        shost = str(src_cfg.get("host") or "").strip().lower()
        sport = int(src_cfg.get("port") or 21)
        sbase = str(src_cfg.get("base_path") or "").strip().strip("/")
        if not shost:
            return None
        for t in targets:
            if (
                str(t.get("kind") or "").lower() == "ftp"
                and str(t.get("host") or "").strip().lower() == shost
                and int(t.get("port") or 21) == sport
                and str(t.get("base_path") or "").strip().strip("/") == sbase
            ):
                return t
        return None
    return None


def _find_matching_source_password_for_target(tgt_cfg: Dict[str, Any]) -> str:
    """Returns effective feed_password from a matching registered source, if any."""
    for s in _load_list(_SETTINGS_SOURCES_KEY):
        matched = _find_matching_target_for_source(s)
        if matched and matched.get("id") == tgt_cfg.get("id"):
            pw = _effective_feed_password(s)
            if pw:
                return pw
    return ""


# ── 발행소 열람 · 썸네일 · Range PDF 스트리밍 미리보기 ──────────────────────
@router.get("/sources/{source_id}/browse", level=2)
async def browse_source(
    source_id: str,
    request: Request,
    q: str = Query(""),
    collection_orig_id: Optional[int] = Query(None),
    only_missing: bool = Query(False),
    refresh: bool = Query(False),
):
    src_cfg = _find_source(source_id)
    is_local = is_local_same_pc(request)
    role = get_request_auth_role(request)
    can_manage = is_local or role in ("local", "admin")
    matched_target = _find_matching_target_for_source(src_cfg) if can_manage else None

    def _run():
        mf = _get_cached_manifest(src_cfg, force_refresh=refresh)
        lookup = load_local_library_lookup()
        all_cols = mf.get("collections") or []
        col_by_id = {int(c.get("orig_id") or 0): c for c in all_cols if int(c.get("orig_id") or 0) > 0}

        allowed_cids: Optional[set[int]] = None
        if collection_orig_id and int(collection_orig_id) > 0:
            root_cid = int(collection_orig_id)
            allowed_cids = {root_cid}
            changed = True
            while changed:
                changed = False
                for cid, cobj in col_by_id.items():
                    if cid not in allowed_cids and cobj.get("parent_orig_id") in allowed_cids:
                        allowed_cids.add(cid)
                        changed = True

        q_low = str(q or "").strip().lower()
        q_terms = [t for t in q_low.split() if t]

        total_count = 0
        owned_count = 0
        missing_count = 0
        col_counts: Dict[int, int] = {}
        out_papers: List[Dict[str, Any]] = []

        for p in mf.get("papers") or []:
            total_count += 1
            local_pid, match_reason = match_feed_paper_to_local(p, lookup)
            is_owned = local_pid is not None
            if is_owned:
                owned_count += 1
            else:
                missing_count += 1

            p_cids = [int(c) for c in (p.get("collection_orig_ids") or []) if int(c) > 0]
            for cid in p_cids:
                col_counts[cid] = col_counts.get(cid, 0) + 1

            if allowed_cids is not None and not (set(p_cids) & allowed_cids):
                continue
            if only_missing and is_owned:
                continue

            meta = p.get("metadata") or {}
            if q_terms:
                hay = " ".join([
                    str(meta.get("title") or ""),
                    str(meta.get("subtitle") or ""),
                    str(meta.get("authors") or ""),
                    str(meta.get("journal") or ""),
                    str(meta.get("publisher") or ""),
                    str(meta.get("year") or ""),
                    str(meta.get("tags") or ""),
                    str(meta.get("keywords") or ""),
                    str(meta.get("doi") or ""),
                ]).lower()
                if not all(term in hay for term in q_terms):
                    continue

            out_papers.append({
                "key": p["key"],
                "orig_id": p.get("orig_id") or 0,
                "uid": p.get("uid") or "",
                "file_hash": p.get("file_hash") or "",
                "pdf_size": int(p.get("pdf_size") or meta.get("file_size") or 0),
                "has_pdf": bool(p.get("pdf_path")),
                "has_thumb": bool(p.get("thumb_path")),
                "attachments_count": len(p.get("attachments") or []),
                "collection_orig_ids": p_cids,
                "owned": is_owned,
                "local_paper_id": local_pid,
                "match_reason": match_reason,
                "title": str(meta.get("title") or meta.get("filename") or p["key"]),
                "subtitle": str(meta.get("subtitle") or ""),
                "authors": str(meta.get("authors") or ""),
                "year": str(meta.get("year") or ""),
                "month": str(meta.get("month") or ""),
                "journal": str(meta.get("journal") or ""),
                "publisher": str(meta.get("publisher") or ""),
                "volume": str(meta.get("volume") or ""),
                "issue": str(meta.get("issue") or ""),
                "journal_issue": str(meta.get("journal_issue") or ""),
                "pages": str(meta.get("pages") or ""),
                "doi": str(meta.get("doi") or ""),
                "tags": str(meta.get("tags") or ""),
                "doc_type": str(meta.get("doc_type") or ""),
                "page_count": int(meta.get("page_count") or 0),
            })

        enriched_cols = []
        for c in all_cols:
            cid = int(c.get("orig_id") or 0)
            enriched_cols.append({
                "orig_id": cid,
                "parent_orig_id": c.get("parent_orig_id"),
                "name": str(c.get("name") or ""),
                "icon": str(c.get("icon") or "folder-open"),
                "paper_count": col_counts.get(cid, 0),
            })

        return {
            "locked": False,
            "encrypted": bool(mf.get("encrypted", False)),
            "hint": str(mf.get("hint") or ""),
            "source": _public_source(src_cfg, include_local_path=False),
            "feed": mf.get("feed") or {},
            "published_at": mf.get("published_at") or "",
            "total_count": total_count,
            "owned_count": owned_count,
            "missing_count": missing_count,
            "filtered_count": len(out_papers),
            "collections": enriched_cols,
            "papers": out_papers,
            "writable_target_id": str(matched_target.get("id") or "") if matched_target else "",
            "writable_target_name": str(matched_target.get("name") or "") if matched_target else "",
        }

    try:
        return await run_in_threadpool(_run)
    except FeedPasswordRequiredError as exc:
        return {
            "locked": True,
            "encrypted": True,
            "wrong_password": exc.wrong_password,
            "hint": exc.hint,
            "message": str(exc),
            "source": _public_source(src_cfg, include_local_path=False),
            "feed": {},
            "collections": [],
            "papers": [],
        }
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=sanitize_error_message(exc))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=sanitize_error_message(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=sanitize_error_message(exc))


def _find_paper_in_source(source_cfg: Dict[str, Any], paper_key: str) -> Dict[str, Any]:
    mf = _get_cached_manifest(source_cfg, force_refresh=False)
    for p in mf.get("papers") or []:
        if str(p.get("key") or "") == paper_key:
            return p
    mf = _get_cached_manifest(source_cfg, force_refresh=True)
    for p in mf.get("papers") or []:
        if str(p.get("key") or "") == paper_key:
            return p
    raise FileNotFoundError("발행소에서 해당 논문을 찾을 수 없습니다.")


@router.get("/sources/{source_id}/thumb/{paper_key}", level=2)
async def stream_source_thumbnail(source_id: str, paper_key: str):
    src_cfg = _find_source(source_id)

    def _open():
        paper = _find_paper_in_source(src_cfg, paper_key)
        rel = str(paper.get("thumb_path") or "").strip()
        if not rel:
            raise FileNotFoundError("썸네일이 없습니다.")
        adapter = create_source_adapter(src_cfg, override_feed_password=_effective_feed_password(src_cfg))
        return adapter.open_file_stream(rel, default_media_type="image/webp")

    try:
        spec = await run_in_threadpool(_open)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=sanitize_error_message(exc))
    except (PermissionError, FeedCryptoError) as exc:
        raise HTTPException(status_code=403, detail=sanitize_error_message(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=sanitize_error_message(exc))

    headers = dict(spec.headers)
    headers.setdefault("Cache-Control", "private, max-age=3600")
    return StreamingResponse(
        spec.iterator,
        status_code=spec.status_code,
        headers=headers,
        media_type=spec.media_type,
    )


@router.get("/sources/{source_id}/pdf/{paper_key}", level=2)
async def stream_source_pdf(source_id: str, paper_key: str, request: Request):
    """HTTP Range (206 Partial Content) streaming proxy (including transparent E2EE chunk decryption)."""
    src_cfg = _find_source(source_id)
    range_hdr = request.headers.get("range")

    def _open():
        paper = _find_paper_in_source(src_cfg, paper_key)
        rel = str(paper.get("pdf_path") or "").strip()
        if not rel:
            raise FileNotFoundError("이 항목에는 연결된 PDF 파일이 없습니다.")
        adapter = create_source_adapter(src_cfg, override_feed_password=_effective_feed_password(src_cfg))
        return adapter.open_file_stream(rel, range_header=range_hdr, default_media_type="application/pdf")

    try:
        spec = await run_in_threadpool(_open)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=sanitize_error_message(exc))
    except (PermissionError, FeedCryptoError) as exc:
        raise HTTPException(status_code=403, detail=sanitize_error_message(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=sanitize_error_message(exc))

    headers = dict(spec.headers)
    headers["Content-Disposition"] = "inline"
    headers.setdefault("X-Content-Type-Options", "nosniff")
    return StreamingResponse(
        spec.iterator,
        status_code=spec.status_code,
        headers=headers,
        media_type="application/pdf",
    )


# ── 발행소 → 내 로컬 서재 가져오기 (Pull / 증분 구독) ────────────────────────
@router.post("/sources/{source_id}/pull", level="3a", capability="upload_pdf")
def start_pull_job(source_id: str, req: PullRequest):
    src_cfg = _find_source(source_id)
    if not req.pull_all_missing and not req.paper_keys:
        raise HTTPException(status_code=400, detail="가져올 논문을 선택해 주세요.")
    if req.duplicate_policy not in ("skip", "merge", "copy"):
        raise HTTPException(status_code=400, detail="올바르지 않은 중복 처리 방식입니다.")
    if req.collection_mode not in ("keep_source", "target_collection", "uncategorized"):
        raise HTTPException(status_code=400, detail="올바르지 않은 컬렉션 배치 방식입니다.")

    feed_pw = _effective_feed_password(src_cfg)

    def _worker(progress):
        adapter = create_source_adapter(src_cfg, override_feed_password=feed_pw)
        return pull_papers_from_source(
            adapter,
            paper_keys=req.paper_keys,
            pull_all_missing=req.pull_all_missing,
            collection_orig_id=req.collection_orig_id,
            duplicate_policy=req.duplicate_policy,
            collection_mode=req.collection_mode,
            target_collection_id=req.target_collection_id,
            progress=progress,
        )

    try:
        job = sdk.jobs.start(_worker, meta={"kind": "pull", "source_id": source_id})
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    return {"job": job}


@router.post("/sources/{source_id}/remote-delete", level="3b")
async def remote_delete_source_papers(source_id: str, req: RemoteDeleteRequest):
    """Deletes selected papers directly from the remote target without uploading anything."""
    src_cfg = _find_source(source_id)
    keys = [str(k or "").strip() for k in (req.paper_keys or []) if str(k or "").strip()]
    if not keys:
        raise HTTPException(status_code=400, detail="삭제할 논문을 선택해 주세요.")

    matched_target = _find_matching_target_for_source(src_cfg)
    if not matched_target:
        raise HTTPException(status_code=400, detail="이 발행소와 연결된 쓰기 가능한 발행 대상이 등록되어 있지 않습니다.")
    req_tid = str(req.target_id or "").strip()
    if req_tid and req_tid != str(matched_target.get("id") or ""):
        raise HTTPException(status_code=400, detail="요청한 발행 대상이 현재 발행소와 일치하지 않습니다.")
    tgt_cfg = matched_target

    feed_pw = _effective_feed_password(src_cfg)

    def _run():
        res = delete_papers_from_target(tgt_cfg, keys, feed_password=feed_pw)
        _invalidate_manifest_cache(source_id)
        return res

    try:
        return await run_in_threadpool(_run)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=sanitize_error_message(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=sanitize_error_message(exc))


# ── 발행 대상 (R2 · 로컬/공유 폴더 · WebDAV · FTP) 관리 및 발행 ──────────────
@router.post("/targets", level="3b")
def upsert_target(req: TargetUpsertRequest):
    kind = str(req.kind or "r2").strip().lower()
    if kind not in ("r2", "local_folder", "webdav", "ftp"):
        raise HTTPException(status_code=400, detail="지원하지 않는 발행 대상 유형입니다.")

    with _config_lock:
        items = _load_list(_SETTINGS_TARGETS_KEY)
        existing = next((x for x in items if req.id and x.get("id") == req.id), None)
        tid = str(existing["id"]) if existing else f"tgt_{uuid.uuid4().hex[:8]}"

        if kind == "local_folder":
            path_val = str(req.path or "").strip()
            if not path_val:
                raise HTTPException(status_code=400, detail="발행 폴더 경로를 입력해 주세요.")
            name_val = str(req.name or "").strip() or Path(path_val).name or "공유 폴더"
            record = {
                "id": tid,
                "name": name_val[:80],
                "kind": "local_folder",
                "path": path_val,
            }
        elif kind == "webdav":
            url_val = str(req.url or "").strip().rstrip("/")
            parsed = urllib.parse.urlparse(url_val)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise HTTPException(status_code=400, detail="WebDAV 주소는 올바른 http(s) URL이어야 합니다.")
            username_val = str(req.username or "").strip() or (str(existing.get("username") or "") if existing else "")
            password_val = str(req.password or "") or (str(existing.get("password") or "") if existing else "")
            name_val = str(req.name or "").strip() or parsed.netloc
            record = {
                "id": tid,
                "name": name_val[:80],
                "kind": "webdav",
                "url": url_val,
                "username": username_val,
                "password": password_val,
            }
        elif kind == "ftp":
            try:
                host_val = validate_ftp_token(str(req.host or "").strip(), "FTP 호스트")
                base_path_val = validate_ftp_token(str(req.base_path or "").strip().strip("/"), "FTP 경로")
                username_val = validate_ftp_token(
                    str(req.username or "").strip() or (str(existing.get("username") or "") if existing else "anonymous"),
                    "FTP 아이디",
                )
                password_val = validate_ftp_token(
                    str(req.password or "") or (str(existing.get("password") or "") if existing else ""),
                    "FTP 비밀번호",
                )
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))
            if not host_val:
                raise HTTPException(status_code=400, detail="FTP 호스트 주소를 입력해 주세요.")
            port_val = int(req.port or 21)
            name_val = str(req.name or "").strip() or (f"{host_val}/{base_path_val}" if base_path_val else host_val)
            record = {
                "id": tid,
                "name": name_val[:80],
                "kind": "ftp",
                "host": host_val,
                "port": port_val,
                "base_path": base_path_val,
                "use_tls": bool(req.use_tls),
                "username": username_val,
                "password": password_val,
            }
        else:
            endpoint = str(req.endpoint or "").strip().rstrip("/")
            bucket = str(req.bucket or "").strip().strip("/")
            prefix = str(req.prefix or "").strip().strip("/")
            region = str(req.region or "auto").strip() or "auto"
            public_url = str(req.public_url or "").strip().rstrip("/")
            access_key = str(req.access_key_id or "").strip()
            secret_key = str(req.secret_access_key or "").strip()
            if existing:
                if not access_key:
                    access_key = str(existing.get("access_key_id") or "")
                if not secret_key:
                    secret_key = str(existing.get("secret_access_key") or "")
            if not endpoint or not bucket or not access_key or not secret_key:
                raise HTTPException(status_code=400, detail="R2 엔드포인트, 버킷, Access Key ID, Secret Access Key를 모두 입력해 주세요.")
            name_val = str(req.name or "").strip() or (f"{bucket}/{prefix}" if prefix else bucket)
            record = {
                "id": tid,
                "name": name_val[:80],
                "kind": "r2",
                "endpoint": endpoint,
                "bucket": bucket,
                "prefix": prefix,
                "region": region,
                "public_url": public_url,
                "access_key_id": access_key,
                "secret_access_key": secret_key,
            }

        if existing:
            items = [record if x.get("id") == tid else x for x in items]
        else:
            if len(items) >= _MAX_SAVED_ITEMS:
                raise HTTPException(status_code=400, detail=f"발행 대상은 최대 {_MAX_SAVED_ITEMS}개까지 등록할 수 있습니다.")
            items.append(record)
        _save_list(_SETTINGS_TARGETS_KEY, items)

    return {"target": _public_target(record, include_local_path=True)}


@router.delete("/targets/{target_id}", level="3b")
def delete_target(target_id: str):
    with _config_lock:
        items = _load_list(_SETTINGS_TARGETS_KEY)
        new_items = [x for x in items if str(x.get("id") or "") != target_id]
        if len(new_items) == len(items):
            raise HTTPException(status_code=404, detail="등록된 발행 대상을 찾을 수 없습니다.")
        _save_list(_SETTINGS_TARGETS_KEY, new_items)
    return {"deleted": True, "id": target_id}


@router.post("/targets/test", level="3b")
async def test_target_connection(req: TargetUpsertRequest):
    cfg: Dict[str, Any]
    if req.id and not req.endpoint and not req.path and not req.url and not req.host:
        cfg = _find_target(req.id)
    else:
        existing = None
        if req.id:
            try:
                existing = _find_target(req.id)
            except HTTPException:
                existing = None
        kind_val = str(req.kind or "r2").strip().lower()
        url_val = str(req.url or "").strip().rstrip("/")
        endpoint_val = str(req.endpoint or "").strip().rstrip("/")
        host_val = str(req.host or "").strip()
        port_val = int(req.port or 21)
        can_inherit_secrets = _same_target_origin(existing, kind_val, url_val, endpoint_val, host_val, port_val)
        inherit = existing if can_inherit_secrets else None
        cfg = {
            "kind": kind_val,
            "path": str(req.path or "").strip(),
            "url": url_val,
            "host": host_val,
            "port": port_val,
            "base_path": str(req.base_path or "").strip().strip("/"),
            "use_tls": bool(req.use_tls),
            "username": str(req.username or "").strip() or (str(inherit.get("username") or "") if inherit else ""),
            "password": str(req.password or "") or (str(inherit.get("password") or "") if inherit else ""),
            "endpoint": endpoint_val,
            "bucket": str(req.bucket or "").strip().strip("/"),
            "prefix": str(req.prefix or "").strip().strip("/"),
            "region": str(req.region or "auto").strip() or "auto",
            "access_key_id": str(req.access_key_id or "").strip() or (str(inherit.get("access_key_id") or "") if inherit else ""),
            "secret_access_key": str(req.secret_access_key or "").strip() or (str(inherit.get("secret_access_key") or "") if inherit else ""),
        }

    def _run():
        kind = cfg["kind"]
        if kind == "local_folder":
            if not cfg["path"]:
                raise ValueError("폴더 경로를 입력해 주세요.")
            p = Path(cfg["path"]).expanduser()
            _validate_local_publish_root(p)
            return {"ok": True, "exists": p.is_dir(), "path_name": p.name or str(p)}

        if kind == "webdav":
            url_val = cfg["url"]
            auth = (cfg["username"], cfg["password"]) if (cfg["username"] or cfg["password"]) else None
            with safe_http_request("OPTIONS", url_val, auth=auth, timeout=(10.0, 15.0), follow_redirects=False) as r:
                if r.status_code in (401, 403):
                    raise PermissionError(f"WebDAV 인증 실패 (HTTP {r.status_code}).")
                if r.status_code >= 500:
                    raise RuntimeError(f"WebDAV 서버 오류 (HTTP {r.status_code}).")
                return {"ok": True, "status_code": r.status_code}

        if kind == "ftp":
            host_clean = validate_ftp_token(cfg["host"], "FTP 호스트")
            if not host_clean:
                raise ValueError("FTP 호스트 주소를 입력해 주세요.")
            user_clean = validate_ftp_token(cfg["username"] or "anonymous", "FTP 아이디")
            pass_clean = validate_ftp_token(cfg["password"] or "", "FTP 비밀번호")
            ftp: ftplib.FTP = ftplib.FTP_TLS(timeout=15.0) if cfg["use_tls"] else ftplib.FTP(timeout=15.0)
            try:
                ftp.connect(host_clean, int(cfg["port"] or 21), timeout=15.0)
                ftp.login(user_clean, pass_clean)
                if cfg["use_tls"] and isinstance(ftp, ftplib.FTP_TLS):
                    ftp.prot_p()
                return {"ok": True, "welcome": str(ftp.getwelcome() or "")[:80]}
            finally:
                try:
                    ftp.quit()
                except Exception:
                    ftp.close()

        client = S3SigV4Client(
            endpoint=cfg["endpoint"],
            bucket=cfg["bucket"],
            access_key_id=cfg["access_key_id"],
            secret_access_key=cfg["secret_access_key"],
            region=cfg["region"],
        )
        try:
            return client.test_connection(prefix=cfg["prefix"])
        finally:
            client.close()

    try:
        return await run_in_threadpool(_run)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=sanitize_error_message(exc))


@router.post("/pick-folder", level="3b")
async def pick_local_folder(request: Request):
    if not is_local_same_pc(request):
        raise HTTPException(status_code=403, detail="폴더 선택 창은 본체 PC에서만 열 수 있습니다.")
    from backend.config import pick_folder_native_sync

    picked = await run_in_threadpool(pick_folder_native_sync, "정적 발행소 폴더 선택")
    return {"path": picked or ""}


@router.post("/targets/{target_id}/inspect", level="3b")
async def inspect_target(target_id: str, req: TargetInspectRequest):
    """Inspects the current remote manifest status on a writable target before publishing."""
    tgt_cfg = _find_target(target_id)
    pw = str(req.feed_password or "").strip() or _find_matching_source_password_for_target(tgt_cfg)

    def _run():
        return inspect_target_feed(tgt_cfg, feed_password=pw)

    try:
        return await run_in_threadpool(_run)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=sanitize_error_message(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=sanitize_error_message(exc))


@router.post("/publish", level="3b")
def start_publish_job(req: PublishRequest):
    tgt_cfg = _find_target(req.target_id)
    pub_mode = str(req.publish_mode or "merge").strip().lower()
    if pub_mode not in ("merge", "replace"):
        raise HTTPException(status_code=400, detail="올바르지 않은 발행 방식입니다.")

    def _worker(progress):
        res = publish_to_target(
            tgt_cfg,
            scope=req.scope,
            collection_id=req.collection_id,
            include_subcollections=req.include_subcollections,
            paper_ids=req.paper_ids,
            include_hidden=req.include_hidden,
            include_notes=req.include_notes,
            include_attachments=req.include_attachments,
            include_thumbnails=req.include_thumbnails,
            title=req.title,
            description=req.description,
            feed_password=req.feed_password,
            password_hint=req.password_hint,
            publish_mode=pub_mode,
            progress=progress,
        )
        _invalidate_manifest_cache()
        return res

    try:
        job = sdk.jobs.start(_worker, meta={"kind": "publish", "target_id": req.target_id})
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    return {"job": job}


# ── 백그라운드 작업 상태 · 취소 ──────────────────────────────────────────────
@router.get("/jobs/{job_id}", level=2)
def get_job_status(job_id: str):
    job = sdk.jobs.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="작업을 찾을 수 없습니다.")
    return {"job": job}


@router.post("/jobs/cancel", level="3a")
def cancel_active_job(request: Request):
    running = sdk.jobs.running()
    if running and str((running.get("meta") or {}).get("kind") or "") == "publish":
        verify_system_admin(request)
    job = sdk.jobs.cancel()
    return {"job": job}

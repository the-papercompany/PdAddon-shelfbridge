"""
Incremental Static Feed Publisher Engine.

Publishes the active Paperdana library (all, uncategorized, collection subtree,
or selected papers) to any of 4 targets:
1. Local / Google Drive / OneDrive shared folder (`kind="local_folder"`)
2. Cloudflare R2 / S3-compatible bucket (`kind="r2"`) via `S3SigV4Client`
3. Internal LAN / NAS WebDAV (`kind="webdav"`) via HTTP `MKCOL`/`HEAD`/`PUT`
4. Internal LAN FTP / FTPS (`kind="ftp"`) via Python stdlib `ftplib`

When `feed_password` is provided, every asset (`papers/*.pdf.enc`, `thumbnails/*.webp.enc`,
`attachments/*.enc`) and `manifest.enc` are encrypted with `crypto_box` (`PDFE0001`),
while `manifest.json` stores only a small public encrypted wrapper. Size-based
incremental skipping continues to work automatically via `expected_encrypted_size()`.
"""

from __future__ import annotations

import ftplib
import io
import json
import mimetypes
import os
import posixpath
import shutil
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests

from backend.config import (
    ATTACHMENTS_DIR,
    LIBRARY_ROOT,
    PAPERS_DIR,
    THUMBNAILS_DIR,
    get_active_library_id,
    get_active_library_name,
    get_library_root,
    resolve_library_path,
)
from backend.db.collection_repo import get_collection_with_descendants, get_collections_with_counts
from backend.db.connection import db_session
from backend.db.paper_repo import list_papers

from .crypto_box import (
    FeedCryptoError,
    decrypt_bytes,
    encrypt_bytes,
    encrypt_file_to,
    expected_encrypted_size,
)
from .feed_format import (
    FEED_ENCRYPTED_FORMAT,
    FEED_ENCRYPTED_MANIFEST_FILENAME,
    FEED_MANIFEST_FILENAME,
    build_encrypted_manifest_wrapper,
    build_feed_collection_entry,
    build_feed_manifest,
    build_feed_paper_entry,
    compute_file_sha256,
    is_safe_rel_path,
    is_valid_sha256,
    merge_feed_manifests,
    parse_and_validate_feed_manifest,
    remove_papers_from_manifest,
    sanitize_attachment_filename,
    serialize_feed_manifest,
)
from .s3_sigv4 import S3SigV4Client
from .sources import (
    safe_http_request,
    validate_ftp_token,
    validate_outbound_url,
)

ProgressFn = Callable[[int, int, str], None]

_IMMUTABLE_CACHE = "public, max-age=31536000, immutable"
_MANIFEST_CACHE = "no-cache, max-age=0, must-revalidate"


def _resolve_paper_pdf(paper: Dict[str, Any]) -> Optional[Path]:
    raw_fp = str(paper.get("filepath") or "").strip()
    if raw_fp:
        p = resolve_library_path(raw_fp)
        if p.is_file():
            return p
    fn = str(paper.get("filename") or "").strip()
    if fn:
        cand = Path(PAPERS_DIR) / Path(fn).name
        if cand.is_file():
            return cand
    return None


def _resolve_thumbnail(paper_id: int, file_hash: str) -> Optional[Path]:
    tdir = Path(THUMBNAILS_DIR)
    if not tdir.is_dir():
        return None
    for name in (f"{file_hash}.webp", f"{paper_id}.webp", f"{file_hash}.jpg", f"{paper_id}.jpg"):
        cand = tdir / name
        if cand.is_file() and cand.stat().st_size > 0:
            return cand
    return None


def _collect_scope_snapshot(
    *,
    scope: str = "all",
    collection_id: Optional[int] = None,
    include_subcollections: bool = True,
    paper_ids: Optional[List[int]] = None,
    include_hidden: bool = False,
    include_notes: bool = False,
    include_attachments: bool = True,
    include_thumbnails: bool = True,
    title: str = "",
    description: str = "",
    encrypted: bool = False,
    progress: Optional[ProgressFn] = None,
) -> Tuple[Dict[str, Any], List[Tuple[str, Path, str]]]:
    """Builds the static feed manifest and list of (rel_path, local_path, content_type) assets."""
    if progress:
        progress(0, 1, "서재 목록을 수집하고 있습니다…")

    lib_id = get_active_library_id() or ""
    lib_name = get_active_library_name() or Path(LIBRARY_ROOT).name
    enc_suffix = ".enc" if encrypted else ""

    selected_id_set = {int(x) for x in (paper_ids or []) if str(x).isdigit() and int(x) > 0}
    all_cols = get_collections_with_counts() or []
    col_by_id = {int(c["id"]): dict(c) for c in all_cols}

    scope_norm = str(scope or "all").strip().lower()
    if scope_norm not in ("all", "uncategorized", "collection", "selected"):
        raise ValueError(f"지원하지 않는 발행 범위입니다: {scope_norm}")

    target_col_ids: set[int] = set()
    scope_label = scope_norm

    if scope_norm == "selected":
        if not selected_id_set:
            raise ValueError("발행할 논문을 1편 이상 선택해 주세요.")
        all_papers = list_papers(include_hidden=True)
        papers = [p for p in all_papers if int(p["id"]) in selected_id_set]
        scope_label = f"selected:{len(papers)}"
    elif scope_norm == "uncategorized":
        papers = list_papers(uncategorized=True, include_hidden=include_hidden)
    elif scope_norm == "collection":
        if not collection_id or int(collection_id) <= 0:
            raise ValueError("발행할 컬렉션을 선택해 주세요.")
        cid = int(collection_id)
        if cid not in col_by_id:
            raise ValueError("선택한 컬렉션을 찾을 수 없습니다.")
        if include_subcollections:
            desc = get_collection_with_descendants(cid) or []
            target_col_ids = {int(c["id"]) for c in desc}
        else:
            target_col_ids = {cid}
        papers = list_papers(
            collection_id=cid,
            include_subcollections=include_subcollections,
            include_hidden=include_hidden,
        )
        scope_label = f"collection:{cid}"
    else:
        papers = list_papers(include_hidden=include_hidden)
        target_col_ids = set(col_by_id.keys())
        scope_label = "all"

    paper_ids_list = [int(p["id"]) for p in papers]
    paper_col_map: Dict[int, List[int]] = {}
    paper_att_map: Dict[int, List[Dict[str, Any]]] = {}

    if paper_ids_list:
        with db_session() as conn:
            for i in range(0, len(paper_ids_list), 500):
                chunk = paper_ids_list[i : i + 500]
                placeholders = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"SELECT paper_id, collection_id FROM paper_collections WHERE paper_id IN ({placeholders})",
                    chunk,
                ).fetchall()
                for r in rows:
                    pid = int(r["paper_id"])
                    cid = int(r["collection_id"])
                    if scope == "collection" and target_col_ids and cid not in target_col_ids:
                        continue
                    paper_col_map.setdefault(pid, []).append(cid)
                    if scope == "selected":
                        target_col_ids.add(cid)

            if include_attachments:
                for i in range(0, len(paper_ids_list), 500):
                    chunk = paper_ids_list[i : i + 500]
                    placeholders = ",".join("?" for _ in chunk)
                    try:
                        rows = conn.execute(
                            f"SELECT paper_id, filename, filepath, file_size, display_name "
                            f"FROM paper_attachments WHERE paper_id IN ({placeholders})",
                            chunk,
                        ).fetchall()
                        for r in rows:
                            paper_att_map.setdefault(int(r["paper_id"]), []).append(dict(r))
                    except Exception:
                        pass

    if scope == "selected" and target_col_ids:
        queue = list(target_col_ids)
        while queue:
            cid = queue.pop()
            c_obj = col_by_id.get(cid)
            if c_obj and c_obj.get("parent_id"):
                pid_c = int(c_obj["parent_id"])
                if pid_c in col_by_id and pid_c not in target_col_ids:
                    target_col_ids.add(pid_c)
                    queue.append(pid_c)

    collections_manifest: List[Dict[str, Any]] = []
    for cid in sorted(target_col_ids):
        c_obj = col_by_id.get(cid)
        if not c_obj:
            continue
        entry = build_feed_collection_entry(c_obj, include_notes=include_notes)
        if entry["parent_orig_id"] not in target_col_ids:
            entry["parent_orig_id"] = None
        collections_manifest.append(entry)

    assets_map: Dict[str, Tuple[Path, str]] = {}
    papers_manifest: List[Dict[str, Any]] = []
    total_papers = max(len(papers), 1)

    for idx, p in enumerate(papers, start=1):
        pid = int(p["id"])
        if progress:
            progress(idx, total_papers, f"발행 목록 준비 중 ({idx}/{len(papers)})")

        pdf_file = _resolve_paper_pdf(p)
        if not pdf_file or not pdf_file.is_file():
            continue

        pdf_size = int(pdf_file.stat().st_size)
        existing_hash = str(p.get("file_hash") or "").strip().lower()
        existing_size = int(p.get("file_size") or 0)
        if is_valid_sha256(existing_hash) and (existing_size == 0 or existing_size == pdf_size):
            fh = existing_hash
        else:
            fh = compute_file_sha256(pdf_file)

        pdf_rel = f"papers/{fh}.pdf{enc_suffix}"
        assets_map.setdefault(pdf_rel, (pdf_file, "application/octet-stream" if encrypted else "application/pdf"))

        thumb_rel = ""
        if include_thumbnails:
            thumb_file = _resolve_thumbnail(pid, fh)
            if thumb_file:
                ext = thumb_file.suffix.lower() or ".webp"
                thumb_rel = f"thumbnails/{fh}{ext}{enc_suffix}"
                ctype = "application/octet-stream" if encrypted else ("image/webp" if ext == ".webp" else "image/jpeg")
                assets_map.setdefault(thumb_rel, (thumb_file, ctype))

        att_entries: List[Dict[str, Any]] = []
        if include_attachments:
            for a_idx, att in enumerate(paper_att_map.get(pid) or [], start=1):
                att_fp = str(att.get("filepath") or "").strip()
                att_path = resolve_library_path(att_fp) if att_fp else None
                if (not att_path or not att_path.is_file()) and att.get("filename"):
                    cand = Path(ATTACHMENTS_DIR) / Path(str(att["filename"])).name
                    if cand.is_file():
                        att_path = cand
                if not att_path or not att_path.is_file():
                    continue
                att_hash = compute_file_sha256(att_path)
                safe_fn = sanitize_attachment_filename(att.get("filename") or att_path.name, f"att_{a_idx}.bin")
                att_rel = f"attachments/{att_hash[:16]}/{safe_fn}{enc_suffix}"
                guessed, _ = mimetypes.guess_type(safe_fn)
                ctype = "application/octet-stream" if encrypted else (guessed or "application/octet-stream")
                assets_map.setdefault(att_rel, (att_path, ctype))
                att_entries.append({
                    "filename": safe_fn,
                    "path": att_rel,
                    "file_size": int(att_path.stat().st_size),
                    "display_name": str(att.get("display_name") or ""),
                })

        papers_manifest.append(
            build_feed_paper_entry(
                p,
                file_hash=fh,
                pdf_path=pdf_rel,
                pdf_size=pdf_size,
                thumb_path=thumb_rel,
                collection_orig_ids=paper_col_map.get(pid) or [],
                attachments=att_entries,
                include_notes=include_notes,
            )
        )

    feed_title = str(title or "").strip()
    if not feed_title:
        if scope == "collection" and collection_id and int(collection_id) in col_by_id:
            feed_title = f"{lib_name} — {col_by_id[int(collection_id)]['name']}"
        else:
            feed_title = lib_name

    manifest = build_feed_manifest(
        title=feed_title,
        description=description,
        scope=scope_label,
        source_library_id=lib_id,
        source_library_name=lib_name,
        collections=collections_manifest,
        papers=papers_manifest,
    )
    assets_list = [(rel, local_p, ctype) for rel, (local_p, ctype) in assets_map.items()]
    return manifest, assets_list


def _target_file_expected_size(local_src: Path, feed_password: str) -> int:
    plain_size = int(local_src.stat().st_size)
    return expected_encrypted_size(plain_size) if feed_password else plain_size


def _is_opposite_mode_rel_path(rel_path: str, *, current_encrypted: bool) -> bool:
    """Returns True if rel_path belongs to the opposite encryption mode and should be cleaned up."""
    norm = str(rel_path or "").replace("\\", "/").lstrip("/")
    if not norm or norm == FEED_MANIFEST_FILENAME:
        return False
    in_managed_dir = norm.startswith(("papers/", "thumbnails/", "attachments/"))
    if current_encrypted:
        return in_managed_dir and not norm.lower().endswith(".enc")
    if norm == FEED_ENCRYPTED_MANIFEST_FILENAME:
        return True
    return in_managed_dir and norm.lower().endswith(".enc")


def _cleanup_local_opposite_files(out_root: Path, *, current_encrypted: bool) -> int:
    removed = 0
    if not current_encrypted:
        enc_mf = out_root / FEED_ENCRYPTED_MANIFEST_FILENAME
        if enc_mf.is_file():
            enc_mf.unlink(missing_ok=True)
            removed += 1
    for sub in ("papers", "thumbnails", "attachments"):
        d = out_root / sub
        if not d.is_dir():
            continue
        for f in list(d.rglob("*")):
            if not f.is_file():
                continue
            rel = f.relative_to(out_root).as_posix()
            if _is_opposite_mode_rel_path(rel, current_encrypted=current_encrypted):
                f.unlink(missing_ok=True)
                removed += 1
    return removed


def _prepare_manifest_blobs(manifest: Dict[str, Any], feed_password: str, password_hint: str) -> List[Tuple[str, bytes, str]]:
    """Returns ordered list of (rel_path, bytes, content_type) ending with manifest.json."""
    plain_mf_bytes = serialize_feed_manifest(manifest)
    if not feed_password:
        return [(FEED_MANIFEST_FILENAME, plain_mf_bytes, "application/json; charset=utf-8")]

    enc_mf_bytes = encrypt_bytes(plain_mf_bytes, feed_password)
    wrapper = build_encrypted_manifest_wrapper(
        payload_path=FEED_ENCRYPTED_MANIFEST_FILENAME,
        hint=password_hint,
        published_at=str(manifest.get("published_at") or ""),
    )
    wrapper_bytes = serialize_feed_manifest(wrapper)
    return [
        (FEED_ENCRYPTED_MANIFEST_FILENAME, enc_mf_bytes, "application/octet-stream"),
        (FEED_MANIFEST_FILENAME, wrapper_bytes, "application/json; charset=utf-8"),
    ]


def _validate_local_publish_root(out_root: Path) -> Path:
    """Ensures a local publish target folder does not overlap with an active or existing Paperdana library."""
    resolved = out_root.expanduser().resolve()
    if (resolved / "data" / "paperdana.db").exists():
        raise ValueError("실제 Paperdana 서재 폴더에는 정적 발행본을 덮어쓸 수 없습니다. 별도의 공유 폴더를 지정해 주세요.")
    try:
        lib_root = get_library_root().resolve()
        if resolved == lib_root or resolved.is_relative_to(lib_root) or lib_root.is_relative_to(resolved):
            raise ValueError("현재 Paperdana 서재 폴더와 겹치는 경로에는 정적 발행본을 쓸 수 없습니다.")
    except ValueError:
        raise
    except Exception:
        pass
    return resolved


def _resolve_local_target_path(out_root: Path, rel_path: str) -> Path:
    """Resolves rel_path strictly inside out_root and rejects symlinks escaping the folder boundary."""
    clean_rel = str(rel_path or "").replace("\\", "/").lstrip("/")
    if not clean_rel or not is_safe_rel_path(clean_rel):
        raise ValueError(f"허용되지 않는 상대 경로입니다: {rel_path}")
    root_resolved = out_root.expanduser().resolve()
    cur = root_resolved
    for part in clean_rel.split("/"):
        if not part:
            continue
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"심볼릭 링크 경로는 발행 대상에서 허용되지 않습니다: {clean_rel}")
    candidate = cur.resolve()
    if not candidate.is_relative_to(root_resolved):
        raise ValueError(f"발행 폴더 경계를 벗어난 경로입니다: {clean_rel}")
    return candidate


def _opposite_mode_rel_for_asset(rel_path: str, *, current_encrypted: bool) -> str:
    norm = str(rel_path or "").replace("\\", "/").lstrip("/")
    if current_encrypted:
        return norm[:-4] if norm.lower().endswith(".enc") else ""
    return f"{norm}.enc" if not norm.lower().endswith(".enc") else ""


def _read_raw_target_file(target_cfg: Dict[str, Any], rel_path: str) -> Optional[bytes]:
    """Reads a small file (manifest.json / manifest.enc) directly from a writable target. Returns None if not found."""
    clean_rel = str(rel_path or "").replace("\\", "/").lstrip("/")
    if not clean_rel or not is_safe_rel_path(clean_rel):
        return None
    kind = str(target_cfg.get("kind") or "local_folder").strip().lower()

    if kind == "local_folder":
        raw_dir = str(target_cfg.get("path") or "").strip()
        if not raw_dir:
            return None
        out_root = Path(raw_dir).expanduser()
        if not out_root.is_dir():
            return None
        p = _resolve_local_target_path(out_root, clean_rel)
        if not p.is_file():
            return None
        return p.read_bytes()

    if kind == "r2":
        endpoint = str(target_cfg.get("endpoint") or "").strip()
        bucket = str(target_cfg.get("bucket") or "").strip()
        access_key = str(target_cfg.get("access_key_id") or "").strip()
        secret_key = str(target_cfg.get("secret_access_key") or "").strip()
        region = str(target_cfg.get("region") or "auto").strip() or "auto"
        prefix = str(target_cfg.get("prefix") or "").strip().strip("/")
        if not endpoint or not bucket or not access_key or not secret_key:
            return None
        obj_key = f"{prefix}/{clean_rel}" if prefix else clean_rel
        client = S3SigV4Client(
            endpoint=endpoint,
            bucket=bucket,
            access_key_id=access_key,
            secret_access_key=secret_key,
            region=region,
        )
        try:
            return client.get_bytes(obj_key)
        finally:
            client.close()

    if kind == "webdav":
        base_url = str(target_cfg.get("url") or "").strip().rstrip("/")
        if not base_url:
            return None
        validate_outbound_url(base_url, allow_private=True)
        username = str(target_cfg.get("username") or "").strip()
        password = str(target_cfg.get("password") or "")
        auth = (username, password) if (username or password) else None
        parts = [urllib.parse.quote(seg, safe="-_.~") for seg in clean_rel.split("/") if seg]
        url = f"{base_url}/{'/'.join(parts)}"
        with safe_http_request("GET", url, auth=auth, timeout=(10.0, 20.0), follow_redirects=False) as resp:
            if resp.status_code == 404:
                return None
            if resp.status_code in (401, 403):
                raise PermissionError(f"WebDAV 인증 오류 (HTTP {resp.status_code}).")
            if resp.status_code != 200:
                raise RuntimeError(f"WebDAV 읽기 실패 (HTTP {resp.status_code}): {clean_rel}")
            return bytes(resp.content)

    if kind == "ftp":
        host = validate_ftp_token(str(target_cfg.get("host") or "").strip(), "FTP 호스트")
        if not host:
            return None
        port = int(target_cfg.get("port") or 21)
        base_path = validate_ftp_token(str(target_cfg.get("base_path") or "").strip().strip("/"), "FTP 경로")
        username = validate_ftp_token(str(target_cfg.get("username") or "anonymous").strip() or "anonymous", "FTP 아이디")
        password = validate_ftp_token(str(target_cfg.get("password") or ""), "FTP 비밀번호")
        use_tls = bool(target_cfg.get("use_tls", False))
        rpath = posixpath.join("/", base_path, clean_rel) if base_path else clean_rel
        ftp: ftplib.FTP = ftplib.FTP_TLS(timeout=15.0) if use_tls else ftplib.FTP(timeout=15.0)
        ftp.connect(host, port, timeout=15.0)
        ftp.login(username, password)
        if use_tls and isinstance(ftp, ftplib.FTP_TLS):
            ftp.prot_p()
        ftp.set_pasv(True)
        ftp.voidcmd("TYPE I")
        buf = io.BytesIO()
        try:
            ftp.retrbinary(f"RETR {rpath}", buf.write)
            return buf.getvalue()
        except ftplib.error_perm as exc:
            if "550" in str(exc):
                return None
            raise
        finally:
            try:
                ftp.quit()
            except Exception:
                ftp.close()

    return None


def read_target_manifest(target_cfg: Dict[str, Any], *, feed_password: str = "") -> Dict[str, Any]:
    """Reads and decodes the current remote manifest on a writable target."""
    raw = _read_raw_target_file(target_cfg, FEED_MANIFEST_FILENAME)
    if raw is None:
        return {
            "exists": False,
            "encrypted": False,
            "hint": "",
            "published_at": "",
            "manifest": None,
            "password_required": False,
            "wrong_password": False,
        }

    try:
        top = json.loads(raw.decode("utf-8-sig"))
    except Exception as exc:
        raise ValueError(f"원격 manifest.json 형식이 올바르지 않습니다: {exc}") from exc

    if isinstance(top, dict) and str(top.get("format") or "").strip() == FEED_ENCRYPTED_FORMAT:
        payload_path = str(top.get("payload_path") or FEED_ENCRYPTED_MANIFEST_FILENAME).strip()
        hint = str(top.get("hint") or "").strip()
        published_at = str(top.get("published_at") or "").strip()
        pw = str(feed_password or "").strip()
        if not pw:
            return {
                "exists": True,
                "encrypted": True,
                "hint": hint,
                "published_at": published_at,
                "manifest": None,
                "password_required": True,
                "wrong_password": False,
            }
        enc_bytes = _read_raw_target_file(target_cfg, payload_path)
        if enc_bytes is None:
            raise ValueError(f"원격 암호화 매니페스트({payload_path})를 찾을 수 없습니다.")
        try:
            plain_bytes = decrypt_bytes(enc_bytes, pw)
        except FeedCryptoError:
            return {
                "exists": True,
                "encrypted": True,
                "hint": hint,
                "published_at": published_at,
                "manifest": None,
                "password_required": True,
                "wrong_password": True,
            }
        mf = parse_and_validate_feed_manifest(plain_bytes)
        mf["encrypted"] = True
        mf["hint"] = hint
        return {
            "exists": True,
            "encrypted": True,
            "hint": hint,
            "published_at": published_at or str(mf.get("published_at") or ""),
            "manifest": mf,
            "password_required": False,
            "wrong_password": False,
        }

    mf = parse_and_validate_feed_manifest(raw)
    mf["encrypted"] = False
    mf["hint"] = ""
    return {
        "exists": True,
        "encrypted": False,
        "hint": "",
        "published_at": str(mf.get("published_at") or ""),
        "manifest": mf,
        "password_required": False,
        "wrong_password": False,
    }


def inspect_target_feed(target_cfg: Dict[str, Any], *, feed_password: str = "") -> Dict[str, Any]:
    """Returns a lightweight summary of what is currently published at target_cfg."""
    info = read_target_manifest(target_cfg, feed_password=feed_password)
    if not info["exists"]:
        return {
            "exists": False,
            "encrypted": False,
            "locked": False,
            "hint": "",
            "published_at": "",
            "title": "",
            "description": "",
            "papers_count": 0,
            "collections_count": 0,
            "source_library_id": "",
            "source_library_name": "",
            "same_library": True,
        }

    mf = info.get("manifest")
    if mf is None:
        return {
            "exists": True,
            "encrypted": True,
            "locked": True,
            "hint": info.get("hint") or "",
            "published_at": info.get("published_at") or "",
            "title": "",
            "description": "",
            "papers_count": 0,
            "collections_count": 0,
            "source_library_id": "",
            "source_library_name": "",
            "same_library": False,
        }

    feed = mf.get("feed") or {}
    active_lib_id = str(get_active_library_id() or "").strip()
    remote_lib_id = str(feed.get("source_library_id") or "").strip()
    return {
        "exists": True,
        "encrypted": bool(info["encrypted"]),
        "locked": False,
        "hint": info.get("hint") or "",
        "published_at": info.get("published_at") or str(mf.get("published_at") or ""),
        "title": str(feed.get("title") or ""),
        "description": str(feed.get("description") or ""),
        "papers_count": len(mf.get("papers") or []),
        "collections_count": len(mf.get("collections") or []),
        "source_library_id": remote_lib_id,
        "source_library_name": str(feed.get("source_library_name") or ""),
        "same_library": bool(not remote_lib_id or not active_lib_id or remote_lib_id == active_lib_id),
    }


def _resolve_manifest_for_publish(
    target_cfg: Dict[str, Any],
    incoming_manifest: Dict[str, Any],
    *,
    publish_mode: str,
    feed_password: str,
    password_hint: str,
    title_override: str,
    description_override: str,
) -> Tuple[Dict[str, Any], Dict[str, int], str, bool]:
    """Resolves final manifest according to publish_mode ('merge' | 'replace').

    Returns (final_manifest, merge_stats, effective_hint, force_reupload_assets).
    `force_reupload_assets` is True whenever size-based incremental skipping would be unsafe
    (e.g., replacing an encrypted feed with a different passphrase).
    """
    mode = str(publish_mode or "merge").strip().lower()
    if mode not in ("merge", "replace"):
        mode = "merge"
    pw = str(feed_password or "").strip()

    if mode == "replace":
        force_reupload = False
        if pw:
            try:
                existing_info = read_target_manifest(target_cfg, feed_password=pw)
                if existing_info["exists"] and (
                    not existing_info["encrypted"]
                    or existing_info["password_required"]
                    or existing_info["wrong_password"]
                ):
                    force_reupload = True
            except Exception:
                force_reupload = True
        return incoming_manifest, {
            "added_papers": len(incoming_manifest.get("papers") or []),
            "updated_papers": 0,
            "kept_papers": 0,
        }, password_hint, force_reupload

    existing_info = read_target_manifest(target_cfg, feed_password=pw)
    if not existing_info["exists"]:
        return incoming_manifest, {
            "added_papers": len(incoming_manifest.get("papers") or []),
            "updated_papers": 0,
            "kept_papers": 0,
        }, password_hint, False

    if existing_info["encrypted"]:
        if existing_info["password_required"]:
            if existing_info["wrong_password"]:
                raise ValueError("입력한 서재 열람 키가 기존 암호화 발행소와 일치하지 않습니다. 동일한 열람 키를 입력해 주세요.")
            raise ValueError("원격 발행소가 암호화되어 있습니다. 기존 목록에 합치려면 동일한 서재 열람 키를 입력하거나 '전체 교체' 방식을 선택해 주세요.")
        existing_mf = existing_info["manifest"]
        eff_hint = str(password_hint or "").strip() or str(existing_info.get("hint") or "")
        merged_mf, stats = merge_feed_manifests(
            existing_mf,
            incoming_manifest,
            title_override=title_override,
            description_override=description_override,
        )
        return merged_mf, stats, eff_hint, False

    # Existing remote feed is plaintext
    existing_mf = existing_info["manifest"]
    if pw:
        # Plaintext -> Encrypted conversion during merge is only safe if every existing remote paper is included locally
        incoming_keys = {
            str(p.get("key") or p.get("file_hash") or "").strip().lower()
            for p in (incoming_manifest.get("papers") or [])
        }
        missing_remote = [
            p for p in (existing_mf.get("papers") or [])
            if str(p.get("key") or p.get("file_hash") or "").strip().lower() not in incoming_keys
        ]
        if missing_remote:
            raise ValueError(
                f"기존 평문 발행소에 이번 발행 범위에 없는 논문 {len(missing_remote)}편이 남아 있어 암호화 병합할 수 없습니다. "
                "해당 논문을 먼저 내 서재로 가져온 뒤 전체 발행하거나 '전체 교체' 방식을 선택해 주세요."
            )
        # All remote papers are present locally -> keep incoming encrypted paths while preserving merged metadata/collections
        merged_mf, stats = merge_feed_manifests(
            existing_mf,
            incoming_manifest,
            title_override=title_override,
            description_override=description_override,
        )
        in_by_key = {
            str(p.get("key") or p.get("file_hash") or "").strip().lower(): p
            for p in (incoming_manifest.get("papers") or [])
        }
        for p in merged_mf.get("papers") or []:
            k = str(p.get("key") or p.get("file_hash") or "").strip().lower()
            src_p = in_by_key.get(k)
            if src_p:
                p["pdf_path"] = src_p.get("pdf_path") or p.get("pdf_path")
                p["thumb_path"] = src_p.get("thumb_path") or ""
                p["attachments"] = list(src_p.get("attachments") or [])
        return merged_mf, stats, password_hint, True

    merged_mf, stats = merge_feed_manifests(
        existing_mf,
        incoming_manifest,
        title_override=title_override,
        description_override=description_override,
    )
    return merged_mf, stats, password_hint, False


def publish_to_local_folder(
    target_cfg: Dict[str, Any],
    *,
    scope: str = "all",
    collection_id: Optional[int] = None,
    include_subcollections: bool = True,
    paper_ids: Optional[List[int]] = None,
    include_hidden: bool = False,
    include_notes: bool = False,
    include_attachments: bool = True,
    include_thumbnails: bool = True,
    title: str = "",
    description: str = "",
    feed_password: str = "",
    password_hint: str = "",
    publish_mode: str = "merge",
    progress: Optional[ProgressFn] = None,
) -> Dict[str, Any]:
    """Publishes incrementally to a local / Google Drive / OneDrive shared folder."""
    raw_dir = str(target_cfg.get("path") or "").strip()
    if not raw_dir:
        raise ValueError("발행 대상 폴더 경로가 비어 있습니다.")
    out_root = Path(raw_dir).expanduser()
    _validate_local_publish_root(out_root)
    out_root.mkdir(parents=True, exist_ok=True)

    pw = str(feed_password or "").strip()
    incoming_manifest, assets = _collect_scope_snapshot(
        scope=scope,
        collection_id=collection_id,
        include_subcollections=include_subcollections,
        paper_ids=paper_ids,
        include_hidden=include_hidden,
        include_notes=include_notes,
        include_attachments=include_attachments,
        include_thumbnails=include_thumbnails,
        title=title,
        description=description,
        encrypted=bool(pw),
        progress=progress,
    )
    manifest, merge_stats, eff_hint, force_reupload = _resolve_manifest_for_publish(
        target_cfg,
        incoming_manifest,
        publish_mode=publish_mode,
        feed_password=pw,
        password_hint=password_hint,
        title_override=title,
        description_override=description,
    )

    uploaded = 0
    skipped = 0
    bytes_written = 0
    total_steps = len(assets) + 1

    for idx, (rel_path, local_src, _ctype) in enumerate(assets, start=1):
        if progress:
            progress(idx, total_steps, f"파일 발행 중 ({idx}/{len(assets)})")
        dest = _resolve_local_target_path(out_root, rel_path)
        expected_sz = _target_file_expected_size(local_src, pw)
        if not force_reupload and dest.is_file() and int(dest.stat().st_size) == expected_sz:
            skipped += 1
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp_fd, tmp_name = tempfile.mkstemp(prefix=".pd_feed_", dir=str(dest.parent))
        os.close(tmp_fd)
        tmp_path = Path(tmp_name)
        try:
            if pw:
                written = encrypt_file_to(local_src, tmp_path, pw)
            else:
                shutil.copyfile(local_src, tmp_path)
                written = expected_sz
            os.replace(tmp_path, dest)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
        uploaded += 1
        bytes_written += written

    if progress:
        progress(total_steps, total_steps, "manifest.json 기록 중…")
    for rel_mf, mf_bytes, _ct in _prepare_manifest_blobs(manifest, pw, eff_hint):
        mf_dest = _resolve_local_target_path(out_root, rel_mf)
        tmp_fd, tmp_name = tempfile.mkstemp(prefix=".pd_manifest_", dir=str(out_root))
        os.close(tmp_fd)
        tmp_path = Path(tmp_name)
        try:
            tmp_path.write_bytes(mf_bytes)
            os.replace(tmp_path, mf_dest)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
        bytes_written += len(mf_bytes)

    cleaned = _cleanup_local_opposite_files(out_root, current_encrypted=bool(pw))

    return {
        "target_kind": "local_folder",
        "target_name": str(target_cfg.get("name") or out_root.name),
        "publish_mode": str(publish_mode or "merge"),
        "papers_count": len(manifest["papers"]),
        "collections_count": len(manifest["collections"]),
        "added_papers": merge_stats["added_papers"],
        "updated_papers": merge_stats["updated_papers"],
        "kept_papers": merge_stats["kept_papers"],
        "uploaded_files": uploaded,
        "skipped_files": skipped,
        "cleaned_files": cleaned,
        "bytes_transferred": bytes_written,
        "published_at": manifest["published_at"],
        "public_url": "",
        "encrypted": bool(pw),
    }


def publish_to_r2(
    target_cfg: Dict[str, Any],
    *,
    scope: str = "all",
    collection_id: Optional[int] = None,
    include_subcollections: bool = True,
    paper_ids: Optional[List[int]] = None,
    include_hidden: bool = False,
    include_notes: bool = False,
    include_attachments: bool = True,
    include_thumbnails: bool = True,
    title: str = "",
    description: str = "",
    feed_password: str = "",
    password_hint: str = "",
    publish_mode: str = "merge",
    progress: Optional[ProgressFn] = None,
) -> Dict[str, Any]:
    """Publishes incrementally to Cloudflare R2 / S3-compatible bucket using SigV4."""
    endpoint = str(target_cfg.get("endpoint") or "").strip()
    bucket = str(target_cfg.get("bucket") or "").strip()
    access_key = str(target_cfg.get("access_key_id") or "").strip()
    secret_key = str(target_cfg.get("secret_access_key") or "").strip()
    region = str(target_cfg.get("region") or "auto").strip() or "auto"
    prefix = str(target_cfg.get("prefix") or "").strip().strip("/")
    public_url = str(target_cfg.get("public_url") or "").strip().rstrip("/")
    pw = str(feed_password or "").strip()

    if not endpoint or not bucket or not access_key or not secret_key:
        raise ValueError("R2/S3 발행 대상 설정(엔드포인트 · 버킷 · Access Key · Secret Key)이 불완전합니다.")

    incoming_manifest, assets = _collect_scope_snapshot(
        scope=scope,
        collection_id=collection_id,
        include_subcollections=include_subcollections,
        paper_ids=paper_ids,
        include_hidden=include_hidden,
        include_notes=include_notes,
        include_attachments=include_attachments,
        include_thumbnails=include_thumbnails,
        title=title,
        description=description,
        encrypted=bool(pw),
        progress=progress,
    )
    manifest, merge_stats, eff_hint, force_reupload = _resolve_manifest_for_publish(
        target_cfg,
        incoming_manifest,
        publish_mode=publish_mode,
        feed_password=pw,
        password_hint=password_hint,
        title_override=title,
        description_override=description,
    )

    client = S3SigV4Client(
        endpoint=endpoint,
        bucket=bucket,
        access_key_id=access_key,
        secret_access_key=secret_key,
        region=region,
    )

    def _obj_key(rel: str) -> str:
        return f"{prefix}/{rel}" if prefix else rel

    try:
        if progress:
            progress(0, len(assets) + 1, "R2 기존 파일 목록 확인 중…")
        existing_keys = client.list_keys(prefix=prefix)

        uploaded = 0
        skipped = 0
        bytes_uploaded = 0
        total_steps = len(assets) + 1

        for idx, (rel_path, local_src, ctype) in enumerate(assets, start=1):
            key = _obj_key(rel_path)
            expected_sz = _target_file_expected_size(local_src, pw)
            if not force_reupload and key in existing_keys and existing_keys[key] == expected_sz:
                skipped += 1
                if progress:
                    progress(idx, total_steps, f"이미 올라간 파일 건너뜀 ({idx}/{len(assets)})")
                continue
            if progress:
                label = "암호화 후 R2 업로드 중" if pw else "R2 업로드 중"
                progress(idx, total_steps, f"{label} ({idx}/{len(assets)}): {local_src.name}")

            if pw:
                tmp_fd, tmp_name = tempfile.mkstemp(prefix=".pd_r2_enc_")
                os.close(tmp_fd)
                tmp_enc = Path(tmp_name)
                try:
                    written = encrypt_file_to(local_src, tmp_enc, pw)
                    client.put_file(key, tmp_enc, content_type=ctype, cache_control=_IMMUTABLE_CACHE)
                finally:
                    tmp_enc.unlink(missing_ok=True)
                bytes_uploaded += written
            else:
                client.put_file(key, local_src, content_type=ctype, cache_control=_IMMUTABLE_CACHE)
                bytes_uploaded += expected_sz
            uploaded += 1

        if progress:
            progress(total_steps, total_steps, "R2 manifest.json 업로드 중…")
        for rel_mf, mf_bytes, mf_ct in _prepare_manifest_blobs(manifest, pw, eff_hint):
            client.put_bytes(
                _obj_key(rel_mf),
                mf_bytes,
                content_type=mf_ct,
                cache_control=_MANIFEST_CACHE,
            )
            bytes_uploaded += len(mf_bytes)

        # Clean up opposite-mode leftover files (e.g., plaintext PDFs when switching to encrypted)
        cleaned = 0
        pfx_slash = f"{prefix}/" if prefix else ""
        stale_keys = []
        for k in existing_keys.keys():
            if pfx_slash:
                if not k.startswith(pfx_slash):
                    continue
                rel_k = k[len(pfx_slash):]
            else:
                rel_k = k
            if _is_opposite_mode_rel_path(rel_k, current_encrypted=bool(pw)):
                stale_keys.append(k)
        for sk in stale_keys:
            try:
                client.delete_object(sk)
                cleaned += 1
            except Exception:
                pass
    finally:
        client.close()

    resolved_public_url = ""
    if public_url:
        resolved_public_url = f"{public_url}/{prefix}" if prefix else public_url

    return {
        "target_kind": "r2",
        "target_name": str(target_cfg.get("name") or bucket),
        "publish_mode": str(publish_mode or "merge"),
        "papers_count": len(manifest["papers"]),
        "collections_count": len(manifest["collections"]),
        "added_papers": merge_stats["added_papers"],
        "updated_papers": merge_stats["updated_papers"],
        "kept_papers": merge_stats["kept_papers"],
        "uploaded_files": uploaded,
        "skipped_files": skipped,
        "cleaned_files": cleaned,
        "bytes_transferred": bytes_uploaded,
        "published_at": manifest["published_at"],
        "public_url": resolved_public_url,
        "encrypted": bool(pw),
    }


def publish_to_webdav(
    target_cfg: Dict[str, Any],
    *,
    scope: str = "all",
    collection_id: Optional[int] = None,
    include_subcollections: bool = True,
    paper_ids: Optional[List[int]] = None,
    include_hidden: bool = False,
    include_notes: bool = False,
    include_attachments: bool = True,
    include_thumbnails: bool = True,
    title: str = "",
    description: str = "",
    feed_password: str = "",
    password_hint: str = "",
    publish_mode: str = "merge",
    progress: Optional[ProgressFn] = None,
) -> Dict[str, Any]:
    """Publishes incrementally to an internal LAN / NAS WebDAV URL (`MKCOL` + `HEAD` + `PUT`)."""
    base_url = str(target_cfg.get("url") or "").strip().rstrip("/")
    parsed = validate_outbound_url(base_url, allow_private=True)

    username = str(target_cfg.get("username") or "").strip()
    password = str(target_cfg.get("password") or "")
    auth = (username, password) if (username or password) else None
    pw = str(feed_password or "").strip()

    incoming_manifest, assets = _collect_scope_snapshot(
        scope=scope,
        collection_id=collection_id,
        include_subcollections=include_subcollections,
        paper_ids=paper_ids,
        include_hidden=include_hidden,
        include_notes=include_notes,
        include_attachments=include_attachments,
        include_thumbnails=include_thumbnails,
        title=title,
        description=description,
        encrypted=bool(pw),
        progress=progress,
    )
    manifest, merge_stats, eff_hint, force_reupload = _resolve_manifest_for_publish(
        target_cfg,
        incoming_manifest,
        publish_mode=publish_mode,
        feed_password=pw,
        password_hint=password_hint,
        title_override=title,
        description_override=description,
    )

    session = requests.Session()
    created_dirs: set[str] = set()

    def _url_for(rel: str) -> str:
        parts = [urllib.parse.quote(seg, safe="-_.~") for seg in rel.split("/") if seg]
        return f"{base_url}/{'/'.join(parts)}"

    def _ensure_dirs(rel: str) -> None:
        segs = [s for s in rel.split("/") if s][:-1]
        cur = ""
        for s in segs:
            cur = f"{cur}/{s}" if cur else s
            if cur in created_dirs:
                continue
            r = session.request("MKCOL", _url_for(cur), auth=auth, timeout=(10.0, 20.0), allow_redirects=False)
            if r.status_code in (200, 201, 204, 301, 405, 409):
                created_dirs.add(cur)
            elif r.status_code in (401, 403):
                raise PermissionError(f"WebDAV 인증 또는 권한 오류 (HTTP {r.status_code}).")

    try:
        uploaded = 0
        skipped = 0
        cleaned = 0
        bytes_uploaded = 0
        total_steps = len(assets) + 1

        for idx, (rel_path, local_src, ctype) in enumerate(assets, start=1):
            expected_sz = _target_file_expected_size(local_src, pw)
            target_url = _url_for(rel_path)

            if not force_reupload:
                try:
                    head_r = session.head(target_url, auth=auth, timeout=(8.0, 15.0), allow_redirects=False)
                    if head_r.status_code == 200:
                        cl = int(head_r.headers.get("Content-Length") or -1)
                        if cl == expected_sz:
                            skipped += 1
                            if progress:
                                progress(idx, total_steps, f"이미 올라간 파일 건너뜀 ({idx}/{len(assets)})")
                            continue
                except Exception:
                    pass

            if progress:
                progress(idx, total_steps, f"WebDAV 업로드 중 ({idx}/{len(assets)}): {local_src.name}")
            _ensure_dirs(rel_path)

            if pw:
                tmp_fd, tmp_name = tempfile.mkstemp(prefix=".pd_dav_enc_")
                os.close(tmp_fd)
                tmp_enc = Path(tmp_name)
                try:
                    written = encrypt_file_to(local_src, tmp_enc, pw)
                    with open(tmp_enc, "rb") as fh:
                        put_r = session.put(target_url, data=fh, headers={"Content-Type": ctype}, auth=auth, timeout=(15.0, 180.0), allow_redirects=False)
                finally:
                    tmp_enc.unlink(missing_ok=True)
                if put_r.status_code not in (200, 201, 204):
                    raise RuntimeError(f"WebDAV 업로드 실패 (HTTP {put_r.status_code}): {rel_path}")
                bytes_uploaded += written
            else:
                with open(local_src, "rb") as fh:
                    put_r = session.put(target_url, data=fh, headers={"Content-Type": ctype}, auth=auth, timeout=(15.0, 180.0), allow_redirects=False)
                if put_r.status_code not in (200, 201, 204):
                    raise RuntimeError(f"WebDAV 업로드 실패 (HTTP {put_r.status_code}): {rel_path}")
                bytes_uploaded += expected_sz
            uploaded += 1

        if progress:
            progress(total_steps, total_steps, "WebDAV manifest.json 업로드 중…")
        for rel_mf, mf_bytes, mf_ct in _prepare_manifest_blobs(manifest, pw, eff_hint):
            put_r = session.put(_url_for(rel_mf), data=mf_bytes, headers={"Content-Type": mf_ct}, auth=auth, timeout=(15.0, 30.0), allow_redirects=False)
            if put_r.status_code not in (200, 201, 204):
                raise RuntimeError(f"WebDAV {rel_mf} 업로드 실패 (HTTP {put_r.status_code}).")
            bytes_uploaded += len(mf_bytes)

        # Clean up opposite-mode counterparts (best-effort)
        opposite_rels: List[str] = []
        if not pw:
            opposite_rels.append(FEED_ENCRYPTED_MANIFEST_FILENAME)
        for rel_path, _, _ in assets:
            opp = _opposite_mode_rel_for_asset(rel_path, current_encrypted=bool(pw))
            if opp:
                opposite_rels.append(opp)
        for opp in opposite_rels:
            try:
                del_r = session.delete(_url_for(opp), auth=auth, timeout=(8.0, 15.0), allow_redirects=False)
                if del_r.status_code in (200, 202, 204):
                    cleaned += 1
            except Exception:
                pass
    finally:
        session.close()

    return {
        "target_kind": "webdav",
        "target_name": str(target_cfg.get("name") or parsed.netloc),
        "publish_mode": str(publish_mode or "merge"),
        "papers_count": len(manifest["papers"]),
        "collections_count": len(manifest["collections"]),
        "added_papers": merge_stats["added_papers"],
        "updated_papers": merge_stats["updated_papers"],
        "kept_papers": merge_stats["kept_papers"],
        "uploaded_files": uploaded,
        "skipped_files": skipped,
        "cleaned_files": cleaned,
        "bytes_transferred": bytes_uploaded,
        "published_at": manifest["published_at"],
        "public_url": base_url,
        "encrypted": bool(pw),
    }


def publish_to_ftp(
    target_cfg: Dict[str, Any],
    *,
    scope: str = "all",
    collection_id: Optional[int] = None,
    include_subcollections: bool = True,
    paper_ids: Optional[List[int]] = None,
    include_hidden: bool = False,
    include_notes: bool = False,
    include_attachments: bool = True,
    include_thumbnails: bool = True,
    title: str = "",
    description: str = "",
    feed_password: str = "",
    password_hint: str = "",
    publish_mode: str = "merge",
    progress: Optional[ProgressFn] = None,
) -> Dict[str, Any]:
    """Publishes incrementally to an internal LAN FTP / FTPS server via stdlib `ftplib`."""
    host = validate_ftp_token(str(target_cfg.get("host") or "").strip(), "FTP 호스트")
    if not host:
        raise ValueError("FTP 호스트 주소를 입력해 주세요.")
    port = int(target_cfg.get("port") or 21)
    base_path = validate_ftp_token(str(target_cfg.get("base_path") or "").strip().strip("/"), "FTP 경로")
    username = validate_ftp_token(str(target_cfg.get("username") or "anonymous").strip() or "anonymous", "FTP 아이디")
    password = validate_ftp_token(str(target_cfg.get("password") or ""), "FTP 비밀번호")
    use_tls = bool(target_cfg.get("use_tls", False))
    pw = str(feed_password or "").strip()

    incoming_manifest, assets = _collect_scope_snapshot(
        scope=scope,
        collection_id=collection_id,
        include_subcollections=include_subcollections,
        paper_ids=paper_ids,
        include_hidden=include_hidden,
        include_notes=include_notes,
        include_attachments=include_attachments,
        include_thumbnails=include_thumbnails,
        title=title,
        description=description,
        encrypted=bool(pw),
        progress=progress,
    )
    manifest, merge_stats, eff_hint, force_reupload = _resolve_manifest_for_publish(
        target_cfg,
        incoming_manifest,
        publish_mode=publish_mode,
        feed_password=pw,
        password_hint=password_hint,
        title_override=title,
        description_override=description,
    )

    ftp: ftplib.FTP = ftplib.FTP_TLS(timeout=20.0) if use_tls else ftplib.FTP(timeout=20.0)
    ftp.connect(host, port, timeout=20.0)
    ftp.login(username, password)
    if use_tls and isinstance(ftp, ftplib.FTP_TLS):
        ftp.prot_p()
    ftp.set_pasv(True)
    ftp.voidcmd("TYPE I")

    created_dirs: set[str] = set()

    def _remote_path(rel: str) -> str:
        if base_path:
            return posixpath.join("/", base_path, rel)
        return rel

    def _ensure_ftp_dirs(remote_file_path: str) -> None:
        parent = posixpath.dirname(remote_file_path)
        if not parent or parent == "/" or parent in created_dirs:
            return
        cur = "/" if parent.startswith("/") else ""
        for part in [p for p in parent.split("/") if p]:
            cur = posixpath.join(cur, part) if cur else part
            if cur in created_dirs:
                continue
            try:
                ftp.mkd(cur)
            except ftplib.error_perm:
                pass
            created_dirs.add(cur)

    try:
        uploaded = 0
        skipped = 0
        cleaned = 0
        bytes_uploaded = 0
        total_steps = len(assets) + 1

        for idx, (rel_path, local_src, _ctype) in enumerate(assets, start=1):
            rpath = _remote_path(rel_path)
            expected_sz = _target_file_expected_size(local_src, pw)
            if not force_reupload:
                try:
                    existing_sz = ftp.size(rpath)
                    if existing_sz is not None and int(existing_sz) == expected_sz:
                        skipped += 1
                        if progress:
                            progress(idx, total_steps, f"이미 올라간 파일 건너뜀 ({idx}/{len(assets)})")
                        continue
                except Exception:
                    pass

            if progress:
                progress(idx, total_steps, f"FTP 업로드 중 ({idx}/{len(assets)}): {local_src.name}")
            _ensure_ftp_dirs(rpath)

            if pw:
                tmp_fd, tmp_name = tempfile.mkstemp(prefix=".pd_ftp_enc_")
                os.close(tmp_fd)
                tmp_enc = Path(tmp_name)
                try:
                    written = encrypt_file_to(local_src, tmp_enc, pw)
                    with open(tmp_enc, "rb") as fh:
                        ftp.storbinary(f"STOR {rpath}", fh, blocksize=65536)
                finally:
                    tmp_enc.unlink(missing_ok=True)
                bytes_uploaded += written
            else:
                with open(local_src, "rb") as fh:
                    ftp.storbinary(f"STOR {rpath}", fh, blocksize=65536)
                bytes_uploaded += expected_sz
            uploaded += 1

        if progress:
            progress(total_steps, total_steps, "FTP manifest.json 업로드 중…")
        for rel_mf, mf_bytes, _mf_ct in _prepare_manifest_blobs(manifest, pw, eff_hint):
            rpath = _remote_path(rel_mf)
            _ensure_ftp_dirs(rpath)
            ftp.storbinary(f"STOR {rpath}", io.BytesIO(mf_bytes), blocksize=65536)
            bytes_uploaded += len(mf_bytes)

        # Clean up opposite-mode counterparts (best-effort)
        opposite_rels: List[str] = []
        if not pw:
            opposite_rels.append(FEED_ENCRYPTED_MANIFEST_FILENAME)
        for rel_path, _, _ in assets:
            opp = _opposite_mode_rel_for_asset(rel_path, current_encrypted=bool(pw))
            if opp:
                opposite_rels.append(opp)
        for opp in opposite_rels:
            try:
                ftp.delete(_remote_path(opp))
                cleaned += 1
            except Exception:
                pass
    finally:
        try:
            ftp.quit()
        except Exception:
            ftp.close()

    return {
        "target_kind": "ftp",
        "target_name": str(target_cfg.get("name") or host),
        "publish_mode": str(publish_mode or "merge"),
        "papers_count": len(manifest["papers"]),
        "collections_count": len(manifest["collections"]),
        "added_papers": merge_stats["added_papers"],
        "updated_papers": merge_stats["updated_papers"],
        "kept_papers": merge_stats["kept_papers"],
        "uploaded_files": uploaded,
        "skipped_files": skipped,
        "cleaned_files": cleaned,
        "bytes_transferred": bytes_uploaded,
        "published_at": manifest["published_at"],
        "public_url": "",
        "encrypted": bool(pw),
    }


def delete_papers_from_target(
    target_cfg: Dict[str, Any],
    paper_keys: List[str],
    *,
    feed_password: str = "",
) -> Dict[str, Any]:
    """Deletes selected paper entries and unreferenced remote assets directly on target without uploading."""
    pw = str(feed_password or "").strip()
    info = read_target_manifest(target_cfg, feed_password=pw)
    if not info["exists"]:
        raise ValueError("원격 발행소에 manifest.json이 없습니다.")
    if info["password_required"] or info["manifest"] is None:
        raise ValueError("암호화된 발행소에서 삭제하려면 먼저 올바른 서재 열람 키로 잠금을 해제해 주세요.")

    existing_mf = info["manifest"]
    updated_mf, orphan_paths, removed_count = remove_papers_from_manifest(existing_mf, paper_keys)
    if removed_count == 0:
        return {
            "removed_papers": 0,
            "deleted_files": 0,
            "remaining_papers": len(existing_mf.get("papers") or []),
            "encrypted": bool(info["encrypted"]),
        }

    eff_pw = pw if info["encrypted"] else ""
    eff_hint = str(info.get("hint") or "")
    mf_blobs = _prepare_manifest_blobs(updated_mf, eff_pw, eff_hint)
    kind = str(target_cfg.get("kind") or "local_folder").strip().lower()
    deleted_files = 0

    if kind == "local_folder":
        out_root = Path(str(target_cfg.get("path") or "").strip()).expanduser()
        _validate_local_publish_root(out_root)
        # Write updated manifest first for crash-consistency
        for rel_mf, mf_bytes, _ct in mf_blobs:
            mf_dest = _resolve_local_target_path(out_root, rel_mf)
            tmp_fd, tmp_name = tempfile.mkstemp(prefix=".pd_manifest_", dir=str(out_root))
            os.close(tmp_fd)
            tmp_path = Path(tmp_name)
            try:
                tmp_path.write_bytes(mf_bytes)
                os.replace(tmp_path, mf_dest)
            except Exception:
                tmp_path.unlink(missing_ok=True)
                raise
        for rel in orphan_paths:
            try:
                p = _resolve_local_target_path(out_root, rel)
            except ValueError:
                continue
            if p.is_file():
                p.unlink(missing_ok=True)
                deleted_files += 1

    elif kind == "r2":
        endpoint = str(target_cfg.get("endpoint") or "").strip()
        bucket = str(target_cfg.get("bucket") or "").strip()
        access_key = str(target_cfg.get("access_key_id") or "").strip()
        secret_key = str(target_cfg.get("secret_access_key") or "").strip()
        region = str(target_cfg.get("region") or "auto").strip() or "auto"
        prefix = str(target_cfg.get("prefix") or "").strip().strip("/")
        client = S3SigV4Client(
            endpoint=endpoint,
            bucket=bucket,
            access_key_id=access_key,
            secret_access_key=secret_key,
            region=region,
        )
        try:
            for rel_mf, mf_bytes, mf_ct in mf_blobs:
                key = f"{prefix}/{rel_mf}" if prefix else rel_mf
                client.put_bytes(key, mf_bytes, content_type=mf_ct, cache_control=_MANIFEST_CACHE)
            for rel in orphan_paths:
                key = f"{prefix}/{rel}" if prefix else rel
                try:
                    client.delete_object(key)
                    deleted_files += 1
                except Exception:
                    pass
        finally:
            client.close()

    elif kind == "webdav":
        base_url = str(target_cfg.get("url") or "").strip().rstrip("/")
        validate_outbound_url(base_url, allow_private=True)
        username = str(target_cfg.get("username") or "").strip()
        password = str(target_cfg.get("password") or "")
        auth = (username, password) if (username or password) else None
        session = requests.Session()
        try:
            def _url_for(rel: str) -> str:
                parts = [urllib.parse.quote(seg, safe="-_.~") for seg in rel.split("/") if seg]
                return f"{base_url}/{'/'.join(parts)}"

            for rel_mf, mf_bytes, mf_ct in mf_blobs:
                put_r = session.put(_url_for(rel_mf), data=mf_bytes, headers={"Content-Type": mf_ct}, auth=auth, timeout=(15.0, 30.0), allow_redirects=False)
                if put_r.status_code not in (200, 201, 204):
                    raise RuntimeError(f"WebDAV {rel_mf} 갱신 실패 (HTTP {put_r.status_code}).")
            for rel in orphan_paths:
                try:
                    del_r = session.delete(_url_for(rel), auth=auth, timeout=(10.0, 20.0), allow_redirects=False)
                    if del_r.status_code in (200, 202, 204):
                        deleted_files += 1
                except Exception:
                    pass
        finally:
            session.close()

    elif kind == "ftp":
        host = validate_ftp_token(str(target_cfg.get("host") or "").strip(), "FTP 호스트")
        port = int(target_cfg.get("port") or 21)
        base_path = validate_ftp_token(str(target_cfg.get("base_path") or "").strip().strip("/"), "FTP 경로")
        username = validate_ftp_token(str(target_cfg.get("username") or "anonymous").strip() or "anonymous", "FTP 아이디")
        password = validate_ftp_token(str(target_cfg.get("password") or ""), "FTP 비밀번호")
        use_tls = bool(target_cfg.get("use_tls", False))
        ftp: ftplib.FTP = ftplib.FTP_TLS(timeout=20.0) if use_tls else ftplib.FTP(timeout=20.0)
        ftp.connect(host, port, timeout=20.0)
        ftp.login(username, password)
        if use_tls and isinstance(ftp, ftplib.FTP_TLS):
            ftp.prot_p()
        ftp.set_pasv(True)
        ftp.voidcmd("TYPE I")
        try:
            def _rpath(rel: str) -> str:
                return posixpath.join("/", base_path, rel) if base_path else rel

            for rel_mf, mf_bytes, _mf_ct in mf_blobs:
                ftp.storbinary(f"STOR {_rpath(rel_mf)}", io.BytesIO(mf_bytes), blocksize=65536)
            for rel in orphan_paths:
                try:
                    ftp.delete(_rpath(rel))
                    deleted_files += 1
                except Exception:
                    pass
        finally:
            try:
                ftp.quit()
            except Exception:
                ftp.close()
    else:
        raise ValueError(f"지원하지 않는 발행 대상 유형입니다: {kind}")

    return {
        "removed_papers": removed_count,
        "deleted_files": deleted_files,
        "remaining_papers": len(updated_mf.get("papers") or []),
        "encrypted": bool(info["encrypted"]),
    }


def publish_to_target(target_cfg: Dict[str, Any], **kwargs: Any) -> Dict[str, Any]:
    kind = str(target_cfg.get("kind") or "local_folder").strip().lower()
    if kind == "local_folder":
        return publish_to_local_folder(target_cfg, **kwargs)
    if kind == "r2":
        return publish_to_r2(target_cfg, **kwargs)
    if kind == "webdav":
        return publish_to_webdav(target_cfg, **kwargs)
    if kind == "ftp":
        return publish_to_ftp(target_cfg, **kwargs)
    raise ValueError(f"지원하지 않는 발행 대상 유형입니다: {kind}")

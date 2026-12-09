"""
Static Feed Manifest Format (v1) & Local Library Matching Helper.

Shared format for both:
- Solution A: Local / Google Drive / OneDrive synced folder
- Solution B: Cloudflare R2 / S3 / static HTTP URL

Layout:
    <root>/
    ├── manifest.json
    ├── papers/<sha256>.pdf
    ├── thumbnails/<sha256>.webp
    └── attachments/<sha256>/<safe_filename>
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from backend.services.package_manifest import (
    PAPER_MANIFEST_METADATA_KEYS,
    is_safe_zip_member_path,
)
from backend.version import __version__

FEED_FORMAT = "paperdana_static_feed"
FEED_ENCRYPTED_FORMAT = "paperdana_static_feed_encrypted"
FEED_VERSION = 1
FEED_MANIFEST_FILENAME = "manifest.json"
FEED_ENCRYPTED_MANIFEST_FILENAME = "manifest.enc"
MAX_FEED_MANIFEST_BYTES = 50 * 1024 * 1024  # 50 MB


class FeedPasswordRequiredError(PermissionError):
    """Raised when a static feed is encrypted and requires a passphrase to unlock."""

    def __init__(self, message: str = "서재 열람 키(비밀번호)가 필요합니다.", *, hint: str = "", wrong_password: bool = False):
        super().__init__(message)
        self.hint = str(hint or "")
        self.wrong_password = bool(wrong_password)

# Personal fields excluded from public/shared feeds by default
_PERSONAL_METADATA_KEYS = frozenset({
    "is_starred",
    "is_favorite",
    "is_checked",
    "is_circle",
    "is_cross",
    "is_hidden",
    "last_read_page",
    "last_read_at",
})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9가-힣._ -]+")


def is_safe_rel_path(path_str: Any) -> bool:
    """Validates a relative POSIX path inside a static feed."""
    raw = str(path_str or "")
    if any(ch in raw for ch in ("\r", "\n", "\x00")):
        return False
    s = raw.strip()
    if not s or "\\" in s:
        return False
    return is_safe_zip_member_path(s)


def sanitize_attachment_filename(name: Any, fallback: str = "attachment.bin") -> str:
    base = Path(str(name or "").replace("\\", "/")).name.strip()
    base = _SAFE_NAME_RE.sub("_", base).strip(" .")
    if not base or base in (".", ".."):
        return fallback
    return base[:120]


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def is_valid_sha256(val: Any) -> bool:
    return bool(_SHA256_RE.match(str(val or "").strip().lower()))


def build_feed_paper_entry(
    paper: Dict[str, Any],
    *,
    file_hash: str,
    pdf_path: str,
    pdf_size: int = 0,
    thumb_path: str = "",
    collection_orig_ids: Optional[List[int]] = None,
    attachments: Optional[List[Dict[str, Any]]] = None,
    include_notes: bool = False,
) -> Dict[str, Any]:
    """Builds one paper record for static feed manifest.json."""
    meta: Dict[str, Any] = {}
    for key in PAPER_MANIFEST_METADATA_KEYS:
        if key in _PERSONAL_METADATA_KEYS:
            continue
        if key == "notes" and not include_notes:
            meta[key] = ""
            continue
        if key in paper and paper[key] is not None:
            meta[key] = paper[key]
    meta["file_hash"] = file_hash
    if pdf_size > 0:
        meta["file_size"] = int(pdf_size)

    uid = str(paper.get("uid") or "").strip()
    paper_key = file_hash if is_valid_sha256(file_hash) else (uid or f"p_{paper.get('id', 0)}")
    return {
        "key": paper_key,
        "orig_id": int(paper.get("id") or 0),
        "uid": uid,
        "file_hash": file_hash,
        "pdf_path": pdf_path,
        "pdf_size": int(pdf_size or 0),
        "thumb_path": thumb_path,
        "metadata": meta,
        "collection_orig_ids": [int(c) for c in (collection_orig_ids or []) if int(c) > 0],
        "attachments": list(attachments or []),
    }


def build_feed_collection_entry(
    collection: Dict[str, Any],
    *,
    include_notes: bool = False,
    attachments: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    return {
        "orig_id": int(collection.get("id") or 0),
        "parent_orig_id": int(collection["parent_id"]) if collection.get("parent_id") else None,
        "name": str(collection.get("name") or "").strip(),
        "description": str(collection.get("description") or ""),
        "notes": str(collection.get("notes") or "") if include_notes else "",
        "icon": str(collection.get("icon") or "folder-open"),
        "color": str(collection.get("color") or ""),
        "sort_order": int(collection.get("sort_order") or 0),
        "attachments": list(attachments or []),
    }


def build_feed_manifest(
    *,
    title: str,
    description: str = "",
    scope: str = "all",
    source_library_id: str = "",
    source_library_name: str = "",
    collections: Optional[List[Dict[str, Any]]] = None,
    papers: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    return {
        "format": FEED_FORMAT,
        "feed_version": FEED_VERSION,
        "published_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "app_version": __version__,
        "feed": {
            "title": str(title or "").strip() or "Paperdana 정적 서재",
            "description": str(description or "").strip(),
            "scope": str(scope or "all"),
            "source_library_id": str(source_library_id or "").strip(),
            "source_library_name": str(source_library_name or "").strip(),
        },
        "collections": list(collections or []),
        "papers": list(papers or []),
    }


def build_encrypted_manifest_wrapper(
    *,
    payload_path: str = FEED_ENCRYPTED_MANIFEST_FILENAME,
    hint: str = "",
    published_at: str = "",
) -> Dict[str, Any]:
    return {
        "format": FEED_ENCRYPTED_FORMAT,
        "feed_version": FEED_VERSION,
        "encrypted": True,
        "cipher": "PDFE0001",
        "payload_path": str(payload_path or FEED_ENCRYPTED_MANIFEST_FILENAME),
        "hint": str(hint or "").strip()[:120],
        "published_at": str(published_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
        "app_version": __version__,
    }


def serialize_feed_manifest(manifest: Dict[str, Any]) -> bytes:
    return json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")


def parse_and_validate_feed_manifest(raw_bytes: bytes) -> Dict[str, Any]:
    """Parses and validates a static feed manifest.json payload."""
    if len(raw_bytes) > MAX_FEED_MANIFEST_BYTES:
        raise ValueError("발행소 manifest.json 크기가 허용 한도를 초과했습니다.")
    try:
        data = json.loads(raw_bytes.decode("utf-8-sig"))
    except Exception as exc:
        raise ValueError(f"manifest.json JSON 형식이 올바르지 않습니다: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError("manifest.json 최상위 구조가 JSON 객체가 아닙니다.")
    fmt = str(data.get("format") or "").strip()
    if fmt != FEED_FORMAT:
        raise ValueError(f"지원하지 않는 발행소 형식입니다: {fmt or '(없음)'}")

    papers = data.get("papers")
    collections = data.get("collections")
    if not isinstance(papers, list):
        raise ValueError("manifest.json에 논문 목록(papers)이 누락되었습니다.")
    if collections is not None and not isinstance(collections, list):
        raise ValueError("manifest.json의 컬렉션 목록(collections) 형식이 올바르지 않습니다.")

    seen_keys = set()
    validated_papers: List[Dict[str, Any]] = []
    for idx, p in enumerate(papers):
        if not isinstance(p, dict):
            continue
        pdf_path = str(p.get("pdf_path") or "").strip()
        if pdf_path and not is_safe_rel_path(pdf_path):
            raise ValueError(f"허용되지 않는 PDF 경로가 포함되어 있습니다: {pdf_path}")
        thumb_path = str(p.get("thumb_path") or "").strip()
        if thumb_path and not is_safe_rel_path(thumb_path):
            raise ValueError(f"허용되지 않는 썸네일 경로가 포함되어 있습니다: {thumb_path}")
        clean_atts: List[Dict[str, Any]] = []
        for att in p.get("attachments") or []:
            if not isinstance(att, dict):
                continue
            ap = str(att.get("path") or att.get("zip_path") or "").strip()
            if ap and not is_safe_rel_path(ap):
                raise ValueError(f"허용되지 않는 첨부 경로가 포함되어 있습니다: {ap}")
            clean_atts.append({
                "filename": str(att.get("filename") or Path(ap).name),
                "path": ap,
                "file_size": int(att.get("file_size") or 0),
                "display_name": str(att.get("display_name") or ""),
            })
        key = str(p.get("key") or p.get("file_hash") or p.get("uid") or f"item_{idx}").strip()
        if not key or key in seen_keys:
            key = f"{key}_{idx}"
        seen_keys.add(key)
        item = dict(p)
        item["key"] = key
        item["pdf_path"] = pdf_path
        item["thumb_path"] = thumb_path
        item["attachments"] = clean_atts
        item["metadata"] = dict(p.get("metadata") or {})
        item["collection_orig_ids"] = [
            int(c) for c in (p.get("collection_orig_ids") or [])
            if str(c).lstrip("-").isdigit() and int(c) > 0
        ]
        validated_papers.append(item)

    validated_collections: List[Dict[str, Any]] = []
    for c in (collections or []):
        if not isinstance(c, dict):
            continue
        clean_catts: List[Dict[str, Any]] = []
        for att in c.get("attachments") or []:
            if not isinstance(att, dict):
                continue
            ap = str(att.get("path") or att.get("zip_path") or "").strip()
            if ap and not is_safe_rel_path(ap):
                raise ValueError(f"허용되지 않는 컬렉션 첨부 경로가 포함되어 있습니다: {ap}")
            clean_catts.append({
                "filename": str(att.get("filename") or Path(ap).name),
                "path": ap,
                "file_size": int(att.get("file_size") or 0),
                "display_name": str(att.get("display_name") or ""),
            })
        c_item = dict(c)
        c_item["attachments"] = clean_catts
        validated_collections.append(c_item)

    feed_meta = dict(data.get("feed") or {})
    return {
        "format": FEED_FORMAT,
        "feed_version": int(data.get("feed_version") or FEED_VERSION),
        "published_at": str(data.get("published_at") or ""),
        "app_version": str(data.get("app_version") or ""),
        "feed": {
            "title": str(feed_meta.get("title") or "Paperdana 정적 서재"),
            "description": str(feed_meta.get("description") or ""),
            "scope": str(feed_meta.get("scope") or "all"),
            "source_library_id": str(feed_meta.get("source_library_id") or ""),
            "source_library_name": str(feed_meta.get("source_library_name") or ""),
        },
        "collections": validated_collections,
        "papers": validated_papers,
    }


def _norm_key(val: Any) -> str:
    return re.sub(r"[\s\W_]+", "", str(val or "").strip().lower())


def _clean_doi(val: Any) -> str:
    s = str(val or "").strip()
    for pfx in ("https://doi.org/", "http://doi.org/", "http://dx.doi.org/", "https://dx.doi.org/"):
        if s.lower().startswith(pfx):
            s = s[len(pfx):]
            break
    return s.strip().lower()


def load_local_library_lookup() -> Tuple[Dict[str, int], Dict[str, int], Dict[str, int], Dict[Tuple[str, str], int]]:
    """Loads active library lookup maps for 4-tier duplicate/ownership matching."""
    from backend.db.connection import db_session

    by_uid: Dict[str, int] = {}
    by_hash: Dict[str, int] = {}
    by_doi: Dict[str, int] = {}
    by_title_author: Dict[Tuple[str, str], int] = {}

    with db_session() as conn:
        rows = conn.execute(
            "SELECT id, uid, file_hash, doi, title, authors FROM papers WHERE COALESCE(is_deleted, 0) = 0"
        ).fetchall()
        for row in rows:
            pid = int(row["id"])
            uid = str(row["uid"] or "").strip()
            fh = str(row["file_hash"] or "").strip().lower()
            doi = _clean_doi(row["doi"])
            nt = _norm_key(row["title"])
            fa = _norm_key(str(row["authors"] or "").split(",")[0].split(";")[0])
            if uid and uid not in by_uid:
                by_uid[uid] = pid
            if fh and fh not in by_hash:
                by_hash[fh] = pid
            if doi and doi not in by_doi:
                by_doi[doi] = pid
            if nt and (nt, fa) not in by_title_author:
                by_title_author[(nt, fa)] = pid

    return by_uid, by_hash, by_doi, by_title_author


def match_feed_paper_to_local(
    paper_entry: Dict[str, Any],
    lookup: Tuple[Dict[str, int], Dict[str, int], Dict[str, int], Dict[Tuple[str, str], int]],
) -> Tuple[Optional[int], str]:
    """Matches a static feed paper against the active local library (4-tier)."""
    by_uid, by_hash, by_doi, by_title_author = lookup
    meta = paper_entry.get("metadata") or {}

    uid = str(paper_entry.get("uid") or "").strip()
    if uid and uid in by_uid:
        return by_uid[uid], "uid"

    fh = str(paper_entry.get("file_hash") or meta.get("file_hash") or "").strip().lower()
    if fh and fh in by_hash:
        return by_hash[fh], "file_hash"

    doi = _clean_doi(meta.get("doi"))
    if doi and doi in by_doi:
        return by_doi[doi], "doi"

    nt = _norm_key(meta.get("title"))
    fa = _norm_key(str(meta.get("authors") or "").split(",")[0].split(";")[0])
    if nt and (nt, fa) in by_title_author:
        return by_title_author[(nt, fa)], "title_author"

    return None, ""


def _build_collection_path_map(collections: List[Dict[str, Any]]) -> Dict[int, Tuple[str, ...]]:
    """Computes normalized hierarchical name path for each collection orig_id."""
    by_id: Dict[int, Dict[str, Any]] = {}
    for c in collections or []:
        cid = int(c.get("orig_id") or 0)
        if cid > 0:
            by_id[cid] = c

    cache: Dict[int, Tuple[str, ...]] = {}

    def _path_for(cid: int, trail: set[int]) -> Tuple[str, ...]:
        if cid in cache:
            return cache[cid]
        c = by_id.get(cid)
        if not c:
            return ()
        name_key = str(c.get("name") or "").strip().lower()
        pid = c.get("parent_orig_id")
        pid_int = int(pid) if pid and str(pid).isdigit() else 0
        if pid_int > 0 and pid_int in by_id and pid_int not in trail:
            parent_path = _path_for(pid_int, trail | {cid})
        else:
            parent_path = ()
        res = parent_path + (name_key,)
        cache[cid] = res
        return res

    for cid in by_id:
        _path_for(cid, {cid})
    return cache


def merge_feed_manifests(
    existing_manifest: Dict[str, Any],
    incoming_manifest: Dict[str, Any],
    *,
    title_override: str = "",
    description_override: str = "",
) -> Tuple[Dict[str, Any], Dict[str, int]]:
    """Merges incoming feed snapshot into an existing remote feed manifest without losing remote items.

    - Collections are deduplicated by normalized hierarchical path so distinct libraries with
      overlapping local DB IDs never collide and identical collection paths coalesce naturally.
    - Papers are deduplicated by `key` (SHA-256 file_hash). Existing remote papers not present in
      `incoming_manifest` are preserved intact; newly added papers receive monotonically increasing
      `orig_id` so `업로드 최신순` shows newly uploaded papers first.
    """
    ex_cols = [dict(c) for c in (existing_manifest.get("collections") or []) if isinstance(c, dict)]
    in_cols = [dict(c) for c in (incoming_manifest.get("collections") or []) if isinstance(c, dict)]

    ex_paths = _build_collection_path_map(ex_cols)
    path_to_ex_id: Dict[Tuple[str, ...], int] = {}
    max_cid = 0
    for c in ex_cols:
        cid = int(c.get("orig_id") or 0)
        if cid > max_cid:
            max_cid = cid
        p = ex_paths.get(cid)
        if p and p not in path_to_ex_id:
            path_to_ex_id[p] = cid

    in_paths = _build_collection_path_map(in_cols)
    # Sort incoming collections by path depth so parents are always mapped before children
    in_cols_sorted = sorted(
        in_cols,
        key=lambda c: (len(in_paths.get(int(c.get("orig_id") or 0), ())), int(c.get("sort_order") or 0), int(c.get("orig_id") or 0)),
    )

    col_id_map: Dict[int, int] = {}
    merged_cols = list(ex_cols)
    for c in in_cols_sorted:
        in_cid = int(c.get("orig_id") or 0)
        if in_cid <= 0:
            continue
        p = in_paths.get(in_cid) or (str(c.get("name") or "").strip().lower(),)
        if p in path_to_ex_id:
            col_id_map[in_cid] = path_to_ex_id[p]
            continue
        max_cid += 1
        new_cid = max_cid
        in_pid = c.get("parent_orig_id")
        in_pid_int = int(in_pid) if in_pid and str(in_pid).isdigit() else 0
        mapped_pid = col_id_map.get(in_pid_int) if in_pid_int > 0 else None
        new_entry = dict(c)
        new_entry["orig_id"] = new_cid
        new_entry["parent_orig_id"] = mapped_pid
        merged_cols.append(new_entry)
        path_to_ex_id[p] = new_cid
        col_id_map[in_cid] = new_cid

    # Merge papers
    merged_papers: List[Dict[str, Any]] = []
    index_by_key: Dict[str, int] = {}
    max_orig_id = 0
    for idx, p in enumerate(existing_manifest.get("papers") or []):
        if not isinstance(p, dict):
            continue
        cp = dict(p)
        cp["metadata"] = dict(p.get("metadata") or {})
        cp["collection_orig_ids"] = list(p.get("collection_orig_ids") or [])
        cp["attachments"] = [dict(a) for a in (p.get("attachments") or []) if isinstance(a, dict)]
        oid = int(cp.get("orig_id") or 0)
        if oid <= 0:
            oid = idx + 1
            cp["orig_id"] = oid
        if oid > max_orig_id:
            max_orig_id = oid
        k = str(cp.get("key") or cp.get("file_hash") or "").strip().lower()
        if k:
            index_by_key[k] = len(merged_papers)
        merged_papers.append(cp)

    added_papers = 0
    updated_papers = 0
    kept_papers = len(merged_papers)

    for inp in incoming_manifest.get("papers") or []:
        if not isinstance(inp, dict):
            continue
        remapped_cids: List[int] = []
        for raw_cid in inp.get("collection_orig_ids") or []:
            mapped = col_id_map.get(int(raw_cid))
            if mapped and mapped not in remapped_cids:
                remapped_cids.append(mapped)

        k = str(inp.get("key") or inp.get("file_hash") or "").strip().lower()
        if k and k in index_by_key:
            ex_p = merged_papers[index_by_key[k]]
            # Union collection memberships
            ex_cids = list(ex_p.get("collection_orig_ids") or [])
            for cid in remapped_cids:
                if cid not in ex_cids:
                    ex_cids.append(cid)
            ex_p["collection_orig_ids"] = ex_cids
            # Fill missing thumbnail / pdf_path
            if not ex_p.get("thumb_path") and inp.get("thumb_path"):
                ex_p["thumb_path"] = inp["thumb_path"]
            if not ex_p.get("pdf_path") and inp.get("pdf_path"):
                ex_p["pdf_path"] = inp["pdf_path"]
            # Union attachments by path/filename
            ex_atts = list(ex_p.get("attachments") or [])
            seen_att = {(str(a.get("path") or ""), str(a.get("filename") or "")) for a in ex_atts}
            for att in inp.get("attachments") or []:
                sig = (str(att.get("path") or ""), str(att.get("filename") or ""))
                if sig not in seen_att:
                    ex_atts.append(dict(att))
                    seen_att.add(sig)
            ex_p["attachments"] = ex_atts
            # Enrich empty metadata fields from incoming (keep existing non-empty values)
            ex_meta = dict(ex_p.get("metadata") or {})
            for mk, mv in (inp.get("metadata") or {}).items():
                if mv in (None, ""):
                    continue
                if ex_meta.get(mk) in (None, ""):
                    ex_meta[mk] = mv
            ex_p["metadata"] = ex_meta
            updated_papers += 1
        else:
            max_orig_id += 1
            new_p = dict(inp)
            new_p["orig_id"] = max_orig_id
            new_p["metadata"] = dict(inp.get("metadata") or {})
            new_p["collection_orig_ids"] = remapped_cids
            new_p["attachments"] = [dict(a) for a in (inp.get("attachments") or []) if isinstance(a, dict)]
            if k:
                index_by_key[k] = len(merged_papers)
            merged_papers.append(new_p)
            added_papers += 1

    ex_feed = dict(existing_manifest.get("feed") or {})
    in_feed = dict(incoming_manifest.get("feed") or {})
    final_title = str(title_override or "").strip() or str(ex_feed.get("title") or "").strip() or str(in_feed.get("title") or "Paperdana 정적 서재")
    final_desc = str(description_override or "").strip() if str(description_override or "").strip() else str(ex_feed.get("description") or "")

    merged = build_feed_manifest(
        title=final_title,
        description=final_desc,
        scope="merged",
        source_library_id=str(ex_feed.get("source_library_id") or in_feed.get("source_library_id") or ""),
        source_library_name=str(ex_feed.get("source_library_name") or in_feed.get("source_library_name") or ""),
        collections=merged_cols,
        papers=merged_papers,
    )
    return merged, {
        "added_papers": added_papers,
        "updated_papers": updated_papers,
        "kept_papers": max(0, kept_papers - updated_papers),
    }


def remove_papers_from_manifest(
    existing_manifest: Dict[str, Any],
    paper_keys: List[str],
) -> Tuple[Dict[str, Any], List[str], int]:
    """Removes selected paper keys from a manifest and returns (updated_manifest, orphan_rel_paths, removed_count)."""
    target_keys = {str(k or "").strip() for k in (paper_keys or []) if str(k or "").strip()}
    if not target_keys:
        return dict(existing_manifest), [], 0

    kept_papers: List[Dict[str, Any]] = []
    removed_papers: List[Dict[str, Any]] = []
    for p in existing_manifest.get("papers") or []:
        if not isinstance(p, dict):
            continue
        if str(p.get("key") or "").strip() in target_keys:
            removed_papers.append(p)
        else:
            kept_papers.append(p)

    if not removed_papers:
        return dict(existing_manifest), [], 0

    def _collect_paths(papers_list: List[Dict[str, Any]], cols_list: List[Dict[str, Any]]) -> set[str]:
        paths: set[str] = set()
        for p in papers_list:
            for fld in ("pdf_path", "thumb_path"):
                v = str(p.get(fld) or "").strip()
                if v and is_safe_rel_path(v):
                    paths.add(v)
            for att in p.get("attachments") or []:
                ap = str((att or {}).get("path") or "").strip()
                if ap and is_safe_rel_path(ap):
                    paths.add(ap)
        for c in cols_list:
            for att in (c or {}).get("attachments") or []:
                ap = str((att or {}).get("path") or "").strip()
                if ap and is_safe_rel_path(ap):
                    paths.add(ap)
        return paths

    cols = list(existing_manifest.get("collections") or [])
    still_referenced = _collect_paths(kept_papers, cols)
    removed_paths = _collect_paths(removed_papers, [])
    orphan_paths = sorted(removed_paths - still_referenced)

    feed_meta = dict(existing_manifest.get("feed") or {})
    updated = build_feed_manifest(
        title=str(feed_meta.get("title") or "Paperdana 정적 서재"),
        description=str(feed_meta.get("description") or ""),
        scope=str(feed_meta.get("scope") or "all"),
        source_library_id=str(feed_meta.get("source_library_id") or ""),
        source_library_name=str(feed_meta.get("source_library_name") or ""),
        collections=cols,
        papers=kept_papers,
    )
    return updated, orphan_paths, len(removed_papers)

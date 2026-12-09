"""
Static Feed Importer (Pull / Incremental Subscribe).

Downloads selected or all unowned papers from any `FeedSourceAdapter`
(Cloudflare R2 / HTTP / local / Google Drive / OneDrive shared folder),
assembles a standard Paperdana Package v2 `.zip` (`ZIP_STORED`), and delegates
atomic import to `backend.services.package_importer` (pre-import DB backup,
4-tier dedup, collection hierarchy, rollback on failure, FTS5 indexing).
"""

from __future__ import annotations

import shutil
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from backend.services.package_importer import (
    commit_staged_package,
    discard_staged_package,
    stage_and_dry_run_package,
)
from backend.services.package_manifest import (
    MANIFEST_FILENAME,
    build_package_manifest,
    serialize_manifest,
)

from .feed_format import (
    load_local_library_lookup,
    match_feed_paper_to_local,
    sanitize_attachment_filename,
)
from .sources import FeedSourceAdapter

ProgressFn = Callable[[int, int, str], None]


def pull_papers_from_source(
    adapter: FeedSourceAdapter,
    *,
    paper_keys: Optional[List[str]] = None,
    pull_all_missing: bool = False,
    collection_orig_id: Optional[int] = None,
    duplicate_policy: str = "skip",
    collection_mode: str = "keep_source",
    target_collection_id: Optional[int] = None,
    progress: Optional[ProgressFn] = None,
) -> Dict[str, Any]:
    """Pulls selected or missing papers from a static feed into the active library."""
    if progress:
        progress(0, 1, "발행소 목록을 확인하고 있습니다…")

    feed_manifest = adapter.fetch_manifest()
    all_papers = feed_manifest.get("papers") or []
    all_cols = feed_manifest.get("collections") or []
    col_by_id = {int(c.get("orig_id") or 0): c for c in all_cols if int(c.get("orig_id") or 0) > 0}

    # Optional collection subtree filter (for pull_all_missing within a collection)
    allowed_col_ids: Optional[set[int]] = None
    if collection_orig_id and int(collection_orig_id) > 0:
        root_cid = int(collection_orig_id)
        allowed_col_ids = {root_cid}
        changed = True
        while changed:
            changed = False
            for cid, cobj in col_by_id.items():
                if cid not in allowed_col_ids and cobj.get("parent_orig_id") in allowed_col_ids:
                    allowed_col_ids.add(cid)
                    changed = True

    selected_items: List[Dict[str, Any]] = []
    if pull_all_missing:
        lookup = load_local_library_lookup()
        for p in all_papers:
            if allowed_col_ids is not None:
                p_cols = set(p.get("collection_orig_ids") or [])
                if not (p_cols & allowed_col_ids):
                    continue
            local_pid, _ = match_feed_paper_to_local(p, lookup)
            if local_pid is None:
                selected_items.append(p)
    else:
        wanted = {str(k).strip() for k in (paper_keys or []) if str(k).strip()}
        for p in all_papers:
            if str(p.get("key") or "").strip() in wanted:
                selected_items.append(p)

    if not selected_items:
        return {
            "imported_count": 0,
            "merged_count": 0,
            "skipped_count": 0,
            "requested_count": 0,
            "message": "가져올 새 논문이 없습니다.",
        }

    # Collect referenced collections + ancestors
    needed_col_ids: set[int] = set()
    for p in selected_items:
        for cid in p.get("collection_orig_ids") or []:
            if cid in col_by_id:
                needed_col_ids.add(cid)
    queue = list(needed_col_ids)
    while queue:
        cid = queue.pop()
        parent_id = col_by_id.get(cid, {}).get("parent_orig_id")
        if parent_id and int(parent_id) in col_by_id and int(parent_id) not in needed_col_ids:
            needed_col_ids.add(int(parent_id))
            queue.append(int(parent_id))

    pkg_collections = [col_by_id[cid] for cid in sorted(needed_col_ids) if cid in col_by_id]

    tmp_root = Path(tempfile.mkdtemp(prefix="pd_shelfbridge_pull_"))
    staged_token = ""
    try:
        dl_dir = tmp_root / "files"
        dl_dir.mkdir(parents=True, exist_ok=True)
        zip_path = tmp_root / "shelfbridge_pull.zip"

        pkg_papers: List[Dict[str, Any]] = []
        total_steps = len(selected_items) + 1

        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_STORED) as zf:
            for idx, item in enumerate(selected_items, start=1):
                meta = dict(item.get("metadata") or {})
                title_short = str(meta.get("title") or meta.get("filename") or item["key"])[:40]
                if progress:
                    progress(idx, total_steps, f"다운로드 중 ({idx}/{len(selected_items)}): {title_short}")

                pdf_rel = str(item.get("pdf_path") or "").strip()
                zip_pdf_path = ""
                if pdf_rel:
                    orig_fn = sanitize_attachment_filename(meta.get("filename") or f"{item['key']}.pdf", f"{idx}.pdf")
                    if not orig_fn.lower().endswith(".pdf"):
                        orig_fn += ".pdf"
                    local_pdf = dl_dir / f"p_{idx}_{orig_fn}"
                    adapter.download_file_to(pdf_rel, local_pdf)
                    zip_pdf_path = f"papers/{idx}_{orig_fn}"
                    zf.write(local_pdf, zip_pdf_path)

                pkg_atts: List[Dict[str, Any]] = []
                for a_idx, att in enumerate(item.get("attachments") or [], start=1):
                    att_rel = str(att.get("path") or "").strip()
                    if not att_rel:
                        continue
                    safe_att = sanitize_attachment_filename(att.get("filename") or f"att_{a_idx}.bin")
                    local_att = dl_dir / f"a_{idx}_{a_idx}_{safe_att}"
                    try:
                        adapter.download_file_to(att_rel, local_att)
                    except FileNotFoundError:
                        continue
                    zip_att_path = f"attachments/{idx}/{a_idx}_{safe_att}"
                    zf.write(local_att, zip_att_path)
                    pkg_atts.append({
                        "filename": safe_att,
                        "zip_path": zip_att_path,
                        "file_size": int(local_att.stat().st_size),
                        "display_name": str(att.get("display_name") or ""),
                    })

                pkg_papers.append({
                    "orig_id": int(item.get("orig_id") or idx),
                    "uid": str(item.get("uid") or ""),
                    "file_hash": str(item.get("file_hash") or ""),
                    "zip_pdf_path": zip_pdf_path,
                    "metadata": meta,
                    "collection_orig_ids": list(item.get("collection_orig_ids") or []),
                    "attachments": pkg_atts,
                })

            feed_meta = feed_manifest.get("feed") or {}
            pkg_manifest = build_package_manifest(
                scope="shelfbridge_pull",
                papers=pkg_papers,
                collections=pkg_collections,
                source_library_id=str(feed_meta.get("source_library_id") or ""),
                source_library_name=str(feed_meta.get("title") or feed_meta.get("source_library_name") or ""),
            )
            zf.writestr(MANIFEST_FILENAME, serialize_manifest(pkg_manifest))

        if progress:
            progress(total_steps, total_steps, "로컬 서재에 반영하는 중…")

        dry = stage_and_dry_run_package(zip_path, "shelfbridge_pull.zip")
        staged_token = str(dry.get("token") or "")
        raw_res = commit_staged_package(
            staged_token,
            duplicate_policy=duplicate_policy,
            collection_mode=collection_mode,
            target_collection_id=target_collection_id,
        )
        staged_token = ""
        return {
            "status": str(raw_res.get("status") or "success"),
            "imported_count": int(raw_res.get("new_imported_papers") or 0),
            "merged_count": int(raw_res.get("merged_duplicate_papers") or 0),
            "skipped_count": int(raw_res.get("skipped_duplicate_papers") or 0),
            "imported_collections": int(raw_res.get("imported_collections") or 0),
            "imported_attachments": int(raw_res.get("imported_attachments") or 0),
            "backup_created": str(raw_res.get("backup_created") or ""),
            "requested_count": len(selected_items),
        }
    finally:
        if staged_token:
            discard_staged_package(staged_token)
        shutil.rmtree(tmp_root, ignore_errors=True)

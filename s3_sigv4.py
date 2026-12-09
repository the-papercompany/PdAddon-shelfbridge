"""
Dependency-free AWS Signature Version 4 (SigV4) S3 / Cloudflare R2 Client.

Uses only Python standard library (`hmac`, `hashlib`, `urllib`, `xml.etree.ElementTree`)
and `requests` (already in Paperdana core requirements) so `app/requirements.txt` needs
zero new dependencies.

Supports Cloudflare R2 (`https://<account_id>.r2.cloudflarestorage.com`, region=`auto`)
as well as standard S3-compatible object storage (MinIO, Backblaze B2, AWS S3).
"""

from __future__ import annotations

import hashlib
import hmac
import urllib.parse
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import requests

UNSIGNED_PAYLOAD = "UNSIGNED-PAYLOAD"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
_MAX_LIST_XML_BYTES = 16 * 1024 * 1024  # 16 MB
_MAX_GET_BYTES = 64 * 1024 * 1024       # 64 MB


def _sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _derive_signing_key(secret_key: str, date_stamp: str, region: str, service: str = "s3") -> bytes:
    k_date = _sign(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _sign(k_date, region)
    k_service = _sign(k_region, service)
    return _sign(k_service, "aws4_request")


def _encode_s3_path(path: str) -> str:
    """RFC 3986 path encoding preserving '/' separators."""
    parts = path.split("/")
    return "/".join(urllib.parse.quote(p, safe="-_.~") for p in parts)


def _canonical_query(params: Dict[str, str]) -> str:
    if not params:
        return ""
    encoded = [
        (urllib.parse.quote(str(k), safe="-_.~"), urllib.parse.quote(str(v), safe="-_.~"))
        for k, v in params.items()
    ]
    encoded.sort(key=lambda kv: (kv[0], kv[1]))
    return "&".join(f"{k}={v}" for k, v in encoded)


def build_sigv4_headers(
    *,
    method: str,
    endpoint: str,
    bucket: str,
    object_key: str = "",
    query_params: Optional[Dict[str, str]] = None,
    access_key_id: str,
    secret_access_key: str,
    region: str = "auto",
    payload_hash: str = EMPTY_SHA256,
    extra_headers: Optional[Dict[str, str]] = None,
    now_utc: Optional[datetime] = None,
) -> Tuple[str, Dict[str, str]]:
    """Computes full request URL and AWS SigV4 signed headers (path-style)."""
    ep = str(endpoint or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(ep)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("S3/R2 엔드포인트는 올바른 http(s) URL이어야 합니다.")

    clean_bucket = str(bucket or "").strip().strip("/")
    if not clean_bucket:
        raise ValueError("버킷 이름이 비어 있습니다.")

    base_path = parsed.path.rstrip("/")
    clean_key = str(object_key or "").lstrip("/")
    if clean_key:
        raw_path = f"{base_path}/{clean_bucket}/{clean_key}"
    else:
        raw_path = f"{base_path}/{clean_bucket}"
    canonical_uri = _encode_s3_path(raw_path)

    q_str = _canonical_query(query_params or {})
    full_url = f"{parsed.scheme}://{parsed.netloc}{canonical_uri}"
    if q_str:
        full_url = f"{full_url}?{q_str}"

    dt = now_utc or datetime.now(timezone.utc)
    amz_date = dt.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = dt.strftime("%Y%m%d")

    headers_to_sign: Dict[str, str] = {
        "host": parsed.netloc,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    passthrough_headers: Dict[str, str] = {}
    for k, v in (extra_headers or {}).items():
        kl = str(k).strip().lower()
        val = str(v).strip()
        if not kl or not val:
            continue
        if kl in ("content-type", "cache-control", "content-disposition", "content-length") or kl.startswith("x-amz-"):
            headers_to_sign[kl] = val
        else:
            passthrough_headers[k] = val

    sorted_keys = sorted(headers_to_sign.keys())
    canonical_headers = "".join(f"{k}:{headers_to_sign[k]}\n" for k in sorted_keys)
    signed_headers = ";".join(sorted_keys)

    canonical_request = "\n".join([
        method.upper(),
        canonical_uri,
        q_str,
        canonical_headers,
        signed_headers,
        payload_hash,
    ])
    credential_scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])
    signing_key = _derive_signing_key(secret_access_key, date_stamp, region, "s3")
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    authorization = (
        f"AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )

    out_headers: Dict[str, str] = {}
    for k, v in headers_to_sign.items():
        if k == "host":
            continue
        out_headers[k] = v
    out_headers.update(passthrough_headers)
    out_headers["Authorization"] = authorization
    return full_url, out_headers


class S3SigV4Client:
    """Minimal S3/R2 client for static feed incremental publishing."""

    def __init__(
        self,
        *,
        endpoint: str,
        bucket: str,
        access_key_id: str,
        secret_access_key: str,
        region: str = "auto",
        timeout: Tuple[float, float] = (15.0, 180.0),
    ):
        self.endpoint = str(endpoint or "").strip().rstrip("/")
        self.bucket = str(bucket or "").strip().strip("/")
        self.access_key_id = str(access_key_id or "").strip()
        self.secret_access_key = str(secret_access_key or "").strip()
        self.region = str(region or "auto").strip() or "auto"
        self.timeout = timeout
        self._session = requests.Session()

    def close(self) -> None:
        self._session.close()

    def _raise_for_s3_error(self, resp: requests.Response, action: str) -> None:
        if 200 <= resp.status_code < 300:
            return
        code_text = ""
        msg_text = ""
        try:
            root = ET.fromstring(resp.content[:8192])
            for elem in root.iter():
                tag = elem.tag.split("}")[-1]
                if tag == "Code" and elem.text:
                    code_text = elem.text.strip()
                elif tag == "Message" and elem.text:
                    msg_text = elem.text.strip()
        except Exception:
            pass
        detail = f"{code_text}: {msg_text}" if (code_text or msg_text) else resp.text[:240]
        raise RuntimeError(f"R2/S3 {action} 실패 (HTTP {resp.status_code}): {detail}".strip())

    def test_connection(self, prefix: str = "") -> Dict[str, Any]:
        """Verifies bucket access with a lightweight ListObjectsV2(max-keys=1) call."""
        params: Dict[str, str] = {"list-type": "2", "max-keys": "1"}
        clean_prefix = str(prefix or "").strip().strip("/")
        if clean_prefix:
            params["prefix"] = clean_prefix + "/"
        url, headers = build_sigv4_headers(
            method="GET",
            endpoint=self.endpoint,
            bucket=self.bucket,
            query_params=params,
            access_key_id=self.access_key_id,
            secret_access_key=self.secret_access_key,
            region=self.region,
            payload_hash=EMPTY_SHA256,
        )
        resp = self._session.get(url, headers=headers, timeout=(10.0, 20.0), allow_redirects=False)
        self._raise_for_s3_error(resp, "연결 확인")
        return {"ok": True, "bucket": self.bucket, "prefix": clean_prefix}

    @staticmethod
    def _read_bounded_body(resp: requests.Response, max_bytes: int, label: str) -> bytes:
        buf = bytearray()
        for chunk in resp.iter_content(chunk_size=65536):
            if not chunk:
                continue
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise RuntimeError(f"R2/S3 {label} 응답 크기가 허용 한도를 초과했습니다.")
        return bytes(buf)

    def list_keys(self, prefix: str = "", max_pages: int = 50) -> Dict[str, int]:
        """Lists object keys under prefix -> {key: size_bytes} for incremental upload skipping."""
        found: Dict[str, int] = {}
        clean_prefix = str(prefix or "").strip().strip("/")
        prefix_param = (clean_prefix + "/") if clean_prefix else ""
        token = ""

        for _ in range(max_pages):
            params: Dict[str, str] = {"list-type": "2", "max-keys": "1000"}
            if prefix_param:
                params["prefix"] = prefix_param
            if token:
                params["continuation-token"] = token
            url, headers = build_sigv4_headers(
                method="GET",
                endpoint=self.endpoint,
                bucket=self.bucket,
                query_params=params,
                access_key_id=self.access_key_id,
                secret_access_key=self.secret_access_key,
                region=self.region,
                payload_hash=EMPTY_SHA256,
            )
            with self._session.get(url, headers=headers, timeout=(15.0, 30.0), stream=True, allow_redirects=False) as resp:
                self._raise_for_s3_error(resp, "객체 목록 조회")
                xml_bytes = self._read_bounded_body(resp, _MAX_LIST_XML_BYTES, "객체 목록")

            root = ET.fromstring(xml_bytes)
            next_token = ""
            is_truncated = False
            for child in root:
                tag = child.tag.split("}")[-1]
                if tag == "Contents":
                    k_val = ""
                    s_val = 0
                    for sub in child:
                        stag = sub.tag.split("}")[-1]
                        if stag == "Key" and sub.text:
                            k_val = sub.text
                        elif stag == "Size" and sub.text:
                            try:
                                s_val = int(sub.text)
                            except ValueError:
                                s_val = 0
                    if k_val:
                        found[k_val] = s_val
                elif tag == "IsTruncated" and child.text:
                    is_truncated = child.text.strip().lower() == "true"
                elif tag == "NextContinuationToken" and child.text:
                    next_token = child.text.strip()
            if not is_truncated or not next_token:
                break
            token = next_token

        return found

    def put_bytes(
        self,
        object_key: str,
        data: bytes,
        *,
        content_type: str = "application/octet-stream",
        cache_control: str = "",
    ) -> None:
        payload_hash = hashlib.sha256(data).hexdigest()
        extra = {
            "content-type": content_type,
            "content-length": str(len(data)),
        }
        if cache_control:
            extra["cache-control"] = cache_control
        url, headers = build_sigv4_headers(
            method="PUT",
            endpoint=self.endpoint,
            bucket=self.bucket,
            object_key=object_key,
            access_key_id=self.access_key_id,
            secret_access_key=self.secret_access_key,
            region=self.region,
            payload_hash=payload_hash,
            extra_headers=extra,
        )
        resp = self._session.put(url, headers=headers, data=data, timeout=self.timeout, allow_redirects=False)
        self._raise_for_s3_error(resp, f"업로드({object_key})")

    def put_file(
        self,
        object_key: str,
        file_path: Path,
        *,
        content_type: str = "application/octet-stream",
        cache_control: str = "",
    ) -> None:
        file_size = int(file_path.stat().st_size)
        extra = {
            "content-type": content_type,
            "content-length": str(file_size),
        }
        if cache_control:
            extra["cache-control"] = cache_control
        url, headers = build_sigv4_headers(
            method="PUT",
            endpoint=self.endpoint,
            bucket=self.bucket,
            object_key=object_key,
            access_key_id=self.access_key_id,
            secret_access_key=self.secret_access_key,
            region=self.region,
            payload_hash=UNSIGNED_PAYLOAD,
            extra_headers=extra,
        )
        with open(file_path, "rb") as fh:
            resp = self._session.put(url, headers=headers, data=fh, timeout=self.timeout, allow_redirects=False)
        self._raise_for_s3_error(resp, f"파일 업로드({object_key})")

    def get_bytes(self, object_key: str) -> Optional[bytes]:
        """Fetches an object's bytes via SigV4 GET. Returns None on 404."""
        url, headers = build_sigv4_headers(
            method="GET",
            endpoint=self.endpoint,
            bucket=self.bucket,
            object_key=object_key,
            access_key_id=self.access_key_id,
            secret_access_key=self.secret_access_key,
            region=self.region,
            payload_hash=EMPTY_SHA256,
        )
        with self._session.get(url, headers=headers, timeout=(10.0, 30.0), stream=True, allow_redirects=False) as resp:
            if resp.status_code == 404:
                return None
            self._raise_for_s3_error(resp, f"읽기({object_key})")
            return self._read_bounded_body(resp, _MAX_GET_BYTES, f"읽기({object_key})")

    def delete_object(self, object_key: str) -> None:
        url, headers = build_sigv4_headers(
            method="DELETE",
            endpoint=self.endpoint,
            bucket=self.bucket,
            object_key=object_key,
            access_key_id=self.access_key_id,
            secret_access_key=self.secret_access_key,
            region=self.region,
            payload_hash=EMPTY_SHA256,
        )
        resp = self._session.delete(url, headers=headers, timeout=(10.0, 20.0), allow_redirects=False)
        if resp.status_code == 404:
            return
        self._raise_for_s3_error(resp, f"삭제({object_key})")

"""
Unified Static Feed Source Adapters (`FeedSourceAdapter`).

Supports:
- `StaticHttpAdapter`: Cloudflare R2 / S3 / internal LAN HTTP / WebDAV (Basic Auth · Bearer · CF Access)
- `LocalFolderAdapter`: Local / Google Drive streaming / OneDrive shared folders
- `FtpAdapter`: Internal LAN FTP / FTPS servers (`ftplib`, Range via `REST`)
- `DecryptingSourceAdapter`: Transparent E2EE wrapper supporting O(1) HTTP Range 206
  decryption over any underlying `FeedSourceAdapter` when a feed is encrypted (`PDFE0001`).
"""

from __future__ import annotations

import ftplib
import io
import ipaddress
import json
import mimetypes
import os
import posixpath
import re
import shutil
import socket
import tempfile
import threading
import urllib.parse
from abc import ABC, abstractmethod
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterator, Optional, Tuple

import requests

from .crypto_box import (
    HEADER_SIZE,
    FeedCryptoError,
    compute_encrypted_byte_span,
    decrypt_bytes,
    decrypt_file_to,
    iter_decrypted_range,
    parse_and_verify_header,
)
from .feed_format import (
    FEED_ENCRYPTED_FORMAT,
    FEED_ENCRYPTED_MANIFEST_FILENAME,
    FEED_MANIFEST_FILENAME,
    MAX_FEED_MANIFEST_BYTES,
    FeedPasswordRequiredError,
    is_safe_rel_path,
    parse_and_validate_feed_manifest,
)

MAX_THUMB_BYTES = 10 * 1024 * 1024        # 10 MB
MAX_PDF_STREAM_BYTES = 512 * 1024 * 1024  # 512 MB
_STREAM_CHUNK_SIZE = 65536
_RANGE_RE = re.compile(r"^bytes=(\d*)-(\d*)$", re.IGNORECASE)

_ENC_HEADER_CACHE_LOCK = threading.Lock()
_ENC_HEADER_CACHE: "OrderedDict[Tuple[str, str], bytes]" = OrderedDict()
_ENC_HEADER_CACHE_MAX = 128

_MAX_HTTP_REDIRECTS = 5
_SENSITIVE_REDIRECT_HEADERS = frozenset({
    "authorization",
    "cf-access-client-id",
    "cf-access-client-secret",
    "cookie",
    "proxy-authorization",
})


def clear_enc_header_cache(cache_scope: Optional[str] = None) -> None:
    """Clears cached PDFE0001 file headers (all scopes or a specific source scope)."""
    with _ENC_HEADER_CACHE_LOCK:
        if cache_scope is None:
            _ENC_HEADER_CACHE.clear()
        else:
            scope_str = str(cache_scope)
            for k in [key for key in _ENC_HEADER_CACHE if key[0] == scope_str]:
                _ENC_HEADER_CACHE.pop(k, None)


def _url_origin(parsed: urllib.parse.ParseResult) -> Tuple[str, str, int]:
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, host, port)


def _resolve_host_ips(host: str) -> Tuple[ipaddress._BaseAddress, ...]:
    clean = str(host or "").strip().strip("[]")
    if not clean:
        return ()
    try:
        return (ipaddress.ip_address(clean.split("%", 1)[0]),)
    except ValueError:
        pass
    ips = []
    try:
        for res in socket.getaddrinfo(clean, None):
            sockaddr = res[4]
            if sockaddr and sockaddr[0]:
                try:
                    ips.append(ipaddress.ip_address(str(sockaddr[0]).split("%", 1)[0]))
                except ValueError:
                    continue
    except OSError:
        return ()
    return tuple(ips)


def _is_forbidden_metadata_ip(ip_obj: ipaddress._BaseAddress) -> bool:
    return bool(ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast)


def _is_local_or_private_ip(ip_obj: ipaddress._BaseAddress) -> bool:
    return bool(ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local or ip_obj.is_unspecified)


def validate_outbound_url(url: str, *, allow_private: bool = True) -> urllib.parse.ParseResult:
    """Validates an outbound HTTP(S) URL, always blocking link-local/cloud metadata IPs."""
    parsed = urllib.parse.urlparse(str(url or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        raise ValueError("URL은 올바른 http:// 또는 https:// 주소여야 합니다.")
    ips = _resolve_host_ips(parsed.hostname)
    for ip_obj in ips:
        if _is_forbidden_metadata_ip(ip_obj):
            raise PermissionError("링크로컬 또는 클라우드 메타데이터 주소로의 요청은 보안상 차단됩니다.")
        if not allow_private and _is_local_or_private_ip(ip_obj):
            raise PermissionError("외부 주소에서 내부망 또는 로컬호스트로의 리다이렉트는 차단됩니다.")
    return parsed


def _host_is_public_origin(parsed: urllib.parse.ParseResult) -> bool:
    ips = _resolve_host_ips(parsed.hostname or "")
    if not ips:
        return True
    return all(not _is_local_or_private_ip(ip_obj) for ip_obj in ips)


def safe_http_request(
    method: str,
    url: str,
    *,
    session: Optional[requests.Session] = None,
    headers: Optional[Dict[str, str]] = None,
    auth: Optional[Tuple[str, str]] = None,
    data: Any = None,
    stream: bool = False,
    timeout: Tuple[float, float] = (12.0, 30.0),
    follow_redirects: bool = True,
) -> requests.Response:
    """Performs an HTTP request with safe manual redirect handling:
    - Always blocks link-local / cloud metadata IPs (e.g. 169.254.169.254).
    - Blocks HTTPS -> HTTP scheme downgrades on redirect.
    - Blocks redirects from a public origin into loopback/private IPs.
    - Strips Authorization / CF-Access-* / Basic Auth on cross-origin redirects.
    """
    cur_url = str(url or "").strip()
    cur_parsed = validate_outbound_url(cur_url, allow_private=True)
    initial_public = _host_is_public_origin(cur_parsed)
    initial_origin = _url_origin(cur_parsed)

    cur_headers = dict(headers or {})
    cur_auth = auth
    requester = session.request if session is not None else requests.request
    upper_method = str(method or "GET").upper()
    can_follow = follow_redirects and upper_method in ("GET", "HEAD")

    for hop in range(_MAX_HTTP_REDIRECTS + 1):
        resp = requester(
            upper_method,
            cur_url,
            headers=cur_headers,
            auth=cur_auth,
            data=data,
            stream=stream,
            timeout=timeout,
            allow_redirects=False,
        )
        if not can_follow or resp.status_code not in (301, 302, 303, 307, 308):
            return resp

        location = str(resp.headers.get("Location") or "").strip()
        resp.close()
        if not location:
            raise RuntimeError(f"리다이렉트 위치가 비어 있습니다 (HTTP {resp.status_code}).")
        if hop >= _MAX_HTTP_REDIRECTS:
            raise RuntimeError("리다이렉트 횟수가 허용 한도를 초과했습니다.")

        next_url = urllib.parse.urljoin(cur_url, location)
        next_parsed = validate_outbound_url(next_url, allow_private=not initial_public)
        if cur_parsed.scheme == "https" and next_parsed.scheme != "https":
            raise PermissionError("HTTPS에서 비암호화 HTTP로의 리다이렉트는 보안상 차단됩니다.")

        if _url_origin(next_parsed) != initial_origin:
            cur_headers = {
                k: v for k, v in cur_headers.items()
                if str(k).lower() not in _SENSITIVE_REDIRECT_HEADERS
            }
            cur_auth = None

        cur_url = next_url
        cur_parsed = next_parsed

    raise RuntimeError("리다이렉트 횟수가 허용 한도를 초과했습니다.")


def validate_ftp_token(value: str, field_label: str) -> str:
    """Rejects CR/LF/NUL control characters to prevent FTP command injection."""
    raw = str(value or "")
    if any(ch in raw for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"{field_label}에 허용되지 않는 제어 문자가 포함되어 있습니다.")
    return raw


def _close_iterator_safely(it: Any) -> None:
    close_fn = getattr(it, "close", None)
    if callable(close_fn):
        try:
            close_fn()
        except Exception:
            pass


@dataclass
class StreamSpec:
    status_code: int
    headers: Dict[str, str]
    media_type: str
    iterator: Iterator[bytes]


def parse_range_header(range_header: Optional[str], total_size: int) -> Optional[Tuple[int, int]]:
    """Parses a single HTTP Range header (`bytes=start-end`) into inclusive (start, end)."""
    if not range_header or total_size <= 0:
        return None
    raw = str(range_header).strip()
    if "," in raw:
        raw = raw.split(",", 1)[0].strip()
    m = _RANGE_RE.match(raw)
    if not m:
        return None
    s_part, e_part = m.group(1), m.group(2)
    if not s_part and not e_part:
        return None
    if not s_part:
        suffix = int(e_part)
        if suffix <= 0:
            return None
        start = max(0, total_size - suffix)
        end = total_size - 1
    else:
        start = int(s_part)
        end = int(e_part) if e_part else (total_size - 1)
        if start >= total_size:
            return (-1, -1)  # 416 sentinel
        end = min(end, total_size - 1)
        if end < start:
            return (-1, -1)
    return (start, end)


def normalize_http_base_url(raw_url: str) -> str:
    """Normalizes a base feed URL (accepts either folder root URL or .../manifest.json)."""
    s = str(raw_url or "").strip()
    if not s:
        raise ValueError("발행소 URL을 입력해 주세요.")
    parsed = urllib.parse.urlparse(s)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("발행소 URL은 http:// 또는 https:// 주소여야 합니다.")
    path = parsed.path or ""
    if path.lower().endswith("/" + FEED_MANIFEST_FILENAME):
        path = path[: -(len(FEED_MANIFEST_FILENAME) + 1)]
    path = path.rstrip("/")
    return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, path, "", "", ""))


class FeedSourceAdapter(ABC):
    """Abstract base class for reading static paper feeds."""

    @abstractmethod
    def read_raw_bytes(self, rel_path: str, max_bytes: int = MAX_FEED_MANIFEST_BYTES) -> bytes:
        """Reads a small file completely into memory with a hard byte cap."""

    def fetch_manifest(self) -> Dict[str, Any]:
        """Reads, parses, and validates manifest.json (raises FeedPasswordRequiredError if encrypted)."""
        raw = self.read_raw_bytes(FEED_MANIFEST_FILENAME, max_bytes=MAX_FEED_MANIFEST_BYTES)
        try:
            probe = json.loads(raw.decode("utf-8-sig"))
        except Exception:
            probe = None
        if isinstance(probe, dict) and probe.get("format") == FEED_ENCRYPTED_FORMAT:
            raise FeedPasswordRequiredError(
                "이 발행소는 암호화되어 있습니다. 서재 열람 키를 입력해 주세요.",
                hint=str(probe.get("hint") or ""),
            )
        return parse_and_validate_feed_manifest(raw)

    @abstractmethod
    def open_file_stream(
        self,
        rel_path: str,
        *,
        range_header: Optional[str] = None,
        default_media_type: str = "application/octet-stream",
    ) -> StreamSpec:
        """Opens a streaming response (supporting HTTP Range 206) for a relative path."""

    @abstractmethod
    def download_file_to(self, rel_path: str, dest_path: Path, max_bytes: int = MAX_PDF_STREAM_BYTES) -> int:
        """Downloads or copies a relative path from the feed into dest_path, returning byte count."""


class LocalFolderAdapter(FeedSourceAdapter):
    """Reads a static feed from a local directory, Google Drive streaming folder, or OneDrive folder."""

    def __init__(self, folder_path: str):
        raw = str(folder_path or "").strip()
        if not raw:
            raise ValueError("폴더 경로를 입력해 주세요.")
        self.root = Path(raw).expanduser()

    def _resolve_safe(self, rel_path: str) -> Path:
        if not is_safe_rel_path(rel_path):
            raise ValueError(f"허용되지 않는 상대 경로입니다: {rel_path}")
        if not self.root.is_dir():
            raise FileNotFoundError(f"발행소 폴더를 찾을 수 없습니다: {self.root.name}")
        root_resolved = self.root.resolve()
        candidate = (root_resolved / rel_path).resolve()
        try:
            if not candidate.is_relative_to(root_resolved):
                raise ValueError("발행소 폴더 경계를 벗어난 경로입니다.")
        except AttributeError:
            if str(candidate) != str(root_resolved) and not str(candidate).startswith(str(root_resolved) + os.sep):
                raise ValueError("발행소 폴더 경계를 벗어난 경로입니다.")
        return candidate

    def read_raw_bytes(self, rel_path: str, max_bytes: int = MAX_FEED_MANIFEST_BYTES) -> bytes:
        target = self._resolve_safe(rel_path)
        if not target.is_file():
            raise FileNotFoundError(f"폴더 안에 {rel_path} 파일이 없습니다.")
        size = int(target.stat().st_size)
        if size > max_bytes:
            raise ValueError(f"{rel_path} 파일이 허용 용량을 초과했습니다.")
        return target.read_bytes()

    def open_file_stream(
        self,
        rel_path: str,
        *,
        range_header: Optional[str] = None,
        default_media_type: str = "application/octet-stream",
    ) -> StreamSpec:
        target = self._resolve_safe(rel_path)
        if not target.is_file():
            raise FileNotFoundError(f"파일을 찾을 수 없습니다: {rel_path}")

        total_size = int(target.stat().st_size)
        guessed, _ = mimetypes.guess_type(target.name)
        media_type = guessed or default_media_type

        parsed_range = parse_range_header(range_header, total_size)
        if parsed_range == (-1, -1):
            return StreamSpec(
                status_code=416,
                headers={"Content-Range": f"bytes */{total_size}", "Accept-Ranges": "bytes"},
                media_type=media_type,
                iterator=iter(()),
            )

        if parsed_range is not None:
            start, end = parsed_range
            length = end - start + 1
            headers = {
                "Accept-Ranges": "bytes",
                "Content-Range": f"bytes {start}-{end}/{total_size}",
                "Content-Length": str(length),
            }

            def _gen_range() -> Iterator[bytes]:
                remaining = length
                with open(target, "rb") as fh:
                    fh.seek(start)
                    while remaining > 0:
                        chunk = fh.read(min(_STREAM_CHUNK_SIZE, remaining))
                        if not chunk:
                            break
                        remaining -= len(chunk)
                        yield chunk

            return StreamSpec(status_code=206, headers=headers, media_type=media_type, iterator=_gen_range())

        headers = {
            "Accept-Ranges": "bytes",
            "Content-Length": str(total_size),
        }

        def _gen_full() -> Iterator[bytes]:
            with open(target, "rb") as fh:
                while True:
                    chunk = fh.read(_STREAM_CHUNK_SIZE)
                    if not chunk:
                        break
                    yield chunk

        return StreamSpec(status_code=200, headers=headers, media_type=media_type, iterator=_gen_full())

    def download_file_to(self, rel_path: str, dest_path: Path, max_bytes: int = MAX_PDF_STREAM_BYTES) -> int:
        target = self._resolve_safe(rel_path)
        if not target.is_file():
            raise FileNotFoundError(f"파일을 찾을 수 없습니다: {rel_path}")
        size = int(target.stat().st_size)
        if max_bytes > 0 and size > max_bytes:
            raise ValueError(f"파일 크기가 허용 한도를 초과했습니다 ({rel_path}).")
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(target, dest_path)
        return size


class StaticHttpAdapter(FeedSourceAdapter):
    """Reads a static feed from R2 / S3 / internal LAN HTTP / WebDAV URL."""

    def __init__(
        self,
        base_url: str,
        *,
        bearer_token: str = "",
        username: str = "",
        password: str = "",
        cf_access_client_id: str = "",
        cf_access_client_secret: str = "",
        timeout: Tuple[float, float] = (12.0, 90.0),
    ):
        self.base_url = normalize_http_base_url(base_url)
        self.bearer_token = str(bearer_token or "").strip()
        self.username = str(username or "").strip()
        self.password = str(password or "")
        self.cf_access_client_id = str(cf_access_client_id or "").strip()
        self.cf_access_client_secret = str(cf_access_client_secret or "").strip()
        self.timeout = timeout

    def _build_url(self, rel_path: str) -> str:
        if not is_safe_rel_path(rel_path):
            raise ValueError(f"허용되지 않는 상대 경로입니다: {rel_path}")
        parts = [urllib.parse.quote(seg, safe="-_.~") for seg in rel_path.split("/") if seg]
        return f"{self.base_url}/{'/'.join(parts)}"

    def _auth_headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        headers: Dict[str, str] = {"User-Agent": "Paperdana-ShelfBridge/0.2"}
        if self.bearer_token:
            headers["Authorization"] = f"Bearer {self.bearer_token}"
        if self.cf_access_client_id and self.cf_access_client_secret:
            headers["CF-Access-Client-Id"] = self.cf_access_client_id
            headers["CF-Access-Client-Secret"] = self.cf_access_client_secret
        if extra:
            headers.update(extra)
        return headers

    def _basic_auth(self) -> Optional[Tuple[str, str]]:
        if self.username or self.password:
            return (self.username, self.password)
        return None

    def _read_bounded(self, resp: requests.Response, max_bytes: int) -> bytes:
        buf = bytearray()
        for chunk in resp.iter_content(chunk_size=_STREAM_CHUNK_SIZE):
            if not chunk:
                continue
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise ValueError("응답 크기가 허용 한도를 초과했습니다.")
        return bytes(buf)

    def read_raw_bytes(self, rel_path: str, max_bytes: int = MAX_FEED_MANIFEST_BYTES) -> bytes:
        url = self._build_url(rel_path)
        headers = self._auth_headers({"Cache-Control": "no-cache"})
        with safe_http_request(
            "GET",
            url,
            headers=headers,
            auth=self._basic_auth(),
            stream=True,
            timeout=(12.0, 30.0),
            follow_redirects=True,
        ) as resp:
            if resp.status_code == 404:
                raise FileNotFoundError(f"발행소 주소에서 {rel_path} 파일을 찾을 수 없습니다 (404).")
            if resp.status_code in (401, 403):
                raise PermissionError(
                    f"발행소 접근 권한이 없습니다 (HTTP {resp.status_code}). 인증 정보를 확인해 주세요."
                )
            if resp.status_code < 200 or resp.status_code >= 300:
                raise RuntimeError(f"발행소 조회 실패 (HTTP {resp.status_code}).")
            ctype = str(resp.headers.get("Content-Type") or "").lower()
            raw = self._read_bounded(resp, max_bytes)
            if rel_path == FEED_MANIFEST_FILENAME and "text/html" in ctype and raw.lstrip().startswith(b"<"):
                raise PermissionError(
                    "JSON 대신 HTML 로그인 페이지가 반환되었습니다. Cloudflare Access Service Token 또는 주소를 확인해 주세요."
                )
        return raw

    def open_file_stream(
        self,
        rel_path: str,
        *,
        range_header: Optional[str] = None,
        default_media_type: str = "application/octet-stream",
    ) -> StreamSpec:
        url = self._build_url(rel_path)
        extra = {}
        if range_header:
            extra["Range"] = str(range_header).strip()
        headers = self._auth_headers(extra)

        resp = safe_http_request(
            "GET",
            url,
            headers=headers,
            auth=self._basic_auth(),
            stream=True,
            timeout=self.timeout,
            follow_redirects=True,
        )
        if resp.status_code == 404:
            resp.close()
            raise FileNotFoundError(f"원격 파일을 찾을 수 없습니다 (404): {rel_path}")
        if resp.status_code in (401, 403):
            resp.close()
            raise PermissionError(f"원격 파일 접근 권한이 없습니다 (HTTP {resp.status_code}).")
        if resp.status_code not in (200, 206, 416):
            code = resp.status_code
            resp.close()
            raise RuntimeError(f"원격 파일 스트리밍 실패 (HTTP {code}).")

        out_headers: Dict[str, str] = {}
        for hk in ("Content-Length", "Content-Range", "Accept-Ranges", "ETag", "Cache-Control"):
            val = resp.headers.get(hk)
            if val:
                out_headers[hk] = val
        if "Accept-Ranges" not in out_headers:
            out_headers["Accept-Ranges"] = "bytes"

        guessed, _ = mimetypes.guess_type(Path(rel_path).name)
        media_type = guessed or resp.headers.get("Content-Type") or default_media_type

        def _gen() -> Iterator[bytes]:
            try:
                for chunk in resp.iter_content(chunk_size=_STREAM_CHUNK_SIZE):
                    if chunk:
                        yield chunk
            finally:
                resp.close()

        return StreamSpec(
            status_code=resp.status_code,
            headers=out_headers,
            media_type=media_type,
            iterator=_gen(),
        )

    def download_file_to(self, rel_path: str, dest_path: Path, max_bytes: int = MAX_PDF_STREAM_BYTES) -> int:
        url = self._build_url(rel_path)
        headers = self._auth_headers()
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        written = 0
        try:
            with safe_http_request(
                "GET",
                url,
                headers=headers,
                auth=self._basic_auth(),
                stream=True,
                timeout=self.timeout,
                follow_redirects=True,
            ) as resp:
                if resp.status_code == 404:
                    raise FileNotFoundError(f"원격 파일을 찾을 수 없습니다 (404): {rel_path}")
                if resp.status_code in (401, 403):
                    raise PermissionError(f"원격 파일 접근 거부 (HTTP {resp.status_code}).")
                if resp.status_code < 200 or resp.status_code >= 300:
                    raise RuntimeError(f"원격 파일 다운로드 실패 (HTTP {resp.status_code}).")
                with open(dest_path, "wb") as fh:
                    for chunk in resp.iter_content(chunk_size=_STREAM_CHUNK_SIZE):
                        if not chunk:
                            continue
                        written += len(chunk)
                        if max_bytes > 0 and written > max_bytes:
                            raise ValueError(f"원격 파일 크기가 허용 한도를 초과했습니다 ({rel_path}).")
                        fh.write(chunk)
        except Exception:
            dest_path.unlink(missing_ok=True)
            raise
        return written


class FtpAdapter(FeedSourceAdapter):
    """Reads a static feed from an internal LAN FTP / FTPS server via Python stdlib `ftplib`."""

    def __init__(
        self,
        host: str,
        *,
        port: int = 21,
        base_path: str = "",
        username: str = "anonymous",
        password: str = "",
        use_tls: bool = False,
        timeout: float = 20.0,
    ):
        clean_host = validate_ftp_token(str(host or "").strip(), "FTP 호스트")
        if not clean_host:
            raise ValueError("FTP 호스트 주소(예: 192.168.0.50)를 입력해 주세요.")
        self.host = clean_host
        self.port = int(port or 21)
        self.base_path = validate_ftp_token(str(base_path or "").strip().strip("/"), "FTP 경로")
        self.username = validate_ftp_token(str(username or "anonymous").strip() or "anonymous", "FTP 아이디")
        self.password = validate_ftp_token(str(password or ""), "FTP 비밀번호")
        self.use_tls = bool(use_tls)
        self.timeout = float(timeout)

    def _connect(self) -> ftplib.FTP:
        ftp: ftplib.FTP = ftplib.FTP_TLS(timeout=self.timeout) if self.use_tls else ftplib.FTP(timeout=self.timeout)
        ftp.connect(self.host, self.port, timeout=self.timeout)
        ftp.login(self.username, self.password)
        if self.use_tls and isinstance(ftp, ftplib.FTP_TLS):
            ftp.prot_p()
        ftp.set_pasv(True)
        return ftp

    def _remote_path(self, rel_path: str) -> str:
        if not is_safe_rel_path(rel_path):
            raise ValueError(f"허용되지 않는 상대 경로입니다: {rel_path}")
        if self.base_path:
            return posixpath.join("/", self.base_path, rel_path)
        return rel_path

    def read_raw_bytes(self, rel_path: str, max_bytes: int = MAX_FEED_MANIFEST_BYTES) -> bytes:
        rpath = self._remote_path(rel_path)
        buf = io.BytesIO()
        ftp = self._connect()
        try:
            def _write(chunk: bytes) -> None:
                if buf.tell() + len(chunk) > max_bytes:
                    raise ValueError(f"FTP 파일 크기가 허용 한도를 초과했습니다 ({rel_path}).")
                buf.write(chunk)

            try:
                ftp.retrbinary(f"RETR {rpath}", _write, blocksize=_STREAM_CHUNK_SIZE)
            except ftplib.error_perm as exc:
                if "550" in str(exc):
                    raise FileNotFoundError(f"FTP 서버에서 파일을 찾을 수 없습니다: {rel_path}") from exc
                raise PermissionError(f"FTP 접근 오류: {exc}") from exc
        finally:
            try:
                ftp.quit()
            except Exception:
                ftp.close()
        return buf.getvalue()

    def open_file_stream(
        self,
        rel_path: str,
        *,
        range_header: Optional[str] = None,
        default_media_type: str = "application/octet-stream",
    ) -> StreamSpec:
        rpath = self._remote_path(rel_path)
        ftp = self._connect()
        try:
            try:
                ftp.voidcmd("TYPE I")
                total_size = int(ftp.size(rpath) or 0)
            except ftplib.error_perm as exc:
                ftp.close()
                if "550" in str(exc):
                    raise FileNotFoundError(f"FTP 파일을 찾을 수 없습니다: {rel_path}") from exc
                raise PermissionError(f"FTP 파일 조회 실패: {exc}") from exc

            guessed, _ = mimetypes.guess_type(Path(rel_path).name)
            media_type = guessed or default_media_type

            parsed_range = parse_range_header(range_header, total_size)
            if parsed_range == (-1, -1):
                ftp.close()
                return StreamSpec(
                    status_code=416,
                    headers={"Content-Range": f"bytes */{total_size}", "Accept-Ranges": "bytes"},
                    media_type=media_type,
                    iterator=iter(()),
                )

            if parsed_range is not None:
                start, end = parsed_range
                length = end - start + 1
                conn = ftp.transfercmd(f"RETR {rpath}", rest=start)
                headers = {
                    "Accept-Ranges": "bytes",
                    "Content-Range": f"bytes {start}-{end}/{total_size}",
                    "Content-Length": str(length),
                }

                def _gen_range() -> Iterator[bytes]:
                    remaining = length
                    try:
                        while remaining > 0:
                            chunk = conn.recv(min(_STREAM_CHUNK_SIZE, remaining))
                            if not chunk:
                                break
                            remaining -= len(chunk)
                            yield chunk
                    finally:
                        try:
                            conn.close()
                        except Exception:
                            pass
                        try:
                            ftp.close()
                        except Exception:
                            pass

                return StreamSpec(status_code=206, headers=headers, media_type=media_type, iterator=_gen_range())

            conn = ftp.transfercmd(f"RETR {rpath}")
            headers = {"Accept-Ranges": "bytes"}
            if total_size > 0:
                headers["Content-Length"] = str(total_size)

            def _gen_full() -> Iterator[bytes]:
                try:
                    while True:
                        chunk = conn.recv(_STREAM_CHUNK_SIZE)
                        if not chunk:
                            break
                        yield chunk
                finally:
                    try:
                        conn.close()
                    except Exception:
                        pass
                    try:
                        ftp.close()
                    except Exception:
                        pass

            return StreamSpec(status_code=200, headers=headers, media_type=media_type, iterator=_gen_full())
        except Exception:
            try:
                ftp.close()
            except Exception:
                pass
            raise

    def download_file_to(self, rel_path: str, dest_path: Path, max_bytes: int = MAX_PDF_STREAM_BYTES) -> int:
        rpath = self._remote_path(rel_path)
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        written = 0
        ftp = self._connect()
        try:
            with open(dest_path, "wb") as fh:
                def _write(chunk: bytes) -> None:
                    nonlocal written
                    written += len(chunk)
                    if max_bytes > 0 and written > max_bytes:
                        raise ValueError(f"FTP 파일 크기가 허용 한도를 초과했습니다 ({rel_path}).")
                    fh.write(chunk)

                try:
                    ftp.retrbinary(f"RETR {rpath}", _write, blocksize=_STREAM_CHUNK_SIZE)
                except ftplib.error_perm as exc:
                    if "550" in str(exc):
                        raise FileNotFoundError(f"FTP 파일을 찾을 수 없습니다: {rel_path}") from exc
                    raise PermissionError(f"FTP 다운로드 오류: {exc}") from exc
        except Exception:
            dest_path.unlink(missing_ok=True)
            raise
        finally:
            try:
                ftp.quit()
            except Exception:
                ftp.close()
        return written


class DecryptingSourceAdapter(FeedSourceAdapter):
    """Wraps any FeedSourceAdapter to transparently decrypt `PDFE0001` encrypted feeds."""

    def __init__(self, inner: FeedSourceAdapter, passphrase: str = "", cache_scope: str = ""):
        self.inner = inner
        self.passphrase = str(passphrase or "").strip()
        self.cache_scope = str(cache_scope or "").strip()

    def read_raw_bytes(self, rel_path: str, max_bytes: int = MAX_FEED_MANIFEST_BYTES) -> bytes:
        raw = self.inner.read_raw_bytes(rel_path, max_bytes=max_bytes)
        if rel_path.lower().endswith(".enc"):
            return decrypt_bytes(raw, self.passphrase)
        return raw

    def fetch_manifest(self) -> Dict[str, Any]:
        raw = self.inner.read_raw_bytes(FEED_MANIFEST_FILENAME, max_bytes=MAX_FEED_MANIFEST_BYTES)
        try:
            probe = json.loads(raw.decode("utf-8-sig"))
        except Exception:
            probe = None

        if isinstance(probe, dict) and probe.get("format") == FEED_ENCRYPTED_FORMAT:
            hint = str(probe.get("hint") or "")
            payload_path = str(probe.get("payload_path") or FEED_ENCRYPTED_MANIFEST_FILENAME).strip()
            if not is_safe_rel_path(payload_path):
                raise ValueError("암호화 매니페스트 경로가 올바르지 않습니다.")
            if not self.passphrase:
                raise FeedPasswordRequiredError(
                    "이 발행소는 암호화되어 있습니다. 서재 열람 키를 입력해 주세요.",
                    hint=hint,
                    wrong_password=False,
                )
            enc_bytes = self.inner.read_raw_bytes(payload_path, max_bytes=MAX_FEED_MANIFEST_BYTES)
            try:
                plain_bytes = decrypt_bytes(enc_bytes, self.passphrase)
            except FeedCryptoError as exc:
                raise FeedPasswordRequiredError(
                    str(exc) or "서재 열람 키(비밀번호)가 올바르지 않습니다.",
                    hint=hint,
                    wrong_password=True,
                ) from exc
            parsed = parse_and_validate_feed_manifest(plain_bytes)
            parsed["encrypted"] = True
            parsed["hint"] = hint
            return parsed

        parsed = parse_and_validate_feed_manifest(raw)
        parsed["encrypted"] = False
        parsed["hint"] = ""
        return parsed

    def _fetch_enc_header(self, rel_path: str) -> bytes:
        ck = (self.cache_scope, rel_path) if self.cache_scope else None
        if ck is not None:
            with _ENC_HEADER_CACHE_LOCK:
                hit = _ENC_HEADER_CACHE.get(ck)
                if hit is not None:
                    _ENC_HEADER_CACHE.move_to_end(ck)
                    return hit

        spec = self.inner.open_file_stream(rel_path, range_header=f"bytes=0-{HEADER_SIZE - 1}")
        buf = bytearray()
        try:
            for chunk in spec.iterator:
                if chunk:
                    buf.extend(chunk)
                    if len(buf) >= HEADER_SIZE:
                        break
        finally:
            _close_iterator_safely(spec.iterator)
        hdr = bytes(buf[:HEADER_SIZE])
        if len(hdr) < HEADER_SIZE:
            raise FeedCryptoError("암호화 파일 헤더를 읽지 못했습니다.")

        if ck is not None:
            with _ENC_HEADER_CACHE_LOCK:
                _ENC_HEADER_CACHE[ck] = hdr
                _ENC_HEADER_CACHE.move_to_end(ck)
                while len(_ENC_HEADER_CACHE) > _ENC_HEADER_CACHE_MAX:
                    _ENC_HEADER_CACHE.popitem(last=False)
        return hdr

    def open_file_stream(
        self,
        rel_path: str,
        *,
        range_header: Optional[str] = None,
        default_media_type: str = "application/octet-stream",
    ) -> StreamSpec:
        if not rel_path.lower().endswith(".enc"):
            return self.inner.open_file_stream(
                rel_path,
                range_header=range_header,
                default_media_type=default_media_type,
            )

        if not self.passphrase:
            raise FeedPasswordRequiredError("암호화된 파일 열람을 위해 서재 열람 키가 필요합니다.")

        hdr = self._fetch_enc_header(rel_path)
        chunk_size, plain_size, nonce, enc_key, mac_key = parse_and_verify_header(hdr, self.passphrase)

        base_name = rel_path[:-4]  # strip .enc
        guessed, _ = mimetypes.guess_type(Path(base_name).name)
        media_type = guessed or default_media_type

        if plain_size == 0:
            return StreamSpec(
                status_code=200,
                headers={"Accept-Ranges": "bytes", "Content-Length": "0"},
                media_type=media_type,
                iterator=iter(()),
            )

        parsed_range = parse_range_header(range_header, plain_size)
        if parsed_range == (-1, -1):
            return StreamSpec(
                status_code=416,
                headers={"Content-Range": f"bytes */{plain_size}", "Accept-Ranges": "bytes"},
                media_type=media_type,
                iterator=iter(()),
            )

        if parsed_range is not None:
            p_start, p_end = parsed_range
            out_status = 206
            out_headers = {
                "Accept-Ranges": "bytes",
                "Content-Range": f"bytes {p_start}-{p_end}/{plain_size}",
                "Content-Length": str(p_end - p_start + 1),
            }
        else:
            p_start, p_end = 0, plain_size - 1
            out_status = 200
            out_headers = {
                "Accept-Ranges": "bytes",
                "Content-Length": str(plain_size),
            }

        first_chunk, last_chunk, enc_start, enc_end = compute_encrypted_byte_span(
            p_start, p_end, plain_size, chunk_size
        )
        inner_spec = self.inner.open_file_stream(
            rel_path,
            range_header=f"bytes={enc_start}-{enc_end}",
            default_media_type="application/octet-stream",
        )

        # If origin ignored Range and returned 200 full body, skip leading `enc_start` bytes cleanly
        def _aligned_enc_iter() -> Iterator[bytes]:
            try:
                if inner_spec.status_code == 206:
                    yield from inner_spec.iterator
                    return
                to_skip = enc_start
                for chunk in inner_spec.iterator:
                    if not chunk:
                        continue
                    if to_skip > 0:
                        if len(chunk) <= to_skip:
                            to_skip -= len(chunk)
                            continue
                        chunk = chunk[to_skip:]
                        to_skip = 0
                    yield chunk
            finally:
                _close_iterator_safely(inner_spec.iterator)

        dec_iter = iter_decrypted_range(
            _aligned_enc_iter(),
            plain_start=p_start,
            plain_end=p_end,
            plain_size=plain_size,
            chunk_size=chunk_size,
            first_chunk=first_chunk,
            last_chunk=last_chunk,
            nonce=nonce,
            enc_key=enc_key,
            mac_key=mac_key,
        )
        return StreamSpec(
            status_code=out_status,
            headers=out_headers,
            media_type=media_type,
            iterator=dec_iter,
        )

    def download_file_to(self, rel_path: str, dest_path: Path, max_bytes: int = MAX_PDF_STREAM_BYTES) -> int:
        if not rel_path.lower().endswith(".enc"):
            return self.inner.download_file_to(rel_path, dest_path, max_bytes=max_bytes)

        if not self.passphrase:
            raise FeedPasswordRequiredError("암호화된 파일 다운로드를 위해 서재 열람 키가 필요합니다.")

        tmp_fd, tmp_name = tempfile.mkstemp(prefix=".pd_sb_dec_")
        os.close(tmp_fd)
        tmp_enc = Path(tmp_name)
        try:
            self.inner.download_file_to(rel_path, tmp_enc, max_bytes=max_bytes + (max_bytes // 64) + 4096)
            return decrypt_file_to(tmp_enc, dest_path, self.passphrase)
        finally:
            tmp_enc.unlink(missing_ok=True)


def create_source_adapter(source_cfg: Dict[str, Any], *, override_feed_password: str = "") -> FeedSourceAdapter:
    """Factory that constructs the appropriate adapter (+ transparent decryption wrapper)."""
    kind = str(source_cfg.get("kind") or "http").strip().lower()
    inner: FeedSourceAdapter
    scope_id = str(source_cfg.get("id") or source_cfg.get("url") or source_cfg.get("path") or source_cfg.get("host") or "")

    if kind == "local_folder":
        inner = LocalFolderAdapter(str(source_cfg.get("path") or ""))
    elif kind in ("http", "webdav"):
        inner = StaticHttpAdapter(
            str(source_cfg.get("url") or ""),
            bearer_token=str(source_cfg.get("bearer_token") or ""),
            username=str(source_cfg.get("username") or ""),
            password=str(source_cfg.get("password") or ""),
            cf_access_client_id=str(source_cfg.get("cf_access_client_id") or ""),
            cf_access_client_secret=str(source_cfg.get("cf_access_client_secret") or ""),
        )
    elif kind == "ftp":
        inner = FtpAdapter(
            str(source_cfg.get("host") or ""),
            port=int(source_cfg.get("port") or 21),
            base_path=str(source_cfg.get("base_path") or ""),
            username=str(source_cfg.get("username") or "anonymous"),
            password=str(source_cfg.get("password") or ""),
            use_tls=bool(source_cfg.get("use_tls", False)),
        )
    else:
        raise ValueError(f"지원하지 않는 발행소 유형입니다: {kind}")

    feed_pw = str(override_feed_password or source_cfg.get("feed_password") or "").strip()
    return DecryptingSourceAdapter(inner, passphrase=feed_pw, cache_scope=scope_id)

"""
Dependency-free 64KB Chunked Encrypt-then-MAC Stream Cipher (`PDFE0001`).

Uses only Python standard library (`hashlib.scrypt`, `hmac`, `os.urandom`, `struct`):
- Protects static feeds hosted on public R2/HTTP URLs with a single passphrase
  (`서재 열람 키`) without Cloudflare Access or Workers.
- Supports O(1) random-access HTTP Range (206) decryption: only the encrypted
  chunks overlapping the requested plaintext byte range are fetched and decrypted.
- Deterministic encrypted output size for a given plaintext size, preserving
  size-based incremental upload skipping even with fresh random salt & nonce.

Binary layout:
    [0..64)   Fixed 64-byte header:
              - magic (8B): b"PDFE0001"
              - chunk_size (4B uint32 BE, default 65536)
              - reserved (4B uint32 BE, 0)
              - plain_size (8B uint64 BE)
              - salt (16B)
              - nonce (16B)
              - header_mac (8B: HMAC-SHA256(mac_key, header[:56])[:8])
    [64..)    Zero or more chunks (for plain_size > 0):
              - ciphertext (L bytes, L = chunk_size except possibly last chunk)
              - tag (32B: HMAC-SHA256(mac_key, nonce || chunk_idx(8B) || L(8B) || ciphertext))
"""

from __future__ import annotations

import hashlib
import hmac
import math
import os
import struct
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Iterator, Tuple

MAGIC = b"PDFE0001"
HEADER_SIZE = 64
TAG_SIZE = 32
DEFAULT_CHUNK_SIZE = 65536  # 64 KB
_HEADER_FMT = ">8sIIQ16s16s8s"
_SCRYPT_N = 16384  # 2^14
_SCRYPT_R = 8
_SCRYPT_P = 1

_KDF_CACHE_LOCK = threading.Lock()
_KDF_CACHE: "OrderedDict[Tuple[bytes, bytes], Tuple[bytes, bytes]]" = OrderedDict()
_KDF_CACHE_MAX = 64
_SCRYPT_SEM = threading.Semaphore(4)


class FeedCryptoError(ValueError):
    """Raised when passphrase is wrong or encrypted payload is corrupted/tampered."""


def clear_kdf_cache() -> None:
    """Clears the in-memory derived key cache (e.g., on source lock)."""
    with _KDF_CACHE_LOCK:
        _KDF_CACHE.clear()


def derive_keys(passphrase: str, salt: bytes) -> Tuple[bytes, bytes]:
    """Derives (enc_key, mac_key) via scrypt with thread-safe LRU caching."""
    pw = str(passphrase or "")
    if not pw:
        raise FeedCryptoError("서재 열람 키(비밀번호)가 필요합니다.")
    pw_bytes = pw.encode("utf-8")
    cache_key = (hashlib.sha256(pw_bytes).digest(), salt)
    with _KDF_CACHE_LOCK:
        hit = _KDF_CACHE.get(cache_key)
        if hit is not None:
            _KDF_CACHE.move_to_end(cache_key)
            return hit

    with _SCRYPT_SEM:
        raw = hashlib.scrypt(
            pw_bytes,
            salt=salt,
            n=_SCRYPT_N,
            r=_SCRYPT_R,
            p=_SCRYPT_P,
            dklen=64,
        )
    pair = (raw[:32], raw[32:])
    with _KDF_CACHE_LOCK:
        _KDF_CACHE[cache_key] = pair
        _KDF_CACHE.move_to_end(cache_key)
        while len(_KDF_CACHE) > _KDF_CACHE_MAX:
            _KDF_CACHE.popitem(last=False)
    return pair


def expected_encrypted_size(plain_size: int, chunk_size: int = DEFAULT_CHUNK_SIZE) -> int:
    """Computes exact byte length of the encrypted file for a given plaintext size."""
    ps = max(0, int(plain_size))
    if ps == 0:
        return HEADER_SIZE
    num_chunks = math.ceil(ps / chunk_size)
    return HEADER_SIZE + ps + (num_chunks * TAG_SIZE)


def _xor_keystream(data: bytes, enc_key: bytes, nonce: bytes, chunk_idx: int) -> bytes:
    """Applies HMAC-SHA256-CTR keystream to a single chunk."""
    length = len(data)
    if length == 0:
        return b""
    blocks_needed = (length + 31) // 32
    ks = bytearray()
    for ctr in range(blocks_needed):
        msg = nonce + struct.pack(">QI", chunk_idx, ctr)
        ks.extend(hmac.new(enc_key, msg, hashlib.sha256).digest())
    # Fast big-integer XOR (CPython C-speed, ~100+ MB/s)
    d_int = int.from_bytes(data, "big")
    k_int = int.from_bytes(bytes(ks[:length]), "big")
    return (d_int ^ k_int).to_bytes(length, "big")


def _chunk_tag(mac_key: bytes, nonce: bytes, chunk_idx: int, ciphertext: bytes) -> bytes:
    h = hmac.new(mac_key, nonce + struct.pack(">QQ", chunk_idx, len(ciphertext)), hashlib.sha256)
    h.update(ciphertext)
    return h.digest()


def _header_mac(mac_key: bytes, header_prefix56: bytes) -> bytes:
    return hmac.new(mac_key, b"PDFE_HDR" + header_prefix56, hashlib.sha256).digest()[:8]


def encrypt_bytes(plain: bytes, passphrase: str, chunk_size: int = DEFAULT_CHUNK_SIZE) -> bytes:
    """Encrypts an in-memory bytes payload into PDFE0001 format."""
    salt = os.urandom(16)
    nonce = os.urandom(16)
    enc_key, mac_key = derive_keys(passphrase, salt)
    plain_size = len(plain)

    prefix56 = struct.pack(">8sIIQ16s16s", MAGIC, chunk_size, 0, plain_size, salt, nonce)
    hmac8 = _header_mac(mac_key, prefix56)
    out = bytearray(prefix56 + hmac8)

    offset = 0
    chunk_idx = 0
    while offset < plain_size:
        pt = plain[offset : offset + chunk_size]
        ct = _xor_keystream(pt, enc_key, nonce, chunk_idx)
        tag = _chunk_tag(mac_key, nonce, chunk_idx, ct)
        out.extend(ct)
        out.extend(tag)
        offset += len(pt)
        chunk_idx += 1

    return bytes(out)


def encrypt_file_to(src_path: Path, dest_path: Path, passphrase: str, chunk_size: int = DEFAULT_CHUNK_SIZE) -> int:
    """Encrypts src_path to dest_path in streaming 64KB chunks. Returns encrypted byte count."""
    plain_size = int(src_path.stat().st_size)
    salt = os.urandom(16)
    nonce = os.urandom(16)
    enc_key, mac_key = derive_keys(passphrase, salt)

    prefix56 = struct.pack(">8sIIQ16s16s", MAGIC, chunk_size, 0, plain_size, salt, nonce)
    hmac8 = _header_mac(mac_key, prefix56)

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    actual_plain = 0
    try:
        with open(src_path, "rb") as fin, open(dest_path, "wb") as fout:
            fout.write(prefix56)
            fout.write(hmac8)
            written += HEADER_SIZE

            chunk_idx = 0
            while True:
                pt = fin.read(chunk_size)
                if not pt:
                    break
                actual_plain += len(pt)
                ct = _xor_keystream(pt, enc_key, nonce, chunk_idx)
                tag = _chunk_tag(mac_key, nonce, chunk_idx, ct)
                fout.write(ct)
                fout.write(tag)
                written += len(ct) + TAG_SIZE
                chunk_idx += 1
        if actual_plain != plain_size:
            raise FeedCryptoError("암호화 도중 원본 파일 크기가 변경되었습니다.")
    except Exception:
        dest_path.unlink(missing_ok=True)
        raise

    return written


def parse_and_verify_header(header_bytes: bytes, passphrase: str) -> Tuple[int, int, bytes, bytes, bytes]:
    """Validates 64-byte header & passphrase. Returns (chunk_size, plain_size, nonce, enc_key, mac_key)."""
    if len(header_bytes) < HEADER_SIZE:
        raise FeedCryptoError("암호화된 파일 헤더가 손상되었습니다.")
    magic, chunk_size, reserved, plain_size, salt, nonce, hdr_mac = struct.unpack(_HEADER_FMT, header_bytes[:HEADER_SIZE])
    if magic != MAGIC or reserved != 0 or chunk_size < 1024 or chunk_size > 4 * 1024 * 1024:
        raise FeedCryptoError("지원하지 않는 암호화 파일 형식입니다.")
    enc_key, mac_key = derive_keys(passphrase, salt)
    expected_mac = _header_mac(mac_key, header_bytes[:56])
    if not hmac.compare_digest(hdr_mac, expected_mac):
        raise FeedCryptoError("서재 열람 키(비밀번호)가 올바르지 않습니다.")
    return chunk_size, plain_size, nonce, enc_key, mac_key


def decrypt_chunk(
    ciphertext: bytes,
    tag: bytes,
    *,
    enc_key: bytes,
    mac_key: bytes,
    nonce: bytes,
    chunk_idx: int,
) -> bytes:
    """Verifies MAC and decrypts a single chunk."""
    expected = _chunk_tag(mac_key, nonce, chunk_idx, ciphertext)
    if not hmac.compare_digest(tag, expected):
        raise FeedCryptoError(f"암호화 청크 무결성 검증 실패 (#{chunk_idx}).")
    return _xor_keystream(ciphertext, enc_key, nonce, chunk_idx)


def decrypt_bytes(enc_data: bytes, passphrase: str) -> bytes:
    """Decrypts an entire PDFE0001 byte buffer."""
    chunk_size, plain_size, nonce, enc_key, mac_key = parse_and_verify_header(enc_data, passphrase)
    expected_len = expected_encrypted_size(plain_size, chunk_size)
    if len(enc_data) != expected_len:
        raise FeedCryptoError("암호화 데이터 길이가 헤더 정보와 일치하지 않습니다.")
    if plain_size == 0:
        return b""
    out = bytearray()
    pos = HEADER_SIZE
    remaining = plain_size
    chunk_idx = 0
    while remaining > 0:
        clen = min(chunk_size, remaining)
        ct = enc_data[pos : pos + clen]
        tag = enc_data[pos + clen : pos + clen + TAG_SIZE]
        if len(ct) != clen or len(tag) != TAG_SIZE:
            raise FeedCryptoError("암호화 데이터가 중간에 잘렸습니다.")
        out.extend(decrypt_chunk(ct, tag, enc_key=enc_key, mac_key=mac_key, nonce=nonce, chunk_idx=chunk_idx))
        pos += clen + TAG_SIZE
        remaining -= clen
        chunk_idx += 1
    return bytes(out)


def decrypt_file_to(src_enc_path: Path, dest_plain_path: Path, passphrase: str) -> int:
    """Decrypts an encrypted PDFE0001 file on disk to dest_plain_path. Returns plaintext size."""
    dest_plain_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(src_enc_path, "rb") as fin:
            hdr = fin.read(HEADER_SIZE)
            chunk_size, plain_size, nonce, enc_key, mac_key = parse_and_verify_header(hdr, passphrase)
            with open(dest_plain_path, "wb") as fout:
                remaining = plain_size
                chunk_idx = 0
                while remaining > 0:
                    clen = min(chunk_size, remaining)
                    block = fin.read(clen + TAG_SIZE)
                    if len(block) != clen + TAG_SIZE:
                        raise FeedCryptoError("암호화 파일이 불완전합니다.")
                    pt = decrypt_chunk(
                        block[:clen],
                        block[clen:],
                        enc_key=enc_key,
                        mac_key=mac_key,
                        nonce=nonce,
                        chunk_idx=chunk_idx,
                    )
                    fout.write(pt)
                    remaining -= clen
                    chunk_idx += 1
            if fin.read(1):
                raise FeedCryptoError("암호화 파일 끝에 예상치 못한 데이터가 있습니다.")
    except Exception:
        dest_plain_path.unlink(missing_ok=True)
        raise
    return plain_size


def compute_encrypted_byte_span(
    plain_start: int,
    plain_end: int,
    plain_size: int,
    chunk_size: int,
) -> Tuple[int, int, int, int]:
    """Maps inclusive plaintext [plain_start, plain_end] -> (first_chunk, last_chunk, enc_start, enc_end)."""
    first_chunk = plain_start // chunk_size
    last_chunk = plain_end // chunk_size
    enc_chunk_stride = chunk_size + TAG_SIZE
    enc_start = HEADER_SIZE + first_chunk * enc_chunk_stride

    last_chunk_plain_start = last_chunk * chunk_size
    last_chunk_plain_len = min(chunk_size, plain_size - last_chunk_plain_start)
    enc_end = HEADER_SIZE + last_chunk * enc_chunk_stride + last_chunk_plain_len + TAG_SIZE - 1
    return first_chunk, last_chunk, enc_start, enc_end


def iter_decrypted_range(
    enc_stream: Iterator[bytes],
    *,
    plain_start: int,
    plain_end: int,
    plain_size: int,
    chunk_size: int,
    first_chunk: int,
    last_chunk: int,
    nonce: bytes,
    enc_key: bytes,
    mac_key: bytes,
) -> Iterator[bytes]:
    """Streams decrypted bytes for [plain_start, plain_end] from an iterator yielding encrypted chunks."""
    buf = bytearray()
    stream_it = iter(enc_stream)

    def _read_exact(n: int) -> bytes:
        while len(buf) < n:
            try:
                nxt = next(stream_it)
            except StopIteration:
                break
            if nxt:
                buf.extend(nxt)
        if len(buf) < n:
            raise FeedCryptoError("암호화 스트림이 예기치 않게 종료되었습니다.")
        out = bytes(buf[:n])
        del buf[:n]
        return out

    for cidx in range(first_chunk, last_chunk + 1):
        c_plain_start = cidx * chunk_size
        c_plain_len = min(chunk_size, plain_size - c_plain_start)
        block = _read_exact(c_plain_len + TAG_SIZE)
        pt = decrypt_chunk(
            block[:c_plain_len],
            block[c_plain_len:],
            enc_key=enc_key,
            mac_key=mac_key,
            nonce=nonce,
            chunk_idx=cidx,
        )
        slice_lo = max(0, plain_start - c_plain_start)
        slice_hi = min(c_plain_len, plain_end - c_plain_start + 1)
        if slice_hi > slice_lo:
            yield pt[slice_lo:slice_hi]

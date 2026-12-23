"""RFC 8785 (JCS) canonical JSON and the hash and encoding helpers built on it.

Stipulatio hashes signed objects as "sha256:" + SHA-256 of their JCS bytes and
signs the raw 32-byte digest (see worked-vector-02). Only the JSON types these
records use are supported: objects, arrays, strings, integers in the
IEEE-754 safe range, booleans and null. Floats are rejected; amounts travel as
decimal strings.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from typing import Any

MAX_SAFE_INTEGER = 2**53 - 1


def _encode(value: Any, out: list[str]) -> None:
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise ValueError("integer outside the IEEE-754 safe range")
        out.append(str(value))
    elif isinstance(value, float):
        raise ValueError("floats are not used in signed records; use a decimal string")
    elif isinstance(value, str):
        out.append(json.dumps(value, ensure_ascii=False))
    elif isinstance(value, (list, tuple)):
        out.append("[")
        for i, item in enumerate(value):
            if i:
                out.append(",")
            _encode(item, out)
        out.append("]")
    elif isinstance(value, dict):
        if not all(isinstance(k, str) for k in value):
            raise ValueError("object keys must be strings")
        out.append("{")
        for i, key in enumerate(sorted(value, key=lambda k: k.encode("utf-16-be"))):
            if i:
                out.append(",")
            out.append(json.dumps(key, ensure_ascii=False))
            out.append(":")
            _encode(value[key], out)
        out.append("}")
    else:
        raise TypeError(f"cannot canonicalize {type(value).__name__}")


def canonicalize(value: Any) -> bytes:
    """The JCS bytes of value (UTF-8)."""
    out: list[str] = []
    _encode(value, out)
    # Lone surrogates cannot be encoded and are rejected here.
    return "".join(out).encode("utf-8")


def digest(value: Any) -> bytes:
    """Raw SHA-256 of the JCS bytes: what Stipulatio signs."""
    return hashlib.sha256(canonicalize(value)).digest()


def tagged_hash(value: Any) -> str:
    """"sha256:" + hex SHA-256 of the JCS bytes."""
    return "sha256:" + digest(value).hex()


def b64url(data: bytes) -> str:
    """Unpadded base64url."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes | None:
    """Strict unpadded base64url decode; None if text is not canonical."""
    if not isinstance(text, str) or "=" in text:
        return None
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        return None
    return raw if b64url(raw) == text else None

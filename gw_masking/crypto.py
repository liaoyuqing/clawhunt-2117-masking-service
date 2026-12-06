"""AES-256-GCM envelope used for the request-scoped mapping table.

Stored value layout: ``v1:`` + base64(nonce[12] || ciphertext+tag).
The request id is authenticated as AAD, so a ciphertext copied to another
request id fails authentication instead of silently restoring.
"""
from __future__ import annotations

import base64
import binascii
import os
import re

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import KeyFormatError, MappingAuthError, MappingFormatError

ENVELOPE_VERSION = "v1"
KEY_BYTES = 32
NONCE_BYTES = 12
TAG_BYTES = 16
_HEX_KEY = re.compile(r"^[0-9a-fA-F]{64}$")


def parse_key(raw: str) -> bytes:
    """Decode GW_MASK_KEY, accepting ``base64:``/``hex:`` prefixes or bare forms."""
    if not raw or not raw.strip():
        raise KeyFormatError("GW_MASK_KEY 为空：需要 32 字节密钥")
    text = raw.strip()
    lowered = text.lower()
    try:
        if lowered.startswith("hex:"):
            key = bytes.fromhex(text[4:].strip())
        elif lowered.startswith("base64:"):
            key = base64.b64decode(text[7:].strip(), validate=True)
        elif _HEX_KEY.fullmatch(text):
            key = bytes.fromhex(text)
        else:
            key = base64.b64decode(text, validate=True)
    except (ValueError, binascii.Error):
        raise KeyFormatError(
            "GW_MASK_KEY 无法解码：hex 需要 64 个十六进制字符，base64 需要合法编码"
        ) from None
    if len(key) != KEY_BYTES:
        raise KeyFormatError(
            f"GW_MASK_KEY 解码后为 {len(key)} 字节，AES-256 要求 32 字节"
        )
    return key


class AESGCMCipher:
    """Small envelope wrapper so storage code never touches nonce layout."""

    def __init__(self, key: bytes) -> None:
        if len(key) != KEY_BYTES:
            raise KeyFormatError("AESGCMCipher 需要 32 字节密钥")
        self._aead = AESGCM(key)

    @classmethod
    def from_secret(cls, secret: str) -> "AESGCMCipher":
        return cls(parse_key(secret))

    def encrypt(self, plaintext: bytes, *, aad: str) -> str:
        nonce = os.urandom(NONCE_BYTES)
        sealed = self._aead.encrypt(nonce, plaintext, aad.encode("utf-8"))
        return ENVELOPE_VERSION + ":" + base64.b64encode(nonce + sealed).decode("ascii")

    def decrypt(self, token: str, *, aad: str) -> bytes:
        if not isinstance(token, str) or not token.startswith(ENVELOPE_VERSION + ":"):
            raise MappingFormatError("映射表封装格式不认识：缺少版本前缀")
        try:
            blob = base64.b64decode(token.split(":", 1)[1], validate=True)
        except (ValueError, binascii.Error):
            raise MappingFormatError("映射表封装不是合法 base64") from None
        if len(blob) < NONCE_BYTES + TAG_BYTES:
            raise MappingFormatError("映射表封装长度不足")
        nonce, sealed = blob[:NONCE_BYTES], blob[NONCE_BYTES:]
        try:
            return self._aead.decrypt(nonce, sealed, aad.encode("utf-8"))
        except InvalidTag:
            raise MappingAuthError(
                "映射表 GCM 认证失败：密钥不匹配或密文被篡改"
            ) from None

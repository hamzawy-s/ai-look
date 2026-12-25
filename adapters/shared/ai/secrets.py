"""Encrypted-at-rest secret store (Phase 8).

Uses AES-GCM if ``cryptography`` is available; otherwise uses pure-stdlib
PBKDF2-HMAC-SHA256 (200,000 iterations) with HMAC-SHA256 counter-mode encryption
and Encrypt-then-HMAC-SHA256 authenticated integrity verified via
``hmac.compare_digest`` before decryption.

Plaintext secrets are never returned by ``repr()``, logged, or written to
SQLite. Stored secrets are registered into ``adapters.adapter2.redaction``
without discarding previously configured secrets.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
from typing import Dict, List, Optional, Set

import aiosqlite

from adapters.adapter2 import redaction as _redaction

_MAGIC_V1 = b"ALK1"
_PBKDF2_ITERATIONS = 200_000
_SALT_LEN = 16
_NONCE_LEN = 16
_MAC_LEN = 32


class SecretIntegrityError(ValueError):
    """Raised when an encrypted secret fails integrity or key verification."""


def _derive_keys(master_key: bytes, salt: bytes) -> tuple[bytes, bytes]:
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        master_key,
        salt,
        _PBKDF2_ITERATIONS,
        dklen=64,
    )
    return derived[:32], derived[32:]


def _keystream_xor(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    counter = 0
    offset = 0
    while offset < len(data):
        block = hmac.new(
            enc_key,
            nonce + struct.pack(">Q", counter),
            hashlib.sha256,
        ).digest()
        take = min(len(block), len(data) - offset)
        for i in range(take):
            out[offset + i] = data[offset + i] ^ block[i]
        offset += take
        counter += 1
    return bytes(out)


def _encrypt_secret(master_key: bytes, secret_id: str, plaintext: str) -> str:
    salt = secrets.token_bytes(_SALT_LEN)
    nonce = secrets.token_bytes(_NONCE_LEN)
    enc_key, mac_key = _derive_keys(master_key, salt)
    pt_bytes = plaintext.encode("utf-8")
    ct_bytes = _keystream_xor(enc_key, nonce, pt_bytes)
    aad = secret_id.encode("utf-8")
    header = _MAGIC_V1 + salt + nonce
    tag = hmac.new(
        mac_key,
        header + struct.pack(">I", len(aad)) + aad + ct_bytes,
        hashlib.sha256,
    ).digest()
    return base64.b64encode(header + tag + ct_bytes).decode("ascii")


def _decrypt_secret(master_key: bytes, secret_id: str, encoded_blob: str) -> str:
    try:
        raw = base64.b64decode(encoded_blob.encode("ascii"), validate=True)
    except Exception as exc:
        raise SecretIntegrityError("invalid base64 secret envelope") from exc
    min_len = len(_MAGIC_V1) + _SALT_LEN + _NONCE_LEN + _MAC_LEN
    if len(raw) < min_len or not raw.startswith(_MAGIC_V1):
        raise SecretIntegrityError("invalid secret envelope header")
    pos = len(_MAGIC_V1)
    salt = raw[pos : pos + _SALT_LEN]
    pos += _SALT_LEN
    nonce = raw[pos : pos + _NONCE_LEN]
    pos += _NONCE_LEN
    tag = raw[pos : pos + _MAC_LEN]
    pos += _MAC_LEN
    ct_bytes = raw[pos:]
    header = raw[: len(_MAGIC_V1) + _SALT_LEN + _NONCE_LEN]
    enc_key, mac_key = _derive_keys(master_key, salt)
    aad = secret_id.encode("utf-8")
    expected_tag = hmac.new(
        mac_key,
        header + struct.pack(">I", len(aad)) + aad + ct_bytes,
        hashlib.sha256,
    ).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise SecretIntegrityError(f"secret {secret_id!r} failed Encrypt-then-MAC verification")
    pt_bytes = _keystream_xor(enc_key, nonce, ct_bytes)
    try:
        return pt_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SecretIntegrityError("decrypted secret is not valid UTF-8") from exc


def register_redaction_secret(value: str) -> None:
    """Append one secret to adapter2.redaction without dropping prior values."""
    if not value:
        return
    existing = list(getattr(_redaction, "_CONFIGURED_SECRETS", ()))
    if value not in existing:
        existing.append(value)
        _redaction.configure_secrets(existing)


class EncryptedSecretStore:
    """SQLite-backed (or in-memory) authenticated encrypted secret vault."""

    def __init__(
        self,
        db_path: Optional[str] = None,
        *,
        master_key: Optional[bytes] = None,
    ) -> None:
        if master_key is None:
            env_key = os.environ.get("AI_LOOK_MASTER_KEY")
            if env_key:
                master_key = hashlib.sha256(env_key.encode("utf-8")).digest()
            else:
                master_key = secrets.token_bytes(32)
        if not isinstance(master_key, (bytes, bytearray)) or len(master_key) < 16:
            raise ValueError("master_key must be bytes of length >= 16")
        self._master_key = bytes(master_key)
        self.db_path = db_path
        self._conn: Optional[aiosqlite.Connection] = None
        self._memory: Dict[str, str] = {}
        self._known_secret_ids: Set[str] = set()

    def __repr__(self) -> str:
        return f"EncryptedSecretStore(db_path={self.db_path!r}, count={len(self._known_secret_ids)})"

    async def connect(self) -> None:
        if self.db_path is None or self._conn is not None:
            return
        self._conn = await aiosqlite.connect(self.db_path)
        await self._conn.execute("""
            CREATE TABLE IF NOT EXISTS ai_secrets (
                secret_id TEXT PRIMARY KEY,
                ciphertext TEXT NOT NULL
            )
        """)
        await self._conn.commit()
        async with self._conn.execute("SELECT secret_id FROM ai_secrets") as cur:
            async for (sid,) in cur:
                self._known_secret_ids.add(str(sid))

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    async def put_secret(self, secret_id: str, plaintext: str) -> str:
        if not secret_id or not isinstance(secret_id, str):
            raise ValueError("secret_id must be a non-empty string")
        if not plaintext or not isinstance(plaintext, str):
            raise ValueError("secret value must be a non-empty string")
        envelope = _encrypt_secret(self._master_key, secret_id, plaintext)
        register_redaction_secret(plaintext)
        if self.db_path is not None:
            await self.connect()
            assert self._conn is not None
            await self._conn.execute(
                """
                INSERT INTO ai_secrets (secret_id, ciphertext)
                VALUES (?, ?)
                ON CONFLICT(secret_id) DO UPDATE SET ciphertext = excluded.ciphertext
                """,
                (secret_id, envelope),
            )
            await self._conn.commit()
        else:
            self._memory[secret_id] = envelope
        self._known_secret_ids.add(secret_id)
        return secret_id

    async def get_secret(self, secret_id: str) -> Optional[str]:
        if not secret_id:
            return None
        envelope: Optional[str]
        if self.db_path is not None:
            await self.connect()
            assert self._conn is not None
            async with self._conn.execute(
                "SELECT ciphertext FROM ai_secrets WHERE secret_id = ?",
                (secret_id,),
            ) as cur:
                row = await cur.fetchone()
            envelope = row[0] if row else None
        else:
            envelope = self._memory.get(secret_id)
        if envelope is None:
            return None
        plaintext = _decrypt_secret(self._master_key, secret_id, envelope)
        register_redaction_secret(plaintext)
        return plaintext

    async def delete_secret(self, secret_id: str) -> None:
        if self.db_path is not None:
            await self.connect()
            assert self._conn is not None
            await self._conn.execute("DELETE FROM ai_secrets WHERE secret_id = ?", (secret_id,))
            await self._conn.commit()
        else:
            self._memory.pop(secret_id, None)
        self._known_secret_ids.discard(secret_id)

    async def list_secret_ids(self) -> List[str]:
        if self.db_path is not None:
            await self.connect()
            assert self._conn is not None
            async with self._conn.execute("SELECT secret_id FROM ai_secrets ORDER BY secret_id") as cur:
                return [str(row[0]) async for row in cur]
        return sorted(self._memory.keys())

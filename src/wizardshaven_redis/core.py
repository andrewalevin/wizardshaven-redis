"""Encryption helpers and asynchronous Redis storage."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from typing import Any

from cryptography.fernet import Fernet
from redis.asyncio import Redis


class ProtegoMaxima:
    """Optional Fernet encryption and HMAC-SHA256 hashing derived from one key."""

    def __init__(self, encryption_key: str | bytes | None = None):
        self.fernet: Fernet | None = None
        self.hash_key: bytes | None = None

        if encryption_key is not None:
            key = encryption_key.encode("ascii") if isinstance(encryption_key, str) else encryption_key
            self.fernet = Fernet(key)
            self.hash_key = hmac.new(key, b"phoenix-guards", hashlib.sha256).digest()

    @staticmethod
    def generate_key() -> bytes:
        """Generate a URL-safe Fernet key."""
        return Fernet.generate_key()

    def encrypt(self, value: str | bytes) -> str:
        """Encrypt a value, or return its text form when encryption is disabled."""
        raw = value.encode("utf-8") if isinstance(value, str) else value
        if self.fernet is None:
            return raw.decode("utf-8")
        return self.fernet.encrypt(raw).decode("ascii")

    def decrypt(self, value: str | bytes) -> str:
        """Decrypt a value, or return its text form when encryption is disabled."""
        raw = value.encode("ascii") if isinstance(value, str) else value
        if self.fernet is None:
            return raw.decode("utf-8")
        return self.fernet.decrypt(raw).decode("utf-8")

    def hash(self, value: str | bytes) -> str:
        """Return a stable HMAC-SHA256 digest; requires an encryption key."""
        if self.hash_key is None:
            raise ValueError("encryption_key is required to hash identifiers")
        raw = value.encode("utf-8") if isinstance(value, str) else value
        return hmac.new(self.hash_key, raw, hashlib.sha256).hexdigest()


class WizardsHavenRedis:
    """Store wizard payloads and protected identifiers in Redis.

    When ProtegoMaxima has a key, wizard IDs are stored as HMAC digests and
    payloads are encrypted. The original wizard ID is kept inside the encrypted
    payload so get_all_wizards() can return records under their original IDs.
    """

    PAYLOAD_PADDING_MIN_FIELDS = 1
    PAYLOAD_PADDING_MAX_FIELDS = 3
    PAYLOAD_PADDING_VALUE_BYTES = 16

    def __init__(
        self,
        redis: Redis,
        namespace: str = "wizardshaven",
        protego: ProtegoMaxima | None = None,
        padding: int = 0,
    ):
        if not isinstance(padding, int) or isinstance(padding, bool) or padding < 0:
            raise ValueError("padding must be a non-negative integer")

        self.redis = redis
        self.namespace = namespace.rstrip(":")
        if not self.namespace:
            raise ValueError("namespace must not be empty")

        self.protego = protego or ProtegoMaxima()
        self.padding = padding
        self.wizards_key = f"{self.namespace}:wizards"
        self.phoenix_guards_key = f"{self.namespace}:phoenix-guards"

    @staticmethod
    def _normalize_identifier(identifier: int | str, name: str = "identifier") -> str:
        if isinstance(identifier, bool) or not isinstance(identifier, (int, str)):
            raise TypeError(f"{name} must be a string or a non-negative integer")
        if isinstance(identifier, int):
            if identifier < 0:
                raise ValueError(f"{name} must be non-negative")
            return str(identifier)
        if not identifier:
            raise ValueError(f"{name} must not be empty")
        return identifier

    @staticmethod
    def _normalize_wizard_id(wizard_id: int | str) -> str:
        return WizardsHavenRedis._normalize_identifier(wizard_id, "wizard_id")

    def _wizard_storage_key(self, wizard_id: str) -> str:
        if self.protego.hash_key is not None:
            return self.protego.hash(wizard_id)
        return wizard_id

    @classmethod
    def _add_payload_padding(cls, payload: dict[str, Any]) -> None:
        count = secrets.randbelow(
            cls.PAYLOAD_PADDING_MAX_FIELDS - cls.PAYLOAD_PADDING_MIN_FIELDS + 1
        ) + cls.PAYLOAD_PADDING_MIN_FIELDS

        for _ in range(count):
            key = f"_{secrets.token_hex(4)}"
            while key in payload:
                key = f"_{secrets.token_hex(4)}"
            payload[key] = secrets.token_urlsafe(cls.PAYLOAD_PADDING_VALUE_BYTES)

    @staticmethod
    def _public_payload(payload: dict[str, Any]) -> dict[str, Any]:
        return {key: value for key, value in payload.items() if not key.startswith("_")}

    async def save_wizard(self, wizard_id: int | str, **fields: Any) -> None:
        """Create or replace a wizard record."""
        normalized_id = self._normalize_wizard_id(wizard_id)
        reserved = [key for key in fields if key.startswith("_")]
        if reserved:
            raise ValueError("payload field names beginning with '_' are reserved")

        payload = dict(fields)
        payload["_wizard_id"] = normalized_id
        self._add_payload_padding(payload)
        serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        await self.redis.hset(
            self.wizards_key,
            self._wizard_storage_key(normalized_id),
            self.protego.encrypt(serialized),
        )

    async def get_wizard(self, wizard_id: int | str) -> dict[str, Any] | None:
        """Return a wizard record without internal or padding fields."""
        normalized_id = self._normalize_wizard_id(wizard_id)
        storage_key = self._wizard_storage_key(normalized_id)
        value = await self.redis.hget(self.wizards_key, storage_key)

        # Read records written by the previous version, which used plain IDs.
        if value is None and storage_key != normalized_id:
            value = await self.redis.hget(self.wizards_key, normalized_id)
        if value is None:
            return None

        if isinstance(value, bytes):
            value = value.decode("ascii")
        payload = json.loads(self.protego.decrypt(value))
        if not isinstance(payload, dict):
            raise ValueError("stored wizard payload must be a JSON object")
        return self._public_payload(payload)

    async def delete_wizard(self, wizard_id: int | str) -> bool:
        """Delete a wizard record and return whether it existed."""
        normalized_id = self._normalize_wizard_id(wizard_id)
        storage_key = self._wizard_storage_key(normalized_id)
        removed = await self.redis.hdel(self.wizards_key, storage_key)
        if storage_key != normalized_id:
            removed += await self.redis.hdel(self.wizards_key, normalized_id)
        return bool(removed)

    async def get_all_wizards(self) -> dict[str, dict[str, Any]]:
        """Return all wizard records keyed by their original identifiers."""
        records = await self.redis.hgetall(self.wizards_key)
        result: dict[str, dict[str, Any]] = {}

        for stored_id, value in records.items():
            stored_id = stored_id.decode() if isinstance(stored_id, bytes) else stored_id
            value = value.decode("ascii") if isinstance(value, bytes) else value
            payload = json.loads(self.protego.decrypt(value))
            if not isinstance(payload, dict):
                raise ValueError("stored wizard payload must be a JSON object")
            wizard_id = payload.get("_wizard_id", stored_id)
            result[str(wizard_id)] = self._public_payload(payload)

        return result

    async def _ensure_padding(self) -> None:
        """Keep at least the configured number of opaque Phoenix Guard members."""
        if not self.padding:
            return

        lock = self.redis.lock(
            f"{self.phoenix_guards_key}:padding-lock",
            timeout=10,
            blocking_timeout=5,
        )
        async with lock:
            count = await self.redis.scard(self.phoenix_guards_key)
            missing = max(0, self.padding - count)
            if missing:
                await self.redis.sadd(
                    self.phoenix_guards_key,
                    *(secrets.token_hex(32) for _ in range(missing)),
                )

    async def promote_to_phoenix_guard(self, identifier: str | int) -> str:
        """Add an identifier to the Phoenix Guard set and return its digest."""
        if self.protego.hash_key is None:
            raise ValueError("ProtegoMaxima requires encryption_key for Phoenix Guards")
        normalized_id = self._normalize_identifier(identifier)
        digest = self.protego.hash(normalized_id)
        await self.redis.sadd(self.phoenix_guards_key, digest)
        await self._ensure_padding()
        return digest

    async def is_in_phoenix_guard(self, identifier: str | int) -> bool:
        """Check whether an identifier belongs to the Phoenix Guard set."""
        if self.protego.hash_key is None:
            raise ValueError("ProtegoMaxima requires encryption_key for Phoenix Guards")
        normalized_id = self._normalize_identifier(identifier)
        await self._ensure_padding()
        return bool(await self.redis.sismember(self.phoenix_guards_key, self.protego.hash(normalized_id)))

    async def remove_phoenix_guard(self, identifier: str | int) -> bool:
        """Remove an identifier from the Phoenix Guard set."""
        if self.protego.hash_key is None:
            raise ValueError("ProtegoMaxima requires encryption_key for Phoenix Guards")
        normalized_id = self._normalize_identifier(identifier)
        removed = bool(await self.redis.srem(self.phoenix_guards_key, self.protego.hash(normalized_id)))
        await self._ensure_padding()
        return removed

    async def close(self) -> None:
        """Close the Redis connection pool."""
        await self.redis.aclose()

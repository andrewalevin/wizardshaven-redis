"""Encryption helpers and asynchronous Redis storage."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from typing import Any, Mapping

from cryptography.fernet import Fernet, InvalidToken
from redis.asyncio import Redis


class ProtegoMaxima:
    """Optional Fernet encryption and deterministic HMAC-SHA256 identifiers."""

    def __init__(self, encryption_key: bytes | str | None = None, hash_key: bytes | str | None = None):
        self._fernet = None
        self._hash_key = None

        if encryption_key:
            key = encryption_key.encode() if isinstance(encryption_key, str) else encryption_key
            self._fernet = Fernet(key)

        if hash_key:
            key = hash_key.encode() if isinstance(hash_key, str) else hash_key
            self._hash_key = hmac.new(key, b"phoenix-guards", hashlib.sha256).digest()

    @staticmethod
    def generate_key() -> bytes:
        """Generate a URL-safe Fernet key."""
        return Fernet.generate_key()

    def encrypt(self, value: str | bytes) -> str:
        """Encrypt a value, or return its text form when encryption is disabled."""
        raw = value.encode() if isinstance(value, str) else value
        if self._fernet is None:
            return raw.decode()
        return self._fernet.encrypt(raw).decode()

    def decrypt(self, value: str | bytes) -> str:
        """Decrypt a value, or return its text form when encryption is disabled."""
        raw = value.encode() if isinstance(value, str) else value
        if self._fernet is None:
            return raw.decode()
        return self._fernet.decrypt(raw).decode()

    def hash(self, value: str | bytes) -> str:
        """Return a stable HMAC digest; requires a hash key."""
        if self._hash_key is None:
            raise ValueError("hash_key is required to hash identifiers")
        raw = value.encode() if isinstance(value, str) else value
        return hmac.new(self._hash_key, raw, hashlib.sha256).hexdigest()


class WizardsHavenRedis:
    """Store wizard records and protected identifiers in Redis.

    Records are JSON values stored in hashes. Phoenix Guard identifiers are
    HMAC-digested before storage, so the original identifiers are not retained.
    """

    def __init__(
        self,
        redis: Redis,
        namespace: str = "wizardshaven",
        protego: ProtegoMaxima | None = None,
        padding: int = 0,
    ):
        if padding < 0:
            raise ValueError("padding must be zero or greater")
        self.redis = redis
        self.namespace = namespace.rstrip(":")
        self.protego = protego or ProtegoMaxima()
        self.padding = padding
        self.wizards_key = f"{self.namespace}:wizards"
        self.phoenix_guards_key = f"{self.namespace}:phoenix-guards"

    async def save_wizard(self, wizard_id: str, **fields: Any) -> None:
        """Create or replace a wizard record."""
        if not wizard_id:
            raise ValueError("wizard_id must not be empty")
        payload = json.dumps(fields, ensure_ascii=False, separators=(",", ":"))
        await self.redis.hset(self.wizards_key, wizard_id, self.protego.encrypt(payload))

    async def get_wizard(self, wizard_id: str) -> dict[str, Any] | None:
        """Return a wizard record, or None when it does not exist."""
        value = await self.redis.hget(self.wizards_key, wizard_id)
        if value is None:
            return None
        if isinstance(value, bytes):
            value = value.decode()
        return json.loads(self.protego.decrypt(value))

    async def delete_wizard(self, wizard_id: str) -> bool:
        """Delete a wizard record and return whether it existed."""
        return bool(await self.redis.hdel(self.wizards_key, wizard_id))

    async def get_all_wizards(self) -> dict[str, dict[str, Any]]:
        """Return all wizard records keyed by wizard identifier."""
        records = await self.redis.hgetall(self.wizards_key)
        result = {}
        for key, value in records.items():
            key = key.decode() if isinstance(key, bytes) else key
            value = value.decode() if isinstance(value, bytes) else value
            result[key] = json.loads(self.protego.decrypt(value))
        return result

    async def _ensure_padding(self) -> None:
        """Keep at least the configured number of opaque set members."""
        if not self.padding:
            return
        lock = self.redis.lock(f"{self.phoenix_guards_key}:padding-lock", timeout=10, blocking_timeout=5)
        async with lock:
            count = await self.redis.scard(self.phoenix_guards_key)
            missing = max(0, self.padding - count)
            if missing:
                # Digests are 64-character hex strings; padding uses the same
                # shape but is random and cannot be mistaken for an identifier.
                await self.redis.sadd(self.phoenix_guards_key, *(secrets.token_hex(32) for _ in range(missing)))

    async def add_phoenix_guard(self, identifier: str) -> str:
        """Store a protected identifier and return its HMAC digest."""
        digest = self.protego.hash(identifier)
        await self.redis.sadd(self.phoenix_guards_key, digest)
        await self._ensure_padding()
        return digest

    async def has_phoenix_guard(self, identifier: str) -> bool:
        """Check whether an identifier is registered as a Phoenix Guard."""
        await self._ensure_padding()
        return bool(await self.redis.sismember(self.phoenix_guards_key, self.protego.hash(identifier)))

    async def remove_phoenix_guard(self, identifier: str) -> bool:
        """Remove a protected identifier."""
        removed = bool(await self.redis.srem(self.phoenix_guards_key, self.protego.hash(identifier)))
        await self._ensure_padding()
        return removed

    async def close(self) -> None:
        """Close the Redis connection pool."""
        await self.redis.aclose()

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
    """Optional Fernet encryption and HMAC-SHA256 hashing using one key."""

    def __init__(self, encryption_key: str | bytes | None = None):
        self.fernet = None
        self.hash_key = None

        if encryption_key:
            key = encryption_key.encode("ascii") if isinstance(encryption_key, str) else encryption_key
            self.fernet = Fernet(key)
            self.hash_key = hmac.new(key, b"phoenix-guards", hashlib.sha256).digest()

    @staticmethod
    def generate_key() -> bytes:
        """Generate a URL-safe Fernet key."""
        return Fernet.generate_key()

    def encrypt(self, value: str | bytes) -> str:
        """Encrypt a value, or return it unchanged when encryption is disabled."""
        value = value.decode("utf-8") if isinstance(value, bytes) else str(value)
        if self.fernet is None:
            return value
        return self.fernet.encrypt(value.encode("utf-8")).decode("ascii")

    def decrypt(self, value: str | bytes) -> str:
        """Decrypt a value, or return it unchanged when encryption is disabled."""
        value = value.decode("ascii") if isinstance(value, bytes) else str(value)
        if self.fernet is None:
            return value
        return self.fernet.decrypt(value.encode("ascii")).decode("utf-8")

    def hash(self, value: Any) -> str:
        """Return an HMAC digest, or the original string when no key is configured."""
        value = str(value)
        if self.hash_key is None:
            return value
        return hmac.new(self.hash_key, value.encode("utf-8"), hashlib.sha256).hexdigest()


class WizardsHavenRedis:
    """Store wizard payloads and Phoenix Guard identifiers in Redis."""

    PAYLOAD_PADDING_MIN_FIELDS = 1
    PAYLOAD_PADDING_MAX_FIELDS = 3
    PAYLOAD_PADDING_VALUE_BYTES = 16

    def __init__(
        self,
        redis: Redis,
        namespace: str = "wizardshaven",
        protego: ProtegoMaxima | None = None,
        padding: int = 0,
        payload_padding_min_fields: int = PAYLOAD_PADDING_MIN_FIELDS,
        payload_padding_max_fields: int = PAYLOAD_PADDING_MAX_FIELDS,
        payload_padding_value_bytes: int = PAYLOAD_PADDING_VALUE_BYTES,
    ):
        if padding < 0:
            raise ValueError("padding must be zero or greater")
        if payload_padding_min_fields < 0 or payload_padding_max_fields < payload_padding_min_fields:
            raise ValueError("invalid payload padding field range")
        if payload_padding_value_bytes < 1:
            raise ValueError("payload_padding_value_bytes must be greater than zero")

        self.redis = redis
        self.namespace = namespace.rstrip(":")
        self.protego = protego or ProtegoMaxima()
        self.padding = padding

        self.payload_padding_min_fields = payload_padding_min_fields
        self.payload_padding_max_fields = payload_padding_max_fields
        self.payload_padding_value_bytes = payload_padding_value_bytes

        # Keep the workspace name readable; obscure only the Redis key names.
        self.wizards_key = f"{self.namespace}:{self.protego.hash('wizards')}"
        self.phoenix_guards_key = f"{self.namespace}:{self.protego.hash('phoenix-guards')}"

    def _add_payload_padding(self, payload: dict[str, Any]) -> None:
        count = secrets.randbelow(
            self.payload_padding_max_fields - self.payload_padding_min_fields + 1
        ) + self.payload_padding_min_fields

        for _ in range(count):
            payload[f"_{secrets.token_hex(4)}"] = secrets.token_urlsafe(
                self.payload_padding_value_bytes
            )

    @staticmethod
    def _public_payload(payload: dict[str, Any]) -> dict[str, Any]:
        return {
            key: value
            for key, value in payload.items()
            if not key.startswith("_") and key != "wizard_id"
        }

    async def save_wizard(self, wizard_id: Any, **fields: Any) -> None:
        """Create or replace a wizard record."""
        if any(key.startswith("_") for key in fields):
            raise ValueError("payload field names beginning with '_' are reserved")

        payload = dict(fields)
        payload["wizard_id"] = str(wizard_id)
        self._add_payload_padding(payload)

        await self.redis.hset(
            self.wizards_key,
            self.protego.hash(wizard_id),
            self.protego.encrypt(json.dumps(payload, ensure_ascii=False, separators=(",", ":"))),
        )

    async def get_wizard(self, wizard_id: Any) -> dict[str, Any] | None:
        """Return a wizard record without internal or padding fields."""
        value = await self.redis.hget(self.wizards_key, self.protego.hash(wizard_id))
        if value is None:
            return None

        if isinstance(value, bytes):
            value = value.decode("ascii")
        payload = json.loads(self.protego.decrypt(value))
        return self._public_payload(payload)

    async def delete_wizard(self, wizard_id: Any) -> bool:
        """Delete a wizard record and return whether it existed."""
        return bool(await self.redis.hdel(self.wizards_key, self.protego.hash(wizard_id)))

    async def get_all_wizards(self) -> dict[str, dict[str, Any]]:
        """Return all wizard records keyed by their original identifiers."""
        records = await self.redis.hgetall(self.wizards_key)
        result = {}

        for stored_id, value in records.items():
            value = value.decode("ascii") if isinstance(value, bytes) else value
            payload = json.loads(self.protego.decrypt(value))
            wizard_id = payload.get("wizard_id", payload.get("_wizard_id", stored_id))
            result[str(wizard_id)] = self._public_payload(payload)

        return result

    async def _ensure_padding(self) -> None:
        """Keep at least the configured number of opaque Phoenix Guard members."""
        if not self.padding:
            return

        lock = self.redis.lock(f"{self.phoenix_guards_key}:padding-lock", timeout=10, blocking_timeout=5)
        async with lock:
            missing = max(0, self.padding - await self.redis.scard(self.phoenix_guards_key))
            if missing:
                await self.redis.sadd(
                    self.phoenix_guards_key,
                    *(secrets.token_hex(32) for _ in range(missing)),
                )

    async def promote_to_phoenix_guard(self, identifier: Any) -> str:
        """Add an identifier to the Phoenix Guard set."""
        digest = self.protego.hash(identifier)
        await self.redis.sadd(self.phoenix_guards_key, digest)
        await self._ensure_padding()
        return digest

    async def is_in_phoenix_guard(self, identifier: Any) -> bool:
        """Check whether an identifier belongs to the Phoenix Guard set."""
        await self._ensure_padding()
        return bool(await self.redis.sismember(self.phoenix_guards_key, self.protego.hash(identifier)))

    async def remove_phoenix_guard(self, identifier: Any) -> bool:
        """Remove an identifier from the Phoenix Guard set."""
        removed = bool(await self.redis.srem(self.phoenix_guards_key, self.protego.hash(identifier)))
        await self._ensure_padding()
        return removed

    async def close(self) -> None:
        """Close the Redis connection pool."""
        await self.redis.aclose()

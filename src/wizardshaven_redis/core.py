"""Encryption helpers and asynchronous Redis storage."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import random
import secrets
from typing import Any

from cryptography.fernet import Fernet
from redis.asyncio import Redis


class ProtegoMaxima:
    """Optional Fernet encryption and HMAC-SHA256 hashing using one key."""

    def __init__(self, encryption_key: str | bytes | None = None):
        self._fernet = None
        self._hash_key = None

        if encryption_key is not None:
            key = encryption_key.encode("ascii") if isinstance(encryption_key, str) else encryption_key
            self._fernet = Fernet(key)
            self._hash_key = hmac.new(key, b"phoenix-guards", hashlib.sha256).digest()

    @staticmethod
    def generate_key() -> bytes:
        """Generate a URL-safe Fernet key."""
        return Fernet.generate_key()

    def encrypt(self, value: str | bytes) -> str:
        """Encrypt a value, or return it unchanged when encryption is disabled."""
        value = value.decode("utf-8") if isinstance(value, bytes) else str(value)
        if self._fernet is None:
            return value
        return self._fernet.encrypt(value.encode("utf-8")).decode("ascii")

    def decrypt(self, value: str | bytes) -> str:
        """Decrypt a value, or return it unchanged when encryption is disabled."""
        value = value.decode("ascii") if isinstance(value, bytes) else str(value)
        if self._fernet is None:
            return value
        return self._fernet.decrypt(value.encode("ascii")).decode("utf-8")

    def hash(self, value: Any) -> str:
        """Return an HMAC digest, or the original string when no key is configured."""
        value = str(value)
        if self._hash_key is None:
            return value
        return hmac.new(self._hash_key, value.encode("utf-8"), hashlib.sha256).hexdigest()


class WizardsHavenRedis:
    """Store wizard payloads and Phoenix Guard identifiers in Redis."""

    PAYLOAD_PADDING_MIN_FIELDS = 1
    PAYLOAD_PADDING_MAX_FIELDS = 3
    PAYLOAD_PADDING_VALUE_BYTES = 16
    REDIS_PADDING_TARGET = 10_000
    REDIS_PADDING_RANDOMNESS = 0.5

    def __init__(
        self,
        redis: Redis,
        namespace: str = "wizardshaven",
        encryption_key: str | bytes | None = None,
        payload_padding_min_fields: int = PAYLOAD_PADDING_MIN_FIELDS,
        payload_padding_max_fields: int = PAYLOAD_PADDING_MAX_FIELDS,
        payload_padding_value_bytes: int = PAYLOAD_PADDING_VALUE_BYTES,
        redis_padding_target: int = REDIS_PADDING_TARGET,
        redis_padding_randomness: float = REDIS_PADDING_RANDOMNESS,
    ):
        if payload_padding_min_fields < 0 or payload_padding_max_fields < payload_padding_min_fields:
            raise ValueError("invalid payload padding field range")
        if payload_padding_value_bytes < 1:
            raise ValueError("payload_padding_value_bytes must be greater than zero")
        if redis_padding_target < 0:
            raise ValueError("redis_padding_target must be zero or greater")
        if not 0 <= redis_padding_randomness <= 1:
            raise ValueError("redis_padding_randomness must be between zero and one")

        self.redis = redis
        self.namespace = namespace.rstrip(":")
        self._protego = ProtegoMaxima(encryption_key)
        self._encryption_enabled = encryption_key is not None

        self.payload_padding_min_fields = payload_padding_min_fields
        self.payload_padding_max_fields = payload_padding_max_fields
        self.payload_padding_value_bytes = payload_padding_value_bytes
        self.redis_padding_target = redis_padding_target
        self.redis_padding_randomness = redis_padding_randomness

        # Keep the workspace name readable; obscure only the Redis key names.
        self._redis_wizards_key = f"{self.namespace}:{self._protego.hash('wizards')}"
        self._redis_phoenix_guards_key = f"{self.namespace}:{self._protego.hash('phoenix-guards')}"

    def _enchant_payload(self, payload: dict[str, Any]) -> None:
        count = secrets.randbelow(
            self.payload_padding_max_fields - self.payload_padding_min_fields + 1
        ) + self.payload_padding_min_fields

        for _ in range(count):
            payload[f"_{secrets.token_hex(4)}"] = secrets.token_urlsafe(
                self.payload_padding_value_bytes
            )

    @staticmethod
    def _scourgify_payload(payload: dict[str, Any]) -> dict[str, Any]:
        """Remove internal metadata and padding from a payload."""
        return {
            key: value
            for key, value in payload.items()
            if not key.startswith("_") and key != "wizard_id"
        }

    def _redis_padding_count(self, current: int) -> int:
        target = self.redis_padding_target
        if not self._encryption_enabled or current >= target or not current:
            return 0

        progress = math.log1p(current) / math.log1p(target)
        randomness = random.uniform(
            1 - self.redis_padding_randomness,
            1 + self.redis_padding_randomness,
        )
        return min(target - current, max(1, math.ceil((target - current) * progress * randomness)))

    async def _pad_wizards(self) -> None:
        if not self._encryption_enabled or not self.redis_padding_target:
            return

        lock = self.redis.lock(f"{self._redis_wizards_key}:padding-lock", timeout=30, blocking_timeout=10)
        async with lock:
            current = await self.redis.hlen(self._redis_wizards_key)
            count = self._redis_padding_count(current)
            if not count:
                return

            records = {}
            for _ in range(count):
                padding_id = secrets.token_hex(32)
                payload = json.dumps({"_padding": True}, separators=(",", ":"))
                records[padding_id] = self._protego.encrypt(payload)

            await self.redis.hset(self._redis_wizards_key, mapping=records)

    async def _pad_phoenix_guards(self) -> None:
        if not self._encryption_enabled or not self.redis_padding_target:
            return

        lock = self.redis.lock(f"{self._redis_phoenix_guards_key}:padding-lock", timeout=30, blocking_timeout=10)
        async with lock:
            current = await self.redis.scard(self._redis_phoenix_guards_key)
            count = self._redis_padding_count(current)
            if count:
                await self.redis.sadd(
                    self._redis_phoenix_guards_key,
                    *(secrets.token_hex(32) for _ in range(count)),
                )

    async def save_wizard(self, wizard_id: Any, **fields: Any) -> None:
        """Create or replace a wizard record."""
        if any(key.startswith("_") for key in fields):
            raise ValueError("payload field names beginning with '_' are reserved")

        payload = dict(fields)
        payload["wizard_id"] = str(wizard_id)
        self._enchant_payload(payload)

        await self.redis.hset(
            self._redis_wizards_key,
            self._protego.hash(wizard_id),
            self._protego.encrypt(json.dumps(payload, ensure_ascii=False, separators=(",", ":"))),
        )
        await self._pad_wizards()

    async def get_wizard(self, wizard_id: Any) -> dict[str, Any] | None:
        """Return a wizard record without internal or padding fields."""
        value = await self.redis.hget(self._redis_wizards_key, self._protego.hash(wizard_id))
        if value is None:
            return None

        if isinstance(value, bytes):
            value = value.decode("ascii")
        payload = json.loads(self._protego.decrypt(value))
        return self._scourgify_payload(payload)

    async def delete_wizard(self, wizard_id: Any) -> bool:
        """Delete a wizard record and return whether it existed."""
        return bool(await self.redis.hdel(self._redis_wizards_key, self._protego.hash(wizard_id)))

    async def get_all_wizards(self) -> dict[str, dict[str, Any]]:
        """Return all wizard records keyed by their original identifiers."""
        records = await self.redis.hgetall(self._redis_wizards_key)
        result = {}

        for stored_id, value in records.items():
            value = value.decode("ascii") if isinstance(value, bytes) else value
            payload = json.loads(self._protego.decrypt(value))
            if payload.get("_padding"):
                continue
            wizard_id = payload.get("wizard_id", payload.get("_wizard_id", stored_id))
            result[str(wizard_id)] = self._scourgify_payload(payload)

        return result

    async def promote_to_phoenix_guard(self, identifier: Any) -> str:
        """Add an identifier to the Phoenix Guard set."""
        digest = self._protego.hash(identifier)
        await self.redis.sadd(self._redis_phoenix_guards_key, digest)
        await self._pad_phoenix_guards()
        return digest

    async def is_in_phoenix_guard(self, identifier: Any) -> bool:
        """Check whether an identifier belongs to the Phoenix Guard set."""
        return bool(
            await self.redis.sismember(
                self._redis_phoenix_guards_key,
                self._protego.hash(identifier),
            )
        )

    async def remove_phoenix_guard(self, identifier: Any) -> bool:
        """Remove an identifier from the Phoenix Guard set."""
        return bool(
            await self.redis.srem(
                self._redis_phoenix_guards_key,
                self._protego.hash(identifier),
            )
        )

    async def close(self) -> None:
        """Close the Redis connection pool."""
        await self.redis.aclose()

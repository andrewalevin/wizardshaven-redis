# wizardshaven-redis

Async Redis storage primitives for Wizards and Phoenix Guards.

## Installation

```bash
python -m pip install wizardshaven-redis
```

## Quick start

```python
import os

from redis.asyncio import Redis
from wizardshaven_redis import ProtegoMaxima, WizardsHavenRedis

async def main():
    redis = Redis.from_url("redis://localhost:6379/0", decode_responses=True)
    protego = ProtegoMaxima(encryption_key=os.environ["WIZARDS_HAVEN_KEY"])
    storage = WizardsHavenRedis(redis, namespace="my-app", protego=protego)

    await storage.save_wizard("wizard-42", name="Merlin", rank="archmage")
    wizard = await storage.get_wizard("wizard-42")

    await storage.promote_to_phoenix_guard("user-123")
    protected = await storage.is_in_phoenix_guard("user-123")

    await storage.close()
```

Generate a Fernet key with `ProtegoMaxima.generate_key()` and keep it outside
source control, for example in an environment variable or a secret manager.

## ProtegoMaxima

`ProtegoMaxima(encryption_key=None)` accepts one optional key. When supplied,
the same key initializes Fernet encryption and derives the HMAC key using
`HMAC-SHA256(encryption_key, b"phoenix-guards")`. When omitted, encryption is
disabled and identifier hashing is unavailable.

- `generate_key()`: generate a URL-safe Fernet key.
- `encrypt(value)` / `decrypt(value)`: encrypt/decrypt text.
- `hash(value)`: deterministic HMAC-SHA256 digest; requires the key.

## WizardsHavenRedis

- `save_wizard(wizard_id, **fields)`
- `get_wizard(wizard_id)`
- `get_all_wizards()`
- `delete_wizard(wizard_id)`
- `promote_to_phoenix_guard(identifier)`
- `is_in_phoenix_guard(identifier)`
- `remove_phoenix_guard(identifier)`
- `close()`

When a key is configured, wizard IDs are stored in Redis as HMAC digests and
wizard payloads are encrypted. The original ID is kept inside the encrypted
payload so `get_all_wizards()` can return records keyed by their original IDs.
Records stored with plain IDs by the previous version can still be read and
deleted.

Each wizard payload also receives 1–3 random internal fields. Their names begin
with `_`, and their values contain 16 random bytes. All fields beginning with
`_` are reserved and filtered from returned data; do not use that prefix for
application fields. Payload padding only obscures the visible structure when
encryption is disabled; it is not a substitute for encryption.

The optional `padding` argument on `WizardsHavenRedis` sets the minimum number
of opaque members maintained in the Phoenix Guard Redis set.

## Requirements

Python 3.11+, Redis 5+, and a running Redis server.

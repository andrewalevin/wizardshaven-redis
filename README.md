# wizardshaven-redis

Async Redis storage for Wizards and Phoenix Guards.

## Installation

```bash
python -m pip install wizardshaven-redis
```

## Quick start

```python
import os

from redis.asyncio import Redis
from wizardshaven_redis import WizardsHavenRedis

async def main():
    redis = Redis.from_url("redis://localhost:6379/0", decode_responses=True)
    storage = WizardsHavenRedis(
        redis,
        namespace="my-app",
        encryption_key=os.environ.get("WIZARDS_HAVEN_KEY"),
    )

    await storage.save_wizard("wizard-42", name="Merlin", rank="archmage")
    wizard = await storage.get_wizard("wizard-42")

    await storage.promote_to_phoenix_guard("user-123")
    protected = await storage.is_in_phoenix_guard("user-123")

    await storage.close()
```

Generate a Fernet key with `WizardsHavenRedis`'s helper class
`ProtegoMaxima.generate_key()`. Keep it outside source control, for example
in an environment variable or a secret manager.

## WizardsHavenRedis

Pass `encryption_key` to enable encryption and HMAC hashing. When omitted,
payloads and identifiers are stored without encryption or hashing, and Redis
padding is disabled.

- `save_wizard(wizard_id, **fields)`
- `get_wizard(wizard_id)`
- `get_all_wizards()`
- `delete_wizard(wizard_id)`
- `promote_to_phoenix_guard(identifier)`
- `is_in_phoenix_guard(identifier)`
- `remove_phoenix_guard(identifier)`
- `close()`

Any wizard ID can be passed; it is converted to `str`. The original ID is
always stored in the `wizard_id` payload field, whether encryption is enabled
or not. With an encryption key, the Redis hash field uses an HMAC digest and
the payload (including the original ID) is encrypted. This lets
`get_all_wizards()` recover the original identifiers without relying on the
hashed Redis field name. The `wizard_id` field is preserved in returned payloads.

The encryption key can be any string or bytes. Valid Fernet keys are used
directly for compatibility; any other value is converted to a SHA-256 digest
and URL-safe Base64 encoded to produce a valid Fernet key. Use the same input
key to access previously stored encrypted data.

With a key configured, Redis key suffixes are also HMAC-hashed. The workspace
namespace itself remains readable, for example
`my-app:<HMAC-of-wizards>`.

When encryption is enabled, each payload gets a random number of internal
padding fields. Their names begin with `_` and are filtered from returned data.
Without encryption, no padding fields are added. Fields beginning with `_` are
reserved for internal use.

### Redis padding

When encryption is enabled, both Redis collections receive random decoy
entries. The default target is 10,000 entries per collection. Padding grows
quickly when a collection is small, then tapers logarithmically as it
approaches the target. A random factor varies the amount added on each pass.
Decoy wizard records are encrypted and excluded from `get_all_wizards()`.

The target and random variation can be configured:

```python
storage = WizardsHavenRedis(
    redis,
    encryption_key=os.environ["WIZARDS_HAVEN_KEY"],
    redis_padding_target=10_000,
    redis_padding_randomness=0.5,
)
```

Set `redis_padding_target=0` to disable Redis collection padding while
keeping encryption enabled.

Payload padding defaults can also be changed per instance:

```python
storage = WizardsHavenRedis(
    redis,
    payload_padding_min_fields=1,
    payload_padding_max_fields=3,
    payload_padding_value_bytes=16,
)
```

## Requirements

Python 3.11+, Redis 5+, and a running Redis server.

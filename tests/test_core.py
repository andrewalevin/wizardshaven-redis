import hashlib
import hmac
import json

import fakeredis.aioredis
import pytest
from cryptography.fernet import Fernet

from wizardshaven_redis import ProtegoMaxima, WizardsHavenRedis


def test_encrypt_decrypt_roundtrip():
    protego = ProtegoMaxima(Fernet.generate_key())
    encrypted = protego.encrypt("secret")
    assert encrypted != "secret"
    assert protego.decrypt(encrypted) == "secret"


def test_key_derives_private_fernet_and_hash_key():
    key = Fernet.generate_key()
    protego = ProtegoMaxima(key)
    assert protego._fernet is not None
    assert protego._hash_key == hmac.new(key, b"phoenix-guards", hashlib.sha256).digest()
    assert not hasattr(protego, "fernet")
    assert not hasattr(protego, "hash_key")


def test_without_key_encrypt_decrypt_and_hash_are_passthrough():
    protego = ProtegoMaxima()
    assert protego.encrypt("value") == "value"
    assert protego.decrypt("value") == "value"
    assert protego.hash("wizard-1") == "wizard-1"
    assert protego.hash(123) == "123"


@pytest.mark.parametrize("key", ["my-simple-password", b"arbitrary-bytes", "ключ с пробелами"])
def test_arbitrary_encryption_keys_are_normalized(key):
    protego = ProtegoMaxima(key)
    encrypted = protego.encrypt("secret")

    assert encrypted != "secret"
    assert protego.decrypt(encrypted) == "secret"
    assert protego.hash("wizard-1") != "wizard-1"


def test_valid_fernet_key_remains_compatible():
    key = Fernet.generate_key()
    protego = ProtegoMaxima(key)
    assert protego._fernet.decrypt(protego.encrypt("secret").encode()) == b"secret"


def test_hash_is_stable_and_hex():
    protego = ProtegoMaxima(Fernet.generate_key())
    digest = protego.hash("wizard-1")
    assert digest == protego.hash("wizard-1")
    assert len(digest) == 64
    assert all(char in "0123456789abcdef" for char in digest)


@pytest.fixture
async def redis_client():
    client = fakeredis.aioredis.FakeRedis(decode_responses=True)
    yield client
    await client.aclose()


@pytest.mark.asyncio
async def test_workspace_key_names_are_private_and_hashed_but_namespace_is_not(redis_client):
    key = Fernet.generate_key()
    storage = WizardsHavenRedis(redis_client, namespace="my-workspace", encryption_key=key)

    assert storage._redis_wizards_key == f"my-workspace:{storage._protego.hash('wizards')}"
    assert storage._redis_phoenix_guards_key == f"my-workspace:{storage._protego.hash('phoenix-guards')}"
    assert storage.namespace == "my-workspace"
    assert not hasattr(storage, "protego")
    assert not hasattr(storage, "wizards_key")
    assert not hasattr(storage, "phoenix_guards_key")


@pytest.mark.asyncio
async def test_wizard_ids_and_payload_are_protected(redis_client):
    key = Fernet.generate_key()
    storage = WizardsHavenRedis(redis_client, encryption_key=key, redis_padding_target=0)

    await storage.save_wizard("wizard-42", name="Merlin", rank="archmage")

    records = await redis_client.hgetall(storage._redis_wizards_key)
    stored_id, encrypted_payload = next(iter(records.items()))
    assert stored_id == storage._protego.hash("wizard-42")

    payload = json.loads(storage._protego.decrypt(encrypted_payload))
    padding_fields = [key for key in payload if key.startswith("_")]
    assert payload["wizard_id"] == "wizard-42"
    assert storage.payload_padding_min_fields <= len(padding_fields) <= storage.payload_padding_max_fields

    assert await storage.get_wizard("wizard-42") == {
        "wizard_id": "wizard-42", "name": "Merlin", "rank": "archmage"
    }
    assert await storage.get_wizards() == [
        {"wizard_id": "wizard-42", "name": "Merlin", "rank": "archmage"}
    ]


@pytest.mark.asyncio
async def test_any_wizard_id_is_converted_to_string(redis_client):
    storage = WizardsHavenRedis(redis_client, encryption_key=Fernet.generate_key(), redis_padding_target=0)
    wizard_id = {"realm": "north", "number": 7}

    await storage.save_wizard(wizard_id, name="Merlin")

    assert await storage.get_wizard(wizard_id) == {"wizard_id": str(wizard_id), "name": "Merlin"}
    assert await storage.get_wizards() == [
        {"wizard_id": str(wizard_id), "name": "Merlin"}
    ]


@pytest.mark.asyncio
async def test_without_encryption_uses_plain_redis_keys_and_ids(redis_client):
    storage = WizardsHavenRedis(redis_client, namespace="workspace", redis_padding_target=100)
    await storage.save_wizard("wizard-1", name="Merlin")

    assert storage._redis_wizards_key == "workspace:wizards"
    assert await redis_client.hget(storage._redis_wizards_key, "wizard-1")
    assert await redis_client.hlen(storage._redis_wizards_key) == 1
    payload = json.loads(await redis_client.hget(storage._redis_wizards_key, "wizard-1"))
    assert payload["wizard_id"] == "wizard-1"
    assert await storage.get_wizard("wizard-1") == {"wizard_id": "wizard-1", "name": "Merlin"}
    assert await storage.get_wizards() == [
        {"wizard_id": "wizard-1", "name": "Merlin"}
    ]
    assert not any(key.startswith("_") for key in payload)


@pytest.mark.asyncio
async def test_payload_padding_can_be_configured(redis_client):
    storage = WizardsHavenRedis(
        redis_client,
        encryption_key=Fernet.generate_key(),
        payload_padding_min_fields=4,
        payload_padding_max_fields=4,
        payload_padding_value_bytes=32,
        redis_padding_target=0,
    )
    await storage.save_wizard("wizard-1", name="Merlin")

    encrypted_payload = await redis_client.hget(
        storage._redis_wizards_key,
        storage._protego.hash("wizard-1"),
    )
    payload = json.loads(storage._protego.decrypt(encrypted_payload))
    padding_fields = [key for key in payload if key.startswith("_")]
    assert len(padding_fields) == 4
    assert all(len(value) >= 40 for key, value in payload.items() if key.startswith("_"))


@pytest.mark.asyncio
async def test_payload_padding_fields_are_removed_from_results(redis_client):
    storage = WizardsHavenRedis(redis_client, encryption_key=Fernet.generate_key(), redis_padding_target=0)
    await storage.save_wizard("wizard-1", name="Merlin")
    assert await storage.get_wizard("wizard-1") == {"wizard_id": "wizard-1", "name": "Merlin"}


@pytest.mark.asyncio
async def test_payload_fields_starting_with_underscore_are_reserved(redis_client):
    storage = WizardsHavenRedis(redis_client)
    with pytest.raises(ValueError, match="reserved"):
        await storage.save_wizard("wizard-1", _internal="not allowed")


@pytest.mark.asyncio
async def test_redis_padding_grows_logarithmically_and_is_hidden(redis_client):
    storage = WizardsHavenRedis(
        redis_client,
        encryption_key=Fernet.generate_key(),
        redis_padding_target=100,
        redis_padding_randomness=0,
    )

    counts = []
    for wizard_id in ("wizard-1", "wizard-2", "wizard-3"):
        await storage.save_wizard(wizard_id, name="Merlin")
        counts.append(await redis_client.hlen(storage._redis_wizards_key))

    assert counts[0] > 1
    assert counts[0] < counts[1] < counts[2] <= 100
    assert counts[2] >= 90
    assert await storage.get_wizards() == [
        {"wizard_id": "wizard-1", "name": "Merlin"},
        {"wizard_id": "wizard-2", "name": "Merlin"},
        {"wizard_id": "wizard-3", "name": "Merlin"},
    ]

    await storage.promote_to_phoenix_guard("user-1")
    guard_count = await redis_client.scard(storage._redis_phoenix_guards_key)
    assert 1 < guard_count <= 100
    assert await storage.is_in_phoenix_guard("user-1")


@pytest.mark.asyncio
async def test_phoenix_guard_api_works_with_and_without_encryption(redis_client):
    storage = WizardsHavenRedis(
        redis_client,
        encryption_key=Fernet.generate_key(),
        redis_padding_target=0,
    )
    await storage.promote_to_phoenix_guard("user-123")
    assert await storage.is_in_phoenix_guard("user-123")
    assert await storage.remove_phoenix_guard("user-123")
    assert not await storage.is_in_phoenix_guard("user-123")

    plain_storage = WizardsHavenRedis(redis_client, namespace="plain")
    await plain_storage.promote_to_phoenix_guard("user-plain")
    assert await plain_storage.is_in_phoenix_guard("user-plain")


@pytest.mark.asyncio
async def test_invalid_padding_configuration(redis_client):
    with pytest.raises(ValueError):
        WizardsHavenRedis(redis_client, payload_padding_min_fields=4, payload_padding_max_fields=2)
    with pytest.raises(ValueError):
        WizardsHavenRedis(redis_client, payload_padding_value_bytes=0)
    with pytest.raises(ValueError):
        WizardsHavenRedis(redis_client, redis_padding_target=-1)
    with pytest.raises(ValueError):
        WizardsHavenRedis(redis_client, redis_padding_randomness=1.1)

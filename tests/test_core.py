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


def test_key_derives_fernet_and_hash_key():
    key = Fernet.generate_key()
    protego = ProtegoMaxima(key)
    assert protego.fernet is not None
    assert protego.hash_key == hmac.new(key, b"phoenix-guards", hashlib.sha256).digest()


def test_without_key_encrypt_decrypt_and_hash_are_passthrough():
    protego = ProtegoMaxima()
    assert protego.encrypt("value") == "value"
    assert protego.decrypt("value") == "value"
    assert protego.hash("wizard-1") == "wizard-1"
    assert protego.hash(123) == "123"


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
async def test_workspace_key_names_are_hashed_but_namespace_is_not(redis_client):
    protego = ProtegoMaxima(Fernet.generate_key())
    storage = WizardsHavenRedis(redis_client, namespace="my-workspace", protego=protego)

    assert storage.wizards_key == f"my-workspace:{protego.hash('wizards')}"
    assert storage.phoenix_guards_key == f"my-workspace:{protego.hash('phoenix-guards')}"
    assert storage.namespace == "my-workspace"


@pytest.mark.asyncio
async def test_wizard_ids_and_payload_are_protected(redis_client):
    protego = ProtegoMaxima(Fernet.generate_key())
    storage = WizardsHavenRedis(redis_client, protego=protego)

    await storage.save_wizard("wizard-42", name="Merlin", rank="archmage")

    records = await redis_client.hgetall(storage.wizards_key)
    stored_id, encrypted_payload = next(iter(records.items()))
    assert stored_id == protego.hash("wizard-42")

    payload = json.loads(protego.decrypt(encrypted_payload))
    padding_fields = [key for key in payload if key.startswith("_")]
    assert payload["wizard_id"] == "wizard-42"
    assert storage.payload_padding_min_fields <= len(padding_fields) <= storage.payload_padding_max_fields

    assert await storage.get_wizard("wizard-42") == {"name": "Merlin", "rank": "archmage"}
    assert await storage.get_all_wizards() == {
        "wizard-42": {"name": "Merlin", "rank": "archmage"}
    }


@pytest.mark.asyncio
async def test_any_wizard_id_is_converted_to_string(redis_client):
    storage = WizardsHavenRedis(redis_client, protego=ProtegoMaxima(Fernet.generate_key()))
    wizard_id = {"realm": "north", "number": 7}

    await storage.save_wizard(wizard_id, name="Merlin")

    assert await storage.get_wizard(wizard_id) == {"name": "Merlin"}
    assert str(wizard_id) in await storage.get_all_wizards()


@pytest.mark.asyncio
async def test_without_encryption_uses_plain_redis_keys_and_ids(redis_client):
    storage = WizardsHavenRedis(redis_client, namespace="workspace")
    await storage.save_wizard("wizard-1", name="Merlin")

    assert storage.wizards_key == "workspace:wizards"
    assert await redis_client.hget(storage.wizards_key, "wizard-1")
    assert await storage.get_wizard("wizard-1") == {"name": "Merlin"}


@pytest.mark.asyncio
async def test_payload_padding_can_be_configured(redis_client):
    storage = WizardsHavenRedis(
        redis_client,
        payload_padding_min_fields=4,
        payload_padding_max_fields=4,
        payload_padding_value_bytes=32,
    )
    await storage.save_wizard("wizard-1", name="Merlin")

    payload = json.loads(await redis_client.hget(storage.wizards_key, "wizard-1"))
    padding_fields = [key for key in payload if key.startswith("_")]
    assert len(padding_fields) == 4
    assert all(len(value) >= 40 for key, value in payload.items() if key.startswith("_"))


@pytest.mark.asyncio
async def test_payload_padding_fields_are_removed_from_results(redis_client):
    storage = WizardsHavenRedis(redis_client)
    await storage.save_wizard("wizard-1", name="Merlin")
    assert await storage.get_wizard("wizard-1") == {"name": "Merlin"}


@pytest.mark.asyncio
async def test_payload_fields_starting_with_underscore_are_reserved(redis_client):
    storage = WizardsHavenRedis(redis_client)
    with pytest.raises(ValueError, match="reserved"):
        await storage.save_wizard("wizard-1", _internal="not allowed")


@pytest.mark.asyncio
async def test_phoenix_guard_api_works_with_and_without_encryption(redis_client):
    storage = WizardsHavenRedis(
        redis_client,
        protego=ProtegoMaxima(Fernet.generate_key()),
    )
    await storage.promote_to_phoenix_guard("user-123")
    assert await storage.is_in_phoenix_guard("user-123")
    assert await storage.remove_phoenix_guard("user-123")
    assert not await storage.is_in_phoenix_guard("user-123")

    plain_storage = WizardsHavenRedis(redis_client, namespace="plain")
    await plain_storage.promote_to_phoenix_guard("user-plain")
    assert await plain_storage.is_in_phoenix_guard("user-plain")


@pytest.mark.asyncio
async def test_invalid_payload_padding_configuration(redis_client):
    with pytest.raises(ValueError):
        WizardsHavenRedis(redis_client, payload_padding_min_fields=4, payload_padding_max_fields=2)
    with pytest.raises(ValueError):
        WizardsHavenRedis(redis_client, payload_padding_value_bytes=0)

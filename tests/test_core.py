import hashlib
import hmac
import json

import fakeredis.aioredis
import pytest
from cryptography.fernet import Fernet

from wizardshaven_redis import ProtegoMaxima, WizardsHavenRedis


def test_encrypt_decrypt_roundtrip():
    key = Fernet.generate_key()
    protego = ProtegoMaxima(encryption_key=key)
    encrypted = protego.encrypt("secret")
    assert encrypted != "secret"
    assert protego.decrypt(encrypted) == "secret"


def test_single_key_derives_fernet_and_hash_key():
    key = Fernet.generate_key()
    protego = ProtegoMaxima(encryption_key=key)
    assert protego.fernet is not None
    assert protego.hash_key == hmac.new(key, b"phoenix-guards", hashlib.sha256).digest()


def test_plaintext_when_encryption_is_disabled():
    protego = ProtegoMaxima()
    assert protego.fernet is None
    assert protego.hash_key is None
    assert protego.encrypt("value") == "value"
    assert protego.decrypt("value") == "value"


def test_hash_requires_encryption_key():
    with pytest.raises(ValueError, match="encryption_key"):
        ProtegoMaxima().hash("wizard-1")


def test_hash_is_stable_and_hex():
    protego = ProtegoMaxima(encryption_key=Fernet.generate_key())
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
async def test_wizard_ids_are_hashed_and_payload_is_filtered(redis_client):
    protego = ProtegoMaxima(encryption_key=Fernet.generate_key())
    storage = WizardsHavenRedis(redis_client, protego=protego)

    await storage.save_wizard("wizard-42", name="Merlin", rank="archmage")

    records = await redis_client.hgetall(storage.wizards_key)
    assert len(records) == 1
    stored_id, encrypted_payload = next(iter(records.items()))
    assert stored_id != "wizard-42"
    assert stored_id == protego.hash("wizard-42")

    payload = json.loads(protego.decrypt(encrypted_payload))
    padding_fields = [key for key in payload if key.startswith("_") and key != "_wizard_id"]
    assert payload["_wizard_id"] == "wizard-42"
    assert storage.PAYLOAD_PADDING_MIN_FIELDS <= len(padding_fields) <= storage.PAYLOAD_PADDING_MAX_FIELDS

    assert await storage.get_wizard("wizard-42") == {"name": "Merlin", "rank": "archmage"}
    assert await storage.get_all_wizards() == {
        "wizard-42": {"name": "Merlin", "rank": "archmage"}
    }


@pytest.mark.asyncio
async def test_wizard_id_can_be_integer(redis_client):
    storage = WizardsHavenRedis(
        redis_client,
        protego=ProtegoMaxima(encryption_key=Fernet.generate_key()),
    )
    await storage.save_wizard(123, name="Merlin")
    assert await storage.get_wizard(123) == {"name": "Merlin"}
    assert await storage.get_all_wizards() == {"123": {"name": "Merlin"}}


@pytest.mark.asyncio
async def test_plain_id_records_remain_readable_for_migration(redis_client):
    protego = ProtegoMaxima(encryption_key=Fernet.generate_key())
    storage = WizardsHavenRedis(redis_client, protego=protego)
    legacy_payload = protego.encrypt(json.dumps({"name": "Legacy Merlin"}))
    await redis_client.hset(storage.wizards_key, "legacy-1", legacy_payload)

    assert await storage.get_wizard("legacy-1") == {"name": "Legacy Merlin"}
    assert await storage.delete_wizard("legacy-1")


@pytest.mark.asyncio
async def test_payload_fields_starting_with_underscore_are_reserved(redis_client):
    storage = WizardsHavenRedis(redis_client)
    with pytest.raises(ValueError, match="reserved"):
        await storage.save_wizard("wizard-1", _internal="not allowed")


@pytest.mark.asyncio
async def test_phoenix_guard_api(redis_client):
    storage = WizardsHavenRedis(
        redis_client,
        protego=ProtegoMaxima(encryption_key=Fernet.generate_key()),
    )
    digest = await storage.promote_to_phoenix_guard("user-123")
    assert digest == storage.protego.hash("user-123")
    assert await storage.is_in_phoenix_guard("user-123")
    assert await storage.remove_phoenix_guard("user-123")
    assert not await storage.is_in_phoenix_guard("user-123")


@pytest.mark.asyncio
async def test_phoenix_guards_require_key(redis_client):
    storage = WizardsHavenRedis(redis_client)
    with pytest.raises(ValueError, match="encryption_key"):
        await storage.promote_to_phoenix_guard("user-123")
    with pytest.raises(ValueError, match="encryption_key"):
        await storage.is_in_phoenix_guard("user-123")

@pytest.mark.asyncio
async def test_invalid_identifiers_are_rejected(redis_client):
    storage = WizardsHavenRedis(
        redis_client,
        protego=ProtegoMaxima(encryption_key=Fernet.generate_key()),
    )
    with pytest.raises(ValueError):
        await storage.save_wizard(-1, name="Invalid")
    with pytest.raises(TypeError):
        await storage.save_wizard(True, name="Invalid")
    with pytest.raises(ValueError):
        await storage.promote_to_phoenix_guard("")
    with pytest.raises(ValueError):
        await storage.is_in_phoenix_guard(-1)


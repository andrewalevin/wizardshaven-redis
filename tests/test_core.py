import pytest
from cryptography.fernet import Fernet, InvalidToken

from wizardshaven_redis import ProtegoMaxima


def test_encrypt_decrypt_roundtrip():
    protego = ProtegoMaxima(encryption_key=Fernet.generate_key())
    encrypted = protego.encrypt("secret")
    assert encrypted != "secret"
    assert protego.decrypt(encrypted) == "secret"


def test_plaintext_when_encryption_disabled():
    protego = ProtegoMaxima()
    assert protego.encrypt("value") == "value"
    assert protego.decrypt("value") == "value"


def test_hash_is_stable_and_hex():
    protego = ProtegoMaxima(hash_key="test-key")
    digest = protego.hash("wizard-1")
    assert digest == protego.hash("wizard-1")
    assert len(digest) == 64
    assert all(c in "0123456789abcdef" for c in digest)


def test_hash_requires_key():
    with pytest.raises(ValueError):
        ProtegoMaxima().hash("wizard-1")


def test_different_hash_keys_produce_different_digests():
    assert ProtegoMaxima(hash_key="one").hash("id") != ProtegoMaxima(hash_key="two").hash("id")

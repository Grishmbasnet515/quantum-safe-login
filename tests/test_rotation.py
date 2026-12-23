"""Crypto-agility: change keys and algorithms without logging anyone out."""

import dataclasses
import os
import time

import pytest

from pqlogin import keystore, tokens
from pqlogin.config import Settings
from pqlogin.keystore import KeyStore, KeyStoreError


def test_migrate_from_es256_without_logout(tmp_path):
    settings = Settings(data_dir=tmp_path)
    store = KeyStore(settings)
    store.init("ES256")
    old = tokens.issue(store, settings, "alice", ["user"])

    store.rotate("ML-DSA-65")
    new = tokens.issue(store, settings, "alice", ["user"])

    assert tokens.verify(store, settings, old)["sub"] == "alice"
    assert tokens.verify(store, settings, new)["sub"] == "alice"
    assert store.active()["alg"] == "ML-DSA-65"


def test_old_key_disappears_after_grace_period(store, settings, monkeypatch):
    old_kid = store.active()["kid"]
    store.rotate()
    assert store.find(old_kid)
    later = time.time() + settings.token_lifetime + settings.leeway + 1
    monkeypatch.setattr(keystore.time, "time", lambda: later)
    assert store.find(old_kid) is None


def test_emergency_rotation_kills_existing_tokens(store, settings):
    token = tokens.issue(store, settings, "alice", ["user"])
    store.rotate(emergency=True)
    with pytest.raises(tokens.InvalidToken, match="unknown or retired"):
        tokens.verify(store, settings, token)


def test_running_server_notices_a_rotation(store, settings):
    server_view = KeyStore(settings)
    before = server_view.active()["kid"]
    store.rotate()
    assert server_view.active()["kid"] != before


def test_policy_refuses_classical_tokens_and_keys(tmp_path):
    settings = Settings(data_dir=tmp_path)
    store = KeyStore(settings)
    store.init("ES256")
    token = tokens.issue(store, settings, "alice", ["user"])
    store.rotate("ML-DSA-65")

    strict = dataclasses.replace(settings, accepted_algs=frozenset({"ML-DSA-65"}))
    strict_store = KeyStore(strict)
    with pytest.raises(tokens.InvalidToken):
        tokens.verify(strict_store, strict, token)
    with pytest.raises(KeyStoreError):
        strict_store.rotate("ES256")
    assert [k["alg"] for k in strict_store.public_jwks()["keys"]] == ["ML-DSA-65"]


def test_init_does_not_overwrite_keys(store):
    with pytest.raises(KeyStoreError):
        store.init("ML-DSA-65")


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_key_file_is_private(store, settings):
    assert settings.keys_file.stat().st_mode & 0o077 == 0

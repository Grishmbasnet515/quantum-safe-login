"""Each test is an attack that must fail."""

import base64
import hashlib
import hmac
import json
import time

import pytest

from pqlogin import tokens
from pqlogin.keystore import KeyStore, generate_key


def b64(data) -> str:
    if not isinstance(data, bytes):
        data = json.dumps(data).encode()
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def forge(key, header, claims) -> str:
    """Sign anything with any key, without our own safety checks."""
    signing_input = f"{b64(header)}.{b64(claims)}".encode()
    private = key.get_op_key("sign")
    return f"{signing_input.decode()}.{b64(private.sign(signing_input))}"


@pytest.fixture
def good(store, settings):
    return tokens.issue(store, settings, "alice", ["user"])


@pytest.fixture
def refused(store, settings):
    def check(token, reason=None):
        with pytest.raises(tokens.InvalidToken, match=reason):
            tokens.verify(store, settings, token)

    return check


def parts(token):
    h, c, s = token.split(".")
    return json.loads(unb64(h)), json.loads(unb64(c)), s


def test_forge_helper_makes_valid_tokens(store, settings, good):
    """Without this, the tests below could pass because forge() is broken."""
    header, claims, _ = parts(good)
    assert tokens.verify(store, settings, forge(store.active(), header, claims))


def test_changed_claims(good, refused):
    header, claims, sig = parts(good)
    claims["roles"] = ["admin"]
    refused(f"{b64(header)}.{b64(claims)}.{sig}")


def test_changed_signature(good, refused):
    h, c, s = good.split(".")
    raw = bytearray(unb64(s))
    raw[100] ^= 1
    refused(f"{h}.{c}.{b64(bytes(raw))}")


@pytest.mark.parametrize("alg", ["none", "None", "NONE", ""])
def test_alg_none(good, refused, alg):
    header, claims, _ = parts(good)
    header["alg"] = alg
    refused(f"{b64(header)}.{b64(claims)}.")


def test_hmac_with_public_key(store, good, refused):
    """Algorithm confusion: use the public key as an HMAC secret."""
    header, claims, _ = parts(good)
    header["alg"] = "HS256"
    msg = f"{b64(header)}.{b64(claims)}"
    secret = unb64(store.active().export_public(as_dict=True)["pub"])
    refused(f"{msg}.{b64(hmac.new(secret, msg.encode(), hashlib.sha256).digest())}")


def test_downgrade_to_smaller_parameter_set(good, refused):
    header, claims, _ = parts(good)
    header["alg"] = "ML-DSA-44"
    refused(forge(generate_key("ML-DSA-44"), header, claims), "does not match key")


def test_unknown_key(good, refused):
    header, claims, _ = parts(good)
    attacker = generate_key("ML-DSA-65")
    header["kid"] = attacker["kid"]
    refused(forge(attacker, header, claims), "unknown or retired")


def test_attacker_key_with_our_kid(good, refused):
    header, claims, _ = parts(good)
    refused(forge(generate_key("ML-DSA-65"), header, claims))


def test_key_embedded_in_header(good, refused):
    header, claims, _ = parts(good)
    attacker = generate_key("ML-DSA-65")
    header["jwk"] = attacker.export_public(as_dict=True)
    refused(forge(attacker, header, claims), "unexpected header")


@pytest.mark.parametrize(
    "change",
    [
        {"exp": int(time.time()) - 3600},
        {"nbf": int(time.time()) + 3600},
        {"iss": "https://evil.example"},
        {"aud": "another-service"},
    ],
    ids=["expired", "not yet valid", "wrong issuer", "wrong audience"],
)
def test_bad_claims_with_valid_signature(store, good, refused, change):
    header, claims, _ = parts(good)
    refused(forge(store.active(), header, claims | change))


@pytest.mark.parametrize("missing", ["iss", "aud", "sub", "roles", "iat", "nbf", "exp", "jti"])
def test_missing_claim(store, good, refused, missing):
    header, claims, _ = parts(good)
    del claims[missing]
    refused(forge(store.active(), header, claims))


@pytest.mark.parametrize("junk", ["", ".", "..", "a.b.c", "{}", "null", "é.é.é", "A" * 20_000])
def test_garbage(refused, junk):
    refused(junk)


@pytest.mark.parametrize("kid", [None, 1, [], {}])
def test_strange_kid(store, good, refused, kid):
    header, claims, _ = parts(good)
    header["kid"] = kid
    refused(forge(store.active(), header, claims))


def test_token_from_another_deployment(good, settings, tmp_path):
    other_settings = type(settings)(data_dir=tmp_path / "other")
    other = KeyStore(other_settings)
    other.init("ML-DSA-65")
    with pytest.raises(tokens.InvalidToken):
        tokens.verify(other, other_settings, good)

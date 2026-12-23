"""Check the token format against RFC 9964, without going through jwcrypto."""

import base64
import hashlib
import json

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa

from pqlogin import tokens
from pqlogin.keystore import KeyStore, generate_key

SIZES = {  # FIPS 204: public key and signature size in bytes
    "ML-DSA-44": (1312, 2420, mldsa.MLDSA44PublicKey),
    "ML-DSA-65": (1952, 3309, mldsa.MLDSA65PublicKey),
    "ML-DSA-87": (2592, 4627, mldsa.MLDSA87PublicKey),
}


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


@pytest.mark.parametrize("alg", SIZES)
def test_key_and_signature_format(alg, settings):
    pub_size, sig_size, public_class = SIZES[alg]
    store = KeyStore(settings)
    store.init(alg)
    public = store.public_jwks()["keys"][0]
    assert public["kty"] == "AKP"
    assert public["alg"] == alg
    assert len(unb64(public["pub"])) == pub_size

    token = tokens.issue(store, settings, "alice", ["user"])
    signing_input, sig = token.rsplit(".", 1)
    assert len(unb64(sig)) == sig_size
    # An independent verifier needs only the published key.
    public_class.from_public_bytes(unb64(public["pub"])).verify(unb64(sig), signing_input.encode())


@pytest.mark.parametrize("alg", SIZES)
def test_private_key_is_the_32_byte_seed(alg):
    assert len(unb64(generate_key(alg).export(as_dict=True)["priv"])) == 32


def test_kid_is_the_rfc7638_thumbprint():
    key = generate_key("ML-DSA-65").export_public(as_dict=True)
    canonical = json.dumps(
        {"alg": key["alg"], "kty": key["kty"], "pub": key["pub"]}, separators=(",", ":")
    )
    digest = hashlib.sha256(canonical.encode()).digest()
    assert unb64(key["kid"]) == digest

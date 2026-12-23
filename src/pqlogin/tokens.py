"""Issuing and checking access tokens (signed JWTs)."""

import json
import time
import uuid

from jwcrypto import jws, jwt
from jwcrypto.common import JWException

from .config import Settings
from .keystore import KeyStore

# The largest ML-DSA signature (ML-DSA-87) is 6,170 characters in base64url,
# so this leaves room for claims and still stops oversized input early.
MAX_TOKEN_CHARS = 16_384


class InvalidToken(Exception):
    """The message is for logs. Clients only ever see 'invalid token'."""


def issue(store: KeyStore, settings: Settings, subject: str, roles: list[str]) -> str:
    key = store.active()
    now = int(time.time())
    token = jwt.JWT(
        header={"alg": key["alg"], "typ": "JWT", "kid": key["kid"]},
        claims={
            "iss": settings.issuer,
            "aud": settings.audience,
            "sub": subject,
            "roles": roles,
            "iat": now,
            "nbf": now,
            "exp": now + settings.token_lifetime,
            "jti": str(uuid.uuid4()),
        },
        algs=[key["alg"]],
    )
    token.make_signed_token(key)
    return token.serialize()


def verify(store: KeyStore, settings: Settings, raw: str) -> dict:
    """Return the claims of a valid token, or raise InvalidToken."""
    if len(raw) > MAX_TOKEN_CHARS:
        raise InvalidToken("too long")
    try:
        # 1. Read the header. Nothing in it is trusted yet.
        parsed = jws.JWS()
        parsed.deserialize(raw)
        header = parsed.jose_header
        # Only these three fields are allowed. That refuses jwk, jku and x5u,
        # which attackers use to make a server verify with *their* key.
        if set(header) != {"alg", "typ", "kid"} or header["typ"] != "JWT":
            raise InvalidToken("unexpected header")

        # 2. The key comes from our store, never from the token.
        key = store.find(header["kid"])
        if key is None:
            raise InvalidToken("unknown or retired key")

        # 3. The key decides the algorithm. The header only has to agree, so
        #    changing "alg" cannot pick a weaker check (algorithm confusion).
        if header["alg"] != key["alg"]:
            raise InvalidToken("algorithm does not match key")

        # 4. Signature, then claims. None means "must be present"; exp and nbf
        #    are compared with the clock.
        token = jwt.JWT(
            algs=[key["alg"]],
            check_claims={
                "iss": settings.issuer,
                "aud": settings.audience,
                "sub": None,
                "roles": None,
                "iat": None,
                "nbf": None,
                "exp": None,
                "jti": None,
            },
        )
        token.leeway = settings.leeway
        token.deserialize(raw, key)
        return json.loads(token.claims)
    except (JWException, ValueError, TypeError, KeyError) as e:
        raise InvalidToken(f"{type(e).__name__}: {e}") from e

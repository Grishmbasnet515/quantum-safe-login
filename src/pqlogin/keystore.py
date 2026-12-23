"""Signing keys: creation, storage and rotation.

One key is active and signs new tokens. After a rotation the old key stays
published until every token it signed has expired, so nobody is logged out.

Keys are stored unencrypted in a file readable only by its owner. That is
fine for a demo. A real deployment would keep them in an HSM or a KMS.
"""

import json
import os
import tempfile
import threading
import time

from jwcrypto import jwk

from .config import SUPPORTED_ALGS, Settings


class KeyStoreError(Exception):
    pass


def generate_key(alg: str) -> jwk.JWK:
    if alg not in SUPPORTED_ALGS:
        raise KeyStoreError(f"unsupported algorithm {alg!r}")
    if alg == "ES256":
        key = jwk.JWK.generate(kty="EC", crv="P-256", alg=alg, use="sig")
    else:
        key = jwk.JWK.generate(kty="AKP", alg=alg, use="sig")
    key["kid"] = key.thumbprint()  # RFC 7638: the key ID is a hash of the public key
    return key


class KeyStore:
    def __init__(self, settings: Settings):
        self._settings = settings
        self._path = settings.keys_file
        self._lock = threading.Lock()
        self._stamp: tuple | None = None
        self._active = ""
        self._keys: dict[str, tuple[jwk.JWK, float | None]] = {}

    # --- reading ---

    def active(self) -> jwk.JWK:
        """The key that signs new tokens."""
        with self._lock:
            self._refresh()
            key = self._keys[self._active][0]
        if key["alg"] not in self._settings.accepted_algs:
            raise KeyStoreError(f"active key uses {key['alg']}, which the policy refuses")
        return key

    def find(self, kid: str) -> jwk.JWK | None:
        """A key that may still verify tokens, or None."""
        return self._usable().get(kid)

    def public_jwks(self) -> dict:
        """The public half of every usable key, for /.well-known/jwks.json."""
        return {"keys": [k.export_public(as_dict=True) for k in self._usable().values()]}

    def _usable(self) -> dict[str, jwk.JWK]:
        now = time.time()
        with self._lock:
            self._refresh()
            return {
                kid: key
                for kid, (key, retire_at) in self._keys.items()
                if (retire_at is None or now < retire_at)
                and key["alg"] in self._settings.accepted_algs
            }

    # --- changing ---

    def init(self, alg: str) -> jwk.JWK:
        if self._path.exists():
            raise KeyStoreError(f"{self._path} already exists; use rotate instead")
        self._check_policy(alg)
        key = generate_key(alg)
        self._save(key["kid"], {key["kid"]: (key, None)})
        return key

    def rotate(self, alg: str | None = None, emergency: bool = False) -> jwk.JWK:
        """Make a new active key, optionally with a different algorithm.

        emergency=True drops all old keys at once. Use it when a key may have
        leaked: every token issued so far stops working.
        """
        with self._lock:
            self._refresh()
            old_active, old_keys = self._active, dict(self._keys)
        alg = alg or old_keys[old_active][0]["alg"]
        self._check_policy(alg)
        key = generate_key(alg)
        now = time.time()
        keep: dict[str, tuple[jwk.JWK, float | None]] = {}
        if not emergency:
            grace = self._settings.token_lifetime + self._settings.leeway
            for kid, (old, retire_at) in old_keys.items():
                retire_at = now + grace if retire_at is None else retire_at
                if now < retire_at:
                    keep[kid] = (old, retire_at)
        self._save(key["kid"], {key["kid"]: (key, None), **keep})
        return key

    def _check_policy(self, alg: str) -> None:
        if alg not in self._settings.accepted_algs:
            raise KeyStoreError(f"{alg} is not in the accepted algorithms")

    # --- file handling ---

    def _refresh(self) -> None:
        """Reload if the file changed, so a CLI rotation reaches a running server."""
        try:
            st = self._path.stat()
        except FileNotFoundError:
            raise KeyStoreError(f"{self._path} not found; run 'pqlogin init' first") from None
        stamp = (st.st_mtime_ns, st.st_size, st.st_ino)
        if stamp == self._stamp:
            return
        data = json.loads(self._path.read_text())
        self._keys = {e["jwk"]["kid"]: (jwk.JWK(**e["jwk"]), e["retire_at"]) for e in data["keys"]}
        self._active = data["active"]
        self._stamp = stamp

    def _save(self, active: str, keys: dict) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        data = {
            "active": active,
            "keys": [
                {"jwk": k.export(as_dict=True), "retire_at": retire_at}
                for k, retire_at in keys.values()
            ],
        }
        # Write a new private file, then swap it in, so readers never see half a file.
        fd, tmp = tempfile.mkstemp(dir=self._path.parent)  # mkstemp creates it as 0600
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
        os.replace(tmp, self._path)

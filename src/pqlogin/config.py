"""Settings, read from environment variables."""

import os
from dataclasses import dataclass, field
from pathlib import Path

SUPPORTED_ALGS = ("ES256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
DEFAULT_ALG = "ML-DSA-65"


@dataclass(frozen=True)
class Settings:
    data_dir: Path = Path("data")
    issuer: str = "http://localhost:8000"
    audience: str = "pq-login-demo"
    token_lifetime: int = 600  # seconds
    leeway: int = 30  # seconds of clock difference we tolerate
    # Policy: tokens signed with any other algorithm are refused, even if we
    # still hold a key for it. Remove ES256 here to finish a migration.
    accepted_algs: frozenset[str] = field(default_factory=lambda: frozenset(SUPPORTED_ALGS))

    def __post_init__(self) -> None:
        unknown = self.accepted_algs - set(SUPPORTED_ALGS)
        if unknown or not self.accepted_algs:
            raise ValueError(f"accepted_algs must be chosen from {SUPPORTED_ALGS}")

    @property
    def keys_file(self) -> Path:
        return self.data_dir / "keys.json"

    @property
    def users_file(self) -> Path:
        return self.data_dir / "users.db"

    @classmethod
    def from_env(cls) -> "Settings":
        env = os.environ
        algs = env.get("PQLOGIN_ACCEPTED_ALGS", ",".join(SUPPORTED_ALGS))
        return cls(
            data_dir=Path(env.get("PQLOGIN_DATA_DIR", "data")),
            issuer=env.get("PQLOGIN_ISSUER", cls.issuer),
            audience=env.get("PQLOGIN_AUDIENCE", cls.audience),
            token_lifetime=int(env.get("PQLOGIN_TOKEN_LIFETIME", cls.token_lifetime)),
            accepted_algs=frozenset(a.strip() for a in algs.split(",") if a.strip()),
        )

"""User accounts in SQLite, with passwords hashed by Argon2id."""

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError

ROLES = ("user", "admin")
MIN_PASSWORD = 12
MAX_PASSWORD = 128


@dataclass(frozen=True)
class User:
    name: str
    roles: list[str]


class UserStore:
    def __init__(self, path: Path):
        self._path = path
        self._hasher = PasswordHasher()
        # Checked when the username does not exist, so that a login attempt
        # takes the same time and does not reveal which usernames are real.
        self._dummy_hash = self._hasher.hash("no such user")
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self._db() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS users"
                " (name TEXT PRIMARY KEY, password_hash TEXT NOT NULL, roles TEXT NOT NULL)"
            )

    @contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self._path)
        try:
            with db:  # commit, or roll back on error
                yield db
        finally:
            db.close()

    def add(self, name: str, password: str, roles: list[str]) -> None:
        if not name or len(name) > 64 or not name.isprintable():
            raise ValueError("username must be 1 to 64 printable characters")
        if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
            raise ValueError(f"password must be {MIN_PASSWORD} to {MAX_PASSWORD} characters")
        if not set(roles) <= set(ROLES):
            raise ValueError(f"roles must be chosen from {ROLES}")
        try:
            with self._db() as db:
                db.execute(
                    "INSERT INTO users VALUES (?, ?, ?)",
                    (name, self._hasher.hash(password), json.dumps(sorted(set(roles)))),
                )
        except sqlite3.IntegrityError:
            raise ValueError(f"user {name!r} already exists") from None

    def authenticate(self, name: str, password: str) -> User | None:
        with self._db() as db:
            row = db.execute(
                "SELECT password_hash, roles FROM users WHERE name = ?", (name,)
            ).fetchone()
        try:
            self._hasher.verify(row[0] if row else self._dummy_hash, password)
        except VerificationError:
            return None
        return User(name, json.loads(row[1])) if row else None

    def list(self) -> list[User]:
        with self._db() as db:
            rows = db.execute("SELECT name, roles FROM users ORDER BY name").fetchall()
        return [User(name, json.loads(roles)) for name, roles in rows]

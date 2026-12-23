import pytest
from fastapi.testclient import TestClient

from pqlogin.app import create_app
from pqlogin.config import Settings
from pqlogin.keystore import KeyStore
from pqlogin.users import UserStore

PASSWORD = "correct horse battery"


@pytest.fixture
def settings(tmp_path):
    return Settings(data_dir=tmp_path / "data")


@pytest.fixture
def store(settings):
    store = KeyStore(settings)
    store.init("ML-DSA-65")
    return store


@pytest.fixture
def client(settings, store):
    users = UserStore(settings.users_file)
    users.add("alice", PASSWORD, ["user"])
    users.add("root", PASSWORD, ["admin", "user"])
    return TestClient(create_app(settings))


@pytest.fixture
def login(client):
    def _login(name="alice"):
        r = client.post("/login", json={"username": name, "password": PASSWORD})
        assert r.status_code == 200, r.text
        return {"Authorization": f"Bearer {r.json()['access_token']}"}

    return _login

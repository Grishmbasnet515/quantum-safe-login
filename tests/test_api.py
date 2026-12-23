def test_login_and_me(client, login):
    r = client.get("/me", headers=login())
    assert r.status_code == 200
    assert r.json()["username"] == "alice"


def test_wrong_password_and_unknown_user_look_the_same(client):
    a = client.post("/login", json={"username": "alice", "password": "wrong"})
    b = client.post("/login", json={"username": "nobody", "password": "wrong"})
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_no_token_is_refused(client):
    r = client.get("/me")
    assert r.status_code == 401
    assert r.headers["WWW-Authenticate"] == "Bearer"


def test_admin_endpoint_needs_admin_role(client, login):
    assert client.get("/admin/users", headers=login("alice")).status_code == 403
    r = client.get("/admin/users", headers=login("root"))
    assert [u["username"] for u in r.json()] == ["alice", "root"]


def test_jwks_never_contains_private_keys(client, store):
    store.rotate("ES256")  # so both key types are published
    keys = client.get("/.well-known/jwks.json").json()["keys"]
    assert {k["kty"] for k in keys} == {"AKP", "EC"}
    for k in keys:
        assert not {"priv", "d"} & set(k)


def test_token_response_is_not_cached(client):
    r = client.post("/login", json={"username": "alice", "password": "correct horse battery"})
    assert r.headers["Cache-Control"] == "no-store"

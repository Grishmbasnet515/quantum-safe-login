"""The HTTP API."""

import logging
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from . import tokens
from .config import Settings
from .keystore import KeyStore
from .users import MAX_PASSWORD, UserStore

audit = logging.getLogger("pqlogin.audit")


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=MAX_PASSWORD)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "Bearer"  # noqa: S105 (not a password)
    expires_in: int


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    store = KeyStore(settings)
    users = UserStore(settings.users_file)
    store.active()  # fail at startup, not at the first login

    app = FastAPI(title="pq-login", version="0.1.0")
    bearer = HTTPBearer(auto_error=False)

    def current_claims(
        cred: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    ) -> dict:
        error = HTTPException(401, "invalid token", headers={"WWW-Authenticate": "Bearer"})
        if cred is None:
            raise error
        try:
            return tokens.verify(store, settings, cred.credentials)
        except tokens.InvalidToken as e:
            audit.warning("token refused: %r", str(e)[:200])
            raise error from None

    Claims = Annotated[dict, Depends(current_claims)]

    def require_admin(claims: Claims) -> dict:
        if "admin" not in claims["roles"]:
            audit.warning("admin access refused for %r", claims["sub"])
            raise HTTPException(403, "admin role required")
        return claims

    @app.post("/login")
    def login(body: LoginRequest, response: Response) -> TokenResponse:
        user = users.authenticate(body.username, body.password)
        if user is None:
            audit.warning("login failed for %r", body.username)
            raise HTTPException(401, "wrong username or password")
        audit.info("login ok for %r", user.name)
        response.headers["Cache-Control"] = "no-store"
        return TokenResponse(
            access_token=tokens.issue(store, settings, user.name, user.roles),
            expires_in=settings.token_lifetime,
        )

    @app.get("/.well-known/jwks.json")
    def jwks(response: Response) -> dict:
        response.headers["Cache-Control"] = "public, max-age=60"
        return store.public_jwks()

    @app.get("/me")
    def me(claims: Claims) -> dict:
        return {"username": claims["sub"], "roles": claims["roles"], "expires": claims["exp"]}

    @app.get("/admin/users", dependencies=[Depends(require_admin)])
    def list_users() -> list[dict]:
        return [{"username": u.name, "roles": u.roles} for u in users.list()]

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "signing_alg": store.active()["alg"]}

    return app

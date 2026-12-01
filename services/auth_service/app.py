"""auth-service — аутентификация пользователей портала, выдача JWT, блокировка учётных записей."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException
from prometheus_client import Counter
from pydantic import BaseModel

from hpc_common.kvstore import make_kv
from hpc_common.security import require_service_token
from hpc_common.web import add_common_routes

JWT_SECRET = os.environ.get("JWT_SECRET", "dev-jwt-secret")
TOKEN_TTL_S = int(os.environ.get("TOKEN_TTL_S", "3600"))
PBKDF2_ITERATIONS = 200_000

LOGINS = Counter("hpcportal_logins_total", "Попытки входа", ["result"])
LOCKS = Counter("hpcportal_account_locks_total", "Блокировки учётных записей", ["source"])


def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), PBKDF2_ITERATIONS).hex()
    return f"{salt}${digest}"


def check_password(password: str, stored: str) -> bool:
    salt, _ = stored.split("$", 1)
    return hmac.compare_digest(hash_password(password, salt), stored)


class LoginRequest(BaseModel):
    login: str
    password: str


def create_app(kv=None) -> FastAPI:
    app = FastAPI(title="auth-service")
    db = kv or make_kv()
    add_common_routes(app, "auth-service")

    # начальные пользователи из Secret (USERS_JSON = {"alice": "пароль", ...})
    for login, password in json.loads(os.environ.get("USERS_JSON", "{}")).items():
        if db.get("users", login) is None:
            db.put("users", login, {"login": login, "pw": hash_password(password), "locked": False, "failed": 0})

    @app.post("/login")
    async def login(req: LoginRequest) -> dict:
        user = db.get("users", req.login)
        if user is None or not check_password(req.password, user["pw"]):
            LOGINS.labels("fail").inc()
            if user is not None:
                user["failed"] += 1
                db.put("users", req.login, user)
            raise HTTPException(401, "invalid credentials")
        if user["locked"]:
            LOGINS.labels("locked").inc()
            raise HTTPException(423, "account locked")
        user["failed"] = 0
        db.put("users", req.login, user)
        LOGINS.labels("ok").inc()
        token = jwt.encode({"sub": req.login, "exp": int(time.time()) + TOKEN_TTL_S}, JWT_SECRET, algorithm="HS256")
        return {"access_token": token, "token_type": "bearer"}

    @app.get("/verify")
    async def verify(authorization: str = Header(default="")) -> dict:
        if not authorization.startswith("Bearer "):
            raise HTTPException(401, "missing token")
        try:
            claims = jwt.decode(authorization[7:], JWT_SECRET, algorithms=["HS256"])
        except jwt.PyJWTError:
            raise HTTPException(401, "invalid token")
        user = db.get("users", claims["sub"])
        if user is None or user["locked"]:
            raise HTTPException(423, "account locked")
        return {"user": claims["sub"]}

    @app.post("/internal/users/{login}/lock", dependencies=[Depends(require_service_token)])
    async def lock(login: str) -> dict:
        user = db.get("users", login)
        if user is None:
            raise HTTPException(404, "user not found")
        user["locked"] = True
        db.put("users", login, user)
        LOCKS.labels("hpc-guard").inc()
        return {"login": login, "locked": True}

    @app.post("/internal/users/{login}/unlock", dependencies=[Depends(require_service_token)])
    async def unlock(login: str) -> dict:
        user = db.get("users", login)
        if user is None:
            raise HTTPException(404, "user not found")
        user["locked"] = False
        db.put("users", login, user)
        return {"login": login, "locked": False}

    return app


app = create_app() if os.environ.get("HPC_NO_AUTOAPP") != "1" else None

"""Аутентификация запросов между сервисами паттерна общим секретом (объект Secret Kubernetes)."""
import hmac
import os

from fastapi import Header, HTTPException

SERVICE_TOKEN_HEADER = "X-Service-Token"


def service_token() -> str:
    return os.environ.get("SERVICE_TOKEN", "dev-token")


def auth_headers() -> dict[str, str]:
    return {SERVICE_TOKEN_HEADER: service_token()}


async def require_service_token(x_service_token: str = Header(default="")) -> None:
    """Зависимость FastAPI: пропускает только запросы с правильным общим секретом."""
    if not hmac.compare_digest(x_service_token, service_token()):
        raise HTTPException(status_code=401, detail="invalid service token")

"""Общие эндпоинты /health и /metrics для всех сервисов."""
from fastapi import FastAPI, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest


def add_common_routes(app: FastAPI, name: str) -> None:
    @app.get("/health")
    async def health() -> dict:
        return {"status": "ok", "service": name}

    @app.get("/metrics")
    async def metrics() -> Response:
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

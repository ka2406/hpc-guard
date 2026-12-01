# Единый образ для Python-микросервисов; конкретный сервис задаётся аргументом сборки SERVICE.
FROM python:3.12-slim
ARG SERVICE
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 SERVICE_MODULE=${SERVICE}
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY hpc_common ./hpc_common
COPY ${SERVICE} ./${SERVICE}
COPY jobs /opt/jobs
EXPOSE 8000
CMD ["sh", "-c", "exec uvicorn ${SERVICE_MODULE}.app:app --host 0.0.0.0 --port ${PORT:-8000}"]

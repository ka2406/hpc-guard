# HPC-Guard

Паттерн безопасности для защиты сервиса запуска задач обучения на GPU-кластере от угрозы
УБИ.029 «Использование вычислительных ресурсов суперкомпьютера „паразитными“ процессами».

Курсовая работа по дисциплине «Языки, методы и технологии программирования», РГУ нефти и газа (НИУ)
имени И. М. Губкина.

## Состав

| Каталог | Назначение |
|---|---|
| `services/hpc_common` | общие модели данных, аутентификация между сервисами, метрики |
| `services/auth_service` | аутентификация, JWT, блокировка учётных записей |
| `services/job_service` | приём заданий, выбор узла, учёт статусов |
| `services/executor` | исполнитель заданий вычислительного узла (эмуляция slurmd) |
| `services/node_agent` | агент узла: снимки процессов, завершение процессов |
| `services/job_registry` | реестр активных заданий (Redis) |
| `services/security_service` | правила R1/R2, инциденты (PostgreSQL) |
| `services/response_service` | меры реагирования: KILL, CANCEL, LOCK, NOTIFY |
| `services/jobs/train.py` | эталонное задание обучения |
| `gateway` | Nginx: точка входа, ограничение частоты запросов |
| `k8s` | манифесты Kubernetes |
| `monitoring` | конфигурация Prometheus и дашборд Grafana |
| `tests` | модульные тесты (pytest) |

## Запуск тестов

```bash
python -m venv .venv && .venv/bin/pip install -r services/requirements.txt pytest
.venv/bin/python -m pytest -q
```

## Развёртывание (WSL2 + Docker + minikube)

```bash
./scripts/deploy.sh
```

После развёртывания: портал — `http://<minikube ip>:30080`, Grafana — `:30030`, Prometheus — `:30090`.

На Windows (Docker Desktop + minikube):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\deploy.ps1
```

## Демонстрация (Windows)

```powershell
# поднять стенд, пробросить порты на localhost и открыть Grafana
powershell -ExecutionPolicy Bypass -File scripts\demo.ps1
# обычное задание обучения и две атаки: процесс-сирота (R1) и скрытый майнер (R2)
powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 -Attack
# закрыть проброс портов
powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 -Stop
```

Портал — `http://localhost:8080`, Grafana — `http://localhost:3000`, Prometheus — `http://localhost:9090`.
Пароли пользователей генерируются при развёртывании и сохраняются в `credentials.local.txt`
(файл не попадает в репозиторий).

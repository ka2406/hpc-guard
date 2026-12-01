# Развёртывание стенда HPC-Guard на Windows (minikube + Docker Desktop).
# Запуск из каталога hpc-guard:  powershell -ExecutionPolicy Bypass -File scripts\deploy.ps1
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

$mk = "C:\Program Files\Kubernetes\Minikube\minikube.exe"
$kc = (Get-Command kubectl).Source

function New-Token([int]$n = 24) { -join ((1..$n) | ForEach-Object { "{0:x2}" -f (Get-Random -Max 256) }) }

# 1. Кластер
& $mk status 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) { & $mk start --driver=docker --cpus=4 --memory=5000mb --wait=all }

# 2. Сборка образов в Docker Desktop и загрузка их в узел minikube
$docker = "C:\Users\karen\AppData\Local\Programs\DockerDesktop\resources\bin\docker.exe"
$services = "auth_service","job_service","executor","node_agent","job_registry","security_service","response_service"
foreach ($s in $services) {
  # тег должен совпадать с манифестами k8s (executor — версия 1.2, остальные — 1.0)
  $tag = if ($s -eq "executor") { "1.2" } else { "1.0" }
  $img = "hpc/" + ($s -replace "_","-") + ":" + $tag
  Write-Host ">> сборка $img"
  & $docker build -t $img --build-arg SERVICE=$s services
  & $mk image load $img
}
& $docker build -t hpc/gateway:1.0 gateway
& $mk image load hpc/gateway:1.0

# 3. Пространства имён
& $kc apply -f k8s/00-namespaces.yaml

# 4. Секреты (генерируются один раз). USERS_JSON передаётся через файл, так как
#    PowerShell при передаче JSON в аргументе native-команды срезает двойные кавычки.
#    Если секреты уже есть в кластере и файл с паролями на месте, они не пересоздаются:
#    иначе пароли в credentials.local.txt перестанут совпадать с паролями сервисов.
$existing = & $kc -n gpu-portal get secret hpc-secrets --ignore-not-found -o name
if ($existing -and (Test-Path credentials.local.txt)) {
  Write-Host ">> секреты уже созданы, пароли — в credentials.local.txt"
} else {
$tok = New-Token; $jwt = New-Token; $pg = New-Token 12; $pa = New-Token 8; $pb = New-Token 8
$usersFile = Join-Path $env:TEMP "hpc_users.json"
[IO.File]::WriteAllText($usersFile, "{""alice"":""$pa"",""bob"":""$pb""}")
& $kc -n gpu-portal delete secret hpc-secrets --ignore-not-found | Out-Null
& $kc -n gpu-portal create secret generic hpc-secrets `
  --from-literal=SERVICE_TOKEN=$tok --from-literal=JWT_SECRET=$jwt `
  --from-literal=POSTGRES_PASSWORD=$pg --from-file=USERS_JSON=$usersFile
Remove-Item $usersFile
& $kc -n hpc-guard delete secret hpc-secrets --ignore-not-found | Out-Null
& $kc -n hpc-guard create secret generic hpc-secrets `
  --from-literal=SERVICE_TOKEN=$tok --from-literal=POSTGRES_PASSWORD=$pg
Set-Content -Path credentials.local.txt -Encoding utf8 -Value "alice=$pa`nbob=$pb`nSERVICE_TOKEN=$tok"
Write-Host ">> пароли пользователей сохранены в credentials.local.txt"
}

# 5. Конфигурации мониторинга
#    Без конвейера «| kubectl apply»: PowerShell 5.1 перекодирует текст в конвейере и портит кириллицу
#    в названиях панелей дашборда, поэтому ConfigMap пересоздаётся напрямую.
foreach ($cm in @(@{n = "prometheus-config"; f = "monitoring/prometheus.yml"},
                  @{n = "grafana-dashboards"; f = "monitoring/dashboard.json"})) {
  & $kc -n monitoring delete configmap $cm.n --ignore-not-found | Out-Null
  & $kc -n monitoring create configmap $cm.n "--from-file=$($cm.f)"
}

# 6. Приложение, паттерн, мониторинг
& $kc apply -f k8s/30-hpc-guard.yaml
& $kc apply -f k8s/20-gpu-portal.yaml
& $kc apply -f k8s/40-monitoring.yaml
& $kc apply -f k8s/50-attack-lab.yaml   # заглушка «пула майнинга» для сценария 2

# 7. Перезапуск подов: подхватить пересобранные образы (тег тот же) и актуальные секреты
foreach ($ns in "hpc-guard","gpu-portal","monitoring","attack-lab") {
  & $kc -n $ns rollout restart deployment
  & $kc -n $ns rollout restart statefulset
}
foreach ($ns in "hpc-guard","gpu-portal","monitoring","attack-lab") {
  & $kc -n $ns rollout status deployment --timeout=300s
  & $kc -n $ns rollout status statefulset --timeout=300s
}
$ip = (& $mk ip).Trim()
Write-Host ">> портал:  http://$($ip):30080"
Write-Host ">> Grafana: http://$($ip):30030   Prometheus: http://$($ip):30090"

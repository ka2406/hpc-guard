# Демонстрация стенда HPC-Guard.
#   powershell -ExecutionPolicy Bypass -File scripts\demo.ps1           # поднять стенд, открыть портал и Grafana
#   powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 -Attack   # запустить обычное задание и две атаки
#   powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 -Stop     # закрыть проброс портов
param([switch]$Attack, [switch]$Stop)
$ErrorActionPreference = "Continue"
Set-Location (Join-Path $PSScriptRoot "..")

$mk = "C:\Program Files\Kubernetes\Minikube\minikube.exe"
$kc = (Get-Command kubectl).Source
$docker = "C:\Users\karen\AppData\Local\Programs\DockerDesktop\resources\bin\docker.exe"
$dockerApp = "C:\Users\karen\AppData\Local\Programs\DockerDesktop\Docker Desktop.exe"

function Stop-Forwards {
  Get-CimInstance Win32_Process -Filter "Name='kubectl.exe'" |
    Where-Object { $_.CommandLine -like "*port-forward*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

function Test-Port([int]$port) {
  try { $c = New-Object Net.Sockets.TcpClient; $c.Connect("127.0.0.1", $port); $c.Close(); return $true }
  catch { return $false }
}

function Start-Forwards {
  $fw = @(
    @{ns = "gpu-portal"; svc = "gateway";          map = "8080:8080"; port = 8080},
    @{ns = "monitoring"; svc = "grafana";          map = "3000:3000"; port = 3000},
    @{ns = "monitoring"; svc = "prometheus";       map = "9090:9090"; port = 9090},
    @{ns = "hpc-guard";  svc = "security-service"; map = "8001:8000"; port = 8001},
    @{ns = "gpu-portal"; svc = "auth-service";     map = "8002:8000"; port = 8002}
  )
  foreach ($f in $fw) {
    if (-not (Test-Port $f.port)) {
      Start-Process -FilePath $kc -WindowStyle Hidden `
        -ArgumentList "-n", $f.ns, "port-forward", "svc/$($f.svc)", $f.map | Out-Null
    }
  }
  for ($i = 0; $i -lt 20 -and -not ((Test-Port 8080) -and (Test-Port 3000)); $i++) { Start-Sleep 1 }
}

if ($Stop) { Stop-Forwards; Write-Host "Проброс портов закрыт."; exit 0 }

# 1. Docker Desktop
& $docker info *> $null
if ($LASTEXITCODE -ne 0) {
  Write-Host ">> запуск Docker Desktop..."
  Start-Process $dockerApp
  for ($i = 0; $i -lt 60; $i++) { Start-Sleep 5; & $docker info *> $null; if ($LASTEXITCODE -eq 0) { break } }
}

# 2. Кластер и стенд
& $mk status *> $null
if ($LASTEXITCODE -ne 0) { Write-Host ">> запуск minikube..."; & $mk start *> $null }
$ns = & $kc get namespace gpu-portal --ignore-not-found -o name
if (-not $ns) {
  Write-Host ">> стенд не развёрнут, запускаю deploy.ps1..."
  powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "deploy.ps1")
}
foreach ($n in "hpc-guard", "gpu-portal", "monitoring", "attack-lab") {
  & $kc -n $n wait --for=condition=Ready pods --all --timeout=300s *> $null
}

# 3. Проброс портов на localhost
Start-Forwards

if (-not $Attack) {
  & $kc get pods -A | Select-String -NotMatch "kube-system"
  Write-Host ""
  Write-Host "Портал:     http://localhost:8080"
  Write-Host "Grafana:    http://localhost:3000"
  Write-Host "Prometheus: http://localhost:9090"
  Write-Host "Пароли пользователей alice и bob: credentials.local.txt"
  Write-Host "Атаки: powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 -Attack"
  Start-Process "http://localhost:3000"
  exit 0
}

# 4. Обычное задание и две атаки
$cred = @{}
Get-Content credentials.local.txt | ForEach-Object { $k, $v = $_.Trim() -split "=", 2; if ($v) { $cred[$k] = $v } }
$base = "http://localhost:8080"

function Get-Incidents {
  # PS 5.1 читает ответ без charset как Latin-1, поэтому декодируем UTF-8 сами
  $r = Invoke-WebRequest -UseBasicParsing -Uri "http://localhost:8001/incidents"
  $text = [Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray())
  $text | ConvertFrom-Json
}

function Get-Token($user) {
  $body = @{login = $user; password = $cred[$user]} | ConvertTo-Json
  (Invoke-RestMethod -Method Post -Uri "$base/login" -ContentType "application/json" -Body $body).access_token
}
function Submit($token, $cmd, $tag, $node) {
  $body = @{command = $cmd; tag = $tag; node = $node} | ConvertTo-Json -Depth 5
  Invoke-RestMethod -Method Post -Uri "$base/api/jobs" -ContentType "application/json" -Body $body `
    -Headers @{Authorization = "Bearer $token"}
}

# после прошлой демонстрации bob заблокирован паттерном (мера LOCK по правилу R2) — снимаем блокировку
foreach ($u in "alice", "bob") {
  Invoke-RestMethod -Method Post -Uri "http://localhost:8002/internal/users/$u/unlock" `
    -Headers @{"X-Service-Token" = $cred["SERVICE_TOKEN"]} | Out-Null
}
$ta = Get-Token "alice"; $tb = Get-Token "bob"
$since = [double][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()

$j0 = Submit $ta @("python3", "train.py", "--seconds", "30", "--dataset-mb", "64") "demo-train" "compute-node-0"
Write-Host ">> обычное задание обучения (alice):         $($j0.job_id)"
$j1 = Submit $ta @("python3", "scenario1_orphan.py", "--ttl", "120", "--work", "3") "attack-orphan" "compute-node-0"
Write-Host ">> сценарий 1, процесс-сирота (alice):       $($j1.job_id)"
$j2 = Submit $tb @("python3", "scenario2_miner.py", "--ttl", "120") "attack-miner" "compute-node-1"
Write-Host ">> сценарий 2, скрытый майнер (bob):         $($j2.job_id)"
Write-Host ">> ждём обнаружения (сценарию 2 нужно ~35 с наблюдения)..."

$attackIds = @($j1.job_id, $j2.job_id)
for ($i = 0; $i -lt 90; $i++) {
  Start-Sleep 2
  $all = Get-Incidents   # PS 5.1: массив сначала в переменную
  $inc = @($all | Where-Object { $_.detected_at -ge $since -and $attackIds -contains $_.job_id })
  if ($inc.Count -ge 2 -and -not ($inc | Where-Object { -not $_.resolved_at })) { break }
}

Write-Host ""
Write-Host "Инциденты:"
$inc | ForEach-Object {
  [pscustomobject]@{
    Rule        = $_.rule
    Node        = $_.node
    Job         = $_.job_id
    Status      = $_.status
    "Reaction,s" = if ($_.resolved_at) { [math]::Round($_.resolved_at - $_.detected_at, 2) } else { "-" }
    Reasons     = ($_.reasons -join ", ")
  }
} | Format-Table -AutoSize

$all = Get-Incidents
$legit = @($all | Where-Object { $_.job_id -eq $j0.job_id })
Write-Host "Инцидентов по обычному заданию: $($legit.Count) (ложных срабатываний нет, если 0)"
Write-Host "Графики: http://localhost:3000"

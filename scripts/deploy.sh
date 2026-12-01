#!/usr/bin/env bash
# Сборка образов внутри minikube и развёртывание стенда HPC-Guard.
# Запуск из корня репозитория в WSL2 (Ubuntu): ./scripts/deploy.sh
set -euo pipefail
cd "$(dirname "$0")/.."

minikube status >/dev/null 2>&1 || minikube start --cpus=4 --memory=6g
eval "$(minikube docker-env)"

for s in auth_service job_service executor node_agent job_registry security_service response_service; do
  # тег должен совпадать с манифестами k8s (executor — версия 1.2, остальные — 1.0)
  tag=1.0; [ "$s" = executor ] && tag=1.2
  img="hpc/$(echo "$s" | tr '_' '-'):$tag"
  echo ">> сборка $img"
  docker build -q -t "$img" --build-arg SERVICE="$s" services/
done
docker build -q -t hpc/gateway:1.0 gateway/

kubectl apply -f k8s/00-namespaces.yaml

if [ ! -f k8s/10-secrets.yaml ]; then
  tok=$(openssl rand -hex 24); jwt=$(openssl rand -hex 24); pg=$(openssl rand -hex 12)
  pa=$(openssl rand -hex 8); pb=$(openssl rand -hex 8)
  sed -e "0,/SERVICE_TOKEN: \"change-me\"/s//SERVICE_TOKEN: \"$tok\"/" k8s/10-secrets.example.yaml \
    | sed -e "s/SERVICE_TOKEN: \"change-me\"/SERVICE_TOKEN: \"$tok\"/" \
          -e "s/JWT_SECRET: \"change-me\"/JWT_SECRET: \"$jwt\"/" \
          -e "s/POSTGRES_PASSWORD: \"change-me\"/POSTGRES_PASSWORD: \"$pg\"/" \
          -e "s/\"alice\": \"change-me\"/\"alice\": \"$pa\"/" -e "s/\"bob\": \"change-me\"/\"bob\": \"$pb\"/" \
    > k8s/10-secrets.yaml
  echo ">> сгенерированы секреты в k8s/10-secrets.yaml (пароли пользователей alice и bob — в этом файле)"
fi
kubectl apply -f k8s/10-secrets.yaml

kubectl -n monitoring create configmap prometheus-config --from-file=monitoring/prometheus.yml \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n monitoring create configmap grafana-dashboards --from-file=monitoring/dashboard.json \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl apply -f k8s/30-hpc-guard.yaml
kubectl apply -f k8s/20-gpu-portal.yaml
kubectl apply -f k8s/40-monitoring.yaml
kubectl apply -f k8s/50-attack-lab.yaml   # заглушка «пула майнинга» для сценария 2

# перезапуск подов: подхватить пересобранные образы (тег тот же) и актуальные секреты
for ns in hpc-guard gpu-portal monitoring attack-lab; do
  kubectl -n "$ns" rollout restart deployment
  kubectl -n "$ns" rollout restart statefulset
done
for ns in hpc-guard gpu-portal monitoring attack-lab; do
  kubectl -n "$ns" rollout status deployment --timeout=300s
  kubectl -n "$ns" rollout status statefulset --timeout=300s
done
echo ">> портал:  http://$(minikube ip):30080"
echo ">> Grafana: http://$(minikube ip):30030   Prometheus: http://$(minikube ip):30090"

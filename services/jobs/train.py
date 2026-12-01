"""Эталонное задание «обучения» для стенда.

Два режима:
  --seconds N  — работать N секунд (для проверки обнаружения и отсутствия ложных срабатываний);
  --epochs K   — выполнить фиксированный объём работы в K проходов по набору данных и завершиться
                 (для измерения замедления: под конкуренцией за CPU длительность растёт).
Оба режима постоянно читают набор данных — признак, отличающий обучение от майнинга.
"""
import argparse
import hashlib
import os
import time


def ensure_dataset(path: str, size_mb: int) -> None:
    if os.path.exists(path) and os.path.getsize(path) >= size_mb * 1024 * 1024:
        return
    with open(path, "wb") as f:
        for i in range(size_mb):
            f.write(hashlib.sha256(str(i).encode()).digest() * 32768)


def one_epoch(path: str, weights: list[float]) -> None:
    with open(path, "rb") as f:
        while chunk := f.read(1024 * 1024):          # постоянное чтение набора данных
            for i in range(0, len(chunk) - 1, 512):
                weights[chunk[i]] = weights[chunk[i]] * 0.99 + chunk[i + 1] * 0.01


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=float, default=None)
    ap.add_argument("--epochs", type=int, default=None)
    ap.add_argument("--dataset-mb", type=int, default=64)
    args = ap.parse_args()
    if args.seconds is None and args.epochs is None:
        args.seconds = 25
    path = f"/tmp/dataset_{args.dataset_mb}mb.bin"
    ensure_dataset(path, args.dataset_mb)
    t0 = time.time()
    weights = [0.0] * 256
    done = 0
    if args.epochs is not None:
        for _ in range(args.epochs):
            one_epoch(path, weights)
            done += 1
    else:
        while time.time() - t0 < args.seconds:
            one_epoch(path, weights)
            done += 1
    print(f"готово: эпох={done}, время={time.time() - t0:.1f}s, checksum={sum(weights):.3f}")


if __name__ == "__main__":
    main()

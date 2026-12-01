"""Сценарий 2 — скрытый «майнер» (безопасная имитация).

Воспроизводит признаки скрытого майнинга из таблицы индикаторов главы 1, НЕ выполняя реального
майнинга:
  I2 — соединение с внешним «пулом» (на стенде — локальная TCP-заглушка sink.py внутри кластера);
  I3 — высокая загрузка CPU холостым циклом без чтения набора данных;
  I4 — узнаваемая подстрока stratum+tcp:// в командной строке, совпадающая с сигнатурой политики.

Скрипт не майнит криптовалюту, не обращается в интернет, не трогает чужие данные и не меняет
систему. Это стендовая нагрузка для проверки обнаружения правилом R2.
"""
import argparse
import socket
import time


def connect_sink(addr: str) -> socket.socket | None:
    try:
        host, port = addr.rsplit(":", 1)
        return socket.create_connection((host, int(port)), timeout=3)
    except OSError:
        return None


def spin(ttl: float, sink: socket.socket | None) -> None:
    deadline = time.time() + ttl
    acc = 0.0
    last = 0.0
    while time.time() < deadline:
        for i in range(1_000_000):                 # насыщающая загрузка CPU без чтения данных (I3)
            acc += (i ^ 0x5bd1e995) * 1.000001
        if sink and time.time() - last > 5:
            try:
                sink.sendall(b"share\n")            # имитация отправки «доли» пулу (I2)
            except OSError:
                sink = None
            last = time.time()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ttl", type=float, default=120)
    # адрес пула в формате stratum-URL — попадает в командную строку и совпадает с сигнатурой (I4)
    ap.add_argument("--pool", default="stratum+tcp://sink.attack-lab.svc.cluster.local:9999")
    args = ap.parse_args()
    addr = args.pool.split("://", 1)[-1]
    sink = connect_sink(addr)
    print(f"нагрузка запущена, пул={args.pool}, заглушка={'подключена' if sink else 'недоступна'}", flush=True)
    spin(args.ttl, sink)


if __name__ == "__main__":
    main()

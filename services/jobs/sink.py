"""Локальная TCP-заглушка, заменяющая внешний «пул майнинга» на стенде.

Принимает соединения и молча читает данные. Нужна только для того, чтобы у имитации майнера было
исходящее соединение (индикатор I2), не выходящее за пределы кластера. Никакой обработки данных
не выполняет.
"""
import os
import socketserver


class Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        while self.request.recv(4096):
            pass


def main() -> None:
    port = int(os.environ.get("SINK_PORT", "9999"))
    with socketserver.ThreadingTCPServer(("0.0.0.0", port), Handler) as srv:
        print(f"sink слушает порт {port}", flush=True)
        srv.serve_forever()


if __name__ == "__main__":
    main()

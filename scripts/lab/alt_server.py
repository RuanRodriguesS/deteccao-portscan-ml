#!/usr/bin/env python3
"""alt_server.py (VM-SENSOR): serve /var/www/html em portas fora do padrão, sem root.

Uso: python3 ~/alt_server.py <PORTA_ALTA>
Escuta em 10.10.10.2:8080 (fixa) e 10.10.10.2:<PORTA_ALTA> (sorteada por sessão).
Roda como vmsensor (portas > 1024 dispensam root) e não grava log de acesso.
Roda em segundo plano (setsid/nohup) enquanto a sessão dura.
"""
import functools
import http.server
import sys
import threading

BIND = "10.10.10.2"
ROOT = "/var/www/html"
FIXED = 8080


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def main():
    if len(sys.argv) != 2 or not sys.argv[1].isdigit() or not 1024 < int(sys.argv[1]) < 65536:
        sys.exit("uso: alt_server.py <PORTA_ALTA 1025-65535>")
    ports = [FIXED, int(sys.argv[1])]
    handler = functools.partial(Quiet, directory=ROOT)
    servers = []
    for p in ports:
        try:
            servers.append(http.server.ThreadingHTTPServer((BIND, p), handler))
        except OSError as e:
            sys.exit("não consegui escutar em %s:%d: %s" % (BIND, p, e))
    for s in servers[1:]:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print("alt_server escutando em %s" % ", ".join("%s:%d" % (BIND, p) for p in ports), flush=True)
    servers[0].serve_forever()


if __name__ == "__main__":
    main()

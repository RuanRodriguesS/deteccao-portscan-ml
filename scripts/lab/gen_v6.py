#!/usr/bin/env python3
"""gen_v6.py (VM-GEN): gerador de tráfego normal da sessão de teste inédita (s20261205c).

Diferenças para o gen_v5.py:
  - monitor2 (.16)  substitui o monitor: a cada ~20 s (irregular), ~16 checagens: TCP 22 em 10 aliases
                    (.20-.29), TCP 443 em .30/.31, 2 portas esperadas fechadas (.25:5432, .32:6379),
                    1 GET e 1 DNS. Parece um scan horizontal curto, mas é normal. rc=0 se tudo como
                    esperado, rc=98 se algo divergir.
  - browser (.17)   substitui o mixed: uma "página" busca recursos de 3 a 6 hosts em paralelo (.2 e
                    aliases), como um site com CDN/sharding. O .17 continua host misto (mix_scan_v2.sh).
  - Perfis da GEN: web dns admin backup noisy monitor2 browser. A Kali continua com o gen_v5 (kali53).

Texto original do gen_v5:
gen_v5.py (VM-GEN e VM_KALI): gerador de tráfego normal da sessão difícil, um processo por perfil.

Diferenças para o gen_v4.py:
  - http_alias   web, mixed, kali53  HTTP para um dos 20 IPs extras da SENSOR (.20-.39), para que
                                     "vários destinos" não seja exclusividade do scan horizontal.
  - health_check monitor (.16)       a cada ~30 s, 14 checagens TCP rápidas (conecta e fecha) em
                                     7 portas de 6 hosts, sendo 2 esperadas fechadas (RST), mais
                                     1 GET e 1 consulta DNS. rc=0 se tudo estiver como esperado,
                                     rc=98 se algo divergir. Negativo difícil de propósito.
  - mixed (.17)  na GEN: tráfego normal o tempo todo; os scans saem do mix_scan.sh (Fase B).
  - kali53 (.53) na Kali: tráfego normal o tempo todo; a v3 também escaneia a partir do .53.
                 Log ~/benign_actions_<SID>.csv (na GEN continua ~/gen_actions_<SID>.csv).
  - selftest gen | selftest kali: só os perfis do host.

Diferenças do gen_v4.py para o gen_v3.py:
  - Log por sessão: ~/gen_actions_<SID>.csv (mesmas 8 colunas da v3).
  - Portas fora do padrão, para que "porta incomum" e "conexão recusada" não sejam
    exclusividade dos scans:
      http_alt      web     HTTP na porta 8080 da SENSOR (alt_server.py)
      app_sync      backup  download pela porta alta sorteada para a sessão (alt_server.py)
      stale_client  noisy   cliente desatualizado: tenta 1 de 2 portas fechadas fixas, com
                            2 novas tentativas (RST da SENSOR). Recusa é o comportamento
                            esperado e grava rc=0; porta aberta grava rc=99 (anomalia).
  - Parâmetros por ambiente (o gen_start_v4.sh define):
      LAB_SID           s20261204a          (obrigatório nos perfis; opcional no selftest)
      LAB_ALT_PORT      porta alta aberta    (ex.: 23817)
      LAB_CLOSED_PORTS  2 portas fechadas    (ex.: 8081,9090)

Uso: gen_v6.py {selftest gen|web|dns|admin|backup|noisy|monitor2|browser}
O selftest não grava no log e gera tráfego na labnet: rode com a captura parada.
"""
import os, random, re, socket, subprocess, sys, time

S = "10.10.10.2"
USER = "vmsensor"
SIZES = ["10K", "100K", "1M", "5M", "20M"]
DOMAINS = ["example.com", "ubuntu.com", "github.com", "wikipedia.org",
           "debian.org", "python.org"]
SSHO = "-o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=5"
PID = os.getpid()
ALT_HTTP = 8080


def env_ports():
    try:
        alt = int(os.environ["LAB_ALT_PORT"])
        closed = [int(p) for p in os.environ["LAB_CLOSED_PORTS"].split(",")]
    except (KeyError, ValueError):
        sys.exit("defina LAB_ALT_PORT e LAB_CLOSED_PORTS (use o gen_start_v6.sh)")
    if not (1024 < alt < 65536) or alt in closed or ALT_HTTP in closed or len(closed) != 2:
        sys.exit("portas inválidas: alt=%s closed=%s" % (alt, closed))
    return alt, closed


ALT_PORT, CLOSED_PORTS = env_ports()


def run(cmd):
    try:
        r = subprocess.run(cmd, shell=True, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=90)
        return r.returncode
    except subprocess.TimeoutExpired:
        return -1


def page():
    return random.randint(1, 30)


# --- ações da v3 (inalteradas) ---
def http(src):
    return run(f"curl -sf -o /dev/null --interface {src} http://{S}/p{page()}.html")


def https(src):
    return run(f"curl -sfk -o /dev/null --interface {src} https://{S}/p{page()}.html")


def download(src):
    rate = random.choice(["1M", "2M", "5M"])
    return run(f"curl -sf -o /dev/null --limit-rate {rate} --interface {src} "
               f"http://{S}/files/f{random.choice(SIZES)}.bin")


def dns(src):
    return run(f"dig @{S} {random.choice(DOMAINS)} -b {src} +time=2 +tries=1")


def ssh(src):
    return run(f"ssh {SSHO} -b {src} {USER}@{S} "
               f"'ls /var/www/html; uptime; sleep {random.randint(1, 8)}'")


def scp(src):
    return run(f"scp -q {SSHO} -o BindAddress={src} "
               f"{USER}@{S}:/var/www/html/files/f{random.choice(SIZES[:3])}.bin "
               f"/tmp/x_{PID}.bin")


def ping(src):
    return run(f"ping -I {src} -c {random.randint(1, 6)} "
               f"-i {random.choice([0.2, 1])} {S}")


def iperf(src):
    return run(f"iperf3 -c {S} -B {src} -t {random.randint(1, 3)} "
               f"-b {random.choice(['1M', '5M'])}")


def http_burst(src):
    n = random.randint(10, 30)
    return run(f"seq 1 {n} | xargs -P 8 -I{{}} curl -sf -o /dev/null "
               f"--interface {src} http://{S}/p{{}}.html")


def probe_ports(src):
    return run(f"for p in 22 80 443 5201; do nc -z -w 1 -s {src} {S} $p || exit 1; done")


# --- ações novas da v4 ---
def http_alt(src):
    return run(f"curl -sf -o /dev/null --interface {src} http://{S}:{ALT_HTTP}/p{page()}.html")


def app_sync(src):
    rate = random.choice(["1M", "2M"])
    return run(f"curl -sf -o /dev/null --limit-rate {rate} --interface {src} "
               f"http://{S}:{ALT_PORT}/files/f{random.choice(SIZES[:3])}.bin")


def stale_client(src):
    port = random.choice(CLOSED_PORTS)
    rc = run(f"curl -s -o /dev/null --connect-timeout 2 --retry 2 --retry-connrefused "
             f"--retry-delay 1 --interface {src} http://{S}:{port}/")
    if rc == 7:         # conexão recusada: é o esperado
        return 0
    return 99 if rc == 0 else rc


# --- ações novas da v5 ---
ALIASES = [f"10.10.10.{i}" for i in range(20, 40)]


def http_alias(src):
    return run(f"curl -sf -o /dev/null --interface {src} http://{random.choice(ALIASES)}/p{page()}.html")


def tcp_check(src, host, port, timeout=2.0):
    """True se a porta aceitou a conexão (fecha logo em seguida, como um monitor TCP)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.bind((src, 0))
        s.connect((host, port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def health_checks():
    # (host, porta, esperado aberto). Sem 5201: conexão vazia ocupa o iperf3 e derrubaria o backup.
    return [(S, 22, True), (S, 80, True), (S, 443, True), (S, ALT_HTTP, True), (S, ALT_PORT, True),
            (S, 53, True), (S, CLOSED_PORTS[0], False),
            ("10.10.10.20", 22, True), ("10.10.10.20", 80, True), ("10.10.10.21", 443, True),
            ("10.10.10.22", 22, True), ("10.10.10.23", 80, True), ("10.10.10.23", 443, True),
            ("10.10.10.24", 3306, False)]


def health_check(src):
    ok = all(tcp_check(src, h, p) == exp for h, p, exp in health_checks())
    ok &= run(f"curl -sf -o /dev/null --max-time 3 --interface {src} http://{S}/") == 0
    ok &= run(f"dig @{S} ubuntu.com -b {src} +time=2 +tries=1") == 0
    return 0 if ok else 98


# --- ações novas da v6 ---
def health_checks2():
    chk = [(f"10.10.10.{i}", 22, True) for i in range(20, 30)]
    chk += [("10.10.10.30", 443, True), ("10.10.10.31", 443, True),
            ("10.10.10.25", 5432, False), ("10.10.10.32", 6379, False)]
    return chk


def health_check2(src):
    ok = all(tcp_check(src, h, p) == exp for h, p, exp in health_checks2())
    ok &= run(f"curl -sf -o /dev/null --max-time 3 --interface {src} http://{S}/") == 0
    ok &= run(f"dig @{S} debian.org -b {src} +time=2 +tries=1") == 0
    return 0 if ok else 98


def browser(src):
    hosts = [S] + random.sample(ALIASES, random.randint(2, 5))
    lst = " ".join(f"{h}/p{page()}.html" for h in hosts)
    return run(f"printf '%s\\n' {lst} | xargs -P 6 -I{{}} curl -sf -o /dev/null --interface {src} http://{{}}")

PROFILES = {
    "web":    {"src": "10.10.10.11", "burst": (2, 8), "pause": (1.5, 0.7),
               "acts": [(http, 40), (https, 25), (dns, 20), (http_alt, 10), (http_alias, 5)]},
    "dns":    {"src": "10.10.10.12", "burst": (3, 10), "pause": (1.0, 0.8),
               "acts": [(dns, 85), (ping, 10), (http, 5)]},
    "admin":  {"src": "10.10.10.13", "burst": (1, 3), "pause": (3.5, 0.9),
               "acts": [(ssh, 55), (scp, 25), (ping, 20)]},
    "backup": {"src": "10.10.10.14", "burst": (1, 2), "pause": (4.5, 0.8),
               "acts": [(download, 50), (iperf, 20), (scp, 15), (app_sync, 15)]},
    "noisy":  {"src": "10.10.10.15", "burst": (1, 4), "pause": (3.0, 0.9),
               "acts": [(http_burst, 35), (probe_ports, 25), (https, 10), (dns, 15),
                        (stale_client, 15)]},
    # monitor: 1 rodada de checagens a cada ~30 s (lognormal com mediana e^3.33 = 28 s, quase fixa)
    "monitor": {"src": "10.10.10.16", "burst": (1, 1), "pause": (3.33, 0.05),
                "acts": [(health_check, 100)]},
    "mixed":  {"src": "10.10.10.17", "burst": (2, 6), "pause": (2.0, 0.8),
               "acts": [(http, 40), (https, 25), (dns, 20), (http_alias, 15)]},
    "kali53": {"src": "10.10.10.53", "burst": (1, 4), "pause": (2.0, 0.8),
               "acts": [(http, 40), (https, 25), (dns, 25), (http_alias, 10)]},
}
PROFILES["monitor2"] = {"src": "10.10.10.16", "burst": (1, 1), "pause": (3.0, 0.25),
                        "acts": [(health_check2, 100)]}
PROFILES["browser"] = {"src": "10.10.10.17", "burst": (1, 3), "pause": (2.0, 0.8),
                       "acts": [(browser, 45), (http, 20), (https, 15), (dns, 20)]}
HOST_PROFILES = {"gen": ["web", "dns", "admin", "backup", "noisy", "monitor2", "browser"],
                 "kali": ["kali53"]}


def log_path(profile):
    sid = os.environ.get("LAB_SID", "")
    if not re.fullmatch(r"s\d{8}[a-z]", sid):
        sys.exit("defina LAB_SID no formato sAAAAMMDD<letra> (use o gen_start_v6.sh)")
    name = "benign_actions" if profile == "kali53" else "gen_actions"
    return os.path.expanduser(f"~/{name}_{sid}.csv")


def log_row(log, t0, t1, name, rc, src, profile, sid):
    with open(log, "a") as f:
        f.write(f"{t0:.3f},{t1:.3f},{name},{rc},{PID},{src},{profile},{sid}\n")


def loop(profile):
    log = log_path(profile)
    cfg = PROFILES[profile]
    funcs, weights = zip(*cfg["acts"])
    n = 0
    while True:
        n += 1
        sid = f"{profile}-{PID}-{n}"
        for _ in range(random.randint(*cfg["burst"])):
            fn = random.choices(funcs, weights)[0]
            t0 = time.time()
            rc = fn(cfg["src"])
            t1 = time.time()
            log_row(log, t0, t1, fn.__name__, rc, cfg["src"], profile, sid)
            time.sleep(random.uniform(0.2, 2))
        time.sleep(random.lognormvariate(*cfg["pause"]))


def selftest(host):
    for profile in HOST_PROFILES[host]:
        cfg = PROFILES[profile]
        for fn, _ in cfg["acts"]:
            rc = fn(cfg["src"])
            print(f"{profile:7s} {cfg['src']:13s} {fn.__name__:12s} rc={rc}", flush=True)
        if profile in ("monitor", "monitor2"):   # detalhe das checagens, para achar a que divergiu
            for h, p, exp in (health_checks() if profile == "monitor" else health_checks2()):
                got = tcp_check(cfg["src"], h, p)
                print(f"   check {h}:{p} esperado={'aberta' if exp else 'fechada'} "
                      f"{'ok' if got == exp else 'DIVERGE'}", flush=True)


if __name__ == "__main__":
    arg = sys.argv[1] if len(sys.argv) > 1 else ""
    if arg == "selftest" and len(sys.argv) > 2 and sys.argv[2] in HOST_PROFILES:
        selftest(sys.argv[2])
    elif arg in PROFILES:
        loop(arg)
    else:
        print("uso: gen_v6.py {selftest gen|" + "|".join(PROFILES) + "}")
        sys.exit(1)

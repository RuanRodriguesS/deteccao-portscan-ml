#!/usr/bin/env python3
"""gen_v4.py (VM-GEN): gerador de tráfego normal, um processo por perfil.

Diferenças para o gen_v3.py:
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

Uso: gen_v4.py {selftest|web|dns|admin|backup|noisy}
O selftest não grava no log e gera tráfego na labnet: rode com a captura parada.
"""
import os, random, re, subprocess, sys, time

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
        sys.exit("defina LAB_ALT_PORT e LAB_CLOSED_PORTS (use o gen_start_v4.sh)")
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


PROFILES = {
    "web":    {"src": "10.10.10.11", "burst": (2, 8), "pause": (1.5, 0.7),
               "acts": [(http, 45), (https, 25), (dns, 20), (http_alt, 10)]},
    "dns":    {"src": "10.10.10.12", "burst": (3, 10), "pause": (1.0, 0.8),
               "acts": [(dns, 85), (ping, 10), (http, 5)]},
    "admin":  {"src": "10.10.10.13", "burst": (1, 3), "pause": (3.5, 0.9),
               "acts": [(ssh, 55), (scp, 25), (ping, 20)]},
    "backup": {"src": "10.10.10.14", "burst": (1, 2), "pause": (4.5, 0.8),
               "acts": [(download, 50), (iperf, 20), (scp, 15), (app_sync, 15)]},
    "noisy":  {"src": "10.10.10.15", "burst": (1, 4), "pause": (3.0, 0.9),
               "acts": [(http_burst, 35), (probe_ports, 25), (https, 10), (dns, 15),
                        (stale_client, 15)]},
}


def log_path():
    sid = os.environ.get("LAB_SID", "")
    if not re.fullmatch(r"s\d{8}[a-z]", sid):
        sys.exit("defina LAB_SID no formato sAAAAMMDD<letra> (use o gen_start_v4.sh)")
    return os.path.expanduser(f"~/gen_actions_{sid}.csv")


def log_row(log, t0, t1, name, rc, src, profile, sid):
    with open(log, "a") as f:
        f.write(f"{t0:.3f},{t1:.3f},{name},{rc},{PID},{src},{profile},{sid}\n")


def loop(profile):
    log = log_path()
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


def selftest():
    for profile, cfg in PROFILES.items():
        for fn, _ in cfg["acts"]:
            rc = fn(cfg["src"])
            print(f"{profile:7s} {cfg['src']:13s} {fn.__name__:12s} rc={rc}", flush=True)


if __name__ == "__main__":
    arg = sys.argv[1] if len(sys.argv) > 1 else ""
    if arg == "selftest":
        selftest()
    elif arg in PROFILES:
        loop(arg)
    else:
        print("uso: gen_v4.py {selftest|" + "|".join(PROFILES) + "}")
        sys.exit(1)

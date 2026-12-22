#!/usr/bin/env python3
import os, random, subprocess, sys, time

S = "10.10.10.2"
USER = "vmsensor"
SIZES = ["10K", "100K", "1M", "5M", "20M"]
DOMAINS = ["example.com", "ubuntu.com", "github.com", "wikipedia.org",
           "debian.org", "python.org"]
SSHO = "-o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=5"
PID = os.getpid()
LOG = os.path.expanduser("~/gen_actions.csv")


def run(cmd):
    try:
        r = subprocess.run(cmd, shell=True, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=90)
        return r.returncode
    except subprocess.TimeoutExpired:
        return -1


def page():
    return random.randint(1, 30)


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


PROFILES = {
    "web":    {"src": "10.10.10.11", "burst": (2, 8), "pause": (1.5, 0.7),
               "acts": [(http, 50), (https, 30), (dns, 20)]},
    "dns":    {"src": "10.10.10.12", "burst": (3, 10), "pause": (1.0, 0.8),
               "acts": [(dns, 85), (ping, 10), (http, 5)]},
    "admin":  {"src": "10.10.10.13", "burst": (1, 3), "pause": (3.5, 0.9),
               "acts": [(ssh, 55), (scp, 25), (ping, 20)]},
    "backup": {"src": "10.10.10.14", "burst": (1, 2), "pause": (4.5, 0.8),
               "acts": [(download, 60), (iperf, 25), (scp, 15)]},
    "noisy":  {"src": "10.10.10.15", "burst": (1, 4), "pause": (3.0, 0.9),
               "acts": [(http_burst, 40), (probe_ports, 25), (https, 15), (dns, 20)]},
}


def log_row(t0, t1, name, rc, src, profile, sid):
    with open(LOG, "a") as f:
        f.write(f"{t0:.3f},{t1:.3f},{name},{rc},{PID},{src},{profile},{sid}\n")


def loop(profile):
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
            log_row(t0, t1, fn.__name__, rc, cfg["src"], profile, sid)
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
        print("uso: gen_v3.py {selftest|" + "|".join(PROFILES) + "}")
        sys.exit(1)

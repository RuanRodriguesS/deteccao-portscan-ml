#!/usr/bin/env python3
"""inject_eval.py (host, ambiente `ids`): injeta os scans do lab no tráfego real e mede a detecção.

Para cada execução de scan das 6 sessões do lab, extrai os pacotes dela dos pcaps do lab:
  - scanner só de scan (.50-.52): todo pacote entre o scanner e os alvos em [t0 - 1, t1 + 3];
  - host misto (.17, .53): só os 5-tuplas dos fluxos rotulados como scan (ida e volta) e ICMP entre eles.
Depois reescreve os IPs (inclusive o cabeçalho IP dentro do ICMP de erro) e os horários e grava um pcap
de injeção, que é juntado aos pcaps reais (mergecap ordena por horário). Sobre o resultado rodam o RF v1, o
RF v2, o Zeek (4 variantes) e o TRW (2 variantes), e a avaliação é a mesma de scripts/ml/baselines.py.

Cenários:
  A "PC infectado": o scanner é o próprio host (que tem o tráfego real); alvos .2 -> roteador (.1),
    .10 -> .105, .20-.39 -> 192.168.0.20-.39.
  B "aparelho estranho": o scanner é 192.168.0.66 (sem outro tráfego); alvos .2 -> host (.102),
    .10 -> .105, .20-.39 -> 192.168.0.20-.39.

Colocação: as execuções são embaralhadas (semente fixa) e postas em sequência na janela da captura real,
com 6 a 8 min de folga entre o fim de uma e o início da próxima (o contexto é de 5 min). Quando não cabem
mais, começa uma nova réplica (outra cópia do tráfego real). As duas metades da captura real entram.

Uso: scripts/ml/inject_eval.py <pasta dos pcaps reais> <pasta de saída> [--cenarios A,B] [--max-replicas N]
        [--cfg cenarios.json]   (outra rede de fundo, ex.: CIC-IDS2017; o JSON troca SCEN)
Detectores RF: rf_ctx (v1), rf_v2 e, se os modelos existirem, rf_v1real e rf_v2real (train_real.py --salvar).
Saída (na pasta de saída, que deve ser privada): execucoes.csv (cada execução: cenário, réplica, tipo,
horário), alertas.csv (todos os detectores) e resumo.csv.
"""
import argparse
import glob
import os
import random
import shutil
import socket
import struct
import subprocess
import sys
import tempfile

import joblib
import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import baselines as B  # noqa: E402
import detect as D  # noqa: E402
from build_dataset import flows_of  # noqa: E402
from features_v2 import neutralize  # noqa: E402

DS = os.path.join(ROOT, "dataset")
SESS = ["s20261204a", "s20261204b", "s20261204d", "s20261205a", "s20261205b", "s20261205c"]
MIXED = {"10.10.10.17", "10.10.10.53"}
HOST = "192.168.0.102"
ALIAS = {"10.10.10.%d" % i: "192.168.0.%d" % i for i in range(20, 40)}
SCEN = {
    "A": dict(scanner=HOST, targets={"10.10.10.2": "192.168.0.1", "10.10.10.10": "192.168.0.105", **ALIAS}),
    "B": dict(scanner="192.168.0.66", targets={"10.10.10.2": HOST, "10.10.10.10": "192.168.0.105", **ALIAS}),
}
GAP = (360.0, 480.0)


# ---------------------------------------------------------------- pcap
def read_pcap(path):
    with open(path, "rb") as fh:
        gh = fh.read(24)
        magic = struct.unpack("<I", gh[:4])[0]
        if magic in (0xa1b2c3d4, 0xa1b23c4d):
            e = "<"
        else:
            e = ">"
            magic = struct.unpack(">I", gh[:4])[0]
        div = 1e9 if magic == 0xa1b23c4d else 1e6
        linktype = struct.unpack(e + "I", gh[20:24])[0]
        assert linktype == 1, "só Ethernet"
        while True:
            h = fh.read(16)
            if len(h) < 16:
                return
            s, us, incl, orig = struct.unpack(e + "IIII", h)
            data = fh.read(incl)
            if len(data) < incl:
                return
            yield s + us / div, orig, data


def ip4(data):
    """(proto, src, dst, sport, dport, ihl_off) de um quadro Ethernet IPv4, ou None."""
    if len(data) < 34 or data[12:14] != b"\x08\x00":
        return None
    ihl = (data[14] & 15) * 4
    proto = data[23]
    src, dst = socket.inet_ntoa(data[26:30]), socket.inet_ntoa(data[30:34])
    sp = dp = 0
    if proto in (6, 17) and len(data) >= 14 + ihl + 4:
        sp, dp = struct.unpack("!HH", data[14 + ihl:18 + ihl])
    return proto, src, dst, sp, dp, ihl


def rewrite(data, m):
    """Troca os IPs pelo mapa m (no cabeçalho e no IP embutido do ICMP de erro) e refaz o checksum IP."""
    b = bytearray(data)

    def sub(off):
        if len(b) >= off + 4:
            a = socket.inet_ntoa(bytes(b[off:off + 4]))
            if a in m:
                b[off:off + 4] = socket.inet_aton(m[a])

    sub(26), sub(30)
    ihl = (b[14] & 15) * 4
    b[24:26] = b"\x00\x00"
    hdr = bytes(b[14:14 + ihl])
    s = sum(struct.unpack("!%dH" % (ihl // 2), hdr))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    b[24:26] = struct.pack("!H", ~s & 0xffff)
    if b[23] == 1 and len(b) > 14 + ihl and b[14 + ihl] in (3, 11):  # ICMP unreachable / time exceeded
        inner = 14 + ihl + 8
        sub(inner + 12), sub(inner + 16)
    return bytes(b)


def write_pcap(path, pkts):
    """pcap em nanossegundos e snaplen 128, igual ao dumpcap da captura real. Com formato diferente, o
    mergecap cria outra interface no pcapng e o libpcap (NFStream) ignora os pacotes dela sem avisar."""
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xa1b23c4d, 2, 4, 0, 0, 128, 1))
        for t, orig, data in sorted(pkts, key=lambda x: x[0]):
            s = int(t)
            ns = min(int(round((t - s) * 1e9)), 999999999)
            data = data[:128]
            fh.write(struct.pack("<IIII", s, ns, len(data), orig))
            fh.write(data)


def check_format(path):
    """Para se o pcap de fundo não tiver o formato de write_pcap (nanossegundos, snaplen 128 no cabeçalho).
    Atenção: `editcap -s 128` corta os pacotes, mas deixa o snaplen antigo no cabeçalho."""
    with open(path, "rb") as fh:
        gh = fh.read(24)
    magic, snap = struct.unpack("<I", gh[:4])[0], struct.unpack("<I", gh[16:20])[0]
    if magic != 0xa1b23c4d or snap != 128:
        sys.exit("%s: magic %#x, snaplen %d; esperado 0xa1b23c4d e 128. Com formato diferente o NFStream "
                 "ignoraria os pacotes injetados sem avisar." % (path, magic, snap))


# ---------------------------------------------------------------- extração
def extract_runs():
    """{(sid, run): dict(tipo, origem, scanners, pkts=[(t, orig, data)], t0, t1)}"""
    out = {}
    for sid in SESS:
        f = pd.read_parquet(os.path.join(DS, "flows_%s.parquet" % sid),
                            columns=["src_ip", "dst_ip", "src_port", "dst_port", "protocol", "label", "run_id",
                                     "scan_type", "t0", "t1"])
        s = f[f["label"] == "scan"]
        runs = []
        for rid, g in s.groupby("run_id"):
            scn, tg = set(g["src_ip"]), set(g["dst_ip"])
            tup = None
            if scn & MIXED:
                tup = set(zip(g["protocol"], g["src_ip"], g["dst_ip"], g["src_port"], g["dst_port"]))
                tup |= {(p, d, s_, dp, sp) for p, s_, d, sp, dp in tup}
            runs.append(dict(key=(sid, int(rid)), tipo=g["scan_type"].iloc[0], scanners=scn, targets=tg, tup=tup,
                             w0=g["t0"].min() - 1, w1=g["t1"].max() + 3, pkts=[]))
        runs.sort(key=lambda r: r["w0"])
        files = sorted(glob.glob(os.path.join(ROOT, "sessions", sid, "pcap", "cap_*.pcap")))
        for fp in files:
            for t, orig, data in read_pcap(fp):
                act = [r for r in runs if r["w0"] <= t <= r["w1"]]
                if not act:
                    continue
                h = ip4(data)
                if h is None:
                    continue
                proto, src, dst, sp, dp, _ = h
                for r in act:
                    fwd = src in r["scanners"] and dst in r["targets"]
                    rev = src in r["targets"] and dst in r["scanners"]
                    if not (fwd or rev):
                        continue
                    if r["tup"] is not None and proto != 1 and (proto, src, dst, sp, dp) not in r["tup"]:
                        continue
                    r["pkts"].append((t, orig, data))
        for r in runs:
            ts = [p[0] for p in r["pkts"]]
            out[r["key"]] = dict(tipo=r["tipo"], origem="GEN .17" if r["key"][1] >= 100 else "Kali",
                                 scanners=r["scanners"], pkts=r["pkts"], t0=min(ts), t1=max(ts))
        print("%s: %d execuções, %d pacotes" % (sid, len(runs), sum(len(r["pkts"]) for r in runs)), flush=True)
    return out


def place(runs, T0, T1, seed=0):
    rnd = random.Random(seed)
    keys = sorted(runs)
    rnd.shuffle(keys)
    plan, rep, cur = [], 0, T0 + rnd.uniform(60, 180)
    for k in keys:
        dur = runs[k]["t1"] - runs[k]["t0"]
        if cur + dur > T1 - 90:
            rep, cur = rep + 1, T0 + rnd.uniform(60, 180)
        plan.append(dict(sid=k[0], run=k[1], replica=rep, start=cur, end=cur + dur))
        cur += dur + rnd.uniform(*GAP)
    return pd.DataFrame(plan)


# ---------------------------------------------------------------- detecção
def rf_alerts(flows, arts, tag):
    out = []
    for W in (10, 60):
        w = D.score(flows, W, arts[W])
        a = w[w["p"] >= 0.5]
        out.append(pd.DataFrame({"detector": "%s_%ds" % (tag, W), "src_ip": a["src_ip"].astype(str),
                                 "t": a["t_start"] + W}))
    return out


def run_replica(real_files, inj_pcap, wd, models, cfg):
    with tempfile.TemporaryDirectory(dir=wd) as tw:
        raw = flows_of(real_files + [inj_pcap], tw)
    f1 = D.prep(raw, set())
    n_inj = ((f1["src_ip"].astype(str) == cfg["scanner"]) & f1["dst_ip"].astype(str).isin(cfg["targets"].values())).sum()
    print("  fluxos do scanner para os alvos: %d" % n_inj, flush=True)
    if n_inj < 1000:
        sys.exit("os pacotes injetados não apareceram nos fluxos do NFStream (formato do pcap?)")
    f2 = neutralize(f1)
    parts = []
    for tag, arts, v2 in models:
        parts += rf_alerts(f2 if v2 else f1, arts, tag)
    zin = os.path.join(wd, "zin")
    os.makedirs(zin, exist_ok=True)
    for p in real_files + [inj_pcap]:
        os.symlink(p, os.path.join(zin, "cap_" + os.path.basename(p)))
    zout = os.path.join(wd, "zeek")
    B.run_zeek(zin, zout)
    parts.append(B.all_alerts(zout))
    shutil.rmtree(zin), shutil.rmtree(zout)
    return B.first_per_minute(pd.concat(parts, ignore_index=True))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("real")
    ap.add_argument("out")
    ap.add_argument("--cenarios", default="A,B")
    ap.add_argument("--max-replicas", type=int, default=99)
    ap.add_argument("--cfg", default=None, help="JSON com os cenários {nome: {scanner, targets}} (troca SCEN)")
    a = ap.parse_args()
    scen = SCEN
    if a.cfg:
        import json
        scen = json.load(open(a.cfg))
    os.makedirs(a.out, mode=0o700, exist_ok=True)
    real_files = sorted(os.path.realpath(p) for p in glob.glob(os.path.join(a.real, "cap_*.pcap")))
    for p in real_files:
        check_format(p)
    T0 = min(t for t, _, _ in read_pcap(real_files[0]))
    T1 = 0.0
    for t, _, _ in read_pcap(real_files[-1]):
        T1 = t
    print("real: %d pcaps, %.2f h" % (len(real_files), (T1 - T0) / 3600), flush=True)
    runs = extract_runs()
    plan = place(runs, T0, T1)
    plan = plan[plan["replica"] < a.max_replicas]
    print("%d execuções em %d réplicas" % (len(plan), plan["replica"].nunique()), flush=True)
    models = []
    for tag, pat, v2 in (("rf_ctx", "rf_ctx_%ds", False), ("rf_v2", "rf_ctx_v2_%ds", True),
                         ("rf_v1real", "rf_ctx_v1_real_%ds", False), ("rf_v2real", "rf_ctx_v2_real_%ds", True)):
        ps = {W: os.path.join(ROOT, "models", (pat % W) + ".joblib") for W in (10, 60)}
        if all(os.path.exists(x) for x in ps.values()):
            models.append((tag, {W: joblib.load(ps[W]) for W in ps}, v2))
    print("modelos: " + ", ".join(m[0] for m in models), flush=True)
    allruns, allal = [], []
    for sc in a.cenarios.split(","):
        cfg = scen[sc]
        for rep, pl in plan.groupby("replica"):
            pk = []
            for r in pl.itertuples():
                info = runs[(r.sid, r.run)]
                m = dict(cfg["targets"], **{s: cfg["scanner"] for s in info["scanners"]})
                dt = r.start - info["t0"]
                pk += [(t + dt, orig, rewrite(d, m)) for t, orig, d in info["pkts"]]
                allruns.append(dict(cenario=sc, replica=rep, sid=r.sid, run=r.run, tipo=info["tipo"],
                                    origem=info["origem"], scanner=cfg["scanner"], t0=r.start, t1=r.end,
                                    n_pkts=len(info["pkts"])))
            wd = tempfile.mkdtemp(dir=os.environ.get("TMPDIR"))
            try:
                inj = os.path.join(wd, "inj.pcap")
                write_pcap(inj, pk)
                al = run_replica(real_files, inj, wd, models, cfg)
            finally:
                shutil.rmtree(wd)
            al["cenario"], al["replica"] = sc, rep
            allal.append(al)
            print("cenário %s réplica %d: %d execuções, %d pacotes injetados, %d alertas" % (
                sc, rep, len(pl), len(pk), len(al)), flush=True)
            pd.DataFrame(allruns).to_csv(os.path.join(a.out, "execucoes.csv"), index=False)
            pd.concat(allal).to_csv(os.path.join(a.out, "alertas.csv"), index=False)
    summarize(pd.DataFrame(allruns), pd.concat(allal), (T1 - T0) / 3600, a.out)


def evaluate_inj(er, al, hours):
    """Avaliação por cenário: execuções detectadas, latência e falsos alertas (IP, minuto) por hora."""
    rows, lat = [], []
    for (sc, rep), e in er.groupby(["cenario", "replica"]):
        runs = e.assign(srcs=e["scanner"].map(lambda s: frozenset([s])),
                        idx=e["sid"] + ":" + e["run"].astype(str)).set_index("idx")
        a = al[(al["cenario"] == sc) & (al["replica"] == rep)]
        res, l_ = B.evaluate(a, runs, hours)
        for d, x in res.iterrows():
            rows.append(dict(cenario=sc, replica=rep, detector=d, det=int(x["execucoes"].split("/")[0]),
                             n=int(x["execucoes"].split("/")[1]), fa=x["falsos_h"] * hours,
                             fa_pos=x["fa_h_pos_scan"] * hours, horas=hours))
        for d in l_:
            for idx, v in l_[d].dropna().items():
                lat.append(dict(cenario=sc, replica=rep, detector=d, idx=idx, lat=v))
    return pd.DataFrame(rows), pd.DataFrame(lat)


def summarize(er, al, hours, out):
    r, lat = evaluate_inj(er, al, hours)
    s = r.groupby(["cenario", "detector"]).agg(det=("det", "sum"), n=("n", "sum"), fa=("fa", "sum"),
                                               fa_pos=("fa_pos", "sum"), horas=("horas", "sum"))
    s["execucoes"] = s["det"].astype(str) + "/" + s["n"].astype(str)
    s["falsos_h"] = s["fa"] / s["horas"]
    s["falsos_h_pos_scan"] = s["fa_pos"] / s["horas"]
    s = s.join(lat.groupby(["cenario", "detector"])["lat"].median().rename("lat_med_s"))
    s = s[["execucoes", "lat_med_s", "falsos_h", "falsos_h_pos_scan"]]
    s.to_csv(os.path.join(out, "resumo.csv"))
    pd.set_option("display.width", 200)
    print(s.round(2).to_string())


if __name__ == "__main__":
    main()

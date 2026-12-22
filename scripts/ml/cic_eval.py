#!/usr/bin/env python3
"""cic_eval.py (host, ambiente `ids`): roda todos os detectores sobre um dia do CIC-IDS2017.

Entrada: uma pasta com cap_*.pcap (o pcap do dia, já cortado em 128 bytes com editcap -s 128).
Faz, uma vez só:
  1. mergecap -> NFStream (o mesmo de detect.py) -> fluxos preparados (detect.prep), gravados em
     <saída>/fluxos.parquet;
  2. RF de 10 s e 60 s em 4 configurações: v1 (rf_ctx), v2 (rf_ctx_v2), v1+real (rf_ctx_v1_real) e
     v2+real (rf_ctx_v2_real); as que não tiverem modelo em models/ são puladas;
  3. Zeek (4 variantes) e TRW (2 variantes), como em scripts/ml/baselines.py.
Grava <saída>/alertas.csv com (detector, src_ip, t, p): RF com p >= 0,3 (para varrer o limiar depois;
t = fim da janela) e os clássicos com p vazio. Os alertas do RF NÃO são deduplicados aqui.

O CIC-IDS2017 é público (UNB/CIC). Nada daqui é privado, mas os pcaps ficam fora do git (external/).

Uso: scripts/ml/cic_eval.py <pasta com cap_*.pcap> <pasta de saída> [--sem-zeek]
"""
import argparse
import glob
import os
import sys
import tempfile
import time

import joblib
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import baselines as B  # noqa: E402
import detect as D  # noqa: E402
from build_dataset import flows_of  # noqa: E402
from features_v2 import neutralize  # noqa: E402

CONFIGS = [("v1", "rf_ctx_%ds", False), ("v2", "rf_ctx_v2_%ds", True),
           ("v1real", "rf_ctx_v1_real_%ds", False), ("v2real", "rf_ctx_v2_real_%ds", True)]
P_MIN = 0.3


def log(msg):
    print(time.strftime("%H:%M:%S"), msg, flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcaps")
    ap.add_argument("out")
    ap.add_argument("--sem-zeek", action="store_true")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    files = sorted(glob.glob(os.path.join(a.pcaps, "cap_*.pcap")))
    if not files:
        sys.exit("nenhum cap_*.pcap em " + a.pcaps)
    fp = os.path.join(a.out, "fluxos.parquet")
    if os.path.exists(fp):
        f1 = pd.read_parquet(fp)
        log("fluxos já existentes: %d" % len(f1))
    else:
        log("NFStream em %d arquivo(s)" % len(files))
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as wd:
            raw = flows_of(files, wd)
        f1 = D.prep(raw, set())
        f1.to_parquet(fp, index=False)
        log("%d fluxos, %d origens, %.2f h" % (len(f1), f1["src_ip"].nunique(),
                                               (f1["t1"].max() - f1["t0"].min()) / 3600))
    f2 = neutralize(f1)
    parts = []
    for tag, pat, v2 in CONFIGS:
        paths = {W: os.path.join(ROOT, "models", pat % W + ".joblib") for W in (10, 60)}
        if not all(os.path.exists(p) for p in paths.values()):
            log("sem modelo para %s, pulado" % tag)
            continue
        for W in (10, 60):
            art = joblib.load(paths[W])
            w = D.score(f2 if v2 else f1, W, art)
            al = w[w["p"] >= P_MIN]
            parts.append(pd.DataFrame({"detector": "%s_%ds" % (tag, W), "src_ip": al["src_ip"].astype(str),
                                       "t": al["t_start"] + W, "p": al["p"]}))
            log("%s %ds: %d janelas, %d com p >= 0,5" % (tag, W, len(w), (w["p"] >= 0.5).sum()))
    if not a.sem_zeek:
        zout = os.path.join(a.out, "zeek")
        log("Zeek")
        B.run_zeek(a.pcaps, zout)
        z = B.all_alerts(zout)
        z["p"] = float("nan")
        parts.append(z)
        log("Zeek/TRW: %s" % z["detector"].value_counts().to_dict())
    pd.concat(parts, ignore_index=True).to_csv(os.path.join(a.out, "alertas.csv"), index=False)
    log("-> " + os.path.join(a.out, "alertas.csv"))


if __name__ == "__main__":
    main()

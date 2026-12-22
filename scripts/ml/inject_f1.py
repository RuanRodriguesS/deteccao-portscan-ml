#!/usr/bin/env python3
"""inject_f1.py (host, ambiente `ids`): F1 por janela do RF (v1 e v2) no tráfego real com scans injetados.

Refaz as mesmas réplicas de scripts/ml/inject_eval.py (mesma semente e colocação), roda só o RF e rotula
cada janela como o build_dataset faz no lab: a janela (IP de origem, W) é scan se tiver pelo menos um fluxo
injetado. Os fluxos injetados são identificados rodando o NFStream também só no pcap de injeção e casando
(src_ip, src_port, dst_ip, dst_port, protocolo, início).

Uso: scripts/ml/inject_f1.py <pasta dos pcaps reais> <pasta de saída>   -> f1_janelas.csv e janelas.parquet
"""
import glob
import os
import shutil
import sys
import tempfile

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import f1_score, precision_score, recall_score

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import detect as D  # noqa: E402
import inject_eval as I  # noqa: E402
from build_dataset import flows_of  # noqa: E402
from features_v2 import neutralize  # noqa: E402

KEY = ["src_ip", "src_port", "dst_ip", "dst_port", "protocol", "bidirectional_first_seen_ms"]


def main():
    real, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, mode=0o700, exist_ok=True)
    real_files = sorted(os.path.realpath(p) for p in glob.glob(os.path.join(real, "cap_*.pcap")))
    T0 = next(I.read_pcap(real_files[0]))[0]
    for t, _, _ in I.read_pcap(real_files[-1]):
        T1 = t
    runs = I.extract_runs()
    plan = I.place(runs, T0, T1)
    arts = {(v, W): joblib.load(os.path.join(ROOT, "models", "rf_ctx_%s%ds.joblib" % ("v2_" if v == "v2" else "", W)))
            for v in ("v1", "v2") for W in (10, 60)}
    allw = []
    for sc, cfg in I.SCEN.items():
        for rep, pl in plan.groupby("replica"):
            pk = []
            for r in pl.itertuples():
                info = runs[(r.sid, r.run)]
                m = dict(cfg["targets"], **{s: cfg["scanner"] for s in info["scanners"]})
                dt = r.start - info["t0"]
                pk += [(t + dt, o, I.rewrite(d, m)) for t, o, d in info["pkts"]]
            wd = tempfile.mkdtemp(dir=os.environ.get("TMPDIR"))
            try:
                inj = os.path.join(wd, "inj.pcap")
                I.write_pcap(inj, pk)
                with tempfile.TemporaryDirectory(dir=wd) as tw:
                    fi = flows_of([inj], tw)
                with tempfile.TemporaryDirectory(dir=wd) as tw:
                    raw = flows_of(real_files + [inj], tw)
            finally:
                shutil.rmtree(wd)
            ik = set(map(tuple, fi[KEY].astype(str).values))
            f1 = D.prep(raw, set())
            f1["label"] = _labels(f1, ik)  # window_features marca a janela como scan se tiver fluxo "scan"
            for v, ff in (("v1", f1), ("v2", neutralize(f1))):
                for W in (10, 60):
                    w = D.score(ff, W, arts[(v, W)])
                    w["y"] = w["label"] == "scan"
                    allw.append(w[["src_ip", "win", "t_start", "p", "y"]].assign(cenario=sc, replica=rep, versao=v, W=W))
            print("cenário %s réplica %d: %d fluxos injetados casados de %d" % (
                sc, rep, int((f1["label"] == "scan").sum()), len(fi)), flush=True)
    a = pd.concat(allw, ignore_index=True)
    a.to_parquet(os.path.join(out, "janelas.parquet"), index=False)
    rows = []
    for (sc, v, W), g in a.groupby(["cenario", "versao", "W"]):
        y, p = g["y"].astype(bool).values, (g["p"] >= 0.5).values
        rows.append(dict(cenario=sc, versao=v, W=W, janelas=len(g), scan=int(y.sum()),
                         tp=int((y & p).sum()), fp=int((~y & p).sum()), fn=int((y & ~p).sum()),
                         precisao=precision_score(y, p), recall=recall_score(y, p), f1=f1_score(y, p)))
    r = pd.DataFrame(rows)
    r.to_csv(os.path.join(out, "f1_janelas.csv"), index=False)
    print(r.round(3).to_string(index=False))


def _labels(f, ik):
    return np.where([tuple(x) in ik for x in f[KEY].astype(str).values], "scan", "normal")


if __name__ == "__main__":
    main()

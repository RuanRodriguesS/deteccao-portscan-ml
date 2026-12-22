#!/usr/bin/env python3
"""detect.py (host, ambiente `ids`): roda o detector final sobre pcaps, sem rótulo nenhum.

Pipeline: pcaps -> mergecap -> NFStream (statistical_analysis, n_dissections=0) -> janelas por IP de
origem (as mesmas features do treino, sem as de tamanho) -> contexto de 5 min por IP -> RF de 10 s e
de 60 s (models/rf_ctx_<W>s.joblib, gerados por scripts/ml/train_final.py).

Uso:
  ~/miniconda3/envs/ids/bin/python scripts/ml/detect.py <pasta com cap_*.pcap ou pasta da sessão>
        [--out dataset/alertas_<pasta>.csv] [--limiar 0.5] [--ignorar 10.10.10.60,10.10.10.61]
        [--fluxos fluxos.parquet] [--v2]

Saída: CSV com uma linha por janela que alertou (src_ip, W, início UTC, probabilidade) e um resumo
por IP no terminal. --ignorar tira os IPs dos marcadores do lab (instrumentação, não é tráfego).
"""
import argparse
import glob
import os
import sys
import tempfile

import joblib
import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
from build_dataset import flows_of, octet, window_features  # noqa: E402
from context_features import context_for  # noqa: E402

MODELS = os.path.join(ROOT, "models")


def prep(raw, ignore):
    f = raw[~raw["src_ip"].isin(ignore) & ~raw["dst_ip"].isin(ignore)].copy()
    f["t0"] = f["bidirectional_first_seen_ms"] / 1000.0
    f["t1"] = f["bidirectional_last_seen_ms"] / 1000.0
    f["src_o"] = f["src_ip"].map(octet)
    f["label"], f["run_id"], f["scan_type"], f["phase"], f["session"] = "normal", -1, "", "", "detect"
    tcp, udp = f["protocol"] == 6, f["protocol"] == 17
    f["fail"] = ((tcp & (f["src2dst_syn_packets"] > 0) & (f["src2dst_ack_packets"] == 0)) |
                 (f["dst2src_rst_packets"] > 0) |
                 (tcp & (f["src2dst_fin_packets"] > 0) & (f["src2dst_syn_packets"] == 0)) |
                 (udp & (f["dst2src_packets"] == 0))).values
    f["pair"] = f["dst_ip"].astype(str) + "/" + f["protocol"].astype(str) + "/" + f["dst_port"].astype(str)
    return f.sort_values("t0", kind="stable").reset_index(drop=True)


def score(flows, W, art):
    w = window_features(flows, "detect", W, all_srcs=True)
    ctx = context_for(w[["session", "src_ip", "win"]], flows, W, art["ctx_s"])
    w = w.merge(ctx, on=["session", "src_ip", "win"], how="left", validate="1:1")
    w["p"] = art["model"].predict_proba(w[art["features"]].values)[:, 1]
    w["W"] = W
    return w


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--out", default=None)
    ap.add_argument("--limiar", type=float, default=0.5)
    ap.add_argument("--ignorar", default="10.10.10.60,10.10.10.61")
    ap.add_argument("--fluxos", default=None, help="grava também os fluxos preparados (parquet)")
    ap.add_argument("--v2", action="store_true",
                    help="features v2 (scripts/ml/features_v2.py): RST/FIN só em fluxo curto, sem multicast")
    a = ap.parse_args()
    files = sorted(glob.glob(os.path.join(a.path, "cap_*.pcap")) or
                   glob.glob(os.path.join(a.path, "pcap", "cap_*.pcap")))
    if not files:
        sys.exit("nenhum cap_*.pcap em %s nem em %s/pcap" % (a.path, a.path))
    arts = {W: joblib.load(os.path.join(MODELS, "rf_ctx_%s%ds.joblib" % ("v2_" if a.v2 else "", W)))
            for W in (10, 60)}
    print("modelos: treino %s, criados em %s" % (",".join(arts[10]["sessions"]), arts[10]["criado_em"]))
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as wd:
        raw = flows_of(files, wd)
    flows = prep(raw, set(x for x in a.ignorar.split(",") if x))
    if a.v2:
        from features_v2 import neutralize
        flows = neutralize(flows)
    print("%d pcaps, %d fluxos, %d IPs de origem" % (len(files), len(flows), flows["src_ip"].nunique()))
    if a.fluxos:
        flows.to_parquet(a.fluxos, index=False)
    allw = pd.concat([score(flows, W, arts[W]) for W in (10, 60)], ignore_index=True)
    al = allw[allw["p"] >= a.limiar].copy()
    al["inicio_utc"] = pd.to_datetime(al["t_start"], unit="s", utc=True).dt.strftime("%Y-%m-%d %H:%M:%S")
    cols = ["src_ip", "W", "inicio_utc", "t_start", "p", "n_flows", "n_dst_ips", "n_dst_ports", "ctx_fail_pairs"]
    al = al.sort_values(["t_start", "W", "src_ip"])[cols]
    out = a.out or os.path.join(ROOT, "dataset", "alertas_%s.csv" % os.path.basename(a.path.rstrip("/")))
    al.to_csv(out, index=False, float_format="%.3f")
    print("janelas avaliadas: 10 s=%d, 60 s=%d; alertas (p >= %.2f): 10 s=%d, 60 s=%d -> %s" % (
        (allw["W"] == 10).sum(), (allw["W"] == 60).sum(), a.limiar,
        (al["W"] == 10).sum(), (al["W"] == 60).sum(), out))
    if len(al):
        r = al[al["W"] == 10].groupby("src_ip").agg(janelas_10s=("p", "size"), primeiro=("inicio_utc", "min"),
                                                     ultimo=("inicio_utc", "max"), p_max=("p", "max"))
        r = r.join(al[al["W"] == 60].groupby("src_ip").size().rename("janelas_60s"), how="outer").fillna(0)
        print(r.to_string())


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""real_windows.py (host, ambiente `ids`): janelas de tráfego real (todas "normal") para o treino.

Agrupa os pcaps de uma captura real por dia UTC (pelo 1º pacote de cada arquivo) e, para cada dia, gera
as mesmas janelas do lab: NFStream -> detect.prep -> janelas de todas as origens -> contexto de 5 min.
Faz as duas versões das features: v1 (como no lab) e v2 (features_v2.neutralize).

Premissa: na rede real não houve scan, então toda janela é "normal". O que for parecido com scan e
legítimo (ZeroTier, relays do Steam) entra como normal de propósito.

A saída fica DENTRO da pasta da captura (privada), nunca em dataset/:
  <captura>/derived/windows_<v1|v2>_<AAAAMMDD>_<W>s.parquet   (session = real_<AAAAMMDD>)
  <captura>/derived/dias.csv                                   (arquivos, horas e buracos por dia)

Uso: scripts/ml/real_windows.py <pasta da captura real> [--dias AAAAMMDD,...]
"""
import argparse
import datetime
import glob
import os
import sys
import tempfile

import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import detect as D  # noqa: E402
from build_dataset import flows_of, window_features  # noqa: E402
from context_features import context_for  # noqa: E402
from features_v2 import neutralize  # noqa: E402
from inject_eval import read_pcap  # noqa: E402

CTX_S = 300


def first_last(path):
    t0 = t1 = None
    for t, _, _ in read_pcap(path):
        t0 = t if t0 is None else t0
        t1 = t
    return t0, t1


def windows(flows, sid, W):
    w = window_features(flows, sid, W, all_srcs=True)
    w = w.merge(context_for(w[["session", "src_ip", "win"]], flows, W, CTX_S),
                on=["session", "src_ip", "win"], how="left", validate="1:1")
    w["label"] = "normal"
    return w


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("real")
    ap.add_argument("--dias", default="")
    a = ap.parse_args()
    files = sorted(glob.glob(os.path.join(a.real, "pcap", "cap_*.pcap")) or glob.glob(os.path.join(a.real, "cap_*.pcap")))
    out = os.path.join(a.real, "derived")
    os.makedirs(out, mode=0o700, exist_ok=True)
    info = []
    for p in files:
        t0, t1 = first_last(p)
        if t0 is not None:
            info.append(dict(arquivo=os.path.basename(p), path=os.path.realpath(p), t0=t0, t1=t1,
                             dia=datetime.datetime.fromtimestamp(t0, datetime.timezone.utc).strftime("%Y%m%d")))
    info = pd.DataFrame(info).sort_values("t0")
    info["buraco_s"] = (info["t0"] - info["t1"].shift()).fillna(0).clip(lower=0)
    resumo = info.groupby("dia").agg(arquivos=("arquivo", "size"), inicio=("t0", "min"), fim=("t1", "max"),
                                     maior_buraco_s=("buraco_s", "max"))
    resumo["horas"] = (resumo["fim"] - resumo["inicio"]) / 3600
    resumo.to_csv(os.path.join(out, "dias.csv"))
    print(resumo.round(2).to_string(), flush=True)
    dias = [d for d in a.dias.split(",") if d] or list(resumo.index)
    for dia in dias:
        fs = list(info.loc[info["dia"] == dia, "path"])
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as wd:
            raw = flows_of(fs, wd)
        f1 = D.prep(raw, set())
        sid = "real_" + dia
        for v, ff in (("v1", f1), ("v2", neutralize(f1))):
            for W in (10, 60):
                w = windows(ff, sid, W)
                w.to_parquet(os.path.join(out, "windows_%s_%s_%ds.parquet" % (v, dia, W)), index=False)
                print("%s %s W=%ds: %d fluxos, %d janelas, %d origens" % (
                    sid, v, W, len(ff), len(w), w["src_ip"].nunique()), flush=True)
        for p in glob.glob(os.path.join(out, "*")):
            os.chmod(p, 0o600)


if __name__ == "__main__":
    main()

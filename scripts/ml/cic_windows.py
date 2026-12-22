#!/usr/bin/env python3
"""cic_windows.py (host, ambiente `ids`): janelas rotuladas do CIC-IDS2017, no mesmo formato das do lab.

Parte dos fluxos que scripts/ml/cic_eval.py já extraiu (external/cicids2017/res/<dia>/fluxos.parquet) e gera
  external/cicids2017/res/<dia>/janelas_<v1|v2>_<10|60>s.parquet

Rótulo:
  monday  tudo "normal" (dia sem ataque, segundo o CIC)
  friday  scan = fluxos do atacante (172.16.0.1) nas rodadas de port scan, entre 13:50 e 15:30.
          As rodadas NÃO são uma lista oficial do CIC: são separadas por pausas de mais de 30 s no tráfego
          do atacante, com pelo menos 10 fluxos. Antes das 14:40 = com firewall; depois = sem firewall.
          São retirados: o resto do tráfego do atacante (inclusive o DDoS da tarde) e tudo que fala com
          205.174.165.73 (máquinas infectadas chamando o servidor de comando). Não é normal nem é scan.
As janelas da vítima (192.168.10.50) ficam no arquivo da sexta com label "vitima": fora da conta.

Uso: scripts/ml/cic_windows.py [monday] [friday]
"""
import os
import sys

import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
from build_dataset import window_features  # noqa: E402
from context_features import context_for  # noqa: E402
from features_v2 import neutralize  # noqa: E402

RES = os.path.join(ROOT, "external", "cicids2017", "res")
ATACANTE, C2, VITIMA = "172.16.0.1", "205.174.165.73", "192.168.10.50"
DIA0 = pd.Timestamp("2017-07-07 00:00", tz="Etc/GMT+3").timestamp()   # horário local do CIC (UTC-3)


def hora(h, m=0):
    return DIA0 + h * 3600 + m * 60


def rodadas(f):
    """Rodadas de scan da sexta: índice 0..n-1, com t0, t1, n (fluxos) e tipo (com/sem firewall)."""
    a = f[(f["src_ip"] == ATACANTE) & (f["t0"] >= hora(13, 50)) & (f["t0"] < hora(15, 30))].sort_values("t0")
    g = (a["t0"].diff() > 30).cumsum()
    r = a.groupby(g).agg(t0=("t0", "min"), t1=("t1", "max"), ultimo=("t0", "max"), n=("t0", "size"),
                         portas=("dst_port", "nunique"))
    r = r[r["n"] >= 10].reset_index(drop=True)
    r["tipo"] = np.where(r["t0"] < hora(14, 40), "com firewall", "sem firewall")
    return r


def fluxos(dia):
    f = pd.read_parquet(os.path.join(RES, dia, "fluxos.parquet"))
    f["session"] = "cic_" + dia
    if dia != "friday":
        return f
    f["src_ip"], f["dst_ip"] = f["src_ip"].astype(str), f["dst_ip"].astype(str)
    fora = f["src_ip"].isin([ATACANTE, C2]) | f["dst_ip"].isin([ATACANTE, C2])
    f["label"] = f["label"].astype(object)
    f["scan_type"] = f["scan_type"].astype(object)
    for i, r in rodadas(f).iterrows():
        m = (f["src_ip"] == ATACANTE) & (f["t0"] >= r["t0"]) & (f["t0"] <= r["ultimo"])
        f.loc[m, "label"], f.loc[m, "run_id"], f.loc[m, "scan_type"] = "scan", i, r["tipo"]
    return f[~fora | (f["label"] == "scan")].reset_index(drop=True)


def main(dias):
    for dia in dias:
        f1 = fluxos(dia)
        for v, f in (("v1", f1), ("v2", neutralize(f1))):
            for W in (10, 60):
                w = window_features(f, "cic_" + dia, W, all_srcs=True)
                w = w.merge(context_for(w[["session", "src_ip", "win"]], f, W, 300),
                            on=["session", "src_ip", "win"], how="left", validate="1:1")
                if dia == "friday":
                    w.loc[w["src_ip"] == VITIMA, "label"] = "vitima"
                out = os.path.join(RES, dia, "janelas_%s_%ds.parquet" % (v, W))
                w.to_parquet(out, index=False)
                print(dia, v, W, w["label"].value_counts().to_dict(), flush=True)


if __name__ == "__main__":
    main(sys.argv[1:] or ["monday", "friday"])

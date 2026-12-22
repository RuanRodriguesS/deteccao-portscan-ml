#!/usr/bin/env python3
"""features_v2.py (host, ambiente `ids`): variante v2 das features, motivada pelo tráfego real.

Diagnóstico (1ª metade de sessions/real_20261205, ver notebooks/analises/analise_baselines.ipynb): o detector v1
alerta no tráfego real porque
  - servidores HTTPS encerram sessões normais com RST depois de trocar dados (no lab, o nginx fecha com
    FIN), e o v1 conta qualquer RST do destino como falha/sonda (frac_rst_from_dst, frac_rst_any, fail);
  - fluxos longos pegos no meio aparecem como "FIN sem SYN";
  - UDP para multicast/broadcast (SSDP, mDNS) nunca tem resposta e conta como falha.

v2 = um pré-processamento dos fluxos, e o resto do pipeline (build_dataset.window_features,
context_features) fica igual:
  1. descarta fluxos com destino multicast ou broadcast (não são alvo de scan);
  2. em fluxos com mais de LONG_PKTS pacotes (troca de dados de verdade), zera as contagens de RST e o FIN
     sem SYN: um RST/FIN só é sinal de sonda em fluxo curto. Toda sonda de scan do lab tem <= 4 pacotes.

Uso:
  ~/miniconda3/envs/ids/bin/python scripts/ml/features_v2.py build    # janelas+contexto v2 das 6 sessões
  ~/miniconda3/envs/ids/bin/python scripts/ml/features_v2.py train    # models/rf_ctx_v2_<W>s.joblib
Grava dataset/v2/windows_<sid>_<W>s.parquet (janelas com as mesmas chaves do v1, features v2 + ctx v2).
"""
import datetime
import ipaddress
import os
import sys

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
from build_dataset import window_features  # noqa: E402
from context_features import context_for  # noqa: E402
from train_final import FEATS  # noqa: E402

DS = os.path.join(ROOT, "dataset")
OUT = os.path.join(DS, "v2")
LONG_PKTS = 6
CTX_S = 300
SESSIONS = {"s20261204a": "windows_{W}s.parquet", "s20261204b": "windows_{W}s.parquet",
            "s20261204d": "windows_{W}s.parquet", "s20261205a": "windows_dificil_{W}s.parquet",
            "s20261205b": "windows_treino2_{W}s.parquet", "s20261205c": "windows_teste2_{W}s.parquet"}
TRAIN = [s for s in SESSIONS if s != "s20261205c"]


def _mcast(ip, _c={}):
    r = _c.get(ip)
    if r is None:
        try:
            a = ipaddress.ip_address(ip)
            r = a.is_multicast or ip == "255.255.255.255" or (a.version == 4 and ip.endswith(".255"))
        except ValueError:
            r = False
        _c[ip] = r
    return r


def neutralize(f):
    """Aplica o pré-processamento v2 e recalcula `fail` (mesma regra do context_features)."""
    f = f[~f["dst_ip"].map(_mcast)].copy()
    long_ = f["bidirectional_packets"] > LONG_PKTS
    for c in ("dst2src_rst_packets", "bidirectional_rst_packets", "src2dst_rst_packets"):
        if c in f:
            f.loc[long_, c] = 0
    f.loc[long_ & (f["src2dst_syn_packets"] == 0), "src2dst_fin_packets"] = 0
    tcp, udp = f["protocol"] == 6, f["protocol"] == 17
    f["fail"] = ((tcp & (f["src2dst_syn_packets"] > 0) & (f["src2dst_ack_packets"] == 0)) |
                 (f["dst2src_rst_packets"] > 0) |
                 (tcp & (f["src2dst_fin_packets"] > 0) & (f["src2dst_syn_packets"] == 0)) |
                 (udp & (f["dst2src_packets"] == 0))).values
    f["pair"] = f["dst_ip"].astype(str) + "/" + f["protocol"].astype(str) + "/" + f["dst_port"].astype(str)
    return f.sort_values("t0", kind="stable").reset_index(drop=True)


def build():
    os.makedirs(OUT, exist_ok=True)
    for sid, pat in SESSIONS.items():
        f = neutralize(pd.read_parquet(os.path.join(DS, "flows_%s.parquet" % sid)))
        for W in (10, 60):
            keys = pd.read_parquet(os.path.join(DS, pat.format(W=W)), columns=["session", "src_ip", "win"])
            keys = keys[keys["session"] == sid]
            w = window_features(f, sid, W)
            w = keys.merge(w, on=["session", "src_ip", "win"], how="inner", validate="1:1")
            ctx = context_for(w[["session", "src_ip", "win"]], f, W, CTX_S)
            w = w.merge(ctx, on=["session", "src_ip", "win"], how="left", validate="1:1")
            w.to_parquet(os.path.join(OUT, "windows_%s_%ds.parquet" % (sid, W)), index=False)
            print("%s W=%ds: %d janelas (v1 %d), scan %d" % (sid, W, len(w), len(keys), (w["label"] == "scan").sum()),
                  flush=True)


def load(sids, W):
    return pd.concat([pd.read_parquet(os.path.join(OUT, "windows_%s_%ds.parquet" % (s, W))) for s in sids],
                     ignore_index=True)


def fit(w):
    rf = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=0, n_jobs=2)
    return rf.fit(w[FEATS].values, (w["label"] == "scan").astype(int).values)


def train():
    for W in (10, 60):
        w = load(TRAIN, W)
        path = os.path.join(ROOT, "models", "rf_ctx_v2_%ds.joblib" % W)
        joblib.dump(dict(model=fit(w), features=FEATS, W=W, ctx_s=CTX_S, sessions=TRAIN, versao="v2",
                         long_pkts=LONG_PKTS, sklearn=sklearn.__version__,
                         criado_em=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")),
                    path)
        print("W=%ds: %d janelas (%d scan) -> %s" % (W, len(w), (w["label"] == "scan").sum(), path))


if __name__ == "__main__":
    {"build": build, "train": train}.get(sys.argv[1] if len(sys.argv) > 1 else "", lambda: sys.exit(__doc__))()

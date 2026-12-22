#!/usr/bin/env python3
"""train_final.py (host, ambiente `ids`): treina e salva o detector final.

Modelo: Random Forest, features sem tamanho + contexto de 5 min por IP (ver
notebooks/analises/analise_contexto.ipynb), janelas de 10 s (principal) e de 60 s (segunda opinião).
Treino padrão: abd+dif = s20261204a/b/d + s20261205a + s20261205b. A s20261205c (teste inédito)
fica de fora.

Uso:  ~/miniconda3/envs/ids/bin/python scripts/ml/train_final.py
Grava models/rf_ctx_<W>s.joblib = {model, features, W, ctx_s, sessions, sklearn, criado_em}
"""
import datetime
import os
import sys

import joblib
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
from build_dataset import FEATURES  # noqa: E402
from context_features import CTX_FEATURES  # noqa: E402

DS = os.path.join(ROOT, "dataset")
OUT = os.path.join(ROOT, "models")
SIZE_FEATURES = ["bytes_mean", "bytes_std", "s2d_ps_mean", "d2s_bytes_frac"]
FEATS = [f for f in FEATURES if f not in SIZE_FEATURES] + CTX_FEATURES
TRAIN_SETS = ["windows_{W}s.parquet", "windows_dificil_{W}s.parquet", "windows_treino2_{W}s.parquet"]
CTX_S = 300


def main():
    os.makedirs(OUT, exist_ok=True)
    for W in (10, 60):
        w = pd.concat([pd.read_parquet(os.path.join(DS, n.format(W=W))) for n in TRAIN_SETS], ignore_index=True)
        w = w.merge(pd.read_parquet(os.path.join(DS, "ctx_%ds.parquet" % W)),
                    on=["session", "src_ip", "win"], how="left", validate="1:1")
        assert w[FEATS].notna().all().all(), "faltam features de contexto: rode scripts/ml/context_features.py"
        y = (w["label"] == "scan").astype(int).values
        rf = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=0, n_jobs=2)
        rf.fit(w[FEATS].values, y)
        path = os.path.join(OUT, "rf_ctx_%ds.joblib" % W)
        joblib.dump(dict(model=rf, features=FEATS, W=W, ctx_s=CTX_S, sessions=sorted(w["session"].unique()),
                         sklearn=sklearn.__version__,
                         criado_em=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")),
                    path)
        print("W=%ds: %d janelas (%d scan), sessões %s -> %s" % (
            W, len(w), y.sum(), ",".join(sorted(w["session"].unique())), path))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""train_eval.py (host, ambiente `ids`): avaliação deixando uma sessão de fora (LOSO).

Uso:  ~/miniconda3/envs/ids/bin/python scripts/ml/train_eval.py [--dataset dataset/] [--drop f1,f2,...]
      --drop sem_tamanho  atalho para retirar as features de tamanho (bytes e tamanho de pacote)

Para cada tamanho de janela (10 s e 60 s) e cada sessão de teste:
  - limiar   : regra de uma feature, "n_dst_ports >= k", com k escolhido no treino (maior F1)
  - rf       : Random Forest (class_weight=balanced)
  - xgb      : XGBoost (scale_pos_weight = normais/scans do treino)
Métricas na sessão de teste: precisão, recall e F1 da classe scan por janela; matriz de confusão;
falsos positivos por hora de tráfego normal (com e sem o perfil noisy, .15); execuções detectadas
(>= 1 janela da execução prevista como scan); recall por tipo de scan.
"""
import argparse
import os
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from xgboost import XGBClassifier

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from build_dataset import FEATURES as ALL_FEATURES  # noqa: E402

NOISY = "10.10.10.15"
SIZE_FEATURES = ["bytes_mean", "bytes_std", "s2d_ps_mean", "d2s_bytes_frac"]
FEATURES = list(ALL_FEATURES)


def threshold_rule(tr):
    y = (tr["label"] == "scan").values
    best = (0, 1)
    for k in sorted(tr["n_dst_ports"].unique()):
        f = f1_score(y, tr["n_dst_ports"].values >= k, zero_division=0)
        if f > best[0]:
            best = (f, k)
    k = best[1]
    return k, (lambda te: (te["n_dst_ports"].values >= k).astype(int))


def models(tr):
    X, y = tr[FEATURES].values, (tr["label"] == "scan").astype(int).values
    rf = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=0, n_jobs=-1).fit(X, y)
    xgb = XGBClassifier(n_estimators=300, max_depth=4, learning_rate=0.1, subsample=0.9,
                        scale_pos_weight=(y == 0).sum() / max(1, (y == 1).sum()),
                        eval_metric="logloss", random_state=0, n_jobs=4).fit(X, y)
    return {"rf": (rf, lambda te: rf.predict(te[FEATURES].values)),
            "xgb": (xgb, lambda te: xgb.predict(te[FEATURES].values))}


def evaluate(te, pred, flows_hours):
    y = (te["label"] == "scan").astype(int).values
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    norm = te["label"] == "normal"
    fp_noisy = int(((pred == 1) & norm & (te["src_ip"] == NOISY)).sum())
    runs = te[te["label"] == "scan"].assign(pred=pred[te["label"].values == "scan"])
    det = runs.assign(run=runs["run_ids"].str.split(",")).explode("run").groupby("run")["pred"].max()
    return dict(prec=precision_score(y, pred, zero_division=0), rec=recall_score(y, pred, zero_division=0),
                f1=f1_score(y, pred, zero_division=0), tp=tp, fn=fn, fp=fp, tn=tn,
                fp_h=fp / flows_hours, fp_h_sem_noisy=(fp - fp_noisy) / flows_hours,
                runs_det="%d/%d" % (det.sum(), len(det)), runs_missed=sorted(det[det == 0].index, key=int))


def main():
    global FEATURES
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "dataset"))
    ap.add_argument("--drop", default="")
    a = ap.parse_args()
    drop = set()
    for d in filter(None, a.drop.split(",")):
        drop |= set(SIZE_FEATURES) if d == "sem_tamanho" else {d}
    unknown = drop - set(ALL_FEATURES)
    if unknown:
        sys.exit("features desconhecidas: %s" % sorted(unknown))
    FEATURES = [f for f in ALL_FEATURES if f not in drop]
    print("features (%d): %s" % (len(FEATURES), FEATURES))
    for W in (10, 60):
        df = pd.read_parquet(os.path.join(a.dataset, "windows_%ds.parquet" % W))
        print("\n================ janela %d s: %s" % (W, df.groupby("label").size().to_dict()))
        rows, per_type = [], []
        for test in sorted(df["session"].unique()):
            tr, te = df[df["session"] != test], df[df["session"] == test].reset_index(drop=True)
            hours = (te["t_start"].max() - te["t_start"].min() + W) / 3600
            k, rule = threshold_rule(tr)
            preds = {"limiar(n_dst_ports>=%d)" % k: rule(te)}
            for name, (_m, f) in models(tr).items():
                preds[name] = f(te)
            for name, p in preds.items():
                r = evaluate(te, p, hours)
                rows.append(dict(window=W, test=test, model=name, **r))
                scans = te["label"] == "scan"
                t = te[scans].assign(hit=p[scans.values])
                t = t.assign(st=t["scan_types"].str.split(",")).explode("st")
                per_type.append(t.groupby("st")["hit"].mean().rename("%s|%s" % (test, name.split("(")[0])))
        res = pd.DataFrame(rows)
        pd.set_option("display.width", 200)
        print(res[["test", "model", "prec", "rec", "f1", "tp", "fn", "fp", "fp_h", "fp_h_sem_noisy",
                   "runs_det", "runs_missed"]].round(3).to_string(index=False))
        print("\nrecall por tipo de scan (janelas):")
        print(pd.concat(per_type, axis=1).round(2).to_string())
        # importância (RF treinado em todas as sessões, só para leitura)
        rf, _ = models(df)["rf"]
        imp = pd.Series(rf.feature_importances_, index=FEATURES).sort_values(ascending=False)
        print("\nimportância RF (todas as sessões): %s" % imp.head(8).round(3).to_dict())


if __name__ == "__main__":
    main()

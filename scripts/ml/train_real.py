#!/usr/bin/env python3
"""train_real.py (host, ambiente `ids`): treino com tráfego normal real.

Compara 4 configurações do RF (sem tamanho + contexto de 5 min), nas janelas de 10 s e 60 s:
  v1, v2            só o lab (abd+dif), como os detectores atuais
  v1+real, v2+real  lab + janelas de uma captura real (todas "normal")

Avaliações (dias reais diferentes do treino):
  lab     rodízio nas 6 sessões do lab (deixa uma de fora; o real de treino entra em todo fold):
          execuções detectadas, falsos alertas/h no normal do lab, F1 por janela
  normal  falsos alertas/h numa captura real só de normal (ex.: sessions/real_20261205)
  scan    scans de verdade numa captura real (ex.: sessions/real_scan_20261214): execuções detectadas
          e falsos alertas/h fora dos scans. Precisa de <pasta>/scans.log (início,fim,rc,"comando")
          e <pasta>/scan_meta.json {"scanner": "<IP>"}, ambos privados.

Falso alerta = janela com p >= 0,5 fora de scan, deduplicada por (IP, minuto), como no baselines.py.
As janelas reais vêm de scripts/ml/real_windows.py (<captura>/derived/windows_<v>_<dia>_<W>s.parquet).

Uso:
  scripts/ml/train_real.py --treino sessions/real_20261213 --normal sessions/real_20261205 \
                        --scan sessions/real_scan_20261214 [--salvar]
Saída: só números agregados, em <treino>/derived/resultados_treino_real.csv (privado) e no terminal.
--salvar grava models/rf_ctx_<v>_real_<W>s.joblib (treino: abd+dif + real).
"""
import argparse
import datetime
import glob
import json
import os
import sys

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
from train_final import FEATS  # noqa: E402

DS = os.path.join(ROOT, "dataset")
V1_SETS = ["windows_{W}s.parquet", "windows_dificil_{W}s.parquet", "windows_treino2_{W}s.parquet",
           "windows_teste2_{W}s.parquet"]
LAB = ["s20261204a", "s20261204b", "s20261204d", "s20261205a", "s20261205b", "s20261205c"]
TRAIN_FINAL = [s for s in LAB if s != "s20261205c"]
LIM = 0.5


def load_lab(v, W):
    if v == "v1":
        w = pd.concat([pd.read_parquet(os.path.join(DS, n.format(W=W))) for n in V1_SETS], ignore_index=True)
        w = w.merge(pd.read_parquet(os.path.join(DS, "ctx_%ds.parquet" % W)),
                    on=["session", "src_ip", "win"], how="left", validate="1:1")
    else:
        w = pd.concat([pd.read_parquet(os.path.join(DS, "v2", "windows_%s_%ds.parquet" % (s, W))) for s in LAB],
                      ignore_index=True)
    assert w[FEATS].notna().all().all()
    return w


def load_real(cap, v, W):
    fs = sorted(glob.glob(os.path.join(cap, "derived", "windows_%s_*_%ds.parquet" % (v, W))))
    if not fs:
        sys.exit("sem janelas %s/%ds em %s/derived: rode scripts/ml/real_windows.py" % (v, W, cap))
    w = pd.concat([pd.read_parquet(f) for f in fs], ignore_index=True)
    w["label"] = "normal"
    return w


def fit(w):
    rf = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=0, n_jobs=4)
    return rf.fit(w[FEATS].values, (w["label"] == "scan").astype(int).values)


def false_alerts(w, p, excl=()):
    """Alertas fora de scan, deduplicados por (sessão, IP, minuto)."""
    a = w[(p >= LIM) & (w["label"] != "scan")]
    if len(excl):
        t0, t1 = a["t_start"].values, a["t_start"].values + a["window_s"].values
        dentro = np.zeros(len(a), bool)
        for x, y in excl:
            dentro |= (t1 > x) & (t0 < y)
        a = a[~dentro]
    return len(a.assign(m=a["t_start"] // 60).drop_duplicates(["session", "src_ip", "m"]))


def hours(w):
    g = w.groupby("session")
    return float(((g["t_start"].max() - g["t_start"].min()) + w["window_s"].max()).sum() / 3600)


def runs_of(w):
    r = w.loc[w["label"] == "scan", ["session", "run_ids"]].copy()
    r["run"] = r["run_ids"].astype(str).str.split(",")
    return set(map(tuple, r.explode("run")[["session", "run"]].values))


def eval_lab(lab, real):
    """Rodízio: cada sessão do lab fica de fora uma vez; o real (se houver) entra em todo treino."""
    det, tot, fa, h, ys, ps = 0, 0, 0, 0.0, [], []
    for s in LAB:
        tr = lab[lab["session"] != s]
        if real is not None:
            tr = pd.concat([tr, real], ignore_index=True)
        te = lab[lab["session"] == s]
        p = fit(tr).predict_proba(te[FEATS].values)[:, 1]
        allr = runs_of(te)
        hit = runs_of(te[p >= LIM])
        det += len(hit & allr)
        tot += len(allr)
        fa += false_alerts(te, p)
        h += hours(te)
        ys.append((te["label"] == "scan").astype(int).values)
        ps.append(p)
    y, p = np.concatenate(ys), np.concatenate(ps)
    return dict(lab_exec="%d/%d" % (det, tot), lab_fa_h=fa / h, lab_f1=f1_score(y, p >= LIM))


def eval_normal(model, w):
    p = model.predict_proba(w[FEATS].values)[:, 1]
    return dict(normal_fa_h=false_alerts(w, p) / hours(w), normal_h=hours(w))


def eval_scan(model, w, folder):
    log = pd.read_csv(os.path.join(folder, "scans.log"), header=None, names=["t0", "t1", "rc", "cmd"])
    scanner = json.load(open(os.path.join(folder, "scan_meta.json")))["scanner"]
    p = model.predict_proba(w[FEATS].values)[:, 1]
    al = w[(p >= LIM) & (w["src_ip"] == scanner)]
    a0, a1 = al["t_start"].values, al["t_start"].values + al["window_s"].values
    hit, pmax = [], []
    for r in log.itertuples():
        m = (a1 > r.t0) & (a0 < r.t1 + 60)
        hit.append(bool(m.any()))
        ws = w[(w["src_ip"] == scanner) & (w["t_start"] + w["window_s"] > r.t0) & (w["t_start"] < r.t1 + 60)]
        pmax.append(float(p[ws.index].max()) if len(ws) else 0.0)
    excl = [(r.t0 - 10, r.t1 + 60) for r in log.itertuples()]
    h = hours(w) - sum(y - x for x, y in excl) / 3600
    return dict(scan_exec="%d/%d" % (sum(hit), len(log)), scan_fa_h=false_alerts(w, p, excl) / h,
                scan_pmax=" ".join("%.2f" % x for x in pmax))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--treino", required=True)
    ap.add_argument("--normal", default=None)
    ap.add_argument("--scan", default=None)
    ap.add_argument("--salvar", action="store_true")
    a = ap.parse_args()
    rows = []
    for W in (10, 60):
        for v in ("v1", "v2"):
            lab = load_lab(v, W)
            real = load_real(a.treino, v, W)
            for com_real in (False, True):
                r = dict(config=v + ("+real" if com_real else ""), W=W,
                         treino_real_janelas=len(real) if com_real else 0)
                r.update(eval_lab(lab, real if com_real else None))
                tr = lab[lab["session"].isin(TRAIN_FINAL)]
                if com_real:
                    tr = pd.concat([tr, real], ignore_index=True)
                model = fit(tr)
                if a.normal:
                    r.update(eval_normal(model, load_real(a.normal, v, W)))
                if a.scan:
                    r.update(eval_scan(model, load_real(a.scan, v, W), a.scan))
                if a.salvar and com_real:
                    path = os.path.join(ROOT, "models", "rf_ctx_%s_real_%ds.joblib" % (v, W))
                    joblib.dump(dict(model=model, features=FEATS, W=W, ctx_s=300,
                                     sessions=TRAIN_FINAL + ["real:" + os.path.basename(a.treino.rstrip("/"))],
                                     versao=v + "+real", sklearn=sklearn.__version__,
                                     criado_em=datetime.datetime.now(datetime.timezone.utc)
                                     .isoformat(timespec="seconds")), path)
                rows.append(r)
                print(pd.DataFrame([r]).round(2).to_string(index=False, header=len(rows) == 1), flush=True)
    res = pd.DataFrame(rows)
    out = os.path.join(a.treino, "derived", "resultados_treino_real.csv")
    res.to_csv(out, index=False, float_format="%.3f")
    os.chmod(out, 0o600)
    print("\n" + res.round(2).to_string(index=False) + "\n-> " + out)


if __name__ == "__main__":
    main()

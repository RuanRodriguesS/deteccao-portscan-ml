#!/usr/bin/env python3
"""Gera notebooks/analises/analise_teste_inedito.ipynb: treino em a/b/d (com ou sem as sessões no estilo da
difícil) e teste na s20261205c, sessão inédita."""
import json
import os
import sys

cells = []
CONCL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "inedito_conclusoes.md")


def md(s):
    cells.append({"cell_type": "markdown", "metadata": {}, "source": s.strip("\n")})


def code(s):
    cells.append({"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [],
                  "source": s.strip("\n")})


md(r"""
# Lab IDS de port scan: teste inédito (`s20261205c`)

Na sessão difícil (`s20261205a`), os modelos treinados só em a, b e d caíram para F1 entre 0,26 e 0,86.
Faltava diversidade no treino. Faltava normal com vários destinos e SYN de 74 bytes, e faltavam scans
`-sT` com poucas portas. Este notebook testa a correção:

| Conjunto | Sessões | Papel |
|---|---|---|
| treino abd | `s20261204a`, `s20261204b`, `s20261204d` | o treino original |
| treino abd+dif | as 3 acima, mais `s20261205a` (difícil) e `s20261205b` (réplica dela) | treino diverso |
| teste | `s20261205c` | inédita, nunca entra em treino |

O que a `s20261205c` traz de novo:

| Lado | Conteúdo | O que o treino nunca viu |
|---|---|---|
| normal `.16` | `monitor2`: 16 checagens TCP em 14 hosts a cada 20 s | mais hosts e outro ritmo que o `monitor` |
| normal `.17` | `browser`: páginas buscadas em paralelo no `.2` e em 2 a 5 aliases | rajadas paralelas em vários hosts |
| scan `.17` | `nc -z` em 20 hosts; connect em Python lento e aleatório; bloco `-sT -T2` em 10 hosts e 10 portas; connect em Python com 32 threads | ferramentas fora do nmap e padrões aleatórios |
| scan Kali | `atk_portscan_v2.sh`: os 10 scans verticais de a, b e d, em 2 alvos | nada; serve para conferir que nada piorou |
""")

code(r"""
import os, sys, warnings
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, average_precision_score
from xgboost import XGBClassifier

warnings.filterwarnings("ignore")
ROOT = os.getcwd()
while not os.path.exists(os.path.join(ROOT, "README.md")):
    ROOT = os.path.dirname(ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts", "ml"))
from build_dataset import FEATURES as ALL_FEATURES

DS = os.path.join(ROOT, "dataset")
TEST = "s20261205c"
SIZE_FEATURES = ["bytes_mean", "bytes_std", "s2d_ps_mean", "d2s_bytes_frac"]
FEAT_NOSIZE = [f for f in ALL_FEATURES if f not in SIZE_FEATURES]
N_JOBS = 2
PROFILE = {"10.10.10.11": "web", "10.10.10.12": "dns", "10.10.10.13": "admin", "10.10.10.14": "backup",
           "10.10.10.15": "noisy", "10.10.10.16": "monitor2(.16)", "10.10.10.17": "browser(.17)",
           "10.10.10.53": "kali53(.53)", "10.10.10.50": "kali", "10.10.10.51": "kali", "10.10.10.52": "kali"}
pd.set_option("display.width", 200); pd.set_option("display.max_columns", 40)

rd = lambda n: pd.read_parquet(os.path.join(DS, n))
train = {"abd": {W: rd(f"windows_{W}s.parquet") for W in (10, 60)}}
train["abd+dif"] = {W: pd.concat([train["abd"][W], rd(f"windows_dificil_{W}s.parquet"),
                                  rd(f"windows_treino2_{W}s.parquet")], ignore_index=True) for W in (10, 60)}
test = {W: rd(f"windows_teste2_{W}s.parquet") for W in (10, 60)}
flows = rd(f"flows_{TEST}.parquet")
for W in (10, 60):
    for k in train:
        t = train[k][W]
        print(f"janela {W:2d} s  treino {k:8s}: {t.groupby('session')['label'].value_counts().unstack(fill_value=0).to_dict('index')}")
    print(f"janela {W:2d} s  teste: {test[W]['label'].value_counts().to_dict()}")
""")

md("## 1. A sessão de teste em números")

code(r"""
print("fluxos por rótulo:", flows["label"].value_counts().to_dict())
print("descartes:", flows.loc[flows["label"] == "discard", "discard_reason"].value_counts().to_dict())
w = test[10]
print("\njanelas de 10 s por perfil de origem e rótulo:")
w.assign(perfil=w["src_ip"].map(PROFILE)).pivot_table(index="perfil", columns="label", values="win",
                                                      aggfunc="count", fill_value=0)
""")

code(r"""
NEW = {"nc_sweep_h": "novo: nc horizontal", "py_slow_rand": "novo: python lento",
       "nmap_sT_T2_blk": "novo: -sT -T2 bloco", "py_fast_v": "novo: python rápido"}
grupo = lambda st: NEW.get(st, "Kali v2 (clássico)")
sc = flows[flows["label"] == "scan"]
runs = sc.groupby(["run_id", "scan_type"]).agg(origem=("src_ip", lambda s: ",".join(sorted(set(s)))),
                                               fluxos=("id", "size"), destinos=("dst_ip", "nunique"),
                                               t0=("t0", "min"), t1=("t1", "max")).reset_index()
runs["dur_s"] = (runs["t1"] - runs["t0"]).round(1)
ww = test[10][test[10]["label"] == "scan"].assign(run=lambda x: x["run_ids"].str.split(",")).explode("run")
runs = runs.merge(ww.groupby("run").size().rename("janelas_10s").reset_index().assign(
    run_id=lambda x: x["run"].astype(int))[["run_id", "janelas_10s"]], on="run_id", how="left")
runs["grupo"] = runs["scan_type"].map(grupo)
RUN_GROUP = dict(zip(runs["run_id"].astype(str), runs["grupo"]))
RUN_TYPE = dict(zip(runs["run_id"].astype(str), runs["scan_type"]))
GROUPS = ["Kali v2 (clássico)"] + list(NEW.values())
runs[["run_id", "grupo", "scan_type", "origem", "fluxos", "destinos", "dur_s", "janelas_10s"]].sort_values(["grupo", "run_id"])
""")

md(r"""
## 2. Quanto o teste difere dos treinos

Medianas de algumas features, na janela de 10 s. Se uma linha de teste cai fora da faixa dos dois
treinos, o modelo vai ter que extrapolar.
""")

code(r"""
cols = ["n_flows", "n_dst_ips", "n_dst_ports", "frac_syn_noack", "frac_rst_from_dst", "s2d_ps_mean"]
t10 = test[10].assign(perfil=test[10]["src_ip"].map(PROFILE))
t10["grupo"] = np.where(t10["label"] == "scan",
                        "TESTE " + t10["run_ids"].str.split(",").str[0].map(RUN_GROUP),
                        "TESTE normal " + t10["perfil"])
parts = []
for k in train:
    for lab in ("scan", "normal"):
        parts.append(train[k][10][train[k][10]["label"] == lab][cols].median().rename(f"treino {k} {lab}"))
for g, d in t10.groupby("grupo"):
    parts.append(d[cols].median().rename(f"{g} (n={len(d)})"))
pd.concat(parts, axis=1).T.round(2)
""")

code(r"""
# fração das janelas normais com mais de 1 destino, por treino e no teste
for k in train:
    n = train[k][10][train[k][10]["label"] == "normal"]
    print(f"treino {k:8s}: normal com n_dst_ips>1 = {(n['n_dst_ips'] > 1).mean():.3f} ({(n['n_dst_ips'] > 1).sum()} janelas)")
n = test[10][test[10]["label"] == "normal"]
print(f"teste          : normal com n_dst_ips>1 = {(n['n_dst_ips'] > 1).mean():.3f} ({(n['n_dst_ips'] > 1).sum()} janelas)")
""")

md(r"""
## 3. Resultados no teste inédito

Cada treino (abd e abd+dif) roda com todas as features e sem as de tamanho:
- **supervisionados:** limiar `n_dst_ports ≥ k` (com k escolhido no treino), Random Forest e XGBoost.
- **anomalia:** Isolation Forest e autoencoder, treinados só com as janelas normais do treino. O limiar é
  o percentil 99 do normal do treino.

Métricas: precisão, recall e F1 por janela, falsos positivos por hora e execuções detectadas por grupo.
Uma execução conta como detectada se pelo menos uma janela dela for prevista como scan.
""")

code(r"""
LOG_FEATS = ["n_flows", "flows_per_s", "n_dst_ips", "n_dst_ports", "pkts_mean", "pkts_std",
             "bytes_mean", "bytes_std", "dur_mean_s", "dur_std_s", "s2d_ps_mean"]


def prep(df, feats):
    X = df[feats].astype(float).copy()
    for c in feats:
        if c in LOG_FEATS:
            X[c] = np.log1p(X[c].clip(lower=0))
    return X.values


def predictors(tr, feats):
    out = {}
    y = (tr["label"] == "scan").values
    best = (0, 1)
    for k in sorted(tr["n_dst_ports"].unique()):
        f = f1_score(y, tr["n_dst_ports"].values >= k, zero_division=0)
        if f > best[0]:
            best = (f, k)
    k = best[1]
    out["limiar(>=%d)" % k] = lambda te, k=k: ((te["n_dst_ports"].values >= k).astype(int), te["n_dst_ports"].values)
    X, yi = tr[feats].values, y.astype(int)
    rf = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=0, n_jobs=N_JOBS).fit(X, yi)
    xgb = XGBClassifier(n_estimators=300, max_depth=4, learning_rate=0.1, subsample=0.9,
                        scale_pos_weight=(yi == 0).sum() / max(1, yi.sum()), eval_metric="logloss",
                        random_state=0, n_jobs=N_JOBS).fit(X, yi)
    out["rf"] = lambda te: (rf.predict(te[feats].values), rf.predict_proba(te[feats].values)[:, 1])
    out["xgb"] = lambda te: (xgb.predict(te[feats].values), xgb.predict_proba(te[feats].values)[:, 1])
    nr = tr[tr["label"] == "normal"]
    sc = StandardScaler().fit(prep(nr, feats))
    Xn = sc.transform(prep(nr, feats))
    iso = IsolationForest(n_estimators=300, random_state=0, n_jobs=N_JOBS).fit(Xn)
    thr_if = np.quantile(-iso.score_samples(Xn), 0.99)
    out["isolation_forest"] = lambda te: ((lambda s: ((s > thr_if).astype(int), s))(
        -iso.score_samples(sc.transform(prep(te, feats)))))
    ae = MLPRegressor(hidden_layer_sizes=(16, 6, 16), alpha=1e-4, max_iter=400, early_stopping=True,
                      random_state=0).fit(Xn, Xn)
    err = lambda Z: ((ae.predict(Z) - Z) ** 2).mean(axis=1)
    thr_ae = np.quantile(err(Xn), 0.99)
    out["autoencoder"] = lambda te: ((lambda s: ((s > thr_ae).astype(int), s))(
        err(sc.transform(prep(te, feats)))))
    return out


def evaluate(te, pred, score, W):
    y = (te["label"] == "scan").astype(int).values
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    hours = (te["t_start"].max() - te["t_start"].min() + W) / 3600
    s = te["label"].values == "scan"
    det = te[s].assign(pred=pred[s], run=lambda x: x["run_ids"].str.split(",")).explode("run") \
        .groupby("run")["pred"].max()
    r = dict(prec=precision_score(y, pred, zero_division=0), rec=recall_score(y, pred, zero_division=0),
             f1=f1_score(y, pred, zero_division=0), auc_pr=average_precision_score(y, score),
             fp=fp, fp_h=fp / hours, exec_detect="%d/%d" % (det.sum(), len(det)))
    for g in GROUPS:
        d = det[det.index.map(RUN_GROUP) == g]
        r["det " + g.replace("novo: ", "")] = "%d/%d" % (d.sum(), len(d))
    return r, det


rows, dets, preds = [], {}, {}
for W in (10, 60):
    te = test[W].reset_index(drop=True)
    for trk in train:
        for tag, feats in (("todas", ALL_FEATURES), ("sem_tamanho", FEAT_NOSIZE)):
            for name, f in predictors(train[trk][W], feats).items():
                pr, sc_ = f(te)
                r, det = evaluate(te, pr, sc_, W)
                key = name.split("(")[0]
                rows.append(dict(janela=W, treino=trk, features=tag, modelo=name, **r))
                dets[(W, trk, tag, key)] = det
                preds[(W, trk, tag, key)] = (te, pr)
res = pd.DataFrame(rows)
res.to_csv(os.path.join(ROOT, "dataset", "resultados_teste_inedito.csv"), index=False)
for W in (10, 60):
    print(f"== janela {W} s"); display(res[res["janela"] == W].drop(columns="janela").round(3))
""")

md("### Ganho do treino diverso (janela de 10 s): F1 e falsos positivos por hora")

code(r"""
r10 = res[res["janela"] == 10].assign(m=lambda d: d["modelo"].str.split("(").str[0])
piv = r10.pivot_table(index=["features", "m"], columns="treino", values=["f1", "fp_h"]).round(3)
piv.columns = [f"{a}|{b}" for a, b in piv.columns]
ex = r10.pivot_table(index=["features", "m"], columns="treino", values="exec_detect", aggfunc="first")
ex.columns = [f"execuções|{c}" for c in ex.columns]
piv.join(ex)
""")

md(r"""
### Só as ferramentas novas (janela de 10 s)

As 170 janelas da Kali v2 dominam o recall geral. Por isso, aqui o recall conta só as 31 janelas dos
scans novos do `.17`. Os falsos positivos por hora aparecem com e sem o `noisy`.
""")

code(r"""
rows2 = []
for (W, trk, tag, model), (te, pr) in preds.items():
    if W != 10:
        continue
    s = (te["label"] == "scan").values
    g = te["run_ids"].str.split(",").str[0].map(RUN_GROUP).fillna("")
    nov = s & g.str.startswith("novo").values
    nrm = (te["label"] == "normal").values
    noisy = (te["src_ip"] == "10.10.10.15").values
    hours = (te["t_start"].max() - te["t_start"].min() + W) / 3600
    rows2.append(dict(treino=trk, features=tag, modelo=model,
                      recall_novos=pr[nov].mean(), janelas_novas="%d/%d" % (pr[nov].sum(), nov.sum()),
                      fp_h=(pr[nrm] == 1).sum() / hours,
                      fp_h_sem_noisy=((pr == 1) & nrm & ~noisy).sum() / hours))
pd.DataFrame(rows2).round(3)
""")

md("### Execução por execução (janela de 10 s): detectada (1) ou não (0)")

code(r"""
tab = {}
for (W, trk, tag, model), det in dets.items():
    if W == 10 and model in ("rf", "xgb", "isolation_forest"):
        tab[f"{model}|{trk}|{tag[:5]}"] = det
tab = pd.DataFrame(tab)
tab.index = [f"{int(i):>3} {RUN_GROUP[i]:<22} {RUN_TYPE[i]}" for i in tab.index]
tab.sort_index().astype(int)
""")

md("### De onde vêm os falsos positivos (janela de 10 s)")

code(r"""
fpp = {}
for (W, trk, tag, model), (te, pr) in preds.items():
    if W == 10:
        m = (pr == 1) & (te["label"] == "normal").values
        fpp[f"{model}|{trk}|{tag[:5]}"] = te.loc[m, "src_ip"].map(PROFILE).value_counts()
fpp = pd.DataFrame(fpp).fillna(0).astype(int)
n_norm = test[10][test[10]["label"] == "normal"]["src_ip"].map(PROFILE).value_counts()
print("falsos positivos por perfil (contagem); última coluna: janelas normais do perfil")
fpp.assign(janelas_normais=n_norm).fillna(0).astype(int)
""")

if os.path.exists(CONCL):
    md(open(CONCL).read())
else:
    md("## 4. Leitura dos resultados\n\n(a escrever depois de rodar)")

nb = {"cells": cells, "metadata": {"kernelspec": {"display_name": "Python 3 (ids)", "language": "python",
                                                  "name": "python3"},
                                   "language_info": {"name": "python"}},
      "nbformat": 4, "nbformat_minor": 5}
for i, c in enumerate(nb["cells"]):
    c["id"] = "i%02d" % i
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "analise_teste_inedito.ipynb")
with open(out, "w") as f:
    json.dump(nb, f, ensure_ascii=False, indent=1)
print("escrito:", out)

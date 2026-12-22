#!/usr/bin/env python3
"""Gera notebooks/analises/analise_contexto.ipynb: features de contexto por IP (5 min) e o detector final
RF sem tamanho com janelas de 10 s e 60 s. Treino abd+dif, teste s20261205c."""
import json
import os

cells = []
HERE = os.path.dirname(os.path.abspath(__file__))
CONCL = os.path.join(HERE, "contexto_conclusoes.md")


def md(s):
    cells.append({"cell_type": "markdown", "metadata": {}, "source": s.strip("\n")})


def code(s):
    cells.append({"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [],
                  "source": s.strip("\n")})


md(r"""
# Lab IDS de port scan: contexto por IP e detector final

Este notebook continua o `analise_teste_inedito.ipynb`. Lá, o melhor modelo foi o RF sem as features de
tamanho, treinado em abd+dif (a, b e d, mais `s20261205a` e `s20261205b`). Faltavam duas coisas:

1. **O falso positivo do `noisy`.** De vez em quando, o `stale_client` manda um SYN→RST para as mesmas 1 ou
   2 portas fechadas. Numa janela de 10 s, isso fica igual a uma sonda de scan lento. A proposta é usar
   features de contexto por IP. Elas olham os fluxos do mesmo IP nos últimos 5 min, só o passado e sem
   rótulo. O código está em `scripts/ml/context_features.py`.
2. **O detector final.** Ele roda janelas de 10 s e de 60 s em paralelo. A avaliação mede execuções
   detectadas, falsos alertas por hora e tempo até o alerta.

| Feature de contexto | O que mede nos 5 min anteriores |
|---|---|
| `ctx_n_flows` | fluxos do IP |
| `ctx_dst_pairs`, `ctx_dst_ips`, `ctx_dst_ports` | pares destino/protocolo/porta, destinos e portas diferentes |
| `ctx_fail_pairs` | pares diferentes entre os fluxos que falharam (SYN sem ACK, RST do destino, FIN sem SYN, UDP sem resposta) |
| `ctx_fail_frac` | fração dos fluxos que falharam |
| `ctx_fail_per_pair` | insistência: fluxos que falharam por par que falhou |

O teste é na `s20261205c` (inédita). Também rodo um rodízio nas 5 sessões de treino, para ver se o ganho
aparece fora da sessão de teste.
""")

code(r"""
import os, sys, warnings
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score, precision_score, recall_score
from xgboost import XGBClassifier

warnings.filterwarnings("ignore")
ROOT = os.getcwd()
while not os.path.exists(os.path.join(ROOT, "README.md")):
    ROOT = os.path.dirname(ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts", "ml"))
from build_dataset import FEATURES as ALL_FEATURES
from context_features import CTX_FEATURES

DS = os.path.join(ROOT, "dataset")
TEST = "s20261205c"
SIZE_FEATURES = ["bytes_mean", "bytes_std", "s2d_ps_mean", "d2s_bytes_frac"]
FEAT_NOSIZE = [f for f in ALL_FEATURES if f not in SIZE_FEATURES]
FSETS = {"sem_tamanho": FEAT_NOSIZE, "sem_tamanho+ctx": FEAT_NOSIZE + CTX_FEATURES}
N_JOBS = 2
CTX_S = 300
PROFILE = {"10.10.10.11": "web", "10.10.10.12": "dns", "10.10.10.13": "admin", "10.10.10.14": "backup",
           "10.10.10.15": "noisy", "10.10.10.16": "monitor(.16)", "10.10.10.17": "misto(.17)",
           "10.10.10.53": "kali53(.53)", "10.10.10.50": "kali", "10.10.10.51": "kali", "10.10.10.52": "kali"}
pd.set_option("display.width", 220); pd.set_option("display.max_columns", 40)

rd = lambda n: pd.read_parquet(os.path.join(DS, n))
def load(names, W):
    w = pd.concat([rd(n.format(W=W)) for n in names], ignore_index=True)
    return w.merge(rd(f"ctx_{W}s.parquet"), on=["session", "src_ip", "win"], how="left", validate="1:1")

TRAIN_SETS = ["windows_{W}s.parquet", "windows_dificil_{W}s.parquet", "windows_treino2_{W}s.parquet"]
train = {W: load(TRAIN_SETS, W) for W in (10, 60)}
test = {W: load(["windows_teste2_{W}s.parquet"], W) for W in (10, 60)}
flows = rd(f"flows_{TEST}.parquet")
for W in (10, 60):
    assert train[W][CTX_FEATURES].notna().all().all() and test[W][CTX_FEATURES].notna().all().all()
    print(f"janela {W:2d} s  treino: {train[W]['label'].value_counts().to_dict()}  teste: {test[W]['label'].value_counts().to_dict()}")
""")

md(r"""
## 1. O contexto separa o `noisy` do scan lento?

Mediana e percentil 95 de `ctx_fail_pairs` por grupo, na sessão de teste (janela de 10 s). As janelas
normais "pós-scan" são as de um host misto (`.17` ou `.53`) que teve fluxo de scan nos 5 min anteriores.
O contexto delas herda o scan do próprio IP.
""")

code(r"""
# janelas normais com fluxo de scan do mesmo IP nos CTX_S segundos anteriores (só hosts mistos)
def post_scan_flag(te, fl, W):
    sc = fl[fl["label"] == "scan"].groupby("src_ip")["t0"].apply(np.sort).to_dict()
    out = np.zeros(len(te), bool)
    for i, (ip, ts, lab) in enumerate(zip(te["src_ip"], te["t_start"], te["label"])):
        t = sc.get(ip)
        if lab == "normal" and t is not None:
            end = ts + W
            j = np.searchsorted(t, end - CTX_S, "left")
            out[i] = j < len(t) and t[j] < end
    return out

for W in (10, 60):
    test[W]["pos_scan"] = post_scan_flag(test[W], flows, W)
for sid in train[10]["session"].unique():
    fl_s = pd.read_parquet(os.path.join(DS, f"flows_{sid}.parquet"), columns=["src_ip", "t0", "label"])
    for W in (10, 60):
        m = (train[W]["session"] == sid).values
        train[W].loc[m, "pos_scan"] = post_scan_flag(train[W][m], fl_s, W)
for W in (10, 60):
    train[W]["pos_scan"] = train[W]["pos_scan"].astype(bool)

t10 = test[10].copy()
t10["grupo"] = np.where(t10["label"] == "scan", "scan " + t10["scan_types"].str.split(",").str[0],
                        "normal " + t10["src_ip"].map(PROFILE).fillna("?") + np.where(t10["pos_scan"], " pós-scan", ""))
t10.groupby("grupo")["ctx_fail_pairs"].describe(percentiles=[.05, .5, .95])[["count", "min", "5%", "50%", "95%", "max"]].round(1)
""")

md(r"""
## 2. RF e XGB sem tamanho, com e sem contexto (treino abd+dif, teste `s20261205c`)

- **FP/h** conta as janelas normais marcadas como scan, por hora de sessão.
- **FP/h pós-scan** conta só as janelas normais dos hosts mistos nos 5 min depois de um scan do próprio
  IP. Num IDS real, faz sentido continuar alertando um host que acabou de varrer a rede. Por isso essa
  coluna aparece separada.
""")

code(r"""
def fit(kind, tr, feats):
    X, y = tr[feats].values, (tr["label"] == "scan").astype(int).values
    if kind == "rf":
        return RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=0,
                                      n_jobs=N_JOBS).fit(X, y)
    return XGBClassifier(n_estimators=300, max_depth=4, learning_rate=0.1, subsample=0.9,
                         scale_pos_weight=(y == 0).sum() / max(1, y.sum()), eval_metric="logloss",
                         random_state=0, n_jobs=N_JOBS).fit(X, y)


def metrics(te, pred, W):
    y = (te["label"] == "scan").values
    nrm = ~y
    hours = (te["t_start"].max() - te["t_start"].min() + W) / 3600
    det = te[y].assign(pred=pred[y], run=lambda x: x["run_ids"].str.split(",")).explode("run") \
        .groupby("run")["pred"].max()
    ps = te["pos_scan"].values if "pos_scan" in te else np.zeros(len(te), bool)
    noisy = (te["src_ip"] == "10.10.10.15").values
    return dict(prec=precision_score(y, pred, zero_division=0), rec=recall_score(y, pred, zero_division=0),
                f1=f1_score(y, pred, zero_division=0), execucoes="%d/%d" % (det.sum(), len(det)),
                fp=int((pred[nrm] == 1).sum()), fp_h=(pred[nrm] == 1).sum() / hours,
                fp_h_noisy=((pred == 1) & nrm & noisy).sum() / hours,
                fp_h_pos_scan=((pred == 1) & nrm & ps).sum() / hours,
                fp_h_resto=((pred == 1) & nrm & ~noisy & ~ps).sum() / hours), det


rows, preds, models = [], {}, {}
for W in (10, 60):
    te = test[W].reset_index(drop=True)
    for fs, feats in FSETS.items():
        for kind in ("rf", "xgb"):
            m = fit(kind, train[W], feats)
            p = m.predict_proba(te[feats].values)[:, 1]
            pr = (p >= 0.5).astype(int)
            r, det = metrics(te, pr, W)
            rows.append(dict(janela=W, features=fs, modelo=kind, **r))
            preds[(W, fs, kind)] = (te, p, det)
            models[(W, fs, kind)] = m
res = pd.DataFrame(rows)
res.round(3)
""")

code(r"""
# janelas de scan perdidas, por tipo de scan (janela de 10 s)
miss = {}
for (W, fs, kind), (te, p, det) in preds.items():
    if W == 10:
        s = (te["label"] == "scan").values & (p < 0.5)
        miss[f"{kind}|{fs}"] = te.loc[s, "scan_types"].str.split(",").str[0].value_counts()
pd.DataFrame(miss).fillna(0).astype(int)
""")

code(r"""
# falsos positivos por perfil (janela de 10 s)
fpp = {}
for (W, fs, kind), (te, p, det) in preds.items():
    if W == 10:
        m = (p >= 0.5) & (te["label"] == "normal").values
        lab = te["src_ip"].map(PROFILE) + np.where(te["pos_scan"], " pós-scan", "")
        fpp[f"{kind}|{fs}"] = lab[m].value_counts()
pd.DataFrame(fpp).fillna(0).astype(int)
""")

code(r"""
# importância das features no RF com contexto (janela de 10 s)
m = models[(10, "sem_tamanho+ctx", "rf")]
pd.Series(m.feature_importances_, index=FSETS["sem_tamanho+ctx"]).sort_values(ascending=False).head(12).round(3)
""")

md(r"""
## 3. Rodízio nas 5 sessões de treino

Cada sessão de treino fica de fora uma vez, e o modelo treina nas outras 4. Assim dá para ver se o efeito
do contexto aparece fora da `s20261205c`. A coluna "FP/h noisy" mostra o falso positivo que o contexto
deveria tirar.
""")

code(r"""
lrows = []
for W in (10, 60):
    tw = train[W]
    for sid in sorted(tw["session"].unique()):
        tr, te = tw[tw["session"] != sid], tw[tw["session"] == sid].reset_index(drop=True)
        for fs, feats in FSETS.items():
            m = fit("rf", tr, feats)
            pr = m.predict(te[feats].values)
            r, _ = metrics(te, pr, W)
            lrows.append(dict(janela=W, fora=sid, features=fs, **{k: r[k] for k in
                              ("f1", "rec", "execucoes", "fp_h", "fp_h_noisy", "fp_h_pos_scan", "fp_h_resto")}))
loso = pd.DataFrame(lrows)
display(loso.round(3))
loso.groupby(["janela", "features"])[["f1", "rec", "fp_h", "fp_h_noisy", "fp_h_pos_scan", "fp_h_resto"]].mean().round(3)
""")

md(r"""
## 4. Detector final: RF sem tamanho, janelas de 10 s e 60 s em paralelo

Testei quatro regras, com os dois modelos rodando lado a lado e limiar 0,5:
- **10 s:** alerta ao fim da janela de 10 s.
- **60 s:** alerta ao fim da janela de 60 s.
- **10 s E 60 s** (confirmado): a janela de 10 s alerta e a de 60 s que contém ela também. O alerta só
  sai quando a de 60 s fecha.
- **10 s OU 60 s:** vale o que alertar primeiro.

Para comparar as regras na mesma unidade, um falso alerta é um par (IP, minuto) com alerta e sem nenhum
fluxo de scan daquele IP naquele minuto. A latência vai do primeiro fluxo da execução até o fim da janela
que alertou.
""")

code(r"""
run_t0 = flows[flows["label"] == "scan"].groupby("run_id")["t0"].min()
run_t0.index = run_t0.index.astype(str)
run_type = flows[flows["label"] == "scan"].groupby("run_id")["scan_type"].first()
run_type.index = run_type.index.astype(str)
HOURS = (test[10]["t_start"].max() - test[10]["t_start"].min() + 10) / 3600


def detector(fs, kind="rf"):
    te10, p10, _ = preds[(10, fs, kind)]
    te60, p60, _ = preds[(60, fs, kind)]
    a10 = te10.assign(p=p10, w60=(te10["t_start"] // 60).astype(np.int64), end=te10["t_start"] + 10)
    a60 = te60.assign(p=p60, w60=te60["win"], end=te60["t_start"] + 60)
    k60 = a60.set_index(["src_ip", "w60"])
    a10["p60"] = [k60["p"].get((s, w), 0.0) for s, w in zip(a10["src_ip"], a10["w60"])]
    a10["end60"] = (a10["w60"] + 1) * 60
    scanmin = set(zip(a60.loc[a60["label"] == "scan", "src_ip"], a60.loc[a60["label"] == "scan", "w60"])) | \
        set(zip(a10.loc[a10["label"] == "scan", "src_ip"], a10.loc[a10["label"] == "scan", "w60"]))
    rules = {
        "10 s": (a10, a10["p"] >= 0.5, "end"),
        "60 s": (a60, a60["p"] >= 0.5, "end"),
        "10 s E 60 s": (a10, (a10["p"] >= 0.5) & (a10["p60"] >= 0.5), "end60"),
    }
    out, lat_all = [], {}
    for name, (d, al, endcol) in rules.items():
        d = d.assign(alert=al.values, t_alert=d[endcol])
        out.append((name, d))
    # OU: união dos alertas das regras de 10 s e de 60 s
    out.append(("10 s OU 60 s", pd.concat([out[0][1], out[1][1]], ignore_index=True)))
    rows = []
    for name, d in out:
        al = d[d["alert"]]
        fa = {(s, w) for s, w in zip(al["src_ip"], al["w60"]) if (s, w) not in scanmin}
        fa_ps = {(s, w) for s, w in fa if s in ("10.10.10.17", "10.10.10.53") and
                 d[(d["src_ip"] == s) & (d["w60"] == w)]["pos_scan"].any()}
        fa_noisy = {x for x in fa if x[0] == "10.10.10.15"}
        sc = al[al["label"] == "scan"].assign(run=lambda x: x["run_ids"].str.split(",")).explode("run")
        first = sc.groupby("run")["t_alert"].min()
        lat = (first - run_t0.reindex(first.index)).clip(lower=0)
        lat_all[name] = lat
        rows.append(dict(regra=name, execucoes="%d/%d" % (len(first), len(run_t0)),
                         lat_mediana_s=lat.median(), lat_p90_s=lat.quantile(0.9), lat_max_s=lat.max(),
                         falsos_alertas_h=len(fa) / HOURS, fa_h_noisy=len(fa_noisy) / HOURS,
                         fa_h_pos_scan=len(fa_ps) / HOURS, fa_h_resto=(len(fa) - len(fa_noisy) - len(fa_ps)) / HOURS))
    return pd.DataFrame(rows), pd.DataFrame(lat_all)


tabs, lats = {}, {}
for fs in FSETS:
    tabs[fs], lats[fs] = detector(fs)
    print("==", fs); display(tabs[fs].round(1))
""")

code(r"""
# latência por execução (s), RF sem tamanho + contexto
lt = lats["sem_tamanho+ctx"].copy()
lt.index = [f"{int(i):>3} {run_type[i]}" for i in lt.index]
lt.sort_index().round(1)
""")

if os.path.exists(CONCL):
    md(open(CONCL).read())
else:
    md("## 5. Leitura dos resultados\n\n(a escrever depois de rodar)")

nb = {"cells": cells, "metadata": {"kernelspec": {"display_name": "Python 3 (ids)", "language": "python",
                                                  "name": "python3"},
                                   "language_info": {"name": "python"}},
      "nbformat": 4, "nbformat_minor": 5}
for i, c in enumerate(nb["cells"]):
    c["id"] = "c%02d" % i
out = os.path.join(HERE, "analise_contexto.ipynb")
with open(out, "w") as f:
    json.dump(nb, f, ensure_ascii=False, indent=1)
print("escrito:", out)

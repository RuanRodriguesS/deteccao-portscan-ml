#!/usr/bin/env python3
"""Gera notebooks/analises/analise_sessao_dificil.ipynb: modelos treinados em a, b e d, testados na s20261205a."""
import json
import os

cells = []


def md(s):
    cells.append({"cell_type": "markdown", "metadata": {}, "source": s.strip("\n")})


def code(s):
    cells.append({"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [],
                  "source": s.strip("\n")})


md(r"""
# Lab IDS de port scan: teste na sessão difícil (`s20261205a`)

Os modelos treinam em todas as janelas das sessões `a`, `b` e `d`. O teste é numa sessão que eles nunca
viram. Montei essa sessão para quebrar os atalhos das anteriores. Ela nunca entra no treino.

| Atalho nas sessões a/b/d | O que a sessão difícil muda |
|---|---|
| todo scan sai da Kali, com pacotes montados pelo nmap | o host misto `.17` (GEN) faz `-sT` pela pilha do Ubuntu, a mesma do tráfego normal, e gera tráfego normal o tempo todo |
| todo tráfego de `.50` a `.53` é scan | o `.53` (Kali) gera só tráfego normal (perfil `kali53`) |
| todo scan é vertical, contra 2 alvos | 4 scans horizontais nos 20 aliases `.20` a `.39`; o tráfego normal também passa a ir aos aliases |
| quase todo scan termina em menos de 2 s | 3 scans lentos com `--scan-delay` de 6, 20 e 45 s, mais o `slow15` do `.17` |
| o único negativo difícil é o `noisy` | o `monitor` (`.16`) faz 14 conexões TCP rápidas em 6 hosts a cada 30 s |

Rótulos: no `.17`, um fluxo dentro da janela de scan que casa com uma ação normal do log (mesma porta,
mesmo horário) continua `normal`.
Dataset: `dataset/windows_dificil_{10,60}s.parquet`, gerado por
`scripts/ml/build_dataset.py --tag dificil sessions/s20261205a`.
""")

code(r"""
import os, sys, warnings
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (confusion_matrix, f1_score, precision_score, recall_score,
                             roc_auc_score, average_precision_score)
from xgboost import XGBClassifier

warnings.filterwarnings("ignore")
ROOT = os.getcwd()
while not os.path.exists(os.path.join(ROOT, "README.md")):
    ROOT = os.path.dirname(ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts", "ml"))
from build_dataset import FEATURES as ALL_FEATURES

DS = os.path.join(ROOT, "dataset")
HARD = "s20261205a"
SIZE_FEATURES = ["bytes_mean", "bytes_std", "s2d_ps_mean", "d2s_bytes_frac"]
FEAT_NOSIZE = [f for f in ALL_FEATURES if f not in SIZE_FEATURES]
N_JOBS = 2
PROFILE = {"10.10.10.11": "web", "10.10.10.12": "dns", "10.10.10.13": "admin", "10.10.10.14": "backup",
           "10.10.10.15": "noisy", "10.10.10.16": "monitor", "10.10.10.17": "mixed(.17)",
           "10.10.10.53": "kali53(.53)", "10.10.10.50": "kali", "10.10.10.51": "kali", "10.10.10.52": "kali"}
pd.set_option("display.width", 200); pd.set_option("display.max_columns", 40)

train = {W: pd.read_parquet(os.path.join(DS, f"windows_{W}s.parquet")) for W in (10, 60)}
test = {W: pd.read_parquet(os.path.join(DS, f"windows_dificil_{W}s.parquet")) for W in (10, 60)}
flows = pd.read_parquet(os.path.join(DS, f"flows_{HARD}.parquet"))
for W in (10, 60):
    print(f"janela {W} s  treino (a,b,d): {train[W]['label'].value_counts().to_dict()}  "
          f"teste (difícil): {test[W]['label'].value_counts().to_dict()}")
""")

md("## 1. A sessão difícil em números")

code(r"""
print("fluxos por rótulo:", flows["label"].value_counts().to_dict())
print("descartes:", flows.loc[flows["label"] == "discard", "discard_reason"].value_counts().to_dict())
w = test[10]
print("\njanelas de 10 s por perfil de origem e rótulo:")
w.assign(perfil=w["src_ip"].map(PROFILE)).pivot_table(index="perfil", columns="label", values="win",
                                                      aggfunc="count", fill_value=0)
""")

code(r"""
# as 13 execuções: grupo, fluxos de scan e janelas de 10 s ocupadas
def grupo(st):
    if st.startswith("m_"):
        return "misto .17"
    if "slow" in st:
        return "lento"
    if st.startswith("h_"):
        return "horizontal"
    return "referência"

sc = flows[flows["label"] == "scan"]
runs = sc.groupby(["run_id", "scan_type"]).agg(origem=("src_ip", lambda s: ",".join(sorted(set(s)))),
                                               fluxos=("id", "size"), t0=("t0", "min"), t1=("t1", "max")).reset_index()
runs["dur_s"] = (runs["t1"] - runs["t0"]).round(1)
ww = test[10][test[10]["label"] == "scan"].assign(run=lambda x: x["run_ids"].str.split(",")).explode("run")
runs = runs.merge(ww.groupby("run").size().rename("janelas_10s").reset_index().assign(
    run_id=lambda x: x["run"].astype(int))[["run_id", "janelas_10s"]], on="run_id", how="left")
runs["grupo"] = runs["scan_type"].map(grupo)
RUN_GROUP = dict(zip(runs["run_id"].astype(str), runs["grupo"]))
RUN_TYPE = dict(zip(runs["run_id"].astype(str), runs["scan_type"]))
runs[["run_id", "grupo", "scan_type", "origem", "fluxos", "dur_s", "janelas_10s"]].sort_values(["grupo", "run_id"])
""")

md(r"""
## 2. Quanto o teste difere do treino

A tabela compara algumas features em três grupos: as janelas de scan do treino, as de scan da sessão
difícil e as normais dos perfis novos. Se as janelas novas caem fora da faixa do treino, o modelo vai ter
que extrapolar.
""")

code(r"""
cols = ["n_flows", "n_dst_ips", "n_dst_ports", "frac_syn_noack", "frac_rst_from_dst", "s2d_ps_mean"]
t10 = test[10].assign(perfil=test[10]["src_ip"].map(PROFILE))
t10["grupo"] = np.where(t10["label"] == "scan",
                        t10["run_ids"].str.split(",").str[0].map(RUN_GROUP), "normal " + t10["perfil"])
parts = [train[10][train[10]["label"] == "scan"][cols].median().rename("TREINO scan"),
         train[10][train[10]["label"] == "normal"][cols].median().rename("TREINO normal")]
for g, d in t10.groupby("grupo"):
    parts.append(d[cols].median().rename(g))
pd.concat(parts, axis=1).T.round(2)
""")

md(r"""
## 3. Modelos treinados em a, b e d, testados na difícil

- **supervisionados:** limiar `n_dst_ports ≥ k`, Random Forest e XGBoost, todos treinados nas 3 sessões.
- **anomalia:** Isolation Forest e autoencoder, treinados só com as janelas normais das 3 sessões. O limiar
  é o percentil 99 da pontuação do normal do treino.
- Cada modelo roda com todas as features e sem as de tamanho.

Métricas: precisão, recall e F1 por janela, falsos positivos por hora (total e por perfil) e execuções
detectadas por grupo. Uma execução conta como detectada se pelo menos uma janela dela for prevista como scan.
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
    for g in ("horizontal", "lento", "referência", "misto .17"):
        d = det[det.index.map(RUN_GROUP) == g]
        r["det_" + g] = "%d/%d" % (d.sum(), len(d))
    return r, det


rows, dets, preds = [], {}, {}
for W in (10, 60):
    te = test[W].reset_index(drop=True)
    for tag, feats in (("todas", ALL_FEATURES), ("sem_tamanho", FEAT_NOSIZE)):
        for name, f in predictors(train[W], feats).items():
            pr, sc_ = f(te)
            r, det = evaluate(te, pr, sc_, W)
            key = name.split("(")[0]
            rows.append(dict(janela=W, features=tag, modelo=name, **r))
            dets[(W, tag, key)] = det
            preds[(W, tag, key)] = (te, pr)
res = pd.DataFrame(rows)
for W in (10, 60):
    print(f"== janela {W} s"); display(res[res["janela"] == W].drop(columns="janela").round(3))
""")

md("### Execução por execução (janela de 10 s): detectada (1) ou não (0)")

code(r"""
tab = {}
for (W, tag, model), det in dets.items():
    if W == 10:
        tab[f"{model}|{tag[:5]}"] = det
tab = pd.DataFrame(tab)
tab.index = [f"{int(i):>3} {RUN_GROUP[i]:<10} {RUN_TYPE[i]}" for i in tab.index]
tab.sort_index().astype(int)
""")

md("### De onde vêm os falsos positivos (janela de 10 s)")

code(r"""
fpp = {}
hours = (test[10]["t_start"].max() - test[10]["t_start"].min() + 10) / 3600
for (W, tag, model), (te, pr) in preds.items():
    if W == 10:
        m = (pr == 1) & (te["label"] == "normal").values
        fpp[f"{model}|{tag[:5]}"] = te.loc[m, "src_ip"].map(PROFILE).value_counts()
fpp = pd.DataFrame(fpp).fillna(0).astype(int)
n_norm = test[10][test[10]["label"] == "normal"]["src_ip"].map(PROFILE).value_counts()
print("falsos positivos por perfil (contagem); entre parênteses no fim, janelas normais do perfil")
fpp.assign(janelas_normais=n_norm).fillna(0).astype(int)
""")

code(r"""
# comparação com o rodízio nas sessões normais (números do notebook analise_sessoes_abd, janela 10 s)
ref = pd.DataFrame({"rodízio a/b/d (F1 médio)": {"rf|todas": 1.00, "xgb|todas": 0.999, "rf|sem_t": 0.975,
                                                 "xgb|sem_t": 0.971, "isolation_forest|todas": 0.897,
                                                 "autoencoder|todas": 0.704, "isolation_forest|sem_t": 0.900,
                                                 "autoencoder|sem_t": 0.701}})
cur = res[res["janela"] == 10].assign(k=lambda d: d["modelo"].str.split("(").str[0] + "|" + d["features"].str[:5])
ref.join(cur.set_index("k")[["f1", "rec", "fp_h", "exec_detect"]].rename(columns={"f1": "difícil F1"})).round(3)
""")

md(r"""
## 4. Leitura dos resultados

**1. O F1 perto de 1,0 do rodízio cai aqui.** Na sessão difícil, o melhor modelo é o RF sem as features
de tamanho, com F1 0,86. O RF com todas as features cai para 0,76, e o XGB para 0,27.

**2. O RF com todas as features aprendeu a impressão digital do nmap.** As 4 execuções que ele perde são
todas `-sT` com poucas portas por janela:

| Execução | Origem | Tipo |
|---|---|---|
| `h_sT_3p` | Kali | horizontal |
| `v_sT_slow45` | Kali | lento |
| `m_sT_h3p` | `.17` | horizontal |
| `m_sT_slow15` | `.17` | lento |

O `-sT` usa a pilha TCP do kernel. O SYN sai com 74 bytes, igual ao do tráfego normal. O SYN cru do nmap
tem 60. Os `-sT` que ele pega (`sT_T4` e `m_sT_top100`) têm 100 ou 1.000 portas numa janela só.

Sem as features de tamanho, o RF passa a pegar o `slow45` e o `slow15`, e o F1 sobe de 0,76 para 0,86.
O custo são 9 falsos positivos no `noisy` (4 por hora), o mesmo padrão do rodízio.

**3. O monitor (`.16`) derruba os modelos que extrapolam.** No treino, nenhuma janela normal tinha mais de
1 destino. O monitor tem 6 destinos, 8 portas e 16 fluxos por rodada. Isso fica fora de tudo o que o
treino mostrou.

| Modelo | Janelas do monitor marcadas como scan (de 276) |
|---|---|
| limiar `n_dst_ports ≥ 7` | 274 |
| XGB com todas as features | 274 |
| autoencoder sem tamanho | 274 |
| RF | 0 |

O RF tira a média de 300 árvores profundas. Fora da faixa do treino, isso deixa ele mais conservador, e
ele não erra o monitor. O recall alto do XGB (13 de 13 execuções) engana: ele marca quase tudo que tem
vários destinos.

**4. Os hosts mistos não confundem os modelos pelo IP.**
- O `kali53` (`.53`) teve 0 falso positivo em todos os modelos. O tráfego normal que sai da Kali fica
  como normal. Isso confirma que o IP não é feature.
- As janelas normais do `.17` também ficaram com 0 falso positivo.
- O problema do `.17` está no outro lado: os scans dele passam despercebidos (ponto 2).

**5. A detecção de anomalia não resolve.**
- O Isolation Forest cai para F1 0,41 e perde os scans pequenos.
- O autoencoder com todas as features detecta 13 de 13 execuções, mas dá 12 falsos positivos por hora.
  Sem as features de tamanho, ele também erra o monitor em massa.
- Esses modelos treinaram só com o normal de a, b e d. Eles nunca viram tráfego normal com vários destinos.

**6. A janela de 60 s ajuda pouco.** No RF, ela tira os falsos positivos. Só que perde mais execuções
pequenas, que ficam diluídas na janela.

**O que isso muda no projeto**
- O rodízio nas sessões a, b e d só media se o resultado se repetia. Esta sessão mede generalização, e o
  F1 fica entre 0,26 e 0,86, dependendo do modelo.
- Falta diversidade de tráfego normal no treino: vários destinos (monitor, `http_alias`) e SYN de 74 bytes
  em portas fechadas. Também faltam scans `-sT` com poucas portas.
- A sessão difícil pode virar treino numa próxima rodada. Aí outra sessão difícil precisa ficar só para teste.
- O caminho que parece melhor:
  - tirar as features de impressão digital (tamanho dos pacotes);
  - gravar uma nova sessão de treino no estilo da difícil, com monitor, `http_alias` e `-sT`;
  - testar numa sessão difícil inédita.
""")

nb = {"cells": cells, "metadata": {"kernelspec": {"display_name": "Python 3 (ids)", "language": "python",
                                                  "name": "python3"},
                                   "language_info": {"name": "python"}},
      "nbformat": 4, "nbformat_minor": 5}
for i, c in enumerate(nb["cells"]):
    c["id"] = "d%02d" % i
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "analise_sessao_dificil.ipynb")
with open(out, "w") as f:
    json.dump(nb, f, ensure_ascii=False, indent=1)
print("escrito:", out)

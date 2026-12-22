#!/usr/bin/env python3
"""Gera notebooks/analises/analise_sessoes_abd.ipynb (análise das sessões a, b e d). Rodar com qualquer python3."""
import json
import os

cells = []


def md(s):
    cells.append({"cell_type": "markdown", "metadata": {}, "source": s.strip("\n")})


def code(s):
    cells.append({"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [],
                  "source": s.strip("\n")})


md(r"""
# Lab IDS de port scan: análise das sessões `a`, `b` e `d`

Este notebook analisa as três sessões completas de 04/12/2026: `s20261204a`, `s20261204b` e `s20261204d`.
A `s20261204c` parou por falta de luz na execução 12. A `d` ficou no lugar dela.

**Como cada sessão foi capturada**
- Fase A: cerca de 60 min só de tráfego normal.
- Fase B: 20 execuções de scan (10 tipos em 2 alvos). O tráfego normal continua rodando.
- Fase C: cerca de 30 min só de tráfego normal.
- O tráfego normal sai de 5 perfis na VM-GEN (`.11` a `.15`): web, dns, admin, backup e noisy.
- Os scans saem da Kali (`.50` a `.52`) contra a SENSOR (`.2`) e a GEN (`.10`).

**Rótulos**
- scan: fluxo com origem entre `.50` e `.53` que começa dentro de `[B-2 s, E+5 s]` de uma execução com `rc=0`. B e E são marcadores UDP que a Kali grava no próprio pcap.
- normal: origem entre `.11` e `.15`. Sai da conta o que estiver a até 2 s de uma ação do gerador que falhou (`rc≠0`).
- descartado: `.60` (marcadores), `.2` e `.10` como origem, e o resto.

**Unidade de análise:** uma janela de 10 s ou de 60 s por IP de origem. A janela é `scan` se tiver pelo menos um fluxo de scan.

**Entrada:** `dataset/flows_<sid>.parquet` e `dataset/windows_{10,60}s.parquet`. Quem gera os dois é o
`scripts/ml/build_dataset.py` (NFStream 6.6, `statistical_analysis=True`, `n_dissections=0`).
Para refazer o dataset a partir dos pcaps:
`python scripts/ml/build_dataset.py sessions/s20261204a sessions/s20261204b sessions/s20261204d`
""")

code(r"""
import os, sys, warnings
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from xgboost import XGBClassifier

warnings.filterwarnings("ignore")
ROOT = os.getcwd()
while not os.path.exists(os.path.join(ROOT, "README.md")):
    ROOT = os.path.dirname(ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts", "ml"))
from build_dataset import FEATURES as ALL_FEATURES

DS = os.path.join(ROOT, "dataset")
SESS = ["s20261204a", "s20261204b", "s20261204d"]
SHORT = {s: s[-1] for s in SESS}
NOISY = "10.10.10.15"
PROFILE = {"10.10.10.11": "web", "10.10.10.12": "dns", "10.10.10.13": "admin",
           "10.10.10.14": "backup", "10.10.10.15": "noisy"}
SIZE_FEATURES = ["bytes_mean", "bytes_std", "s2d_ps_mean", "d2s_bytes_frac"]
N_JOBS = 2          # o host também roda as 3 VMs: não ocupar todos os núcleos
pd.set_option("display.width", 200); pd.set_option("display.max_columns", 40)

flows = {s: pd.read_parquet(os.path.join(DS, f"flows_{s}.parquet")) for s in SESS}
win = {W: pd.read_parquet(os.path.join(DS, f"windows_{W}s.parquet")) for W in (10, 60)}
print("features por janela (%d):" % len(ALL_FEATURES), ALL_FEATURES)
""")

md("## 1. As sessões: fases, ações do gerador e execuções de scan")

code(r"""
rows = []
for s in SESS:
    d = os.path.join(ROOT, "sessions", s)
    ev = pd.read_csv(os.path.join(d, "session_events.csv"), header=None, names=["t", "ev"])
    t = {k: ev.loc[ev["ev"] == k, "t"].iloc[0] for k in ("capture_start", "attacks_start", "attacks_end")}
    f = flows[s]
    tlast = f["t1"].max()
    gen = pd.read_csv(os.path.join(d, "gen_actions.csv"))
    atk = pd.read_csv(os.path.join(d, f"atk_actions_{s}.csv"))
    rows.append(dict(sessao=SHORT[s],
                     fase_A_min=(t["attacks_start"] - t["capture_start"]) / 60,
                     fase_B_min=(t["attacks_end"] - t["attacks_start"]) / 60,
                     fase_C_min=(tlast - t["attacks_end"]) / 60,
                     acoes_gerador=len(gen), acoes_rc_nao_zero=int((gen["rc"] != 0).sum()),
                     execucoes_scan=len(atk), scan_rc0=int((atk["rc"] == 0).sum())))
pd.DataFrame(rows).round(1)
""")

code(r"""
# ações do gerador por perfil: a sessão d teve ~45% mais ações (mesmo código, hashes conferidos)
g = pd.concat([pd.read_csv(os.path.join(ROOT, "sessions", s, "gen_actions.csv")).assign(sessao=SHORT[s]) for s in SESS])
g.pivot_table(index="profile", columns="sessao", values="action", aggfunc="count")
""")

md(r"""
A sessão `d` gerou cerca de 10 mil ações. A `a` e a `b` ficaram em 6.950. O código é o mesmo.
Minha hipótese: antes de eu reiniciar o PC, a vCPU da GEN pausava, e isso freava o gerador. Essas pausas
apareciam no chrony como "Forward time jump". Com isso, o tráfego normal da `d` ficou mais denso. Essa
diferença pesa na avaliação por rodízio.
""")

md(r"""
## 2. Proporção normal × scan (sessão `a`)

A proporção muda muito com a unidade de contagem.
""")

code(r"""
def proporcao(s):
    f = flows[s]
    f = f[f["label"].isin(["normal", "scan"])]
    pk = f.groupby("label")["bidirectional_packets"].sum()
    fl = f.groupby("label").size()
    w10 = win[10][win[10]["session"] == s].groupby("label").size()
    w60 = win[60][win[60]["session"] == s].groupby("label").size()
    out = pd.DataFrame({"pacotes": pk, "fluxos": fl, "janelas_10s": w10, "janelas_60s": w60})
    return pd.concat([out, (100 * out / out.sum()).add_suffix("_%").round(1)], axis=1)

for s in SESS:
    print("==", s); display(proporcao(s))
""")

md(r"""
Em pacotes e em fluxos, o scan domina. Um `-p-` sozinho abre uns 65 mil fluxos de 1 ou 2 pacotes. Em
janelas, o scan vira minoria (uns 7%), porque uma execução rápida cabe em uma ou duas janelas. Por isso
o treino usa peso de classe (`class_weight="balanced"` e `scale_pos_weight`).
""")

code(r"""
# fluxos e janelas de 10 s por tipo de scan (as 3 sessões juntas)
sc = pd.concat([flows[s][flows[s]["label"] == "scan"].assign(sessao=SHORT[s]) for s in SESS])
per_run = sc.groupby(["sessao", "run_id", "scan_type"]).agg(fluxos=("id", "size"),
                                                            dur_s=("t1", "max")).reset_index()
per_run["dur_s"] = per_run["dur_s"] - sc.groupby(["sessao", "run_id"])["t0"].min().values
w = win[10][win[10]["label"] == "scan"].assign(run=lambda x: x["run_ids"].str.split(",")).explode("run")
nwin = w.groupby(["session", "run"]).size().rename("janelas_10s").reset_index()
nwin["sessao"] = nwin["session"].str[-1]; nwin["run_id"] = nwin["run"].astype(int)
per_run = per_run.merge(nwin[["sessao", "run_id", "janelas_10s"]], on=["sessao", "run_id"], how="left")
per_run.groupby("scan_type")[["fluxos", "dur_s", "janelas_10s"]].median().sort_values("dur_s").round(1)
""")

md(r"""
Quase todo scan termina em menos de 2 s e ocupa uma única janela de 10 s. Só três tipos se espalham por
várias janelas: o `-sS -T1` (uma sonda a cada 15 s), o `-sS -T2` e o `-sV`. A Fase B passa quase toda em
pausa entre uma execução e outra.
""")

md("## 3. Distribuição das features por rótulo (janela de 10 s)")

code(r"""
w10 = win[10]
feats_plot = ["n_dst_ports", "n_flows", "frac_syn_noack", "frac_rst_from_dst", "s2d_ps_mean", "pkts_mean"]
fig, axes = plt.subplots(2, 3, figsize=(14, 7))
for ax, f in zip(axes.ravel(), feats_plot):
    data = [w10.loc[w10["label"] == "normal", f], w10.loc[w10["label"] == "scan", f]]
    ax.boxplot(data, tick_labels=["normal", "scan"], showfliers=False)
    ax.set_title(f)
    if f in ("n_dst_ports", "n_flows", "pkts_mean"):
        ax.set_yscale("log")
plt.tight_layout(); plt.show()
""")

code(r"""
# s2d_ps_mean: tamanho médio dos quadros enviados pela origem. O SYN cru do nmap tem 60 bytes (o do kernel, 74);
# o tráfego normal carrega payload (HTTP, TLS, SSH, DNS).
fig, ax = plt.subplots(figsize=(9, 4))
bins = np.linspace(0, 400, 81)
for lab in ("normal", "scan"):
    ax.hist(w10.loc[w10["label"] == lab, "s2d_ps_mean"].clip(upper=400), bins=bins, alpha=.6, label=lab, density=True)
ax.set_xlabel("s2d_ps_mean (bytes)"); ax.set_ylabel("densidade"); ax.legend(); plt.show()
""")

md(r"""
## 4. Avaliação deixando uma sessão de fora (LOSO)

O modelo treina em duas sessões e testa na terceira, em rodízio. Janelas vizinhas do mesmo scan são quase
iguais. Se eu sorteasse janelas para o teste, o resultado ficaria inflado.

- **limiar:** regra de uma feature só, `n_dst_ports ≥ k`. O `k` é o de maior F1 no treino.
- **rf:** Random Forest com 300 árvores e `class_weight="balanced"`.
- **xgb:** XGBoost com 300 árvores, profundidade 4 e `scale_pos_weight` igual a normais/scans do treino.

Métricas na sessão de teste:
- precisão, recall e F1 da classe scan, por janela;
- falsos positivos (FP) por hora de tráfego normal, com e sem o perfil `noisy`;
- execuções detectadas, isto é, com pelo menos uma janela prevista como scan.
""")

code(r"""
def threshold_rule(tr):
    y = (tr["label"] == "scan").values
    best = (0, 1)
    for k in sorted(tr["n_dst_ports"].unique()):
        f = f1_score(y, tr["n_dst_ports"].values >= k, zero_division=0)
        if f > best[0]:
            best = (f, k)
    k = best[1]
    return "limiar(n_dst_ports>=%d)" % k, (lambda te: (te["n_dst_ports"].values >= k).astype(int))


def fit_models(tr, feats):
    X, y = tr[feats].values, (tr["label"] == "scan").astype(int).values
    rf = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=0, n_jobs=N_JOBS).fit(X, y)
    xgb = XGBClassifier(n_estimators=300, max_depth=4, learning_rate=0.1, subsample=0.9,
                        scale_pos_weight=(y == 0).sum() / max(1, (y == 1).sum()),
                        eval_metric="logloss", random_state=0, n_jobs=N_JOBS).fit(X, y)
    return {"rf": (rf, lambda te: rf.predict(te[feats].values)),
            "xgb": (xgb, lambda te: xgb.predict(te[feats].values))}


def evaluate(te, pred, hours):
    y = (te["label"] == "scan").astype(int).values
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    norm = (te["label"] == "normal").values
    fp_noisy = int(((pred == 1) & norm & (te["src_ip"] == NOISY).values).sum())
    sc = te["label"].values == "scan"
    runs = te[sc].assign(pred=pred[sc])
    det = runs.assign(run=runs["run_ids"].str.split(",")).explode("run").groupby("run")["pred"].max()
    return dict(prec=precision_score(y, pred, zero_division=0), rec=recall_score(y, pred, zero_division=0),
                f1=f1_score(y, pred, zero_division=0), tp=tp, fn=fn, fp=fp,
                fp_h=fp / hours, fp_h_sem_noisy=(fp - fp_noisy) / hours,
                exec_detect="%d/%d" % (det.sum(), len(det)),
                exec_perdidas=",".join(sorted(det[det == 0].index, key=int)))


def loso(W, feats, with_rule=True):
    df = win[W]
    rows, preds = [], {}
    for test in SESS:
        tr, te = df[df["session"] != test], df[df["session"] == test].reset_index(drop=True)
        hours = (te["t_start"].max() - te["t_start"].min() + W) / 3600
        p = {}
        if with_rule:
            name, rule = threshold_rule(tr); p[name] = rule(te)
        for name, (_m, f) in fit_models(tr, feats).items():
            p[name] = f(te)
        for name, pr in p.items():
            rows.append(dict(janela=W, teste=SHORT[test], modelo=name, **evaluate(te, pr, hours)))
            preds[(test, name.split("(")[0])] = (te, pr)
    return pd.DataFrame(rows), preds


res, preds = {}, {}
for W in (10, 60):
    res[W], preds[W] = loso(W, ALL_FEATURES)
    print("== janela %d s" % W); display(res[W].round(3))
""")

code(r"""
# recall por tipo de scan (fração das janelas de scan acertadas), janela de 10 s
rec = []
for (test, model), (te, pr) in preds[10].items():
    sc = te["label"] == "scan"
    t = te[sc].assign(hit=pr[sc.values], st=lambda x: x["scan_types"].str.split(",")).explode("st")
    rec.append(t.groupby("st")["hit"].mean().rename(f"{SHORT[test]}|{model}"))
pd.concat(rec, axis=1).round(2)
""")

code(r"""
# importância das features (RF treinado nas 3 sessões; só para leitura, não é avaliação)
rf_all, _ = fit_models(win[10], ALL_FEATURES)["rf"]
imp = pd.Series(rf_all.feature_importances_, index=ALL_FEATURES).sort_values()
imp.tail(12).plot.barh(figsize=(7, 4), title="importância RF (janela 10 s, todas as features)"); plt.show()
""")

md(r"""
**Leitura:**
- O RF e o XGB ficam com F1 entre 0,99 e 1,00. Os dois detectam 20 de 20 execuções em todas as sessões de teste, inclusive o `-sS -T1`.
- O limiar de portas fica em F1 0,73. Ele perde o `-sS -T1`, que mostra 1 porta por janela, e o `-sV`, que testa só 5 portas.

## 5. Uma feature só já resolve: `s2d_ps_mean`

Aqui testo um *stump* (árvore de profundidade 1) só com o tamanho médio dos pacotes enviados pela origem:
""")

code(r"""
rows = []
for W in (10, 60):
    df = win[W]
    for test in SESS:
        tr, te = df[df["session"] != test], df[df["session"] == test]
        st = DecisionTreeClassifier(max_depth=1, class_weight="balanced", random_state=0)
        st.fit(tr[["s2d_ps_mean"]], tr["label"] == "scan")
        pr = st.predict(te[["s2d_ps_mean"]]).astype(int)
        y = (te["label"] == "scan").astype(int)
        rows.append(dict(janela=W, teste=SHORT[test], corte_bytes=round(st.tree_.threshold[0], 1),
                         prec=precision_score(y, pr), rec=recall_score(y, pr), f1=f1_score(y, pr)))
pd.DataFrame(rows).round(3)
""")

md(r"""
Só o tamanho dos pacotes já dá F1 0,95. Isso vem da impressão digital do nmap: o SYN cru, sem payload.
O comportamento de varredura nem entra. Então o problema, do jeito que foi capturado, é quase trivial.

## 6. Ablação: sem as features de tamanho

Tirei `bytes_mean`, `bytes_std`, `s2d_ps_mean` e `d2s_bytes_frac`. Sobram contagens, frações de flags,
número de pacotes e duração.
""")

code(r"""
FEAT_NOSIZE = [f for f in ALL_FEATURES if f not in SIZE_FEATURES]
res_ns, preds_ns = {}, {}
for W in (10, 60):
    res_ns[W], preds_ns[W] = loso(W, FEAT_NOSIZE, with_rule=False)
    print("== janela %d s, sem tamanho" % W); display(res_ns[W].round(3))
""")

code(r"""
# de onde vêm os falsos positivos (janela 10 s, sem tamanho): por perfil de origem
fp_rows = []
for (test, model), (te, pr) in preds_ns[10].items():
    fpm = (pr == 1) & (te["label"] == "normal").values
    c = te.loc[fpm, "src_ip"].map(PROFILE).value_counts()
    for prof, n in c.items():
        fp_rows.append(dict(teste=SHORT[test], modelo=model, perfil=prof, fp=n))
pd.DataFrame(fp_rows).pivot_table(index=["teste", "modelo"], columns="perfil", values="fp", fill_value=0)
""")

code(r"""
# como são as janelas do noisy que viram falso positivo (RF, sem tamanho)
cols = ["session", "src_ip", "t_start", "n_flows", "n_dst_ports", "frac_syn_noack", "frac_rst_from_dst",
        "frac_rst_any", "frac_le2pkt", "pkts_mean"]
fps = []
for (test, model), (te, pr) in preds_ns[10].items():
    if model == "rf":
        fps.append(te.loc[(pr == 1) & (te["label"] == "normal").values, cols])
fps = pd.concat(fps)
print(len(fps), "falsos positivos do RF sem tamanho; resumo:")
display(fps.describe().loc[["mean", "50%", "min", "max"]].round(2))
fps.head(10)
""")

code(r"""
# imp. sem tamanho
rf_ns, _ = fit_models(win[10], FEAT_NOSIZE)["rf"]
pd.Series(rf_ns.feature_importances_, index=FEAT_NOSIZE).sort_values().tail(10).plot.barh(
    figsize=(7, 4), title="importância RF sem tamanho (janela 10 s)"); plt.show()
""")

md(r"""
**Leitura:**
- Janela de 10 s: o recall continua perto de 1,0. O F1 cai para 0,96 a 0,98, com 6 a 12 falsos positivos por sessão (2,4 a 4,7 por hora). Todos vêm do perfil `noisy` (`.15`). Sem ele, são 0 por hora.
- Janela de 60 s: o F1 fica entre 0,93 e 0,99. O XGB perde execuções em uma das sessões.
- As features que mais pesam passam a ser as de RST e de "SYN sem ACK".
- Os falsos positivos são todos iguais. Cada um é uma janela do `noisy` com um único fluxo de 2 pacotes: um SYN e um RST da SENSOR. É o `stale_client` tentando uma porta fechada. A nova tentativa dele caiu em outra janela.
- Sem o tamanho, essa janela fica igual a uma do `-sS -T1`, que também tem 1 SYN e 1 RST. Só o tamanho do quadro do SYN separa as duas. O SYN do kernel tem 74 bytes (MSS, SACK, timestamps e wscale). O SYN cru do nmap tem 60 (só MSS, com preenchimento até o mínimo do Ethernet).
- Então o negativo difícil só aparece quando o modelo não pode usar o tamanho dos pacotes.

## 7. Verificação cruzada: features recalculadas direto dos pacotes

O `scripts/ml/crosscheck_packets.py` monta os fluxos com um construtor próprio, direto dos pcaps. A chave
é o protocolo mais o par (IP, porta) sem ordem, com 120 s de inatividade. Depois ele compara 14 features
por janela com as do NFStream. Ele lê uns 450 mil pacotes por sessão em Python puro e leva alguns
segundos por sessão.
""")

code(r"""
import glob
import crosscheck_packets as cc
RUN_CROSSCHECK = True
if RUN_CROSSCHECK:
    out = []
    for s in SESS:
        files = sorted(glob.glob(os.path.join(ROOT, "sessions", s, "pcap", "cap_*.pcap")))
        mine = cc.window_feats(cc.build_flows(files), 10)
        theirs = win[10][win[10]["session"] == s]
        m = mine.merge(theirs, on=["src_ip", "win"], how="inner", suffixes=("_pkt", "_nfs"))
        for c in cc.COMPARE:
            x, y = m[c + "_pkt"].astype(float), m[c + "_nfs"].astype(float)
            out.append(dict(sessao=SHORT[s], feature=c, iguais=np.isclose(x, y, rtol=1e-6, atol=1e-9).mean()))
        sc = m[m["label"] == "scan"]
        print(f"{s}: janelas comparadas={len(m)}; fluxos de scan pacotes/NFStream = "
              f"{int(sc['n_flows_pkt'].sum())}/{int(sc['n_flows_nfs'].sum())}")
    display(pd.DataFrame(out).pivot(index="feature", columns="sessao", values="iguais").round(4))
""")

md(r"""
As 14 features batem em pelo menos 99,8% das janelas de 10 s. Os fluxos de scan batem nas 3 sessões. As
diferenças são poucos fluxos ICMP/UDP normais por sessão, por causa de detalhes na regra de expiração.
Dá para confiar no dataset do NFStream.
""")

md(r"""
## 8. Detecção de anomalia: treino só com tráfego normal

Até aqui os modelos aprenderam a separar duas classes. Só que cada classe vem de uma máquina: o nmap roda
na Kali e o tráfego normal sai da pilha do Ubuntu na GEN. Então o modelo pode estar aprendendo a máquina
em vez do scan.

Aqui o modelo nunca vê um scan. Ele aprende só o normal, e qualquer janela muito diferente vira alerta.
Os rótulos servem só para medir o resultado.

- **Avaliação:** a mesma, deixando uma sessão de fora. O treino usa só as janelas `normal` das outras
  duas sessões. O teste usa a sessão de fora inteira, normal e scan.
- **Limiar:** o percentil 99 da pontuação nas janelas normais do treino. Isso dá uns 1% de alarme falso
  esperado. O limiar também sai sem ver nenhum scan.
- **Modelos:**
  - **Isolation Forest:** isola pontos raros com cortes aleatórios.
  - **Autoencoder:** um MLP 16-6-16 que reconstrói a janela normal. A pontuação é o erro de
    reconstrução.
- **Preparação das features:** `log1p` nas contagens e padronização com a média e o desvio do normal
  do treino.
- **AUC-ROC e AUC-PR:** medem a separação sem depender do limiar. Uma AUC-PR de 0,07 equivale ao acaso,
  porque uns 7% das janelas são scan.
""")

code(r"""
from sklearn.ensemble import IsolationForest
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import roc_auc_score, average_precision_score

LOG_FEATS = ["n_flows", "flows_per_s", "n_dst_ips", "n_dst_ports", "pkts_mean", "pkts_std",
             "bytes_mean", "bytes_std", "dur_mean_s", "dur_std_s", "s2d_ps_mean"]


def prep(df, feats):
    X = df[feats].astype(float).copy()
    for c in feats:
        if c in LOG_FEATS:
            X[c] = np.log1p(X[c].clip(lower=0))
    return X.values


class IFDetector:
    def fit(self, X):
        self.m = IsolationForest(n_estimators=300, random_state=0, n_jobs=N_JOBS).fit(X); return self
    def score(self, X):
        return -self.m.score_samples(X)          # maior = mais anômalo


class AEDetector:
    def fit(self, X):
        self.m = MLPRegressor(hidden_layer_sizes=(16, 6, 16), activation="relu", alpha=1e-4,
                              max_iter=400, early_stopping=True, random_state=0).fit(X, X); return self
    def score(self, X):
        return ((self.m.predict(X) - X) ** 2).mean(axis=1)


DETECTORS = {"isolation_forest": IFDetector, "autoencoder": AEDetector}


def loso_anomaly(W, feats, q=0.99):
    df = win[W]
    rows, preds = [], {}
    for test in SESS:
        tr = df[(df["session"] != test) & (df["label"] == "normal")]
        te = df[df["session"] == test].reset_index(drop=True)
        hours = (te["t_start"].max() - te["t_start"].min() + W) / 3600
        sc = StandardScaler().fit(prep(tr, feats))
        Xtr, Xte = sc.transform(prep(tr, feats)), sc.transform(prep(te, feats))
        y = (te["label"] == "scan").astype(int).values
        for name, D in DETECTORS.items():
            d = D().fit(Xtr)
            thr = np.quantile(d.score(Xtr), q)
            s = d.score(Xte)
            pred = (s > thr).astype(int)
            rows.append(dict(janela=W, teste=SHORT[test], modelo=name,
                             auc_roc=roc_auc_score(y, s), auc_pr=average_precision_score(y, s),
                             **evaluate(te, pred, hours)))
            preds[(test, name)] = (te, pred, s)
    return pd.DataFrame(rows), preds


COLS = ["janela", "teste", "modelo", "auc_roc", "auc_pr", "prec", "rec", "f1", "fp", "fp_h",
        "fp_h_sem_noisy", "exec_detect", "exec_perdidas"]
an, an_preds = {}, {}
for tag, feats in (("todas", ALL_FEATURES), ("sem_tamanho", FEAT_NOSIZE)):
    for W in (10, 60):
        r, p = loso_anomaly(W, feats)
        an[(tag, W)], an_preds[(tag, W)] = r.assign(features=tag), p
        print(f"== {tag}, janela {W} s"); display(r[COLS].round(3))
""")

code(r"""
# resumo: média das 3 sessões de teste, supervisionado x anomalia
def media(df, **kw):
    return df.groupby("modelo")[["prec", "rec", "f1", "fp_h"]].mean().assign(**kw)

resumo = pd.concat([
    media(res[10][res[10]["modelo"].isin(["rf", "xgb"])], features="todas", tipo="supervisionado"),
    media(res_ns[10], features="sem_tamanho", tipo="supervisionado"),
    media(an[("todas", 10)], features="todas", tipo="anomalia"),
    media(an[("sem_tamanho", 10)], features="sem_tamanho", tipo="anomalia"),
]).reset_index().set_index(["tipo", "features", "modelo"])
print("janela de 10 s, média das 3 sessões de teste")
resumo.round(3)
""")

code(r"""
# recall por tipo de scan e falsos positivos por perfil (anomalia, janela 10 s)
for tag in ("todas", "sem_tamanho"):
    rec, fpp = [], []
    for (test, model), (te, pr, s) in an_preds[(tag, 10)].items():
        sc = te["label"] == "scan"
        t = te[sc].assign(hit=pr[sc.values], st=lambda x: x["scan_types"].str.split(",")).explode("st")
        rec.append(t.groupby("st")["hit"].mean().rename(f"{SHORT[test]}|{model[:2]}"))
        fpm = (pr == 1) & (te["label"] == "normal").values
        fpp.append(te.loc[fpm, "src_ip"].map(PROFILE).value_counts().rename(f"{SHORT[test]}|{model[:2]}"))
    print(f"== {tag}: recall por tipo de scan (janelas)"); display(pd.concat(rec, axis=1).round(2))
    print(f"== {tag}: falsos positivos por perfil"); display(pd.concat(fpp, axis=1).fillna(0).astype(int))
""")

code(r"""
# distribuição da pontuação (Isolation Forest, sessão a de teste, janela 10 s)
fig, axes = plt.subplots(1, 2, figsize=(13, 4))
for ax, tag in zip(axes, ("todas", "sem_tamanho")):
    te, pr, s = an_preds[(tag, 10)][("s20261204a", "isolation_forest")]
    bins = np.linspace(s.min(), s.max(), 60)
    for lab in ("normal", "scan"):
        ax.hist(s[(te["label"] == lab).values], bins=bins, alpha=.6, density=True, label=lab)
    ax.set_title(f"Isolation Forest, teste = a, features: {tag}"); ax.set_xlabel("pontuação de anomalia"); ax.legend()
plt.tight_layout(); plt.show()
""")

md(r"""
**Resultado (janela de 10 s, média das 3 sessões de teste):**
- Os dois separam bem, sem ter visto nenhum scan.
  - Isolation Forest: AUC-ROC 0,99, AUC-PR 0,92 e F1 0,90.
  - Autoencoder: AUC-ROC de 0,95 a 0,99 e F1 0,70.
  - O custo são 9 a 11 falsos positivos por hora. Os modelos supervisionados davam de 0 a 4.
- Tirar as features de tamanho quase não muda nada aqui. O F1 do Isolation Forest vai de 0,897 para 0,900.
  No supervisionado, o tamanho era o atalho. Na detecção de anomalia, a separação vem do comportamento:
  muitas portas, SYN sem resposta e RST. Esse é o sinal que deveria generalizar.
- Os dois detectores erram scans diferentes:
  - O Isolation Forest perde o `-sU` (recall 0). Varrer 50 portas UDP gera fluxos de 1 ou 2 pacotes UDP,
    parecidos com os do perfil `dns`. Ele também perde boa parte do `-sV`, que abre conexões reais nas
    portas de serviço.
  - O autoencoder perde o `-sS -T1` (recall 0,03). Uma janela com 1 SYN e 1 RST é o que o `stale_client`
    do `noisy` produz no tráfego normal. Em compensação, ele pega o `-sU` (recall 1,0).
  - Mesmo assim, quase toda execução é detectada: 16 a 20 de 20 em pelo menos uma janela. As execuções
    lentas se espalham por várias janelas e têm mais chances.
- Os falsos positivos ficam espalhados entre `noisy`, `dns`, `admin` e `backup`. No supervisionado sem
  tamanho, eles vinham só do `noisy`. O `admin` e o `backup` têm poucas janelas, e o que é raro vira
  anômalo.
- Limite: o normal vem de uma única pilha, o Ubuntu da GEN. A sessão difícil testa se isso pesa:
  - o `.17` faz `-sT` pela mesma pilha do tráfego normal;
  - o `monitor` (`.16`) faz 14 conexões rápidas a cada 30 s, o que deve gerar falsos positivos;
  - o `.53` gera tráfego normal saindo da Kali.

## 9. Conclusões e limitações

1. O pipeline funciona. Os marcadores no pcap delimitam as 60 execuções, o desvio de relógio ficou abaixo
   de 2 ms e o NFStream bate com a contagem direta dos pacotes.
2. O problema, do jeito que foi capturado, é quase trivial. Só o tamanho dos pacotes já dá F1 0,95, e o
   RF e o XGB chegam perto de 1,0.
3. O modelo pode estar usando atalhos:
   - o IP define o rótulo, porque todo scan sai da Kali e todo tráfego normal sai da GEN;
   - todo scan é vertical, contra 2 alvos;
   - quase todo scan dura menos de 2 s.

   Por isso, deixar uma sessão de fora só mede se o resultado se repete. A generalização fica para os
   próximos testes.
4. Sem as features de tamanho, aparece o negativo difícil. O `noisy` vira a única fonte de falsos
   positivos.
5. A detecção de anomalia treinada só com o normal separa bem (AUC 0,99) e não depende do tamanho. O custo
   fica perto de 10 falsos positivos por hora. O Isolation Forest e o autoencoder erram scans diferentes
   (`-sU` e `-sS -T1`), então vale testar os dois juntos.
6. Próximo passo: a sessão difícil `s20261205a`, só para teste. Ela traz:
   - scan horizontal em 20 IPs;
   - scans lentos com `--scan-delay`;
   - hosts mistos (`.17` na GEN e `.53` na Kali), que geram tráfego normal e também escaneiam;
   - um perfil de monitoramento (`.16`) como negativo difícil.

   Os modelos treinados em `a`, `b` e `d` vão ser testados nela.
""")

nb = {"cells": cells, "metadata": {"kernelspec": {"display_name": "Python 3 (ids)", "language": "python",
                                                  "name": "python3"},
                                   "language_info": {"name": "python"}},
      "nbformat": 4, "nbformat_minor": 5}
for i, c in enumerate(nb["cells"]):
    c["id"] = "c%02d" % i
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "analise_sessoes_abd.ipynb")
with open(out, "w") as f:
    json.dump(nb, f, ensure_ascii=False, indent=1)
print("escrito:", out)

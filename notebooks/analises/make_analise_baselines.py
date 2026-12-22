#!/usr/bin/env python3
"""Gera notebooks/analises/analise_baselines.ipynb: detector RF x detectores clássicos (Zeek scan.zeek, TRW) nas 6
sessões do lab, e o teste em tráfego normal real (sessions/real_20261205, privado: só agregados)."""
import json
import os

cells = []
HERE = os.path.dirname(os.path.abspath(__file__))
CONCL = os.path.join(HERE, "baselines_conclusoes.md")


def md(s):
    cells.append({"cell_type": "markdown", "metadata": {}, "source": s.strip("\n")})


def code(s):
    cells.append({"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [],
                  "source": s.strip("\n")})


md(r"""
# Lab IDS de port scan: comparação com detectores clássicos e teste em tráfego real

As análises anteriores deixaram duas perguntas em aberto:

1. **O RF ganha de quem?** Um F1 alto só diz algo quando comparado ao que já existe. Aqui comparo o
   detector final (RF sem tamanho + contexto, `scripts/ml/detect.py`) com dois detectores clássicos. Eles
   não treinam e rodam nos mesmos pcaps:
   - **Zeek `scan.zeek`:** Zeek 9.0.2 com o script do Zeek 5.2, que saiu da distribuição na 6.x. Ele conta
     conexões TCP que falharam. Gera `Port_Scan` com 15 portas ou mais de um destino em 5 min, e
     `Address_Scan` com 25 destinos ou mais em 5 min.
   - **TRW**, o Threshold Random Walk de Jung et al. (2004): um teste sequencial sobre o sucesso ou a falha
     de cada primeiro contato, com θ0 = 0,8, θ1 = 0,2, PD = 0,99 e PF = 0,01.
2. **Quantos falsos positivos aparecem em tráfego normal de verdade?** O normal do lab é sintético, e fui eu
   que desenhei esse normal e o teste. Aqui os detectores rodam em 3 h da rede da minha casa. Lá não houve
   scan, então todo alerta é falso positivo.

| Detector | O que é |
|---|---|
| `rf_ctx_10s`, `rf_ctx_60s` | RF sem tamanho + contexto. Na `s20261205c`, treina nas outras 5 sessões. Nas outras 5, roda em rodízio (treino nas 4 restantes, sem a `c`) |
| `zeek` | `scan.zeek` como distribuído. Tem supressão de 1 h por IP e, no Zeek standalone, épocas que nunca fecham (ver abaixo) |
| `zeek_nosupp` | o mesmo, sem a supressão de 1 h |
| `zeek_epoch` | `scan_epoch.zeek`: épocas de 5 min que fecham de verdade, sem supressão (o que o script pretendia) |
| `zeek_sens` | `scan_epoch.zeek` com limiares de 5 portas e 5 destinos |
| `trw_host` | TRW clássico: primeiro contato = destino (IP) novo |
| `trw_porta` | TRW por (IP, protocolo, porta), para pegar scan vertical |

**Um bug no Zeek.** No modo standalone, o SumStats só fecha uma época se o SumStat tiver um
`$epoch_result`. Em `base/frameworks/sumstats/non-cluster.zeek`, o `do_finish_epoch` retorna antes do
`reset`. O `scan.zeek` não tem esse callback. Então, fora de um cluster, a contagem nunca zera. Cada par
(scanner, vítima) gera no máximo 1 notice na captura inteira. A variante `zeek_epoch` acrescenta um
`$epoch_result` vazio e recupera o comportamento pretendido.

**Avaliação comum** (`scripts/ml/baselines.py`):
- **Detecção:** uma execução conta como detectada se houver alerta do mesmo IP de origem entre o 1º fluxo
  da execução e 60 s depois do último.
- **Latência:** do 1º fluxo até o 1º alerta.
- **Falsos alertas:** pares (IP, minuto) com alerta que não casa com nenhuma execução. Eles aparecem
  separados em quatro grupos: pós-scan (até 5 min depois de uma execução do mesmo IP), `noisy`, alvo
  (resposta de `.2`, `.10` ou `.20` a `.39`) e resto.
""")

code(r"""
import os, sys, warnings, glob, json
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

warnings.filterwarnings("ignore")
ROOT = os.getcwd()
while not os.path.exists(os.path.join(ROOT, "README.md")):
    ROOT = os.path.dirname(ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts", "ml"))
import baselines as B
from train_final import FEATS, TRAIN_SETS

DS = os.path.join(ROOT, "dataset")
SESS = ["s20261204a", "s20261204b", "s20261204d", "s20261205a", "s20261205b", "s20261205c"]
TEST = "s20261205c"
pd.set_option("display.width", 220); pd.set_option("display.max_columns", 40)
rd = lambda n: pd.read_parquet(os.path.join(DS, n))

def load(names, W):
    w = pd.concat([rd(n.format(W=W)) for n in names], ignore_index=True)
    return w.merge(rd(f"ctx_{W}s.parquet"), on=["session", "src_ip", "win"], how="left", validate="1:1")

win = {W: load(TRAIN_SETS + ["windows_teste2_{W}s.parquet"], W) for W in (10, 60)}
{W: win[W].groupby("session")["label"].value_counts().unstack().to_dict("index") for W in (10,)}
""")

md(r"""
## 1. Alertas do RF por sessão

Na `s20261205c`, o modelo é o final, treinado nas 5 outras. Nas 5 sessões de treino, cada uma fica de fora
uma vez, e o RF treina nas 4 restantes, sem a `c`. Cada janela com p ≥ 0,5 vira um alerta no fim da janela.
Aqui as janelas são as do dataset, que só tem IPs com rótulo. O `detect.py` também avalia `.2` e `.10`. Na
`c`, isso acrescenta 1 alerta no `.10`, causado pela resposta a um scan.
""")

code(r"""
def rf_alerts_for(sid, W):
    w = win[W]
    tr = w[w["session"] != TEST] if sid == TEST else w[(w["session"] != sid) & (w["session"] != TEST)]
    te = w[w["session"] == sid]
    rf = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=0, n_jobs=2)
    rf.fit(tr[FEATS].values, (tr["label"] == "scan").astype(int).values)
    p = rf.predict_proba(te[FEATS].values)[:, 1]
    a = te[p >= 0.5]
    return pd.DataFrame({"detector": f"rf_ctx_{W}s", "src_ip": a["src_ip"].astype(str), "t": a["t_start"] + W})

alerts, runs, hours = {}, {}, {}
for sid in SESS:
    runs[sid], hours[sid] = B.runs_of(sid)
    rf = pd.concat([rf_alerts_for(sid, W) for W in (10, 60)], ignore_index=True)
    alerts[sid] = pd.concat([B.first_per_minute(rf), B.all_alerts(os.path.join(DS, "zeek", sid))],
                            ignore_index=True)
print({s: len(a) for s, a in alerts.items()})
""")

md(r"""
## 2. Resultado por sessão
""")

code(r"""
ORDER = ["rf_ctx_10s", "rf_ctx_60s", "zeek", "zeek_nosupp", "zeek_epoch", "zeek_sens", "trw_host", "trw_porta"]
res, lats = {}, {}
for sid in SESS:
    r, l = B.evaluate(alerts[sid], runs[sid], hours[sid])
    res[sid], lats[sid] = r.reindex(ORDER), l
    print(f"== {sid}  ({hours[sid]:.2f} h, {len(runs[sid])} execuções)")
    display(res[sid].round(2))
""")

md(r"""
## 3. Total nas 6 sessões

As execuções aparecem somadas. Os falsos alertas por hora usam as 14,6 h de sessão, e a latência usa todas
as execuções detectadas. Na `c`, o RF faz teste inédito. Nas outras sessões, roda em rodízio.
""")

code(r"""
def agg():
    rows = []
    tot_h = sum(hours.values())
    for d in ORDER:
        det = tot = det_k = tot_k = det_g = tot_g = 0
        fa = {c: 0.0 for c in ("pos_scan", "noisy", "alvo", "resto")}
        ls = []
        for sid in SESS:
            r = res[sid].loc[d]
            a, b = map(int, r["execucoes"].split("/")); det += a; tot += b
            a, b = map(int, r["kali"].split("/")); det_k += a; tot_k += b
            a, b = map(int, r["gen17"].split("/")); det_g += a; tot_g += b
            for c in fa:
                fa[c] += r["fa_h_" + c] * hours[sid]
            if d in lats[sid]:
                ls += list(lats[sid][d].dropna())
        ls = pd.Series(ls, dtype=float)
        rows.append(dict(detector=d, execucoes=f"{det}/{tot}", recall_exec=det / tot, kali=f"{det_k}/{tot_k}",
                         gen17=f"{det_g}/{tot_g}", lat_med_s=ls.median(), lat_p90_s=ls.quantile(.9),
                         lat_max_s=ls.max(), falsos_h=sum(fa.values()) / tot_h,
                         **{"fa_h_" + c: v / tot_h for c, v in fa.items()}))
    return pd.DataFrame(rows).set_index("detector")
AGG = agg()
AGG.round(2)
""")

md(r"""
## 4. Por tipo de scan: o que cada detector enxerga

Fração das execuções de cada tipo que cada detector pegou, somando as 6 sessões. Os tipos vêm do rótulo das
execuções (Kali v2/v3 e `mix_scan` da GEN).
""")

code(r"""
rows = []
for sid in SESS:
    rr = runs[sid]
    for d in ORDER:
        det = set(lats[sid][d].dropna().index) if d in lats[sid] else set()
        for rid, r in rr.iterrows():
            rows.append(dict(sessao=sid, run=rid, tipo=r["tipo"], detector=d, ok=rid in det))
bytype = pd.DataFrame(rows)
tab = bytype.pivot_table(index="tipo", columns="detector", values="ok", aggfunc="mean")[ORDER]
tab.insert(0, "n", bytype[bytype["detector"] == ORDER[0]].groupby("tipo").size())
tab.round(2)
""")

code(r"""
# latência por execução na sessão de teste (s), com o tipo de scan
lt = lats[TEST].reindex(columns=ORDER)
lt.index = [f"{int(i):>3} {runs[TEST].loc[i, 'tipo']}" for i in lt.index]
full = pd.DataFrame(index=[f"{int(i):>3} {t}" for i, t in runs[TEST]["tipo"].items()])
full.join(lt).round(1)
""")

md(r"""
## 5. Tráfego normal real (rede de casa, 3 h)

Capturei no meu PC com `dumpcap -s 128`, em arquivos de 5 min, de 16:35 a 19:35 UTC de 05/12 (sábado à
tarde). A interface é a cabeada da rede de casa. Só aparece o tráfego do próprio PC e o broadcast ou
multicast dos outros aparelhos, porque o switch não espelha portas. Não houve scan, então todo alerta é
falso positivo.

**Privacidade:** a captura não sai da minha máquina. Este notebook mostra só agregados (protocolo, porta,
contagens). Os IPs da rede de casa aparecem como `host` e `lan-N`, e os externos como `externo`.

**Protocolo:** os arquivos 1 a 18 (1,5 h) servem de diagnóstico, para entender os alertas e propor ajustes.
Os arquivos 19 a 36 ficam para validação. Só olhei para eles depois de fixar o ajuste.
""")

code(r"""
REAL = os.path.join(ROOT, "sessions", "real_20261205")
meta = json.load(open(os.path.join(REAL, "meta.json")))
T0, TMID, T1 = meta["t0"], meta["t_mid"], meta["t1"]
H1, H2 = (TMID - T0) / 3600, (T1 - TMID) / 3600
HOST = meta["host_ip"]
fl_real = pd.read_parquet(os.path.join(REAL, "flows_real.parquet"))

def anon(ip, _m={}):
    if ip == HOST: return "host"
    if ip.startswith("192.168.") or ip.startswith("fe80:"):
        return _m.setdefault(ip, f"lan-{len(_m) + 1}")
    return "externo"

def rf_from_csv(path, tag):
    r = pd.read_csv(path)
    return [B.first_per_minute(pd.DataFrame({"detector": f"{tag}_{W}s", "src_ip": r.loc[r["W"] == W, "src_ip"].astype(str),
                                             "t": r.loc[r["W"] == W, "t_start"] + W})) for W in (10, 60)]

real_al = pd.concat(rf_from_csv(os.path.join(REAL, "alertas_rf.csv"), "rf_ctx") +
                    rf_from_csv(os.path.join(REAL, "alertas_rf_v2.csv"), "rf_v2") +
                    [B.all_alerts(os.path.join(REAL, "zeek"))], ignore_index=True)
real_al["metade"] = np.where(real_al["t"] < TMID, "diagnostico", "validacao")
real_al["quem"] = real_al["src_ip"].map(anon)
ORDER_REAL = ["rf_ctx_10s", "rf_ctx_60s", "rf_v2_10s", "rf_v2_60s"] + ORDER[2:]

def per_hour(a):
    rows = []
    for d in ORDER_REAL:
        x = a[a["detector"] == d]
        im = x.assign(m=(x["t"] // 60).astype(int)).drop_duplicates(["src_ip", "m"])
        rows.append(dict(detector=d, fa_diag=(im["metade"] == "diagnostico").sum(),
                         fa_h_diag=(im["metade"] == "diagnostico").sum() / H1,
                         fa_valid=(im["metade"] == "validacao").sum(),
                         fa_h_valid=(im["metade"] == "validacao").sum() / H2,
                         quem=", ".join(sorted(im["quem"].unique()))))
    return pd.DataFrame(rows).set_index("detector")

print(f"{meta['n_pcaps']} pcaps, {len(fl_real)} fluxos, {fl_real['src_ip'].nunique()} IPs de origem; "
      f"horas: diagnóstico {H1:.2f}, validação {H2:.2f}")
print("fluxos por origem:", fl_real["src_ip"].map(anon).value_counts().to_dict())
REAL_TAB = per_hour(real_al)
REAL_TAB.round(2)
""")

md(r"""
### 5.1 Diagnóstico (só a 1ª metade): por que o RF v1 alerta no tráfego real

A tabela mostra os fluxos do PC que contam como "falha" pela regra do v1, separados por motivo, tipo de
destino e porta. Ela também compara a mediana das features mais importantes em três grupos: as janelas que
alertaram, o normal da `s20261205c` e o scan da `s20261205c`.
""")

code(r"""
import ipaddress, joblib
from build_dataset import window_features
from context_features import context_for
def dkind(ip):
    a = ipaddress.ip_address(ip)
    if a.is_multicast or ip.endswith(".255"): return "mcast/bcast"
    return "lan" if (a.is_private or a.is_link_local) else "externo"
f1 = fl_real[(fl_real["t0"] < TMID) & (fl_real["src_ip"] == HOST)].copy()
f1["destino"] = f1["dst_ip"].map(dkind)
tcp, udp = f1["protocol"] == 6, f1["protocol"] == 17
why = {"SYN sem ACK": tcp & (f1["src2dst_syn_packets"] > 0) & (f1["src2dst_ack_packets"] == 0),
       "RST do destino": f1["dst2src_rst_packets"] > 0,
       "FIN sem SYN": tcp & (f1["src2dst_fin_packets"] > 0) & (f1["src2dst_syn_packets"] == 0),
       "UDP sem resposta": udp & (f1["dst2src_packets"] == 0)}
rows = []
for k, m in why.items():
    x = f1[m]
    for (d, pr, po), g in x.groupby(["destino", "protocol", "dst_port"]):
        rows.append(dict(motivo=k, destino=d, proto=pr, porta=po, fluxos=len(g),
                         pacotes_mediana=g["bidirectional_packets"].median()))
diag = pd.DataFrame(rows).sort_values("fluxos", ascending=False)
print(f"fluxos do host na 1ª metade: {len(f1)}, falhos pelo v1: {int(f1['fail'].sum())}")
diag.groupby(["motivo", "destino"])["fluxos"].sum().to_frame().join(
    diag.groupby(["motivo", "destino"])["pacotes_mediana"].median())
""")

code(r"""
diag.head(10)
""")

code(r"""
art = joblib.load(os.path.join(ROOT, "models", "rf_ctx_10s.joblib"))
fr = fl_real[fl_real["t0"] < TMID]
w = window_features(fr, "real", 10, all_srcs=True)
w = w.merge(context_for(w[["session", "src_ip", "win"]], fr, 10, 300), on=["session", "src_ip", "win"])
w["p"] = art["model"].predict_proba(w[art["features"]].values)[:, 1]
imp = pd.Series(art["model"].feature_importances_, index=art["features"]).sort_values(ascending=False).head(10).index
lab = win[10][win[10]["session"] == TEST]
pd.DataFrame({"real: janelas com alerta": w[w["p"] >= .5][imp].median(),
              "real: janelas do host sem alerta": w[(w["p"] < .5) & (w["src_ip"] == HOST)][imp].median(),
              "lab: normal": lab[lab["label"] == "normal"][imp].median(),
              "lab: scan": lab[lab["label"] == "scan"][imp].median()}).round(2)
""")

md(r"""
## 6. Variante v2 das features (`scripts/ml/features_v2.py`)

O diagnóstico aponta três causas que não existem no lab:
- servidores HTTPS fecham sessões normais com RST depois de trocar dados (no lab, o nginx fecha com FIN);
- fluxos longos pegos no meio aparecem como "FIN sem SYN";
- UDP para multicast ou broadcast (SSDP, mDNS) nunca tem resposta.

A v2 é um pré-processamento dos fluxos. O resto do pipeline fica igual:
1. descarta os fluxos com destino multicast ou broadcast, que não são alvo de scan;
2. em fluxos com mais de 6 pacotes, zera as contagens de RST e de FIN sem SYN. Um RST ou um FIN só indicam
   sonda em fluxo curto, e toda sonda de scan do lab tem no máximo 4 pacotes.

Decidi a regra olhando só a 1ª metade da captura real. Os modelos `models/rf_ctx_v2_{10,60}s.joblib`
treinam nas mesmas 5 sessões do v1.

### 6.1 A v2 perde algo no lab?

Mesma avaliação da seção 2: rodízio nas 5 sessões de treino e teste inédito na `c`.
""")

code(r"""
import features_v2 as V
win2 = {W: V.load(list(V.SESSIONS), W) for W in (10, 60)}
rows = []
for sid in SESS:
    for tag, ww in (("v1", win), ("v2", win2)):
        al = []
        for W in (10, 60):
            w_ = ww[W]
            tr = w_[w_["session"] != TEST] if sid == TEST else w_[(w_["session"] != sid) & (w_["session"] != TEST)]
            te = w_[w_["session"] == sid]
            p = V.fit(tr).predict_proba(te[FEATS].values)[:, 1]
            a = te[p >= .5]
            al.append(pd.DataFrame({"detector": f"{tag}_{W}s", "src_ip": a["src_ip"].astype(str), "t": a["t_start"] + W}))
        r, _ = B.evaluate(B.first_per_minute(pd.concat(al)), runs[sid], hours[sid])
        for d, x in r.iterrows():
            rows.append(dict(sessao=sid, detector=d, **x[["execucoes", "lat_med_s", "lat_max_s", "falsos_h",
                                                         "fa_h_noisy", "fa_h_pos_scan", "fa_h_alvo", "fa_h_resto"]].to_dict()))
V12 = pd.DataFrame(rows)
V12.pivot(index="sessao", columns="detector", values=["execucoes", "falsos_h"])
""")

code(r"""
# agregado nas 6 sessões
def tot(g):
    d = sum(int(x.split("/")[0]) for x in g["execucoes"]); n = sum(int(x.split("/")[1]) for x in g["execucoes"])
    h = np.array([hours[s] for s in g["sessao"]])
    return pd.Series({"execucoes": f"{d}/{n}", "falsos_h": (g["falsos_h"] * h).sum() / h.sum(),
                      "lat_med_s(mediana das sessões)": g["lat_med_s"].median()})
V12.groupby("detector").apply(tot)
""")

md(r"""
### 6.2 A v2 no tráfego real: diagnóstico e validação

A tabela da seção 5 já traz as linhas `rf_v2_*`. O número que vale é o da validação, a 2ª metade, que eu
não olhei antes de fixar a regra. Abaixo está o que dispara os alertas que sobram na v2, agregado por tipo
de destino, protocolo e faixa de porta.
""")

code(r"""
fv2 = V.neutralize(fl_real)
r2 = pd.read_csv(os.path.join(REAL, "alertas_rf_v2.csv"))
rows = []
for _, a in r2.iterrows():
    c = fv2[(fv2["src_ip"] == a["src_ip"]) & (fv2["t0"] >= a["t_start"] + a["W"] - 300) & (fv2["t0"] < a["t_start"] + a["W"])]
    c = c[c["fail"]]
    fx = c.assign(d=c["dst_ip"].map(dkind), faixa=(c["dst_port"] // 100 * 100))
    top = fx.groupby(["d", "protocol", "faixa"]).size().sort_values(ascending=False).head(3)
    rows.append(dict(inicio_utc=a["inicio_utc"], W=a["W"], quem=anon(a["src_ip"]), p=a["p"],
                     metade="diagnostico" if a["t_start"] < TMID else "validacao",
                     n_dst_ips=a["n_dst_ips"], ctx_fail_pairs=a["ctx_fail_pairs"],
                     falhas_ctx=", ".join(f"{d}/{'tcp' if pr == 6 else 'udp'}/{fa}-{fa + 99}: {n}" for (d, pr, fa), n in top.items())))
pd.DataFrame(rows)
""")

md(r"""
## 7. Scans do lab injetados no tráfego real (`scripts/ml/inject_eval.py`)

O teste da seção 5 só mede falso positivo, porque na rede real não houve scan. Para medir a detecção com
ruído real, injetei na captura real os pacotes das 110 execuções do lab (sondas e respostas):
- os IPs são reescritos, inclusive o cabeçalho IP dentro do ICMP de erro, e o checksum IP é refeito;
- os horários são deslocados;
- cada execução cai num horário da captura real, com 6 a 8 min de folga até a próxima;
- quando as 3 h da captura enchem, começa outra réplica (outra cópia do tráfego real).

| Cenário | Scanner | Alvos |
|---|---|---|
| **A, "PC infectado"** | o próprio PC (`.102`), que tem todo o tráfego real | `.2` vira o roteador (`.1`), `.10` vira `.105` e os aliases viram `192.168.0.20` a `.39` |
| **B, "aparelho estranho na rede"** | `192.168.0.66`, sem outro tráfego | `.2` vira o PC (`.102`), e o resto fica igual ao A |

- **Controle de acaso:** aplico os mesmos horários de injeção só aos alertas do tráfego real. Isso mostra
  quantas execuções seriam "detectadas" só porque o detector já alerta no PC (cenário A).
- **Falsos alertas:** os alertas fora das execuções, por hora de tráfego real. No cenário A, eles incluem
  os falsos positivos do próprio PC.
- **Cuidado:** o RF já viu essas 110 execuções no treino (só a `c` fica fora). Então este teste mede o
  efeito do ruído real sobre a detecção. Ele não diz nada sobre scans novos.
""")

code(r"""
from inject_eval import evaluate_inj
INJ = os.path.join(REAL, "injecao")
er = pd.read_csv(os.path.join(INJ, "execucoes.csv"))
ial = pd.read_csv(os.path.join(INJ, "alertas.csv"))
HT = (T1 - T0) / 3600
ri, li = evaluate_inj(er, ial, HT)
ctrl = pd.concat([real_al[["detector", "src_ip", "t"]].assign(cenario=sc, replica=rep)
                  for sc, rep in er[["cenario", "replica"]].drop_duplicates().itertuples(index=False)])
rc, _ = evaluate_inj(er, ctrl, HT)

def summ(r):
    s = r.groupby(["cenario", "detector"]).agg(det=("det", "sum"), n=("n", "sum"), fa=("fa", "sum"), h=("horas", "sum"))
    return s
s, c = summ(ri), summ(rc)
INJ_TAB = pd.DataFrame({"execucoes": s["det"].astype(str) + "/" + s["n"].astype(str),
                        "recall": s["det"] / s["n"],
                        "acaso (controle)": (c["det"] / c["n"]).reindex(s.index).fillna(0),
                        "lat_med_s": li.groupby(["cenario", "detector"])["lat"].median(),
                        "lat_p90_s": li.groupby(["cenario", "detector"])["lat"].quantile(.9),
                        "falsos_h": s["fa"] / s["h"]})
INJ_TAB = INJ_TAB.reindex([(sc, d) for sc in ("A", "B") for d in ORDER_REAL])
print(f"{len(er) // er['cenario'].nunique()} execuções por cenário, {er['replica'].nunique()} réplicas de {HT:.2f} h")
INJ_TAB.round(2)
""")

code(r"""
# recall por tipo de scan, por cenário
det_ids = li.assign(k=li["cenario"] + "|" + li["replica"].astype(str) + "|" + li["idx"])
er2 = er.assign(idx=er["sid"] + ":" + er["run"].astype(str))
er2["k"] = er2["cenario"] + "|" + er2["replica"].astype(str) + "|" + er2["idx"]
rows = []
for d in ORDER_REAL:
    ok = set(det_ids.loc[det_ids["detector"] == d, "k"])
    rows.append(er2.assign(detector=d, ok=er2["k"].isin(ok)))
bt = pd.concat(rows)
for sc in ("A", "B"):
    x = bt[bt["cenario"] == sc].pivot_table(index="tipo", columns="detector", values="ok", aggfunc="mean")[ORDER_REAL]
    x.insert(0, "n", er2[er2["cenario"] == sc].groupby("tipo").size())
    print("== cenário", sc); display(x.round(2))
""")

if os.path.exists(CONCL):
    md(open(CONCL).read())
else:
    md("## 8. Leitura dos resultados\n\n(a escrever depois de rodar)")

nb = {"cells": cells, "metadata": {"kernelspec": {"display_name": "Python 3 (ids)", "language": "python",
                                                  "name": "python3"},
                                   "language_info": {"name": "python"}},
      "nbformat": 4, "nbformat_minor": 5}
for i, c in enumerate(nb["cells"]):
    c["id"] = "c%02d" % i
out = os.path.join(HERE, "analise_baselines.ipynb")
with open(out, "w") as f:
    json.dump(nb, f, ensure_ascii=False, indent=1)
print("escrito:", out)

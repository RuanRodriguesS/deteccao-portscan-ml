"""comum.py: tudo que os notebooks de avaliação compartilham (dados, features, treino, métricas e gráficos).

Um notebook só diz QUAIS dados entram no treino e no teste; o jeito de treinar e de medir está aqui, igual
para todos. Assim os números de um notebook são comparáveis com os do outro.
"""
import glob
import json
import os
import sys
import warnings

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from IPython.display import display
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score, precision_score, recall_score

warnings.filterwarnings("ignore")
ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(ROOT, "README.md")):
    ROOT = os.path.dirname(ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts", "ml"))
import baselines as B  # noqa: E402
import train_real as T  # noqa: E402
from build_dataset import FEATURES  # noqa: E402
from context_features import CTX_FEATURES  # noqa: E402
from train_final import FEATS, SIZE_FEATURES  # noqa: E402

pd.set_option("display.max_colwidth", 120)
pd.set_option("display.max_rows", 200)
DS = os.path.join(ROOT, "dataset")
CIC = os.path.join(ROOT, "external", "cicids2017", "res")
SAIDA = os.path.join(DS, "avaliacao")
LIM = 0.5
SEM_TAMANHO = [f for f in FEATURES if f not in SIZE_FEATURES]

# ------------------------------------------------------------------ catálogo
SCRIPTS = {
    "gen_v4": ("scripts/lab/gen_v4.py", "gera o tráfego normal das sessões a, b e d (5 perfis)"),
    "gen_v5": ("scripts/lab/gen_v5.py", "gera o tráfego normal das sessões s20261205a e b (7 perfis + o da Kali)"),
    "gen_v6": ("scripts/lab/gen_v6.py", "gera o tráfego normal da sessão s20261205c (monitor2 e browser, inéditos)"),
    "atk_v2": ("scripts/lab/atk_portscan_v2.sh", "roda os 20 scans clássicos na Kali, com marcadores no pcap"),
    "atk_v3": ("scripts/lab/atk_portscan_v3.sh", "roda os 10 scans difíceis na Kali (lentos, horizontais)"),
    "mix_v1": ("scripts/lab/mix_scan.sh", "roda 3 scans a partir de um host que também faz tráfego normal"),
    "mix_v2": ("scripts/lab/mix_scan_v2.sh", "roda 4 scans com ferramentas inéditas (nc e Python)"),
    "checks": ("scripts/lab/post_collect_checks.py", "confere a captura depois da coleta (buracos, marcadores, fases)"),
    "dataset": ("scripts/ml/build_dataset.py", "pcap -> fluxos (NFStream) -> rótulos -> janelas com as features"),
    "ctx": ("scripts/ml/context_features.py", "calcula as 7 features de contexto (últimos 5 min do mesmo IP)"),
    "v2": ("scripts/ml/features_v2.py", "versão v2: tira multicast e ignora RST/FIN de conexões longas"),
    "eval": ("scripts/ml/train_eval.py", "primeira avaliação por rodízio (limiar, RF e XGBoost)"),
    "final": ("scripts/ml/train_final.py", "treina e salva o detector só com o lab (models/rf_ctx_*)"),
    "real_win": ("scripts/ml/real_windows.py", "captura da casa -> janelas (todas normais)"),
    "train_real": ("scripts/ml/train_real.py", "treina e salva o detector com lab + casa (models/rf_ctx_*_real_*)"),
    "detect": ("scripts/ml/detect.py", "roda o detector pronto em pcaps sem rótulo"),
    "base": ("scripts/ml/baselines.py", "roda o Zeek e o TRW e calcula detecção, latência e falsos alertas"),
    "inj": ("scripts/ml/inject_eval.py", "mistura os 110 scans do lab num tráfego de fundo e mede todos os detectores"),
    "inj_f1": ("scripts/ml/inject_f1.py", "F1 por janela do mesmo teste de injeção"),
    "cic": ("scripts/ml/cic_eval.py", "CIC: pcap -> fluxos, e alertas do RF, do Zeek e do TRW"),
    "cic_win": ("scripts/ml/cic_windows.py", "CIC: fluxos -> janelas rotuladas, no formato do lab"),
}
SESSOES = {
    "s20261204a": "lab a: normal + 20 scans clássicos", "s20261204b": "lab b: normal + 20 scans clássicos",
    "s20261204d": "lab d: normal + 20 scans clássicos",
    "s20261205a": "lab difícil: scans lentos, horizontais e host misto",
    "s20261205b": "lab difícil 2: repete o estilo da anterior",
    "s20261205c": "lab inédita: ferramentas e perfis normais novos"}
DESC = {
    "n_flows": "nº de conexões (fluxos) na janela", "flows_per_s": "conexões por segundo",
    "n_dst_ips": "nº de destinos diferentes", "n_dst_ports": "nº de portas de destino diferentes",
    "dst_ports_per_flow": "portas diferentes por conexão", "top_dst_share": "fração que vai para o destino mais usado",
    "frac_1pkt": "fração de conexões com 1 pacote", "frac_le2pkt": "fração de conexões com até 2 pacotes",
    "frac_noreply": "fração sem nenhuma resposta", "frac_syn_noack": "fração com SYN que nunca vira conexão",
    "frac_rst_from_dst": "fração recusada pelo destino (RST)", "frac_rst_any": "fração com RST de qualquer lado",
    "frac_fin_nosyn": "fração com FIN sem SYN", "frac_urg": "fração com a flag URG (scan Xmas)",
    "frac_tcp": "fração TCP", "frac_udp": "fração UDP", "frac_icmp": "fração ICMP",
    "pkts_mean": "pacotes por conexão (média)", "pkts_std": "pacotes por conexão (desvio)",
    "bytes_mean": "bytes por conexão (média)", "bytes_std": "bytes por conexão (desvio)",
    "dur_mean_s": "duração da conexão (média, s)", "dur_std_s": "duração da conexão (desvio, s)",
    "s2d_ps_mean": "tamanho médio dos pacotes enviados", "d2s_bytes_frac": "fração dos bytes que é resposta",
    "ctx_n_flows": "5 min: nº de conexões do IP", "ctx_dst_pairs": "5 min: pares destino+porta diferentes",
    "ctx_dst_ips": "5 min: destinos diferentes", "ctx_dst_ports": "5 min: portas diferentes",
    "ctx_fail_pairs": "5 min: pares destino+porta que falharam", "ctx_fail_frac": "5 min: fração de conexões que falhou",
    "ctx_fail_per_pair": "5 min: insistência no mesmo par que falhou"}


def scripts(*chaves):
    """Tabela dos scripts que produziram os dados e os números deste notebook, na ordem em que rodam."""
    display(pd.DataFrame([SCRIPTS[c] for c in chaves], columns=["script", "o que faz"]).style.hide(axis="index"))


# ------------------------------------------------------------------ dados
def lab(sessoes, v="v1", W=10):
    w = T.load_lab(v, W)
    return w[w["session"].isin(sessoes)].reset_index(drop=True)


def casa(captura, v="v1", W=10):
    """Janelas da rede de casa. Captura privada: os notebooks só mostram números agregados."""
    return T.load_real(os.path.join(ROOT, "sessions", captura), v, W)


def casa_com_scans(v="v1", W=10):
    """Casa 14/12 com os scans marcados pelo log de horários (o IP do scanner fica no arquivo privado)."""
    pasta = os.path.join(ROOT, "sessions", "real_scan_20261214")
    w = casa("real_scan_20261214", v, W)
    w["run_ids"] = ""
    eu = w["src_ip"] == json.load(open(os.path.join(pasta, "scan_meta.json")))["scanner"]
    log = pd.read_csv(os.path.join(pasta, "scans.log"), header=None, names=["t0", "t1", "rc", "cmd"])
    for i, r in enumerate(log.itertuples()):
        w.loc[eu & (w["t_start"] + W > r.t0) & (w["t_start"] < r.t1), ["label", "run_ids"]] = ["scan", str(i)]
    return w


def cic(dia, v="v1", W=10):
    w = pd.read_parquet(os.path.join(CIC, dia, "janelas_%s_%ds.parquet" % (v, W)))
    return w[w["label"] != "vitima"].reset_index(drop=True)


def juntar(*partes):
    return pd.concat(partes, ignore_index=True)


def n_exec(w):
    return len(T.runs_of(w)) if (w["label"] == "scan").any() else 0


def tabela_dados(linhas):
    """linhas: (papel, conjunto, descrição, janelas)."""
    r = []
    for papel, nome, desc, w in linhas:
        minutos = (w["t_start"] // 60).drop_duplicates()
        s = int((w["label"] == "scan").sum())
        r.append({"papel": papel, "conjunto": nome, "o que é": desc, "horas com tráfego": round(len(minutos) / 60, 1),
                  "IPs de origem": w["src_ip"].nunique(), "janelas": len(w), "janelas normais": len(w) - s,
                  "janelas de scan": s, "execuções de scan": n_exec(w)})
    t = pd.DataFrame(r)
    cor = {"treino": "background-color: rgba(37,125,224,.14)", "teste": "background-color: rgba(244,114,48,.16)"}
    display(t.style.hide(axis="index").format({"horas com tráfego": "{:.1f}"})
            .map(lambda x: cor.get(str(x).split(" ")[0], ""), subset=["papel"]))


# ------------------------------------------------------------------ modelos
def rf(w, feats=FEATS):
    m = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=0, n_jobs=4)
    return m.fit(w[feats].values, (w["label"] == "scan").astype(int).values)


def xgb(w, feats=FEATS):
    from xgboost import XGBClassifier
    y = (w["label"] == "scan").astype(int).values
    return XGBClassifier(n_estimators=300, max_depth=4, learning_rate=0.1, subsample=0.9,
                         scale_pos_weight=(y == 0).sum() / max(1, y.sum()), eval_metric="logloss",
                         random_state=0, n_jobs=4).fit(w[feats].values, y)


class Limiar:
    """Regra de uma feature só: alerta se n_dst_ports >= k, com k escolhido no treino."""
    def __init__(self, w):
        y = (w["label"] == "scan").values
        self.k = max(sorted(w["n_dst_ports"].unique()), key=lambda k: f1_score(y, w["n_dst_ports"].values >= k))


def prob(m, te, feats=FEATS):
    if isinstance(m, Limiar):
        return (te["n_dst_ports"].values >= m.k).astype(float)
    return m.predict_proba(te[feats].values)[:, 1]


# ------------------------------------------------------------------ métricas
def inicios_lab(sessoes):
    return {(s, str(i)): t for s in sessoes for i, t in B.runs_of(s)[0]["t0"].items()}


def avaliar(te, p, inicio=None, lim=LIM):
    """Métricas num conjunto de teste. Falso alerta = (IP, minuto) com alerta fora de scan."""
    y, a = (te["label"] == "scan").values, p >= lim
    h = T.hours(te)
    r = {}
    if y.any():
        todas, achou = T.runs_of(te), T.runs_of(te[a]) if (a & y).any() else set()
        r = {"scans detectados": "%d/%d" % (len(achou & todas), len(todas)), "precisão": precision_score(y, a),
             "recall": recall_score(y, a), "F1": f1_score(y, a), "VP": int((y & a).sum()),
             "FN": int((y & ~a).sum()), "FP": int((~y & a).sum())}
        if inicio:
            x = te[a & y][["session", "run_ids", "t_start", "window_s"]].copy()
            x["run"] = x["run_ids"].astype(str).str.split(",")
            x = x.explode("run")
            x["fim"] = x["t_start"] + x["window_s"]
            lat = [max(0, v - inicio[k]) for k, v in x.groupby(["session", "run"])["fim"].min().items() if k in inicio]
            r["latência mediana (s)"] = float(np.median(lat)) if lat else np.nan
    else:
        r = {"FP": int(a.sum())}
    r["falsos alertas/h"] = T.false_alerts(te, np.where(a, 1.0, 0.0)) / h
    return r


FMT = {"precisão": "{:.3f}", "recall": "{:.3f}", "F1": "{:.3f}", "falsos alertas/h": "{:.1f}",
       "latência mediana (s)": "{:.1f}"}


def mostrar(linhas, destaque=None):
    """Tabela de resultados. destaque: função linha -> bool, para marcar o modelo principal."""
    t = pd.DataFrame(linhas)
    st = t.style.hide(axis="index").format({k: f for k, f in FMT.items() if k in t}, na_rep="–")
    if destaque:
        st = st.apply(lambda x: ["font-weight: bold" if destaque(x) else ""] * len(x), axis=1)
    display(st)
    return t


def por_tipo(te, preds, lim=LIM):
    """Execuções detectadas por tipo de scan, para cada modelo (preds: nome -> probabilidades)."""
    s = te[te["label"] == "scan"]
    x = pd.DataFrame({"session": s["session"], "run": s["run_ids"].astype(str).str.split(","), "tipo": s["scan_types"]})
    for n, p in preds.items():
        x[n] = p[s.index] >= lim
    x = x.explode("run").groupby(["tipo", "session", "run"])[list(preds)].max().groupby("tipo")
    t = x.sum().astype(int)
    t.insert(0, "execuções", x.size())
    t = t.sort_values(list(preds)[-1])
    display(t.style.format("{:d}").apply(lambda r: ["", *["background-color: rgba(236,70,71,.18)" if v < r["execuções"] else ""
                                                      for v in r.iloc[1:]]], axis=1))


# ------------------------------------------------------------------ features
def tabela_features(modelo, tr, te, feats=FEATS):
    """Cada feature: o que mede, peso no Random Forest e valor típico (mediana) no treino e no teste."""
    t = pd.DataFrame({"o que mede": [DESC[f] for f in feats], "peso no modelo": modelo.feature_importances_},
                     index=pd.Index(feats, name="feature"))
    for nome, w in (("treino", tr), ("teste", te)):
        for rot in ("normal", "scan"):
            x = w[w["label"] == rot]
            if len(x):
                t["%s: %s" % (nome, rot)] = x[feats].median()
    t = t.sort_values("peso no modelo", ascending=False)
    num = [c for c in t if ":" in c]
    display(t.style.format({"peso no modelo": "{:.1%}", **{c: "{:.2f}" for c in num}})
            .bar(subset=["peso no modelo"], color="#b6d5f8", vmin=0))
    return t


# ------------------------------------------------------------------ gráficos
AZUL, LARANJA, TINTA, CINZA = "#257de0", "#f47230", "#191919", "#666666"
plt.rcParams.update({"figure.facecolor": "#ffffff", "axes.facecolor": "#ffffff", "savefig.facecolor": "#ffffff",
                     "text.color": TINTA, "axes.labelcolor": CINZA, "xtick.color": CINZA, "ytick.color": TINTA,
                     "font.size": 10, "axes.spines.top": False, "axes.spines.right": False,
                     "axes.spines.bottom": False, "axes.edgecolor": "#cccccc", "figure.dpi": 110})


def barras(ax, rotulos, valores, titulo, fmt="{:.1f}", cor=AZUL, maximo=None):
    """Barras horizontais com o valor na ponta."""
    valores = np.asarray(valores, float)
    y = np.arange(len(valores))[::-1]
    top = maximo or (np.nanmax(valores) if np.nanmax(valores) > 0 else 1)
    ax.barh(y, valores, height=0.55, color=cor)
    for a, b in zip(y, valores):
        ax.text(b + top * 0.015, a, fmt.format(b), va="center", color=TINTA, fontsize=9)
    ax.set_yticks(y, rotulos)
    ax.set_xlim(0, top * 1.15)
    ax.set_xticks([])
    ax.tick_params(length=0)
    ax.set_title(titulo, loc="left", fontsize=11, color=TINTA)


def grafico_features(t, n=10):
    x = t.head(n)
    fig, ax = plt.subplots(figsize=(8.5, 0.34 * n + 0.8))
    barras(ax, ["%s  (%s)" % (DESC[f], f) for f in x.index], x["peso no modelo"] * 100,
           "As %d features que mais pesam na decisão (%% do total)" % n, "{:.0f}%")
    fig.tight_layout()
    plt.show()


def grafico_resultado(t, rotulo, deteccao=True):
    """Detecção e falsos alertas lado a lado (dois eixos separados, mesma ordem de modelos)."""
    nomes = list(t[rotulo])
    fig, axs = plt.subplots(1, 2 if deteccao else 1, figsize=(10 if deteccao else 7, 0.42 * len(t) + 0.9), squeeze=False)
    axs = axs[0]
    if deteccao:
        pct = [100 * int(a) / int(b) for a, b in (s.split("/") for s in t["scans detectados"])]
        barras(axs[0], nomes, pct, "Scans detectados (%)", "{:.0f}%", AZUL, 100)
        axs[1].set_yticks([])
    barras(axs[-1], nomes if not deteccao else [""] * len(t), t["falsos alertas/h"],
           "Falsos alertas por hora (menos é melhor)", "{:.1f}", LARANJA)
    fig.tight_layout()
    plt.show()


def salvar(n, treino, teste, linhas):
    """Guarda os números principais para o notebook 00_resumo."""
    os.makedirs(SAIDA, exist_ok=True)
    d = pd.DataFrame(linhas)
    d.insert(0, "notebook", n), d.insert(1, "treino", treino) if "treino" not in d else None
    d["teste"] = teste if "teste" not in d else d["teste"]
    d.to_csv(os.path.join(SAIDA, n + ".csv"), index=False)

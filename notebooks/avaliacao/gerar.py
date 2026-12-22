#!/usr/bin/env python3
"""gerar.py: cria e executa os notebooks de avaliação (um por combinação de treino e teste).

Uso:  ~/miniconda3/envs/ids/bin/python notebooks/avaliacao/gerar.py [01 05 ...]     (sem argumento: todos)
Para mudar um notebook, edite aqui ou em comum.py e gere de novo: o .ipynb é sobrescrito.
As leituras (texto final de cada um) ficam em leituras.md, uma seção "## NN" por notebook.
"""
import os
import re
import sys

import nbformat
from nbclient import NotebookClient

AQUI = os.path.dirname(os.path.abspath(__file__))
NB = {}


def nb(arquivo, titulo, pergunta, treino, teste, *celulas):
    cab = "# %s\n\n**Pergunta:** %s\n\n| | |\n|---|---|\n| **Treino** | %s |\n| **Teste** | %s |" % (
        titulo, pergunta, treino, teste)
    NB[arquivo] = [("md", cab), ("py", "import comum as C\nimport pandas as pd")] + list(celulas)


def md(s):
    return ("md", s.strip("\n"))


def py(s):
    return ("py", s.strip("\n"))


S_SCRIPTS = md("## 1. Scripts usados\n\nNa ordem em que rodam.")
S_DADOS = md("## 2. Dados de treino e de teste\n\nCada linha é uma **janela**: tudo o que um IP de origem fez em 10 s "
             "(ou 60 s). Uma janela conta como scan se tiver pelo menos uma conexão de scan.")
S_FEAT = md("## 3. Features\n\nO modelo só vê comportamento. Ele não recebe IP, número de porta, horário, TTL nem opções TCP. "
            "A tabela mostra o peso de cada feature no Random Forest e a mediana de cada uma em cada grupo.")
S_FEAT2 = "\n\nAs features `ctx_*` olham os últimos 5 minutos do mesmo IP. Tirei as 4 features de tamanho (bytes e " \
          "tamanho de pacote) porque elas entregavam a impressão digital do scanner."
FEAT = md(S_FEAT[1] + S_FEAT2)
S_RES = md("## 4. Resultados\n\n*Scans detectados* conta as execuções com pelo menos um alerta. *Falsos alertas/h* conta "
           "os alertas fora de scan, no máximo um por IP e por minuto. VP, FN e FP contam janelas. O limiar é 0,5.")
S_ERRO = md("## 5. Onde acerta e onde erra")

# ============================================================ 01
nb("01_treino_lab_abd__teste_lab_abd_rodizio", "01 · Lab (a, b, d) contra o próprio lab, em rodízio",
   "num laboratório controlado, dá para separar scan de tráfego normal?",
   "2 das 3 sessões a, b e d", "a sessão que ficou de fora (3 rodadas, uma para cada)",
   S_SCRIPTS, py('C.scripts("gen_v4", "atk_v2", "checks", "dataset", "eval")'),
   S_DADOS, py('''
ABD = ["s20261204a", "s20261204b", "s20261204d"]
d = C.lab(ABD)
C.tabela_dados([("treino / teste", s, C.SESSOES[s], d[d.session == s]) for s in ABD])'''),
   md(S_FEAT[1] + "\n\nAqui o modelo ainda usa as **25 features**, incluindo as 4 de tamanho. O contexto de 5 min só entra no "
      "notebook 03.\n\nA tabela usa a rodada que treina em a e b e testa em d."),
   py('''
tr, te = d[d.session != ABD[2]], d[d.session == ABD[2]]
t = C.tabela_features(C.rf(tr, C.FEATURES), tr, te, C.FEATURES)
C.grafico_features(t)'''),
   S_RES, py('''
linhas, junto = [], {}
for W in (10, 60):
    d = C.lab(ABD, W=W)
    for nome, treinar, feats in [("limiar de portas", lambda w, f: C.Limiar(w), C.FEATURES),
                                 ("RF, 25 features", C.rf, C.FEATURES), ("RF, sem tamanho", C.rf, C.SEM_TAMANHO),
                                 ("XGBoost, 25 features", C.xgb, C.FEATURES), ("XGBoost, sem tamanho", C.xgb, C.SEM_TAMANHO)]:
        p = pd.Series(0.0, index=d.index)
        for s in ABD:
            m = treinar(d[d.session != s], feats)
            p[d.session == s] = C.prob(m, d[d.session == s], feats)
        linhas.append({"janela": "%d s" % W, "modelo": nome, **C.avaliar(d, p.values, C.inicios_lab(ABD))})
        junto[(W, nome)] = p.values
t = C.mostrar(linhas)
C.grafico_resultado(t[t.janela == "10 s"], "modelo")'''),
   S_ERRO, py('''
d = C.lab(ABD)
C.por_tipo(d, {n: junto[(10, n)] for n in ["limiar de portas", "RF, 25 features", "RF, sem tamanho"]})
p = junto[(10, "RF, sem tamanho")]
fp = d[(p >= .5) & (d.label != "scan")]
print("Falsos positivos do RF sem tamanho, por IP de origem:", fp.src_ip.value_counts().to_dict())'''),
   py('C.salvar("01", "lab a, b, d (rodízio)", "lab a, b, d (rodízio)", linhas)'))

# ============================================================ 02
nb("02_treino_lab_abd__teste_lab_dificil", "02 · Lab (a, b, d) contra a sessão difícil",
   "o modelo treinado só com scans clássicos pega scans lentos, horizontais e vindos de um host que também trabalha?",
   "sessões a, b e d", "sessão `s20261205a` (difícil), que nunca entrou no treino",
   S_SCRIPTS, py('C.scripts("gen_v4", "atk_v2", "gen_v5", "atk_v3", "mix_v1", "checks", "dataset", "eval")'),
   S_DADOS, py('''
ABD, DIF = ["s20261204a", "s20261204b", "s20261204d"], ["s20261205a"]
tr, te = C.lab(ABD), C.lab(DIF)
C.tabela_dados([("treino", s, C.SESSOES[s], tr[tr.session == s]) for s in ABD] +
               [("teste", s, C.SESSOES[s], te) for s in DIF])'''),
   md(S_FEAT[1] + "\n\nA tabela usa o RF sem as features de tamanho. São 21 features, ainda sem o contexto de 5 min."),
   py('''
t = C.tabela_features(C.rf(tr, C.SEM_TAMANHO), tr, te, C.SEM_TAMANHO)
C.grafico_features(t)'''),
   S_RES, py('''
linhas, preds = [], {}
for W in (10, 60):
    a, b = C.lab(ABD, W=W), C.lab(DIF, W=W)
    for nome, m, feats in [("limiar de portas", C.Limiar(a), C.FEATURES),
                           ("RF, 25 features", C.rf(a, C.FEATURES), C.FEATURES),
                           ("RF, sem tamanho", C.rf(a, C.SEM_TAMANHO), C.SEM_TAMANHO),
                           ("XGBoost, sem tamanho", C.xgb(a, C.SEM_TAMANHO), C.SEM_TAMANHO)]:
        p = preds[(W, nome)] = C.prob(m, b, feats)
        linhas.append({"janela": "%d s" % W, "modelo": nome, **C.avaliar(b, p, C.inicios_lab(DIF))})
t = C.mostrar(linhas)
C.grafico_resultado(t[t.janela == "10 s"], "modelo")'''),
   S_ERRO, py('''
C.por_tipo(te, {n: preds[(10, n)] for n in ["limiar de portas", "RF, 25 features", "RF, sem tamanho"]})
PERFIL = {"15": "noisy", "16": "monitor", "17": "host misto da GEN", "53": "host misto da Kali"}
fp = {n: te[(preds[(10, n)] >= .5) & (te.label != "scan")].src_ip.str.split(".").str[3].map(lambda o: PERFIL.get(o, "outros")).value_counts()
      for n in ["limiar de portas", "RF, 25 features", "RF, sem tamanho", "XGBoost, sem tamanho"]}
print("Janelas normais marcadas como scan, por perfil:")
display(pd.DataFrame(fp).fillna(0).astype(int))'''),
   py('C.salvar("02", "lab a, b, d", "lab difícil (s20261205a)", linhas)'))

# ============================================================ 03
nb("03_treino_lab_abd_e_dificil__teste_lab_inedita", "03 · Lab com treino diverso contra a sessão inédita",
   "treinar com tráfego mais variado, e olhar os últimos 5 minutos de cada IP, melhora num teste com ferramentas novas?",
   "sessões a, b e d; depois somando as duas difíceis (`s20261205a` e `s20261205b`)",
   "sessão `s20261205c`, com perfis normais e ferramentas de scan que não existem no treino",
   S_SCRIPTS, py('C.scripts("gen_v4", "atk_v2", "gen_v5", "atk_v3", "mix_v1", "gen_v6", "mix_v2", "checks", "dataset", "ctx", "final")'),
   S_DADOS, py('''
ABD, DIF, INE = ["s20261204a", "s20261204b", "s20261204d"], ["s20261205a", "s20261205b"], ["s20261205c"]
tr, te = C.lab(ABD + DIF), C.lab(INE)
C.tabela_dados([("treino", s, C.SESSOES[s], tr[tr.session == s]) for s in ABD + DIF] +
               [("teste", s, C.SESSOES[s], te) for s in INE])'''),
   FEAT, py('''
modelo = C.rf(tr)
t = C.tabela_features(modelo, tr, te)
C.grafico_features(t)'''),
   S_RES, py('''
linhas, preds = [], {}
for W in (10, 60):
    b = C.lab(INE, W=W)
    for treino, ss in [("a, b, d", ABD), ("a, b, d + difíceis", ABD + DIF)]:
        a = C.lab(ss, W=W)
        for nome, f, feats in [("RF", C.rf, C.SEM_TAMANHO), ("XGBoost", C.xgb, C.SEM_TAMANHO),
                               ("RF + contexto 5 min", C.rf, C.FEATS), ("XGBoost + contexto 5 min", C.xgb, C.FEATS)]:
            p = preds[(W, treino, nome)] = C.prob(f(a, feats), b, feats)
            linhas.append({"janela": "%d s" % W, "treino": treino, "modelo": nome, **C.avaliar(b, p, C.inicios_lab(INE))})
fim = lambda x: x["treino"].endswith("difíceis") and x["modelo"] == "RF + contexto 5 min"
t = C.mostrar(linhas, fim)
x = t[t.janela == "10 s"].assign(nome=lambda x: x.modelo + " | " + x.treino)
C.grafico_resultado(x, "nome")'''),
   S_ERRO, py('''
C.por_tipo(te, {"RF, treino a, b, d": preds[(10, "a, b, d", "RF")],
                "RF, + difíceis": preds[(10, "a, b, d + difíceis", "RF")],
                "RF, + difíceis + contexto": preds[(10, "a, b, d + difíceis", "RF + contexto 5 min")]})'''),
   py('C.salvar("03", "", "lab inédita (s20261205c)", [{**x, "treino": "lab " + x["treino"]} for x in linhas])'))

# ============================================================ 04
nb("04_treino_lab_6_sessoes__teste_rodizio_vs_zeek_trw", "04 · As 6 sessões do lab em rodízio, contra Zeek e TRW",
   "o modelo ganha dos detectores clássicos de port scan nos mesmos pacotes?",
   "5 das 6 sessões do lab (o Zeek e o TRW não treinam)", "a sessão que ficou de fora (6 rodadas, 110 scans no total)",
   S_SCRIPTS, py('C.scripts("gen_v4", "gen_v5", "gen_v6", "atk_v2", "atk_v3", "mix_v1", "mix_v2", "checks", "dataset", "ctx", "v2", "train_real", "base")'),
   S_DADOS, py('''
LAB = C.T.LAB
d = C.lab(LAB)
C.tabela_dados([("treino / teste", s, C.SESSOES[s], d[d.session == s]) for s in LAB])'''),
   md(FEAT[1] + "\n\nA tabela usa a rodada que testa na `s20261205c`.\n\n**v1** usa as features como saem da captura. "
      "**v2** tira multicast e ignora RST/FIN de conexões longas. Criei essa regra por causa da rede de casa."),
   py('''
tr, te = d[d.session != LAB[-1]], d[d.session == LAB[-1]]
t = C.tabela_features(C.rf(tr), tr, te)
C.grafico_features(t)'''),
   S_RES, py('''
linhas, preds = [], {}
for W in (10, 60):
    for v in ("v1", "v2"):
        d = C.lab(LAB, v, W)
        p = pd.Series(0.0, index=d.index)
        for s in LAB:
            p[d.session == s] = C.prob(C.rf(d[d.session != s]), d[d.session == s])
        preds[(W, v)] = p.values
        linhas.append({"detector": "RF %s, %d s" % (v, W), **C.avaliar(d, p.values, C.inicios_lab(LAB))})
# clássicos: alertas já calculados por scripts/ml/baselines.py
import os
det, fa, horas, n, lat = {}, {}, 0, 0, {}
for s in LAB:
    runs, h = C.B.runs_of(s)
    res, l = C.B.evaluate(C.B.all_alerts(os.path.join(C.DS, "zeek", s)), runs, h)
    horas += h; n += len(runs)
    for k, r in res.iterrows():
        det[k] = det.get(k, 0) + int(r["execucoes"].split("/")[0]); fa[k] = fa.get(k, 0) + r["falsos_h"] * h
        lat.setdefault(k, []).extend(l[k].dropna() if k in l else [])
NOMES = {"zeek": "Zeek como distribuído", "zeek_epoch": "Zeek, época corrigida", "zeek_sens": "Zeek sensível (5 portas)",
         "trw_host": "TRW por host", "trw_porta": "TRW por porta"}
for k, nome in NOMES.items():
    linhas.append({"detector": nome, "scans detectados": "%d/%d" % (det.get(k, 0), n), "falsos alertas/h": fa.get(k, 0) / horas,
                   "latência mediana (s)": float(pd.Series(lat.get(k, []), dtype=float).median())})
t = pd.DataFrame(linhas)
for c in ("VP", "FN", "FP"):
    t[c] = t[c].map(lambda x: "–" if pd.isna(x) else "%d" % x)
t = C.mostrar(t, lambda x: x["detector"] == "RF v1, 10 s")
C.grafico_resultado(t, "detector")'''),
   S_ERRO, py('''
tipos = {}
for s in LAB:
    runs, h = C.B.runs_of(s)
    a = C.B.all_alerts(os.path.join(C.DS, "zeek", s))
    for rid, r in runs.iterrows():
        for k in ("trw_porta", "zeek_sens"):
            x = a[(a.detector == k) & a.src_ip.isin(r.srcs) & (a.t >= r.t0 - 1) & (a.t <= r.t1 + C.B.MARGIN)]
            tipos.setdefault((r.tipo, s, str(rid)), {})[NOMES[k]] = int(len(x) > 0)
d = C.lab(LAB)
x = d[d.label == "scan"].assign(p=preds[(10, "v1")][(d.label == "scan").values] >= .5, run=lambda x: x.run_ids.str.split(",")).explode("run")
rf = x.groupby(["session", "run"]).p.max()
t2 = pd.DataFrame([{"tipo": k[0], "execuções": 1, "RF v1, 10 s": int(rf[(k[1], k[2])]), **v} for k, v in tipos.items()]).groupby("tipo").sum()
display(t2.sort_values("Zeek sensível (5 portas)").style.apply(
    lambda r: ["", *["background-color: rgba(236,70,71,.18)" if v < r["execuções"] else "" for v in r.iloc[1:]]], axis=1))'''),
   py('C.salvar("04", "lab, 6 sessões (rodízio)", "lab, 6 sessões (rodízio)", [{**r, "modelo": r["detector"]} for r in t.to_dict("records")])'))

# ============================================================ 05 e 06 (casa)
PRIV = "\n\n> As capturas da minha casa são privadas. Aqui só aparecem números agregados, sem IP, site ou horário."
SCAN_CASA = '''
CASA_SCANS = ["-sS, 1000 portas", "-sT, 100 portas", "-sU, 20 portas", "-sS lento (-T2), 50 portas", "-sV, 5 portas"]
import os
PASTA = os.path.join(C.ROOT, "sessions", "real_scan_20261214")
def testar(m, v, W):
    n, s = C.casa("real_20261205", v, W), C.casa("real_scan_20261214", v, W)
    a, b = C.T.eval_normal(m, n), C.T.eval_scan(m, s, PASTA)
    return {"scans de verdade detectados": b["scan_exec"], "falsos alertas/h em 14/12": b["scan_fa_h"],
            "falsos alertas/h em 05/12": a["normal_fa_h"]}, [float(x) for x in b["scan_pmax"].split()]'''
MOSTRA_CASA = '''
t = pd.DataFrame(linhas)
display(t.style.hide(axis="index").format({c: "{:.1f}" for c in t if "/h" in c}))'''
DADOS_CASA = '''
n, s = C.casa("real_20261205"), C.casa_com_scans()
TESTE = [("teste", "casa 05/12", "rede de casa, só normal", n),
         ("teste", "casa 14/12", "rede de casa, normal + 5 scans reais do meu PC contra o roteador", s)]'''
ERRO_CASA = '''
print("Maior probabilidade que o modelo deu a cada scan de verdade (alerta a partir de 0,50), janela de 10 s:")
x = pd.DataFrame(pmax, index=CASA_SCANS)
display(x.style.format("{:.2f}").map(lambda v: "background-color: rgba(236,70,71,.18)" if v < .5 else ""))'''
nb("05_treino_lab__teste_casa", "05 · Treino só no lab, teste na rede de casa",
   "um modelo que só viu o laboratório funciona numa rede de verdade?", "lab: a, b, d e as duas difíceis",
   "rede de casa: 05/12 (só normal) e 14/12 (normal + 5 scans de verdade)",
   md(S_SCRIPTS[1] + PRIV), py('C.scripts("gen_v4", "gen_v5", "atk_v2", "atk_v3", "mix_v1", "dataset", "ctx", "v2", "final", "real_win", "train_real")'),
   S_DADOS, py(DADOS_CASA + '''
L5 = C.T.TRAIN_FINAL
tr = C.lab(L5)
C.tabela_dados([("treino", x, C.SESSOES[x], tr[tr.session == x]) for x in L5] + TESTE)'''),
   md(FEAT[1] + "\n\nNo teste, a coluna `normal` é o dia 05/12."), py('''
t = C.tabela_features(C.rf(tr), tr, n)
C.grafico_features(t)'''),
   md("## 4. Resultados\n\n**v1** usa as features como saem da captura. **v2** tira multicast e ignora RST/FIN de conexões "
      "longas. Numa rede real, é assim que muita conexão normal termina."),
   py(SCAN_CASA + '''
linhas, pmax = [], {}
for W in (10, 60):
    for v in ("v1", "v2"):
        r, p = testar(C.rf(C.lab(L5, v, W)), v, W)
        linhas.append({"modelo": "RF " + v, "janela": "%d s" % W, **r})
        if W == 10: pmax["RF " + v] = p''' + MOSTRA_CASA),
   S_ERRO, py(ERRO_CASA),
   md("### O que muda da v1 para a v2\n\nMédia das features que a regra da v2 altera, no tráfego normal do lab e da casa (05/12)."),
   py('''
F = ["frac_rst_from_dst", "frac_rst_any", "frac_fin_nosyn", "frac_noreply", "ctx_fail_pairs", "ctx_fail_frac"]
x = pd.DataFrame({"o que mede": [C.DESC[f] for f in F], **{"%s %s" % (o, v): w[w.label == "normal"][F].mean().values
    for v in ("v1", "v2") for o, w in (("lab", C.lab(L5, v)), ("casa", C.casa("real_20261205", v)))}}, index=F)
display(x[["o que mede", "lab v1", "casa v1", "lab v2", "casa v2"]].style.format("{:.3f}", subset=x.columns[1:]))'''),
   py('''
C.salvar("05", "lab", "", [{"modelo": r["modelo"], "janela": r["janela"], "teste": te, **q} for r in linhas for te, q in [
    ("casa 05/12 (só normal)", {"falsos alertas/h": r["falsos alertas/h em 05/12"]}),
    ("casa 14/12 (5 scans reais)", {"scans detectados": r["scans de verdade detectados"], "falsos alertas/h": r["falsos alertas/h em 14/12"]})]])'''))

nb("06_treino_lab_e_casa__teste_casa", "06 · Treino no lab + rede de casa, teste em outros dias da casa",
   "mostrar tráfego normal de verdade no treino reduz os falsos alertas sem perder scans?",
   "lab (a, b, d e as difíceis) + casa de 12 a 14/12 (só normal)",
   "casa em outros momentos: 05/12 (só normal) e a captura dos scans de 14/12",
   md(S_SCRIPTS[1] + PRIV), py('C.scripts("gen_v4", "gen_v5", "atk_v2", "atk_v3", "mix_v1", "dataset", "ctx", "v2", "real_win", "train_real")'),
   S_DADOS, py(DADOS_CASA + '''
L5 = C.T.TRAIN_FINAL
tl, tc = C.lab(L5), C.casa("real_20261213")
C.tabela_dados([("treino", "lab, 5 sessões", "a, b, d e as duas difíceis", tl),
                ("treino", "casa 12 a 14/12", "rede de casa, só normal", tc)] + TESTE)'''),
   md(FEAT[1] + "\n\nModelo da tabela: RF v2, janela de 10 s. No teste, a coluna `normal` é o dia 05/12."), py('''
tr = C.juntar(C.lab(L5, "v2"), C.casa("real_20261213", "v2"))
t = C.tabela_features(C.rf(tr), tr, C.casa("real_20261205", "v2"))
C.grafico_features(t)'''),
   md("## 4. Resultados\n\nCada modelo aparece duas vezes: com e sem a captura da casa no treino. O limiar é 0,5."),
   py(SCAN_CASA + '''
linhas, pmax = [], {}
for W in (10, 60):
    for v in ("v1", "v2"):
        for com in (False, True):
            tr = C.lab(L5, v, W)
            if com: tr = C.juntar(tr, C.casa("real_20261213", v, W))
            r, p = testar(C.rf(tr), v, W)
            nome = "RF %s, %s" % (v, "lab + casa" if com else "só lab")
            linhas.append({"modelo": nome, "janela": "%d s" % W, **r})
            if W == 10: pmax[nome] = p''' + MOSTRA_CASA),
   S_ERRO, py(ERRO_CASA),
   py('''
C.salvar("06", "", "", [{"treino": "lab + casa", "modelo": r["modelo"].split(",")[0], "janela": r["janela"], "teste": te, **q}
    for r in linhas if "casa" in r["modelo"] for te, q in [
    ("casa 05/12 (só normal)", {"falsos alertas/h": r["falsos alertas/h em 05/12"]}),
    ("casa 14/12 (5 scans reais)", {"scans detectados": r["scans de verdade detectados"], "falsos alertas/h": r["falsos alertas/h em 14/12"]})]])'''))

# ============================================================ injeção
INJ = '''
import os
NOMES = {"rf_ctx": "RF v1, só lab", "rf_v2": "RF v2, só lab", "rf_v1real": "RF v1, lab + casa", "rf_v2real": "RF v2, lab + casa",
         "zeek": "Zeek como distribuído", "zeek_epoch": "Zeek, época corrigida", "zeek_sens": "Zeek sensível (5 portas)",
         "trw_host": "TRW por host", "trw_porta": "TRW por porta"}
def nome(d):
    for W in ("10", "60"):
        if d.endswith("_%ss" % W): return "%s, %s s" % (NOMES[d[:-4]], W)
    return NOMES.get(d)
def resumo(pasta):
    r = pd.read_csv(os.path.join(pasta, "resumo.csv"))
    r["detector"] = r["detector"].map(nome)
    r = r.dropna(subset=["detector"]).rename(columns={"execucoes": "scans detectados", "lat_med_s": "latência mediana (s)",
        "falsos_h": "falsos alertas/h"}).drop(columns="falsos_h_pos_scan")
    ordem = {n: i for i, n in enumerate(["%s, %s s" % (b, W) for W in ("10", "60") for b in NOMES.values() if b.startswith("RF")] + list(NOMES.values()))}
    return r.assign(o=r["detector"].map(ordem)).sort_values(["cenario", "o"]).drop(columns="o").reset_index(drop=True)
def tipos(pasta, cen, dets):
    e, a = pd.read_csv(os.path.join(pasta, "execucoes.csv")), pd.read_csv(os.path.join(pasta, "alertas.csv"))
    e = e[e.cenario == cen].copy()
    for k in dets:
        x = a[(a.detector == k) & (a.cenario == cen)]
        e[nome(k)] = [int(((x.replica == r.replica) & (x.src_ip == r.scanner) & (x.t >= r.t0 - 1) & (x.t <= r.t1 + 60)).any()) for r in e.itertuples()]
    g = e.groupby("tipo"); t = g[[nome(k) for k in dets]].sum(); t.insert(0, "execuções", g.size())
    display(t.sort_values(nome(dets[0])).style.apply(lambda r: ["", *["background-color: rgba(236,70,71,.18)" if v < r["execuções"] else "" for v in r.iloc[1:]]], axis=1))
CEN = {"A": "A: o scanner é uma máquina já em uso na rede", "B": "B: o scanner é um aparelho novo na rede"}'''
AVISO = ("\n\n**Atenção:** o modelo já viu quase todos estes 110 scans no treino. Só os 24 da `s20261205c` são inéditos. "
         "Então este teste mede o efeito de um fundo novo. Ele não diz nada sobre scans novos.")
nb("07_treino_lab__teste_scans_do_lab_injetados_na_casa", "07 · Scans do lab misturados no tráfego de casa",
   "os mesmos scans ainda aparecem no meio do tráfego de uma rede de verdade?", "lab: a, b, d e as duas difíceis",
   "casa 05/12 (3 h, só normal) com os 110 scans do lab injetados",
   md(S_SCRIPTS[1] + PRIV), py('C.scripts("dataset", "ctx", "v2", "final", "base", "inj", "inj_f1")'),
   md(S_DADOS[1] + AVISO), py(INJ + '''
P = os.path.join(C.ROOT, "sessions", "real_20261205", "injecao")
e = pd.read_csv(os.path.join(P, "execucoes.csv"))
L5 = C.T.TRAIN_FINAL
C.tabela_dados([("treino", "lab, 5 sessões", "a, b, d e as duas difíceis", C.lab(L5)),
                ("teste (fundo)", "casa 05/12", "rede de casa, só normal", C.casa("real_20261205"))])
a = e[e.cenario == "A"]
print("Teste (scans): %d execuções das 6 sessões do lab, de %d tipos, em %d cópias do fundo, com %s pacotes injetados." % (
    len(a), a.tipo.nunique(), a.replica.nunique(), format(int(a.n_pkts.sum()), ",").replace(",", ".")))'''),
   md(FEAT[1] + "\n\nModelo da tabela: RF v2, janela de 10 s. No teste, `normal` é o fundo da casa antes da injeção."), py('''
tr = C.lab(L5, "v2")
t = C.tabela_features(C.rf(tr), tr, C.casa("real_20261205", "v2"))
C.grafico_features(t)'''),
   S_RES, py('''
r = resumo(P)
for c in "AB":
    print(CEN[c]); x = C.mostrar(r[r.cenario == c].drop(columns="cenario"), lambda x: x["detector"] == "RF v2, só lab, 10 s")
    C.grafico_resultado(x, "detector")'''),
   md("### F1 por janela\n\nAqui cada janela do tráfego misturado tem rótulo, então dá para calcular precisão e recall."), py('''
f = pd.read_csv(os.path.join(P, "f1_janelas.csv"))
f = f.rename(columns={"cenario": "cenário", "W": "janela (s)", "precisao": "precisão", "f1": "F1", "tp": "VP", "fp": "FP", "fn": "FN"})
display(f.style.hide(axis="index").format({"precisão": "{:.3f}", "recall": "{:.3f}", "F1": "{:.3f}"}))'''),
   S_ERRO, md("Cenário A, por tipo de scan. É o cenário mais difícil, porque o scan se mistura ao tráfego da própria máquina."),
   py('tipos(P, "A", ["rf_v2_10s", "rf_ctx_10s", "trw_porta", "zeek_sens"])'),
   py('''
C.salvar("07", "lab", "", [{"modelo": x["detector"], "teste": "scans do lab na casa 05/12, cenário " + x["cenario"],
    **{k: x[k] for k in ("scans detectados", "latência mediana (s)", "falsos alertas/h")}} for x in r.to_dict("records")])'''))

# ============================================================ 08 e 09 (CIC)
CIC_TR = '''
L5 = C.T.TRAIN_FINAL
def treino(v, W, casa):
    tr = C.lab(L5, v, W)
    return C.juntar(tr, C.casa("real_20261213", v, W)) if casa else tr
CONF = [(v, casa) for casa in (False, True) for v in ("v1", "v2")]
nm = lambda v, casa: "RF %s, %s" % (v, "lab + casa" if casa else "só lab")'''
nb("08_treino_lab_e_casa__teste_cic_sexta", "08 · Meus dados no treino, CIC-IDS2017 (sexta) no teste",
   "treinado só com os meus dados, o modelo detecta os port scans feitos por outra equipe, em outra rede?",
   "lab (a, b, d e as difíceis), com e sem a rede de casa. **Nada do CIC entra no treino**",
   "CIC-IDS2017, sexta 07/07/2017: 8 h de uma rede corporativa, com port scans reais do CIC",
   md(S_SCRIPTS[1] + PRIV), py('C.scripts("dataset", "ctx", "v2", "real_win", "train_real", "cic", "cic_win", "base")'),
   md(S_DADOS[1] + """

**Como a sexta foi preparada:**
- Separei as rodadas de scan pelas pausas de mais de 30 s no tráfego do atacante. A lista não vem do CIC.
- Tirei da conta o DDoS da tarde, a máquina vítima e o tráfego das máquinas infectadas com o servidor de comando. Esse tráfego não é normal nem scan."""),
   py(CIC_TR + '''
te = C.cic("friday")
C.tabela_dados([("treino", "lab, 5 sessões", "a, b, d e as duas difíceis", C.lab(L5)),
                ("treino", "casa 12 a 14/12", "rede de casa, só normal (modelos lab + casa)", C.casa("real_20261213")),
                ("teste", "CIC sexta", "rede corporativa do CIC, normal + port scans", te)])
from cic_windows import rodadas
import os
f = pd.read_parquet(os.path.join(C.CIC, "friday", "fluxos.parquet"), columns=["src_ip", "dst_port", "t0", "t1"])
R = rodadas(f)
INI = {("cic_friday", str(i)): t for i, t in R.t0.items()}
h = lambda t: (pd.to_datetime(t, unit="s") - pd.Timedelta(hours=3)).dt.strftime("%H:%M:%S")
display(pd.DataFrame({"rodada": R.index + 1, "início": h(R.t0), "duração (s)": (R.t1 - R.t0).round(0).astype(int), "conexões": R.n,
                      "portas": R.portas, "tipo": R.tipo}).style.hide(axis="index"))'''),
   md(FEAT[1] + "\n\nModelo da tabela: RF v2 treinado em lab + casa, janela de 10 s."), py('''
tr, te2 = treino("v2", 10, True), C.cic("friday", "v2")
t = C.tabela_features(C.rf(tr), tr, te2)
C.grafico_features(t)'''),
   S_RES, py('''
linhas, preds = [], {}
for W in (10, 60):
    for v, casa in CONF:
        b = C.cic("friday", v, W)
        p = C.prob(C.rf(treino(v, W, casa)), b)
        preds[(W, v, casa)] = (b, p)
        linhas.append({"janela": "%d s" % W, "modelo": nm(v, casa), **C.avaliar(b, p, INI)})
t = C.mostrar(linhas, lambda x: x["modelo"] == "RF v2, lab + casa")
C.grafico_resultado(t[t.janela == "10 s"], "modelo")'''),
   md("### Detectores clássicos nos mesmos pacotes\n\nEles não treinam. Só a detecção aparece aqui. Os falsos alertas deles "
      "contam o dia inteiro, com as máquinas infectadas, e não dá para comparar com a tabela acima."), py('''
a = pd.read_csv(os.path.join(C.CIC, "friday", "alertas.csv")); a = a[a.p.isna()]
runs = R.assign(srcs=[frozenset(["172.16.0.1"])] * len(R), origem="Kali")
res, _ = C.B.evaluate(a[["detector", "src_ip", "t"]], runs, 8.05)
x = res.loc[["zeek_sens", "zeek_epoch", "zeek", "trw_porta"], ["execucoes"]]
x.index = ["Zeek sensível (5 portas)", "Zeek, época corrigida", "Zeek como distribuído", "TRW por porta"]
display(x.rename(columns={"execucoes": "scans detectados"}))'''),
   S_ERRO, py('''
b, p = preds[(10, "v2", True)]
s = b[b.label == "scan"].assign(p=p[(b.label == "scan").values], run=lambda x: x.run_ids.str.split(",")).explode("run")
g = s.groupby(s.run.astype(int)).agg(janelas=("p", "size"), detectadas=("p", lambda x: int((x >= .5).sum())), pmax=("p", "max"))
g.insert(0, "tipo", R.tipo); g.insert(1, "conexões", R.n); g.index += 1; g.index.name = "rodada"
print("RF v2, lab + casa, janela de 10 s, rodada a rodada:")
display(g.rename(columns={"pmax": "maior probabilidade"}).style.format({"maior probabilidade": "{:.2f}"}).apply(
    lambda r: ["background-color: rgba(236,70,71,.18)" if r["detectadas"] == 0 else ""] * len(r), axis=1))'''),
   md("**De onde vêm os falsos alertas.** Para cada porta, em quantas janelas alertadas há uma conexão que falhou."), py('''
from cic_windows import fluxos
from features_v2 import neutralize
fl = neutralize(fluxos("friday"))[["src_ip", "t0", "dst_port", "protocol", "fail"]]
fl = fl[fl.fail].assign(win=lambda x: (x.t0 // 10).astype("int64"))
fp = b[(p >= .5) & (b.label != "scan")][["src_ip", "win"]]
x = fp.merge(fl, on=["src_ip", "win"]).drop_duplicates(["src_ip", "win", "dst_port"])
SERV = {443: "HTTPS", 80: "HTTP", 389: "LDAP (controlador de domínio)", 3268: "LDAP global", 53: "DNS", 137: "NetBIOS", 88: "Kerberos", 445: "SMB"}
print("%d janelas normais marcadas como scan" % len(fp))
display(x.dst_port.value_counts().head(6).rename_axis("porta").reset_index(name="janelas com falha nessa porta").assign(
    serviço=lambda x: x.porta.map(SERV).fillna("outra")).style.hide(axis="index"))'''),
   md("### E se o limiar mudar?\n\nIsto é só diagnóstico. Escolher o limiar olhando o teste dá um resultado otimista."), py('''
C.mostrar([{"limiar": "%.1f" % l, "janela": "%d s" % W, **C.avaliar(*preds[(W, "v2", True)], INI, lim=l)} for W in (10, 60) for l in (.3, .4, .5, .6, .7)]);'''),
   py('C.salvar("08", "", "CIC sexta (scans reais)", [{**x, "treino": x["modelo"].split(", ")[1].replace("só ", ""), "modelo": x["modelo"].split(",")[0]} for x in linhas])'))

nb("09_treino_lab_e_casa__teste_cic_segunda", "09 · Meus dados no treino, CIC-IDS2017 (segunda) no teste",
   "num dia inteiro sem ataque, numa rede que o modelo nunca viu, quantas vezes ele erra?",
   "lab (a, b, d e as difíceis), com e sem a rede de casa. **Nada do CIC entra no treino**",
   "CIC-IDS2017, segunda 03/07/2017: 8 h de tráfego só normal",
   md(S_SCRIPTS[1] + PRIV), py('C.scripts("dataset", "ctx", "v2", "real_win", "train_real", "cic", "cic_win", "base")'),
   md(S_DADOS[1] + "\n\nNão há scan no teste, então não dá para calcular F1 nem recall. A única medida é o falso alerta."),
   py(CIC_TR + '''
C.tabela_dados([("treino", "lab, 5 sessões", "a, b, d e as duas difíceis", C.lab(L5)),
                ("treino", "casa 12 a 14/12", "rede de casa, só normal (modelos lab + casa)", C.casa("real_20261213")),
                ("teste", "CIC segunda", "rede corporativa do CIC, só normal", C.cic("monday"))])'''),
   md(FEAT[1] + "\n\nModelo da tabela: RF v2 treinado em lab + casa, janela de 10 s."), py('''
tr, te = treino("v2", 10, True), C.cic("monday", "v2")
t = C.tabela_features(C.rf(tr), tr, te)
C.grafico_features(t)'''),
   md("## 4. Resultados\n\n*Falsos alertas/h* conta no máximo um por IP e por minuto. *Só máquinas internas* ignora os "
      "alertas que vêm de servidores da internet."), py('''
linhas, preds = [], {}
for W in (10, 60):
    for v, casa in CONF:
        b = C.cic("monday", v, W)
        p = C.prob(C.rf(treino(v, W, casa)), b)
        preds[(W, v, casa)] = (b, p)
        dentro = b.src_ip.str.startswith(("192.168.10.", "fe80")).values
        r = C.avaliar(b, p)
        r["só máquinas internas"] = C.T.false_alerts(b[dentro], p[dentro]) / C.T.hours(b)
        linhas.append({"janela": "%d s" % W, "modelo": nm(v, casa), "janelas marcadas": "%.2f%%" % (100 * (p >= .5).mean()), **r})
t = pd.DataFrame(linhas)
display(t.style.hide(axis="index").format({"falsos alertas/h": "{:.1f}", "só máquinas internas": "{:.1f}"}).apply(
    lambda x: ["font-weight: bold" if x["modelo"] == "RF v2, lab + casa" else ""] * len(x), axis=1))
C.grafico_resultado(t[t.janela == "10 s"], "modelo", deteccao=False)'''),
   md("### Detectores clássicos nos mesmos pacotes"), py('''
import os
a = pd.read_csv(os.path.join(C.CIC, "monday", "alertas.csv")); a = a[a.p.isna()].assign(m=lambda x: x.t // 60)
NOMES = {"zeek": "Zeek como distribuído", "zeek_epoch": "Zeek, época corrigida", "zeek_sens": "Zeek sensível (5 portas)", "trw_porta": "TRW por porta", "trw_host": "TRW por host"}
cl = pd.DataFrame([{"detector": n, "falsos alertas/h": len(a[a.detector == k].drop_duplicates(["src_ip", "m"])) / C.T.hours(C.cic("monday"))} for k, n in NOMES.items()])
display(cl.style.hide(axis="index").format({"falsos alertas/h": "{:.1f}"}))'''),
   S_ERRO, py('''
from cic_windows import fluxos
from features_v2 import neutralize
fl = neutralize(fluxos("monday"))[["src_ip", "t0", "dst_port", "protocol", "fail"]]
fl["src_ip"] = fl.src_ip.astype(str)
fl = fl[fl.fail].assign(win=lambda x: (x.t0 // 10).astype("int64"))
b, p = preds[(10, "v2", True)]
fp = b[p >= .5][["src_ip", "win"]]
x = fp.merge(fl, on=["src_ip", "win"]).drop_duplicates(["src_ip", "win", "dst_port"])
SERV = {443: "HTTPS", 80: "HTTP", 389: "LDAP (controlador de domínio)", 3268: "LDAP global", 53: "DNS", 137: "NetBIOS", 88: "Kerberos", 445: "SMB"}
print("RF v2, lab + casa: %d janelas normais marcadas como scan, e as portas em que havia conexão falhando:" % len(fp))
display(x.dst_port.value_counts().head(6).rename_axis("porta").reset_index(name="janelas com falha nessa porta").assign(
    serviço=lambda x: x.porta.map(SERV).fillna("outra")).style.hide(axis="index"))'''),
   py('C.salvar("09", "", "CIC segunda (só normal)", [{**x, "treino": x["modelo"].split(", ")[1].replace("só ", ""), "modelo": x["modelo"].split(",")[0]} for x in linhas])'))

# ============================================================ 10
nb("10_treino_lab_e_casa__teste_scans_do_lab_injetados_no_cic", "10 · Scans do lab misturados no tráfego do CIC",
   "os meus scans ainda aparecem no meio do movimento de uma rede corporativa?",
   "lab (a, b, d e as difíceis), com e sem a rede de casa",
   "CIC sexta (sem o atacante) e CIC segunda, cada um com os 110 scans do lab injetados",
   S_SCRIPTS, py('C.scripts("dataset", "ctx", "v2", "real_win", "train_real", "base", "cic", "inj")'),
   md(S_DADOS[1] + AVISO), py(INJ + CIC_TR + '''
P = {"sexta": os.path.join(C.CIC, "injecao_sexta"), "segunda": os.path.join(C.CIC, "injecao_segunda")}
C.tabela_dados([("treino", "lab, 5 sessões", "a, b, d e as duas difíceis", C.lab(L5)),
                ("treino", "casa 12 a 14/12", "rede de casa, só normal (modelos lab + casa)", C.casa("real_20261213")),
                ("teste (fundo)", "CIC sexta limpa", "sem o atacante nem o servidor de comando", C.cic("friday").query("label == 'normal'")),
                ("teste (fundo)", "CIC segunda", "só normal", C.cic("monday"))])
for d, q in P.items():
    a = pd.read_csv(os.path.join(q, "execucoes.csv")).query("cenario == 'A'")
    print("%s: %d execuções de %d tipos, em %d cópias do fundo." % (d, len(a), a.tipo.nunique(), a.replica.nunique()))'''),
   md(FEAT[1] + "\n\nModelo da tabela: RF v2 treinado em lab + casa, janela de 10 s. No teste, `normal` é o fundo da segunda antes da injeção."), py('''
tr = treino("v2", 10, True)
t = C.tabela_features(C.rf(tr), tr, C.cic("monday", "v2"))
C.grafico_features(t)'''),
   S_RES, py('''
todos = []
for d, q in P.items():
    r = resumo(q)
    for c in "AB":
        print("CIC %s | %s" % (d, CEN[c]))
        x = C.mostrar(r[r.cenario == c].drop(columns="cenario"), lambda x: x["detector"] == "RF v2, lab + casa, 10 s")
        todos += [{"modelo": y["detector"], "teste": "scans do lab no CIC %s, cenário %s" % (d, c), **{k: y[k] for k in ("scans detectados", "latência mediana (s)", "falsos alertas/h")}} for y in x.to_dict("records")]
        if c == "A": C.grafico_resultado(x[~x.detector.str.endswith("60 s")], "detector")'''),
   S_ERRO, md("Cenário A, por tipo de scan. É o cenário mais difícil, porque o scan se mistura ao tráfego da própria máquina."),
   py('''
for d, q in P.items():
    print("CIC", d); tipos(q, "A", ["rf_v2real_10s", "rf_v2_10s", "trw_porta", "zeek_sens"])'''),
   py('C.salvar("10", "", "", [{**x, "treino": "lab + casa" if "casa" in x["modelo"] else "lab"} for x in todos])'))

# ============================================================ 00
NB["00_resumo"] = [
    md("# 00 · Resumo de todas as avaliações\n\nJunta os números que cada notebook gravou em `dataset/avaliacao/`. Rode os "
       "outros antes deste."),
    py("import comum as C\nimport glob, os\nimport pandas as pd\n"
       "d = pd.concat([pd.read_csv(f, dtype={'notebook': str}) for f in sorted(glob.glob(os.path.join(C.SAIDA, '*.csv')))], ignore_index=True)"),
    md("## 1. Quem treina e quem testa\n\n| Notebook | Treino | Teste | O que muda no teste |\n|---|---|---|---|\n"
       "| 01 | lab a, b, d (2 de 3) | lab a, b, d (a que sobra) | mais do mesmo |\n"
       "| 02 | lab a, b, d | lab difícil | scans novos, mesma rede |\n"
       "| 03 | lab a, b, d + difíceis | lab inédita | ferramentas e perfis novos, mesma rede |\n"
       "| 04 | lab, 5 de 6 sessões | lab, a que sobra | comparação com Zeek e TRW |\n"
       "| 05 | lab | casa | rede real, scans de verdade |\n"
       "| 06 | lab + casa | casa, outros momentos | o mesmo, com normal real no treino |\n"
       "| 07 | lab | scans do lab dentro do tráfego da casa | fundo novo, scans conhecidos |\n"
       "| **08** | **lab + casa** | **CIC sexta** | **rede e scans de outra equipe** |\n"
       "| 09 | lab + casa | CIC segunda | dia normal de outra rede |\n"
       "| 10 | lab + casa | scans do lab dentro do tráfego do CIC | fundo novo, scans conhecidos |"),
    md("## 2. O detector final em todos os testes\n\nRandom Forest v2, 28 features, janela de 10 s, limiar 0,5. Onde há as duas "
       "versões, a tabela mostra o treino só com o lab e o treino com lab + casa."),
    py('''
f = d[(d.notebook.isin(["04", "05", "06", "07", "08", "09", "10"])) & d.modelo.str.startswith("RF v2")]
f = f[(f.janela == "10 s") | f.modelo.str.endswith("10 s")]
f = f[["notebook", "treino", "teste", "scans detectados", "F1", "falsos alertas/h"]].reset_index(drop=True)
display(f.style.hide(axis="index").format({"F1": "{:.3f}", "falsos alertas/h": "{:.1f}"}, na_rep="–").apply(
    lambda x: ["font-weight: bold" if x["notebook"] == "08" else ""] * len(x), axis=1))'''),
    md("O F1 só existe onde cada janela tem rótulo e há scan no teste."),
    py('''
import matplotlib.pyplot as plt
g = f[f["falsos alertas/h"].notna()].copy()
g["nome"] = g.notebook + "  " + g.teste + "  [" + g.treino + "]"
fig, ax = plt.subplots(figsize=(9.5, 0.36 * len(g) + 0.8))
C.barras(ax, list(g.nome), g["falsos alertas/h"], "Falsos alertas por hora do RF v2, 10 s", "{:.1f}", C.LARANJA)
fig.tight_layout(); plt.show()'''),
    md("## 3. Todos os números"),
    py('''
cols = ["notebook", "treino", "teste", "modelo", "janela", "scans detectados", "precisão", "recall", "F1", "latência mediana (s)", "falsos alertas/h"]
display(d[cols].style.hide(axis="index").format({k: v for k, v in C.FMT.items()}, na_rep="–"))''')]


def leituras():
    p = os.path.join(AQUI, "leituras.md")
    if not os.path.exists(p):
        return {}
    x = re.split(r"^## (\d\d)\s*$", open(p).read(), flags=re.M)
    return dict(zip(x[1::2], (s.strip() for s in x[2::2])))


def main(quais):
    ler = leituras()
    nomes = sorted(n for n in NB if n[:2] != "00") + ["00_resumo"]
    for nome in nomes:
        if quais and nome[:2] not in quais:
            continue
        cel = list(NB[nome])
        if ler.get(nome[:2]):
            txt = md(("## Leitura\n\n" if nome[:2] == "00" else "## 6. Leitura\n\n") + ler[nome[:2]])
            cel = cel[:2] + [txt] + cel[2:] if nome[:2] == "00" else cel[:-1] + [txt] + cel[-1:]
        n = nbformat.v4.new_notebook(metadata={"kernelspec": {"display_name": "Python 3 (ids)", "language": "python", "name": "python3"},
                                               "language_info": {"name": "python"}})
        for i, (t, s) in enumerate(cel):
            c = nbformat.v4.new_markdown_cell(s) if t == "md" else nbformat.v4.new_code_cell(s)
            c["id"] = "c%02d" % i
            n.cells.append(c)
        NotebookClient(n, timeout=1800, kernel_name="python3", resources={"metadata": {"path": AQUI}}).execute()
        nbformat.write(n, os.path.join(AQUI, nome + ".ipynb"))
        print("ok", nome, flush=True)


if __name__ == "__main__":
    os.environ["PATH"] = os.path.dirname(sys.executable) + os.pathsep + os.environ["PATH"]
    main(sys.argv[1:])

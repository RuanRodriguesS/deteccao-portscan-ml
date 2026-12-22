#!/usr/bin/env python3
"""baselines.py (host, ambiente `ids`): detectores clássicos de port scan e avaliação comum.

Detectores (nenhum é treinado; todos rodam sobre o conn.log/notice.log do Zeek 9.0.2):
  zeek        scan.zeek do Zeek 5.2 como distribuído (SumStats de conexões TCP que falharam): Port_Scan
              com >= 15 portas distintas de um mesmo destino em 5 min, Address_Scan com >= 25 destinos
              em 5 min. Supressão padrão do notice: 1 h por IP de origem. ATENÇÃO: no Zeek standalone o
              SumStats sem $epoch_result nunca fecha a época (non-cluster.zeek, do_finish_epoch), então
              cada par (scanner, vítima) gera no máximo 1 notice na captura inteira.
  zeek_nosupp o mesmo, sem a supressão de 1 h.
  zeek_epoch  scan_epoch.zeek (com $epoch_result vazio: épocas de 5 min de fato), sem supressão.
  zeek_sens   scan_epoch.zeek com limiares de 5 portas / 5 destinos, sem supressão.
  trw_host    Threshold Random Walk (Jung et al., 2004): para cada origem, cada primeiro contato com um
              destino novo é sucesso ou falha; teste sequencial com theta0=0,8, theta1=0,2, PD=0,99,
              PF=0,01 (eta1=99, eta0~0,0101). Decide "scanner" (alerta) ou "benigno" e recomeça.
  trw_porta   o mesmo, com "destino" = (IP, protocolo, porta), para pegar scan vertical.
  Nos dois TRW, o conjunto de destinos já vistos expira em 300 s (operação contínua).

Sucesso de uma conexão (TRW): TCP com SYN-ACK do destino ('h' no history), ou sem SYN e com resposta sem
RST (conexão pega no meio); UDP com resposta. ICMP fica de fora.

Todos os alertas viram (detector, src_ip, t) e são reduzidos ao primeiro alerta por (IP, bloco de 10 s).

Avaliação (sessões do lab, com os rótulos de dataset/flows_<sid>.parquet):
  - uma execução de scan é detectada se houver alerta do mesmo IP de origem entre o 1º fluxo da execução
    e 60 s depois do último; latência = 1º alerta - 1º fluxo;
  - um falso alerta é um par (IP, minuto) com alerta que não casa com nenhuma execução; ele é classificado
    como pós-scan (até 5 min depois de uma execução do mesmo IP), noisy (.15), alvo (.2, .10, .20-.39:
    resposta ao scan) ou resto.

Uso:
  scripts/ml/baselines.py zeek <pasta_sessao> <pasta_saida>      roda as 3 variantes do Zeek
  scripts/ml/baselines.py alerts <pasta_saida_zeek>               imprime contagem de alertas por detector
  scripts/ml/baselines.py eval <sid> [<sid> ...]                  avalia nas sessões do lab
"""
import json
import os
import subprocess
import sys

import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
DS = os.path.join(ROOT, "dataset")
ZEEK = os.path.join(ROOT, "tools", "zeek")
IGNORE = {"10.10.10.60", "10.10.10.61"}  # marcadores do lab
TARGETS = {"10.10.10.2", "10.10.10.10"} | {"10.10.10.%d" % i for i in range(20, 40)}
MARGIN = 60.0
POST = 300.0
# nome -> (script de scan, redefs extras)
ZEEK_VARIANTS = {"zeek": ("scan.zeek", None), "zeek_nosupp": ("scan.zeek", "nosupp.zeek"),
                 "zeek_epoch": ("scan_epoch.zeek", "epoch.zeek"), "zeek_sens": ("scan_epoch.zeek", "sensivel.zeek")}
DETECTORS = list(ZEEK_VARIANTS) + ["trw_host", "trw_porta"]


# ---------------------------------------------------------------- Zeek
def run_zeek(src_dir, out_dir):
    """Gera out_dir/<variante>/{conn,notice}.log. Só a variante padrão guarda os outros logs."""
    for name, (script, extra) in ZEEK_VARIANTS.items():
        od = os.path.join(out_dir, name)
        args = [os.path.join(ZEEK, "run_zeek.sh"), src_dir, od] + ([os.path.join(ZEEK, extra)] if extra else [])
        env = dict(os.environ, SCAN_ZEEK=os.path.join(ZEEK, script))
        subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
        if not os.path.exists(os.path.join(od, "notice.log")):
            open(os.path.join(od, "notice.log"), "w").close()  # nenhum notice
        if extra:
            for f in os.listdir(od):
                if f != "notice.log":
                    os.remove(os.path.join(od, f))


def read_jsonl(path, cols=None):
    rows = []
    with open(path) as fh:
        for line in fh:
            if line.startswith("{"):
                d = json.loads(line)
                rows.append({c: d.get(c) for c in cols} if cols else d)
    return pd.DataFrame(rows, columns=cols)


def zeek_alerts(zdir, name):
    n = read_jsonl(os.path.join(zdir, name, "notice.log"), ["ts", "note", "src"])
    n = n[n["note"].isin(["Scan::Port_Scan", "Scan::Address_Scan"])]
    return pd.DataFrame({"detector": name, "src_ip": n["src"].astype(str), "t": n["ts"].astype(float)})


# ---------------------------------------------------------------- TRW
def load_conn(zdir):
    c = read_jsonl(os.path.join(zdir, "zeek", "conn.log"),
                   ["ts", "id.orig_h", "id.resp_h", "id.resp_p", "proto", "duration", "history", "resp_pkts"])
    c.columns = ["ts", "src", "dst", "dport", "proto", "duration", "history", "resp_pkts"]
    c = c[c["proto"].isin(["tcp", "udp"]) & ~c["src"].isin(IGNORE)].copy()
    h = c["history"].fillna("")
    tcp_ok = h.str.contains("h", regex=False) | (~h.str.contains("S", regex=False) &
                                                  (c["resp_pkts"].fillna(0) > 0) & ~h.str.contains("r", regex=False))
    c["ok"] = np.where(c["proto"] == "tcp", tcp_ok, c["resp_pkts"].fillna(0) > 0)
    c["t_dec"] = c["ts"] + c["duration"].fillna(0.0)  # o desfecho só é conhecido no fim da conexão
    return c.sort_values("t_dec", kind="stable").reset_index(drop=True)


def trw(conn, mode, theta0=0.8, theta1=0.2, pd_=0.99, pf=0.01, expire=300.0):
    up, down = (1 - theta1) / (1 - theta0), theta1 / theta0   # falha: x4; sucesso: x0,25
    eta1, eta0 = pd_ / pf, (1 - pd_) / (1 - pf)
    key = conn["dst"].astype(str) if mode == "host" else \
        conn["dst"].astype(str) + "/" + conn["proto"] + "/" + conn["dport"].astype(str)
    seen, lam, out = {}, {}, []
    for s, k, ok, t in zip(conn["src"].values, key.values, conn["ok"].values, conn["t_dec"].values):
        ss = seen.setdefault(s, {})
        last = ss.get(k)
        ss[k] = t
        if last is not None and t - last < expire:
            continue  # não é primeiro contato
        l_ = lam.get(s, 1.0) * (down if ok else up)
        if l_ >= eta1:
            out.append((s, t))
            l_ = 1.0
        elif l_ <= eta0:
            l_ = 1.0
        lam[s] = l_
    return pd.DataFrame({"detector": "trw_" + ("host" if mode == "host" else "porta"),
                         "src_ip": [o[0] for o in out], "t": [o[1] for o in out]})


def first_per_minute(a, bucket=10.0):
    """Primeiro alerta por (detector, IP, bloco de 10 s): tira a rajada do TRW sem esconder execuções."""
    a = a.assign(b=(a["t"] // bucket).astype(np.int64)).sort_values("t")
    return a.drop_duplicates(["detector", "src_ip", "b"]).drop(columns="b").reset_index(drop=True)


def all_alerts(zdir):
    parts = [zeek_alerts(zdir, n) for n in ZEEK_VARIANTS]
    conn = load_conn(zdir)
    parts += [trw(conn, "host"), trw(conn, "pair")]
    a = pd.concat(parts, ignore_index=True)
    return first_per_minute(a[~a["src_ip"].isin(IGNORE)])


def rf_alerts(csv, W=10):
    r = pd.read_csv(csv)
    r = r[r["W"] == W]
    return first_per_minute(pd.DataFrame({"detector": "rf_ctx_%ds" % W, "src_ip": r["src_ip"].astype(str),
                                          "t": r["t_start"] + W}))


# ---------------------------------------------------------------- avaliação
def runs_of(sid):
    f = pd.read_parquet(os.path.join(DS, "flows_%s.parquet" % sid),
                        columns=["src_ip", "label", "run_id", "scan_type", "t0", "t1"])
    hours = (f["t0"].max() - f["t0"].min()) / 3600
    s = f[f["label"] == "scan"]
    runs = s.groupby("run_id").agg(srcs=("src_ip", lambda x: frozenset(x)), tipo=("scan_type", "first"),
                                   t0=("t0", "min"), t1=("t1", "max"), n_fluxos=("t0", "size"))
    runs["origem"] = np.where(runs.index.astype(int) >= 100, "GEN .17", "Kali")
    return runs, hours


def evaluate(alerts, runs, hours):
    """alerts: detector, src_ip, t. Devolve (resumo por detector, latência por execução)."""
    by_ip = {}
    for rid, r in runs.iterrows():
        for s in r["srcs"]:
            by_ip.setdefault(s, []).append((rid, r["t0"], r["t1"]))
    rows, lat = [], {}
    for det, a in alerts.groupby("detector"):
        first, false = {}, []
        for s, t in zip(a["src_ip"], a["t"]):
            hit = [rid for rid, t0, t1 in by_ip.get(s, []) if t0 - 1 <= t <= t1 + MARGIN]
            for rid in hit:
                first[rid] = min(first.get(rid, np.inf), t)
            if hit:
                continue
            if any(t1 < t <= t1 + MARGIN + POST for _, _, t1 in by_ip.get(s, [])):
                cat = "pos_scan"
            elif s == "10.10.10.15":
                cat = "noisy"
            elif s in TARGETS:
                cat = "alvo"
            else:
                cat = "resto"
            false.append((s, int(t // 60), cat))
        fa = pd.DataFrame(false, columns=["ip", "min", "cat"]).drop_duplicates()
        l_ = pd.Series({rid: first[rid] - runs.loc[rid, "t0"] for rid in first}, dtype=float).clip(lower=0)
        lat[det] = l_
        det_ok = runs.index.isin(list(first))
        row = dict(detector=det,
                   execucoes="%d/%d" % (det_ok.sum(), len(runs)),
                   kali="%d/%d" % ((det_ok & (runs["origem"] == "Kali")).sum(), (runs["origem"] == "Kali").sum()),
                   gen17="%d/%d" % ((det_ok & (runs["origem"] == "GEN .17")).sum(),
                                    (runs["origem"] == "GEN .17").sum()),
                   lat_med_s=l_.median(), lat_max_s=l_.max(), falsos_h=len(fa) / hours)
        for c in ("pos_scan", "noisy", "alvo", "resto"):
            row["fa_h_" + c] = (fa["cat"] == c).sum() / hours
        rows.append(row)
    return pd.DataFrame(rows).set_index("detector"), pd.DataFrame(lat)


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "zeek" and len(sys.argv) == 4:
        run_zeek(sys.argv[2], sys.argv[3])
    elif cmd == "alerts" and len(sys.argv) == 3:
        a = all_alerts(sys.argv[2])
        print(a.groupby(["detector", "src_ip"]).size().rename("ip_minutos").to_string())
    elif cmd == "eval" and len(sys.argv) >= 3:
        pd.set_option("display.width", 220)
        for sid in sys.argv[2:]:
            runs, hours = runs_of(sid)
            res, _ = evaluate(all_alerts(os.path.join(DS, "zeek", sid)), runs, hours)
            print("== %s (%.2f h, %d execuções)" % (sid, hours, len(runs)))
            print(res.round(2).to_string())
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()

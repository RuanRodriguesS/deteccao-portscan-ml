#!/usr/bin/env python3
"""context_features.py (host, ambiente `ids`): features de contexto por IP de origem.

Para cada janela (sessão, src_ip, win) de W segundos, olha os fluxos do mesmo IP de origem com início
em [fim_da_janela - C, fim_da_janela), com C = 300 s por padrão. Ou seja, a janela atual e os ~5 min
anteriores, só o passado (causal). Não usa rótulo nenhum, só src_ip, horário e os campos do fluxo.

Motivo: o falso positivo que resta é o `noisy` (stale_client), que faz de vez em quando um SYN→RST
para as mesmas 1 ou 2 portas fechadas. Numa janela de 10 s, isso é igual a uma sonda de scan lento.
Em 5 min, o noisy continua com 1 ou 2 pares destino:porta que falham, e o scan lento junta dezenas.

Features (prefixo ctx_):
  ctx_n_flows        fluxos do IP na janela de contexto
  ctx_dst_pairs      pares (destino, protocolo, porta) distintos
  ctx_dst_ips        destinos distintos
  ctx_dst_ports      portas de destino distintas
  ctx_fail_pairs     pares distintos entre os fluxos que "falharam" (SYN sem ACK, RST do destino,
                     FIN sem SYN, UDP sem resposta)
  ctx_fail_frac      fração dos fluxos que falharam
  ctx_fail_per_pair  fluxos que falharam / pares que falharam (repetição: alto no noisy e no monitor)

Uso:  ~/miniconda3/envs/ids/bin/python scripts/ml/context_features.py [C=300]
Lê    dataset/flows_<sid>.parquet de todas as sessões e as janelas de todos os conjuntos
Grava dataset/ctx_<W>s.parquet com a chave (session, src_ip, win) e as features acima.
"""
import glob
import os
import sys

import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
DS = os.path.join(os.path.dirname(os.path.dirname(HERE)), "dataset")
WINDOW_SETS = ["windows_{W}s.parquet", "windows_dificil_{W}s.parquet", "windows_treino2_{W}s.parquet",
               "windows_teste2_{W}s.parquet"]
CTX_FEATURES = ["ctx_n_flows", "ctx_dst_pairs", "ctx_dst_ips", "ctx_dst_ports", "ctx_fail_pairs",
                "ctx_fail_frac", "ctx_fail_per_pair"]


def prep_flows(path):
    f = pd.read_parquet(path, columns=[
        "session", "src_ip", "dst_ip", "dst_port", "protocol", "t0", "src2dst_syn_packets",
        "src2dst_ack_packets", "src2dst_fin_packets", "dst2src_rst_packets", "dst2src_packets"])
    tcp, udp = f["protocol"] == 6, f["protocol"] == 17
    fail = (tcp & (f["src2dst_syn_packets"] > 0) & (f["src2dst_ack_packets"] == 0)) | \
        (f["dst2src_rst_packets"] > 0) | \
        (tcp & (f["src2dst_fin_packets"] > 0) & (f["src2dst_syn_packets"] == 0)) | \
        (udp & (f["dst2src_packets"] == 0))
    f["fail"] = fail.values
    f["pair"] = f["dst_ip"].astype(str) + "/" + f["protocol"].astype(str) + "/" + f["dst_port"].astype(str)
    return f.sort_values("t0", kind="stable").reset_index(drop=True)


def context_for(win, flows, W, C):
    """win: janelas de uma sessão; flows: fluxos da mesma sessão."""
    out = []
    by_src = {s: g.reset_index(drop=True) for s, g in flows.groupby("src_ip")}
    for r in win.itertuples(index=False):
        g = by_src.get(r.src_ip)
        end = r.win * W + W
        if g is None:
            out.append((r.session, r.src_ip, r.win, 0, 0, 0, 0, 0, 0.0, 0.0))
            continue
        t = g["t0"].values
        i0, i1 = np.searchsorted(t, end - C, "left"), np.searchsorted(t, end, "left")
        s = g.iloc[i0:i1]
        n = len(s)
        fl = s[s["fail"]]
        nfp = fl["pair"].nunique()
        out.append((r.session, r.src_ip, r.win, n, s["pair"].nunique(), s["dst_ip"].nunique(),
                    s["dst_port"].nunique(), nfp, len(fl) / n if n else 0.0,
                    len(fl) / nfp if nfp else 0.0))
    return pd.DataFrame(out, columns=["session", "src_ip", "win"] + CTX_FEATURES)


def main(C=300.0):
    flows = {}
    for p in sorted(glob.glob(os.path.join(DS, "flows_*.parquet"))):
        f = prep_flows(p)
        flows[f["session"].iloc[0]] = f
        print("fluxos %s: %d" % (f["session"].iloc[0], len(f)), flush=True)
    for W in (10, 60):
        wins = []
        for pat in WINDOW_SETS:
            p = os.path.join(DS, pat.format(W=W))
            if os.path.exists(p):
                wins.append(pd.read_parquet(p, columns=["session", "src_ip", "win"]))
        wins = pd.concat(wins, ignore_index=True).drop_duplicates()
        parts = []
        for sid, w in wins.groupby("session"):
            if sid not in flows:
                print("AVISO: sem fluxos para %s" % sid)
                continue
            parts.append(context_for(w, flows[sid], W, C))
            print("W=%ds %s: %d janelas" % (W, sid, len(w)), flush=True)
        out = pd.concat(parts, ignore_index=True)
        out.to_parquet(os.path.join(DS, "ctx_%ds.parquet" % W), index=False)
        print("gravado ctx_%ds.parquet: %d linhas (C=%.0f s)" % (W, len(out), C))


if __name__ == "__main__":
    main(float(sys.argv[1]) if len(sys.argv) > 1 else 300.0)

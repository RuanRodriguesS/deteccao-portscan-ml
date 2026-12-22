#!/usr/bin/env python3
"""crosscheck_packets.py (host, ambiente `ids`): recalcula as features da janela direto dos pacotes,
com um construtor de fluxos próprio, e compara com as do NFStream (dataset/windows_<W>s.parquet).

Uso:  ~/miniconda3/envs/ids/bin/python scripts/ml/crosscheck_packets.py sessions/s20261204a ... [--window 10]

Fluxo próprio: chave = protocolo + par (IP, porta) sem ordem (ICMP: só os IPs); o iniciador é a
origem do 1º pacote; um fluxo termina após 120 s sem pacotes (idle_timeout padrão do NFStream).
Bytes = tamanho do quadro na rede (orig_len), como o accounting_mode=0 do NFStream.
Só as janelas presentes nos dois lados entram na comparação de valores.
"""
import argparse
import glob
import os
import struct
import sys
from collections import defaultdict

import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "lab"))  # post_collect_checks
from post_collect_checks import ipv4, NET, GEN_PROFILES, SCAN_SRCS  # noqa: E402

IDLE = 120.0
COMPARE = ["n_flows", "n_dst_ips", "n_dst_ports", "frac_1pkt", "frac_le2pkt", "frac_noreply",
           "frac_syn_noack", "frac_rst_any", "frac_tcp", "frac_udp", "frac_icmp",
           "pkts_mean", "bytes_mean", "s2d_ps_mean"]


def packets(path):
    """Como read_pcap, mas devolve também o orig_len."""
    with open(path, "rb") as f:
        gh = f.read(24)
        endian, div = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
                       b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}[gh[:4]]
        rec = struct.Struct(endian + "IIII")
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            sec, frac, incl, orig = rec.unpack(h)
            data = f.read(incl)
            if len(data) < incl:
                return
            yield sec + frac / div, orig, data


def build_flows(files):
    live, done = {}, []
    for path in files:
        for ts, orig, data in packets(path):
            p = ipv4(data)
            if p is None:
                continue
            proto, src, dst, l4 = p
            sp = dp = 0
            flags = 0
            if proto in (6, 17) and len(data) >= l4 + 4:
                sp, dp = struct.unpack(">HH", data[l4:l4 + 4])
            if proto == 6 and len(data) >= l4 + 14:
                flags = data[l4 + 13]
            a, b = (src, sp), (dst, dp)
            key = (proto,) + ((a, b) if a <= b else (b, a))
            fl = live.get(key)
            if fl is not None and ts - fl["t1"] > IDLE:
                done.append(fl)
                fl = None
            if fl is None:
                fl = live[key] = dict(t0=ts, t1=ts, proto=proto, src=src, dst=dst, dport=dp,
                                      pk=0, by=0, s_pk=0, s_by=0, d_pk=0, s_syn=0, s_ack=0, rst=0)
            fl["t1"] = ts
            fl["pk"] += 1
            fl["by"] += orig
            fwd = src == fl["src"]
            if fwd:
                fl["s_pk"] += 1
                fl["s_by"] += orig
                fl["s_syn"] += bool(flags & 0x02)
                fl["s_ack"] += bool(flags & 0x10)
            else:
                fl["d_pk"] += 1
            fl["rst"] += bool(flags & 0x04)
    done.extend(live.values())
    df = pd.DataFrame(done)
    df["src_ip"] = df["src"].map(lambda b: ".".join(map(str, b)))
    df["dst_ip"] = df["dst"].map(lambda b: ".".join(map(str, b)))
    df["src_o"] = df["src"].map(lambda b: b[3] if b[:3] == NET else -1)
    return df


def window_feats(df, W):
    d = df[df["src_o"].isin(GEN_PROFILES | SCAN_SRCS)].copy()
    d["win"] = (d["t0"] // W).astype(np.int64)
    tcp = d["proto"] == 6
    d["f_1pkt"] = d["pk"] == 1
    d["f_le2pkt"] = d["pk"] <= 2
    d["f_noreply"] = d["d_pk"] == 0
    d["f_syn_noack"] = tcp & (d["s_syn"] > 0) & (d["s_ack"] == 0)
    d["f_rst_any"] = d["rst"] > 0
    d["f_tcp"], d["f_udp"], d["f_icmp"] = tcp, d["proto"] == 17, d["proto"] == 1
    d["s2d_ps"] = d["s_by"] / d["s_pk"]
    g = d.groupby(["src_ip", "win"])
    return pd.DataFrame({
        "n_flows": g.size(), "n_dst_ips": g["dst_ip"].nunique(), "n_dst_ports": g["dport"].nunique(),
        "frac_1pkt": g["f_1pkt"].mean(), "frac_le2pkt": g["f_le2pkt"].mean(),
        "frac_noreply": g["f_noreply"].mean(), "frac_syn_noack": g["f_syn_noack"].mean(),
        "frac_rst_any": g["f_rst_any"].mean(), "frac_tcp": g["f_tcp"].mean(),
        "frac_udp": g["f_udp"].mean(), "frac_icmp": g["f_icmp"].mean(),
        "pkts_mean": g["pk"].mean(), "bytes_mean": g["by"].mean(), "s2d_ps_mean": g["s2d_ps"].mean(),
    }).reset_index()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sessions", nargs="+")
    ap.add_argument("--window", type=int, default=10)
    a = ap.parse_args()
    ds = os.path.join(os.path.dirname(os.path.dirname(HERE)), "dataset")
    nf = pd.read_parquet(os.path.join(ds, "windows_%ds.parquet" % a.window))
    for sdir in a.sessions:
        sid = os.path.basename(sdir.rstrip("/"))
        files = sorted(glob.glob(os.path.join(sdir, "pcap", "cap_*.pcap")))
        mine = window_feats(build_flows(files), a.window)
        theirs = nf[nf["session"] == sid]
        m = mine.merge(theirs, on=["src_ip", "win"], how="outer", suffixes=("_pkt", "_nfs"), indicator=True)
        both = m[m["_merge"] == "both"]
        only_nfs = m[m["_merge"] == "right_only"]
        print("== %s (janela %d s): janelas nos dois=%d  só pacotes=%d  só NFStream=%d" % (
            sid, a.window, len(both), int((m["_merge"] == "left_only").sum()), len(only_nfs)))
        print("   (as 'só pacotes' incluem as janelas que o build_dataset removeu por conter fluxo descartado)")
        rows = []
        for c in COMPARE:
            x, y = both[c + "_pkt"].astype(float), both[c + "_nfs"].astype(float)
            rel = (x - y).abs() / y.abs().clip(lower=1e-9)
            rows.append(dict(feature=c, iguais=(np.isclose(x, y, rtol=1e-6, atol=1e-9)).mean(),
                             dentro_1pct=(rel <= 0.01).mean(), dif_rel_mediana=rel.median(),
                             dif_rel_max=rel.max()))
        print(pd.DataFrame(rows).round(4).to_string(index=False))
        for lab in ("scan", "normal"):
            sub = both[both["label"] == lab]
            if len(sub):
                print("   %s: n_flows pacotes/NFStream = %d / %d" % (lab, sub["n_flows_pkt"].sum(), sub["n_flows_nfs"].sum()))


if __name__ == "__main__":
    main()

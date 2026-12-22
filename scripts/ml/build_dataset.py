#!/usr/bin/env python3
"""build_dataset.py (host, ambiente conda `ids`): pcaps de uma ou mais sessões -> fluxos rotulados
(NFStream) -> janelas por IP de origem com features só de rede.

Uso:
  ~/miniconda3/envs/ids/bin/python scripts/ml/build_dataset.py sessions/s20261204a sessions/s20261204b ...

Saídas (em dataset/):
  flows_<sid>.parquet        um fluxo por linha, com label/discard_reason/run_id/scan_type/phase
  windows_<W>s.parquet       W = 10 e 60; uma linha por (sessão, IP de origem, janela)

Regras de rótulo: ver label_flows().
  scan     origem .50-.53 com início do fluxo em [B-2 s, E+5 s] de uma execução com rc=0
           (B/E = marcadores no pcap; sem par B/E, CSV da Kali corrigido pelo desvio mediano)
  normal   origem .11-.15, fora de [start-2 s, end+2 s] de ações do gerador com rc != 0
  descarte o resto: .60 (marcadores), origem .2/.10, .50-.53 fora das janelas, ações com falha
Janela: rótulo scan se tiver >= 1 fluxo de scan; janelas com qualquer fluxo descartado de origem
.11-.15 ou .50-.53 são removidas inteiras (ficam contadas no resumo).
Features: nada de IP, porta numérica, TTL, janela TCP, opções TCP ou horário absoluto.

Sessão difícil: detectada pela presença de mix_actions.csv.
  normal   origem .11-.17 e .53 (perfis do gen_v5, inclusive monitor .16, mixed .17 e kali53 .53)
  scan     .50-.52 nas janelas de qualquer execução da Kali; .53 só nas execuções com src_ip=.53;
           .17 nas janelas das execuções do mix_scan (run 101-103, marcadores do .61)
  hosts mistos (.17, .53): dentro da janela de scan, um fluxo que casa com uma ação normal do log
           (mesmo protocolo/porta e início dentro da ação, ±1 s) continua normal
  descarte .60 e .61 (marcadores); ações com rc != 0 de gen_actions.csv e benign_actions_kali.csv
Use --tag dificil para gravar windows_dificil_<W>s.parquet sem sobrescrever o dataset de a, b e d.
"""
import glob
import os
import subprocess
import sys
import tempfile
from collections import defaultdict

import numpy as np
import pandas as pd
from nfstream import NFStreamer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "lab"))  # post_collect_checks
from post_collect_checks import read_pcap, ipv4, NET, GEN_PROFILES, SCAN_SRCS, MARK_IP  # noqa: E402

MARK_IPS = {MARK_IP, 61}                   # .61 = marcadores do mix_scan (sessão difícil)
MIXED = {17, 53}                           # hosts mistos da sessão difícil
HARD_NORMAL = GEN_PROFILES | {16, 17, 53}  # origens normais na sessão difícil
# (protocolo, porta de destino) das ações normais dos hosts mistos (http, https, dns, http_alias)
BENIGN_PORTS = {(6, 80), (6, 443), (17, 53), (6, 53)}

MARGIN_BEFORE, MARGIN_AFTER = 2.0, 5.0     # janela do scan em torno de B/E
GEN_FAIL_MARGIN = 2.0                      # margem em torno de ações do gerador com falha
WINDOWS = (10, 60)
OUT = os.path.join(os.path.dirname(os.path.dirname(HERE)), "dataset")


def octet(ip):
    p = ip.split(".")
    return int(p[3]) if len(p) == 4 and ".".join(p[:3]) == "10.10.10" else -1


def markers_of(files):
    """(pcap_ts, evento, run, kali_ts) dos datagramas LM de .60 -> .2:9."""
    out = []
    for path in files:
        for ts, data in read_pcap(path):
            p = ipv4(data)
            if p is None:
                continue
            proto, src, _dst, l4 = p
            if src[:3] == NET and src[3] in MARK_IPS and proto == 17:
                payload = data[l4 + 8:]
                if payload.startswith(b"LM "):
                    parts = payload.decode("ascii", "replace").split()
                    if len(parts) == 5:
                        out.append((ts, parts[2], int(parts[3]), float(parts[4])))
    return out


def scan_windows(sdir, markers):
    atk = pd.read_csv(sorted(glob.glob(os.path.join(sdir, "atk_actions*.csv")))[-1])
    mix = os.path.join(sdir, "mix_actions.csv")
    if os.path.exists(mix):
        atk = pd.concat([atk, pd.read_csv(mix)], ignore_index=True)
    off = float(np.median([k - p for p, _e, _r, k in markers])) if markers else 0.0
    bym = defaultdict(dict)
    for p, e, r, _k in markers:
        if e in ("B", "E"):
            bym[r][e] = p
    rows = []
    for r in atk.itertuples():
        m = bym.get(int(r.run_id), {})
        if "B" in m and "E" in m:
            w0, w1, how = m["B"], m["E"], "marcador"
        else:
            w0, w1, how = r.start_epoch - off, r.end_epoch - off, "csv"
        rows.append(dict(run_id=int(r.run_id), rc=int(r.rc), scan_type=r.scan_type,
                         target=str(r.target), src=octet(str(r.src_ip)),
                         w0=w0 - MARGIN_BEFORE, w1=w1 + MARGIN_AFTER, how=how))
    return pd.DataFrame(rows)


def flows_of(files, workdir):
    merged = os.path.join(workdir, "merged.pcap")
    subprocess.run(["mergecap", "-w", merged] + files, check=True)
    df = NFStreamer(source=merged, statistical_analysis=True, n_dissections=0).to_pandas()
    os.remove(merged)
    return df


def label_flows(sdir, df, wins, events):
    df = df.copy()
    df["t0"] = df["bidirectional_first_seen_ms"] / 1000.0
    df["t1"] = df["bidirectional_last_seen_ms"] / 1000.0
    df["src_o"] = df["src_ip"].map(octet)
    df["dst_o"] = df["dst_ip"].map(octet)
    df["label"] = "discard"
    df["discard_reason"] = "outro"
    df["run_id"] = -1
    df["scan_type"] = ""

    hard = os.path.exists(os.path.join(sdir, "mix_actions.csv"))
    mixed = MIXED if hard else set()
    is_scan_src = df["src_o"].isin(SCAN_SRCS - mixed)
    is_gen_src = df["src_o"].isin(HARD_NORMAL if hard else GEN_PROFILES)
    mark_ips = MARK_IPS if hard else {MARK_IP}
    mark = df["src_o"].isin(mark_ips) | df["dst_o"].isin(mark_ips)

    # scan: início do fluxo dentro da janela de uma execução
    df.loc[is_scan_src, "discard_reason"] = "scan_fora_da_janela"
    for w in wins[~wins["src"].isin(mixed)].itertuples():
        hit = is_scan_src & (df["t0"] >= w.w0) & (df["t0"] <= w.w1)
        if w.rc == 0:
            df.loc[hit, ["label", "discard_reason", "run_id", "scan_type"]] = ["scan", "", w.run_id, w.scan_type]
        else:
            df.loc[hit, ["discard_reason", "run_id"]] = ["execucao_rc_nao_zero", w.run_id]

    # normal: origem dos perfis, exceto em torno de ações com falha
    df.loc[is_gen_src, ["label", "discard_reason"]] = ["normal", ""]
    logs = [pd.read_csv(os.path.join(sdir, "gen_actions.csv"))]
    bpath = os.path.join(sdir, "benign_actions_kali.csv")
    if hard and os.path.exists(bpath):
        logs.append(pd.read_csv(bpath))
    acts = pd.concat(logs, ignore_index=True)
    acts["src_o"] = acts["src_ip"].astype(str).map(octet)
    gen = acts[pd.to_numeric(acts["rc"], errors="coerce").fillna(-1) != 0]
    for g in gen.itertuples():
        hit = is_gen_src & (df["src_o"] == g.src_o) & (df["t1"] >= g.start_epoch - GEN_FAIL_MARGIN) & \
            (df["t0"] <= g.end_epoch + GEN_FAIL_MARGIN)
        df.loc[hit, ["label", "discard_reason"]] = ["discard", "acao_gerador_falhou"]

    # hosts mistos: scan só nas janelas das execuções que saíram do próprio IP; dentro delas, o fluxo
    # que casa com uma ação normal do log (porta e horário) continua normal
    for w in wins[wins["src"].isin(mixed)].itertuples():
        own = (df["src_o"] == w.src) & (df["t0"] >= w.w0) & (df["t0"] <= w.w1) & (df["label"] == "normal")
        a = acts[(acts["src_o"] == w.src) & (acts["end_epoch"] >= w.w0 - 1) & (acts["start_epoch"] <= w.w1 + 1)]
        benign = pd.Series(False, index=df.index)
        port_ok = pd.Series([(p, d) in BENIGN_PORTS for p, d in zip(df["protocol"], df["dst_port"])],
                            index=df.index)
        for x in a.itertuples():
            benign |= own & port_ok & (df["t0"] >= x.start_epoch - 1) & (df["t0"] <= x.end_epoch + 1)
        hit = own & ~benign
        if w.rc == 0:
            df.loc[hit, ["label", "discard_reason", "run_id", "scan_type"]] = ["scan", "", w.run_id, w.scan_type]
        else:
            df.loc[own, ["label", "discard_reason", "run_id"]] = ["discard", "execucao_rc_nao_zero", w.run_id]

    df.loc[mark, ["label", "discard_reason"]] = ["discard", "marcador_60"]
    df.loc[df["src_o"].isin([2, 10]), ["label", "discard_reason"]] = ["discard", "origem_alvo"]

    # fase pelo session_events (relógio da SENSOR = relógio do pcap)
    a0, a1 = events.get("attacks_start"), events.get("attacks_end")
    df["phase"] = np.where(df["t0"] < a0, "A", np.where(df["t0"] <= a1, "B", "C"))
    return df


def window_features(df, sid, W, all_srcs=False):
    """Uma linha por (src_ip, janela) para origens .11-.17, .50-.53 (ou todas, com all_srcs=True)."""
    if all_srcs:                    # detector (scripts/ml/detect.py): sem rótulo, qualquer origem
        d = df.copy()
    else:
        d = df[df["src_o"].isin(HARD_NORMAL | SCAN_SRCS)].copy()   # .16/.17 só existem na sessão difícil
    d["win"] = (d["t0"] // W).astype(np.int64)
    tcp, udp, icmp = d["protocol"] == 6, d["protocol"] == 17, d["protocol"] == 1
    d["f_1pkt"] = d["bidirectional_packets"] == 1
    d["f_le2pkt"] = d["bidirectional_packets"] <= 2
    d["f_noreply"] = d["dst2src_packets"] == 0
    d["f_syn_noack"] = tcp & (d["src2dst_syn_packets"] > 0) & (d["src2dst_ack_packets"] == 0)
    d["f_rst_dst"] = d["dst2src_rst_packets"] > 0
    d["f_rst_any"] = d["bidirectional_rst_packets"] > 0
    d["f_fin_nosyn"] = tcp & (d["src2dst_fin_packets"] > 0) & (d["src2dst_syn_packets"] == 0)
    d["f_urg"] = d["src2dst_urg_packets"] > 0
    d["f_tcp"], d["f_udp"], d["f_icmp"] = tcp, udp, icmp
    d["dur_s"] = d["bidirectional_duration_ms"] / 1000.0
    d["is_scan"] = d["label"] == "scan"
    d["is_disc"] = d["label"] == "discard"

    g = d.groupby(["src_ip", "win"], sort=True)
    feat = pd.DataFrame({
        "n_flows": g.size(),
        "n_dst_ips": g["dst_ip"].nunique(),
        "n_dst_ports": g["dst_port"].nunique(),
        "top_dst_share": g["dst_ip"].agg(lambda s: s.value_counts().iloc[0] / len(s)),
        "frac_1pkt": g["f_1pkt"].mean(),
        "frac_le2pkt": g["f_le2pkt"].mean(),
        "frac_noreply": g["f_noreply"].mean(),
        "frac_syn_noack": g["f_syn_noack"].mean(),
        "frac_rst_from_dst": g["f_rst_dst"].mean(),
        "frac_rst_any": g["f_rst_any"].mean(),
        "frac_fin_nosyn": g["f_fin_nosyn"].mean(),
        "frac_urg": g["f_urg"].mean(),
        "frac_tcp": g["f_tcp"].mean(),
        "frac_udp": g["f_udp"].mean(),
        "frac_icmp": g["f_icmp"].mean(),
        "pkts_mean": g["bidirectional_packets"].mean(),
        "pkts_std": g["bidirectional_packets"].std(ddof=0),
        "bytes_mean": g["bidirectional_bytes"].mean(),
        "bytes_std": g["bidirectional_bytes"].std(ddof=0),
        "dur_mean_s": g["dur_s"].mean(),
        "dur_std_s": g["dur_s"].std(ddof=0),
        "s2d_ps_mean": g["src2dst_mean_ps"].mean(),
        "d2s_bytes_frac": g["dst2src_bytes"].sum() / g["bidirectional_bytes"].sum().clip(lower=1),
        # metadados (não são features)
        "n_scan": g["is_scan"].sum(),
        "n_discard": g["is_disc"].sum(),
        "run_ids": g["run_id"].agg(lambda s: ",".join(str(x) for x in sorted(set(s)) if x >= 0)),
        "scan_types": g["scan_type"].agg(lambda s: ",".join(sorted(set(s) - {""}))),
        "phase": g["phase"].agg(lambda s: s.mode().iloc[0]),
    }).reset_index()
    feat["flows_per_s"] = feat["n_flows"] / W
    feat["dst_ports_per_flow"] = feat["n_dst_ports"] / feat["n_flows"]
    feat["scan_frac"] = feat["n_scan"] / feat["n_flows"]
    feat["label"] = np.where(feat["n_scan"] > 0, "scan", "normal")
    feat["session"] = sid
    feat["window_s"] = W
    feat["t_start"] = feat["win"] * W
    return feat


FEATURES = ["n_flows", "flows_per_s", "n_dst_ips", "n_dst_ports", "dst_ports_per_flow", "top_dst_share",
            "frac_1pkt", "frac_le2pkt", "frac_noreply", "frac_syn_noack", "frac_rst_from_dst",
            "frac_rst_any", "frac_fin_nosyn", "frac_urg", "frac_tcp", "frac_udp", "frac_icmp",
            "pkts_mean", "pkts_std", "bytes_mean", "bytes_std", "dur_mean_s", "dur_std_s",
            "s2d_ps_mean", "d2s_bytes_frac"]


def main(sdirs, tag=""):
    os.makedirs(OUT, exist_ok=True)
    allwin = {W: [] for W in WINDOWS}
    for sdir in sdirs:
        sdir = sdir.rstrip("/")
        sid = os.path.basename(sdir)
        files = sorted(glob.glob(os.path.join(sdir, "pcap", "cap_*.pcap")))
        print("== %s: %d pcaps" % (sid, len(files)), flush=True)
        mk = markers_of(files)
        wins = scan_windows(sdir, mk)
        ev = pd.read_csv(os.path.join(sdir, "session_events.csv"), header=None, names=["epoch", "event"])
        events = {}
        for r in ev.itertuples():
            events.setdefault(str(r.event).split()[0], r.epoch)
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as wd:
            raw = flows_of(files, wd)
        fl = label_flows(sdir, raw, wins, events)
        fl["session"] = sid
        fl.to_parquet(os.path.join(OUT, "flows_%s.parquet" % sid), index=False)
        print("fluxos=%d  %s" % (len(fl), fl["label"].value_counts().to_dict()))
        print("descartes: %s" % fl.loc[fl["label"] == "discard", "discard_reason"].value_counts().to_dict())
        print("execuções sem fluxo de scan: %s" % sorted(set(wins.loc[wins.rc == 0, "run_id"]) -
                                                       set(fl.loc[fl.label == "scan", "run_id"])))
        for W in WINDOWS:
            wf = window_features(fl, sid, W)
            dropped = wf["n_discard"] > 0
            print("janelas %3ds: %s  removidas por fluxo descartado=%d" % (
                W, wf.loc[~dropped, "label"].value_counts().to_dict(), int(dropped.sum())))
            allwin[W].append(wf[~dropped])
    for W in WINDOWS:
        out = pd.concat(allwin[W], ignore_index=True)
        name = "windows_%s%ds.parquet" % (tag + "_" if tag else "", W)
        out.to_parquet(os.path.join(OUT, name), index=False)
        print("== %s: %d linhas  %s" % (name, len(out),
              out.groupby(["session", "label"]).size().unstack(fill_value=0).to_dict("index")))


if __name__ == "__main__":
    args = sys.argv[1:]
    tag = ""
    if "--tag" in args:
        i = args.index("--tag")
        tag = args[i + 1]
        del args[i:i + 2]
    if not args:
        sys.exit(__doc__)
    main(args, tag)

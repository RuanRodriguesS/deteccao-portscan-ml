#!/usr/bin/env python3
"""Checagens pós-coleta de uma sessão do lab (somente leitura, sem dependências além do pandas).

Uso:
    python3 scripts/lab/post_collect_checks.py SESSAO_DIR [--margin-before 2] [--margin-after 5]

SESSAO_DIR deve conter:
    pcap/cap_*.pcap           (pcap clássico, Ethernet; o pcapng não é suportado)
    session_events.csv        (sem cabeçalho: epoch,evento)
    gen_actions.csv
    atk_actions*.csv          (v2 com session_id/run_id; a v1 também é aceita)

O que é verificado:
  1. Continuidade da captura: buracos entre arquivos e dentro deles.
  2. Marcadores LABMARK de 10.10.10.60: um par B/E por execução e o desvio do relógio da Kali.
  3. Janelas de scan = [B - margem_antes, E + margem_depois] no relógio do pcap
     (sem marcador, usa o CSV corrigido pelo desvio mediano).
  4. Pacotes de .50-.53 fora de qualquer janela (contaminação => descartar e alertar).
  5. Pacotes de .50-.53 para fora dos alvos permitidos (regra 1).
  6. Cada execução com rc=0 tem pacotes da origem para o alvo (scan contra .10 = modo promíscuo ok).
  7. IPs desconhecidos na labnet.
  8. Fases: A >= 30 min, C >= 20 min, ordem dos eventos.
  9. Gerador: 8 colunas, ações com rc != 0, ações anteriores ao primeiro pacote.
Código de saída: 0 sem FALHA, 1 com FALHA.
"""
import argparse
import bisect
import glob
import os
import statistics
import struct
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone

import pandas as pd

NET = b"\x0a\x0a\x0a"                        # 10.10.10.0/24
SENSOR, GEN_PRIMARY = 2, 10
GEN_PROFILES = set(range(11, 16))           # .11-.15
SCAN_SRCS = set(range(50, 54))              # .50-.53
MARK_IP = 60
ALLOWED_TARGETS = {SENSOR, GEN_PRIMARY}
KNOWN = {SENSOR, GEN_PRIMARY, MARK_IP} | GEN_PROFILES | SCAN_SRCS
MARK_IPS = {MARK_IP}
BENIGN_IN_SCAN = set()      # sessão difícil: .53 também gera tráfego normal (perfil kali53)
MIXED_GEN = set()           # sessão difícil: .17 gera normal e escaneia (mix_scan.sh)
EXPECTED_RUNS = 20
FILE_GAP_S = 330        # rotação de 300 s + folga
QUIET_GAP_S = 60        # o tráfego normal nunca fica 60 s calado

status = {"FALHA": 0, "ALERTA": 0}


def say(level, msg):
    if level in status:
        status[level] += 1
    print("[%s] %s" % (level, msg))


def utc(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + "Z"


def read_pcap(path):
    with open(path, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24:
            return
        magic = gh[:4]
        fmt = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
               b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
        if magic not in fmt:
            raise ValueError("%s: formato não suportado (pcapng?)" % path)
        endian, div = fmt[magic]
        if struct.unpack(endian + "I", gh[20:24])[0] != 1:
            raise ValueError("%s: linktype não é Ethernet" % path)
        rec = struct.Struct(endian + "IIII")
        while True:
            h = f.read(16)
            if len(h) < 16:
                break
            sec, frac, incl, _orig = rec.unpack(h)
            data = f.read(incl)
            if len(data) < incl:
                break                       # último arquivo cortado ao parar o tcpdump
            yield sec + frac / div, data


def ipv4(data):
    """(proto, src, dst, offset_l4) ou None."""
    off = 14
    et = data[12:14]
    if et == b"\x81\x00":
        et, off = data[16:18], 18
    if et != b"\x08\x00" or len(data) < off + 20:
        return None
    ihl = (data[off] & 0x0F) * 4
    return data[off + 9], data[off + 12:off + 16], data[off + 16:off + 20], off + ihl


def load_atk(sdir):
    paths = sorted(glob.glob(os.path.join(sdir, "atk_actions*.csv")))
    if not paths:
        say("FALHA", "nenhum atk_actions*.csv em %s" % sdir)
        return None
    if len(paths) > 1:
        say("ALERTA", "mais de um atk_actions*.csv; usando %s" % paths[-1])
    df = pd.read_csv(paths[-1])
    if "run_id" not in df.columns:
        say("ALERTA", "atk_actions no formato v1 (sem run_id/session_id): sem casamento com marcadores")
        df.insert(0, "run_id", range(1, len(df) + 1))
        df.insert(0, "session_id", "")
    print("atk: %s, %d execuções, rc: %s" % (os.path.basename(paths[-1]), len(df),
                                              dict(Counter(df["rc"]))))
    if len(df) != EXPECTED_RUNS:
        say("ALERTA", "esperadas %d execuções, há %d" % (EXPECTED_RUNS, len(df)))
    return df


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("session_dir")
    ap.add_argument("--margin-before", type=float, default=2.0)
    ap.add_argument("--margin-after", type=float, default=5.0)
    ap.add_argument("--dificil", action="store_true",
                    help="sessão difícil: aliases .20-.39, .16/.17/.61, .53 misto")
    ap.add_argument("--runs", type=int, default=None,
                    help="execuções esperadas da Kali (padrão: 20, ou 10 com --dificil; 20 na s20261205c)")
    a = ap.parse_args()
    sdir = a.session_dir
    global KNOWN, ALLOWED_TARGETS, GEN_PROFILES, MARK_IPS, BENIGN_IN_SCAN, MIXED_GEN, EXPECTED_RUNS
    if a.dificil:
        ALIASES = set(range(20, 40))
        KNOWN = KNOWN | ALIASES | {16, 17, 61}
        ALLOWED_TARGETS = ALLOWED_TARGETS | ALIASES
        GEN_PROFILES = GEN_PROFILES | {16, 17}
        MARK_IPS = {60, 61}
        BENIGN_IN_SCAN = {53}
        MIXED_GEN = {17}
        EXPECTED_RUNS = 10
        print("modo sessão difícil: aliases .20-.39, normal .11-.17, misto .17 e .53, marcadores .60/.61")
    if a.runs is not None:
        EXPECTED_RUNS = a.runs

    # ---------------- pcaps ----------------
    files = sorted(glob.glob(os.path.join(sdir, "pcap", "**", "cap_*.pcap"), recursive=True),
                   key=os.path.basename)
    if not files:
        say("FALHA", "nenhum pcap em %s/pcap" % sdir)
        return finish()
    print("== pcap: %d arquivos" % len(files))

    markers = []                    # (pcap_ts, sid, ev, run, kali_ts)
    scan_pkts = []                  # (ts, src_oct, dst_oct)
    stray_targets = Counter()       # (src, dst) de .50-.53 para fora dos alvos
    unknown = Counter()
    mark_other = 0
    mixed_pkts = []                 # (ts, src_oct, dst_oct) de .17 e .53 (sessão difícil)
    benign_nb = []                  # (ts, src_oct, dst_oct) do .53 fora das portas normais (80/443/53)
    n_gen = n_total = 0
    first_ts = last_ts = None
    prev_last = None
    for path in files:
        f_first = f_last = None
        quiet = []
        for ts, data in read_pcap(path):
            n_total += 1
            if f_first is None:
                f_first = ts
            elif ts - f_last > QUIET_GAP_S:
                quiet.append((f_last, ts))
            f_last = ts
            p = ipv4(data)
            if p is None:
                continue
            proto, src, dst, l4 = p
            s_in, d_in = src[:3] == NET, dst[:3] == NET
            so, do = src[3], dst[3]
            if s_in and so not in KNOWN:
                unknown[so] += 1
            if s_in and (so in BENIGN_IN_SCAN or so in MIXED_GEN):
                mixed_pkts.append((ts, so, do if d_in else -1))
            if s_in and so in BENIGN_IN_SCAN:
                dp = struct.unpack(">H", data[l4 + 2:l4 + 4])[0] if proto in (6, 17) and len(data) >= l4 + 4 else None
                if (proto, dp) not in {(6, 80), (6, 443), (17, 53), (6, 53)}:
                    benign_nb.append((ts, so, do if d_in else -1))
            if s_in and so in SCAN_SRCS and so not in BENIGN_IN_SCAN:
                scan_pkts.append((ts, so, do if d_in else -1))
                if not d_in or do not in ALLOWED_TARGETS:
                    stray_targets[(so, ".".join(map(str, dst)))] += 1
            elif s_in and so in GEN_PROFILES:
                n_gen += 1
            elif s_in and so in MARK_IPS:
                dport = struct.unpack(">H", data[l4 + 2:l4 + 4])[0] if proto == 17 else None
                payload = data[l4 + 8:] if proto == 17 else b""
                if dport == 9 and payload.startswith(b"LM "):
                    parts = payload.decode("ascii", "replace").split()
                    if len(parts) == 5:
                        markers.append((ts, parts[1], parts[2], int(parts[3]), float(parts[4])))
                        continue
                mark_other += 1
            elif s_in and so in BENIGN_IN_SCAN:
                if not d_in or do not in ALLOWED_TARGETS:
                    stray_targets[(so, ".".join(map(str, dst)))] += 1
        if f_first is None:
            say("ALERTA", "%s vazio" % os.path.basename(path))
            continue
        if prev_last is not None and f_first - prev_last > FILE_GAP_S:
            say("FALHA", "buraco de %.0f s antes de %s" % (f_first - prev_last, os.path.basename(path)))
        for q0, q1 in quiet:
            say("ALERTA", "%s: %.0f s sem pacotes (%s a %s)" % (os.path.basename(path), q1 - q0, utc(q0), utc(q1)))
        prev_last = f_last
        first_ts = f_first if first_ts is None else first_ts
        last_ts = f_last
    if first_ts is None:
        say("FALHA", "todos os pcaps estão vazios")
        return finish()
    print("pacotes=%d  primeiro=%s  último=%s  duração=%.0f s" % (n_total, utc(first_ts), utc(last_ts),
                                                                last_ts - first_ts))
    print("pacotes de .11-.15=%d  de .50-.53=%d  marcadores=%d" % (n_gen, len(scan_pkts), len(markers)))
    if unknown:
        say("ALERTA", "IPs desconhecidos na labnet: %s" % {"10.10.10.%d" % k: v for k, v in unknown.items()})
    if mark_other:
        say("ALERTA", "%d pacotes dos IPs de marcador que não são marcadores" % mark_other)
    if BENIGN_IN_SCAN or MIXED_GEN:
        print("pacotes dos hosts mistos: %s" % dict(Counter(".%d" % s for _t, s, _d in mixed_pkts)))
    if stray_targets:
        say("FALHA", "scan fora dos alvos permitidos (regra 1): %s" % dict(stray_targets))

    # ---------------- marcadores e desvio da Kali ----------------
    print("== marcadores")
    off = None
    if markers:
        diffs = [k - p for p, _s, _e, _r, k in markers]
        off = statistics.median(diffs)
        print("kali - pcap: mediana=%+.4f s  min=%+.4f  max=%+.4f  deriva(último-primeiro)=%+.4f" %
              (off, min(diffs), max(diffs), diffs[-1] - diffs[0]))
        if abs(off) > 1 or max(diffs) - min(diffs) > 1:
            say("ALERTA", "relógio da Kali desviado ou instável em mais de 1 s (as janelas usam o pcap)")
        evs = Counter(e for _p, _s, e, _r, _k in markers)
        print("eventos: %s  sessões: %s" % (dict(evs), sorted({s for _p, s, *_ in markers})))
        if evs.get("X"):
            say("ALERTA", "o script foi abortado (marcador X)")
    else:
        say("ALERTA", "nenhum marcador LABMARK: janelas virão só do CSV da Kali")

    # ---------------- eventos da SENSOR ----------------
    ev = pd.read_csv(os.path.join(sdir, "session_events.csv"), header=None, names=["epoch", "event"])
    print("== session_events")
    for r in ev.itertuples():
        print("  %s  %s" % (utc(r.epoch), r.event))
    first_ev = {}
    for r in ev.itertuples():
        first_ev.setdefault(str(r.event).split()[0], r.epoch)
    a_start, a_end = first_ev.get("attacks_start"), first_ev.get("attacks_end")
    if a_start is None or a_end is None:
        say("FALHA", "faltam attacks_start/attacks_end no session_events.csv")
    else:
        phase_a, phase_c = a_start - first_ts, last_ts - a_end
        print("Fase A=%.1f min  Fase B=%.1f min  Fase C=%.1f min" %
              (phase_a / 60, (a_end - a_start) / 60, phase_c / 60))
        if phase_a < 1800:
            say("FALHA", "Fase A com menos de 30 min")
        if phase_c < 1200:
            say("ALERTA", "Fase C com menos de 20 min")
    if "clock_offset" not in first_ev:
        say("ALERTA", "nenhum clock_offset registrado")

    # ---------------- janelas de scan ----------------
    atk = load_atk(sdir)
    if atk is not None:
        print("== janelas (margem -%.0f s / +%.0f s)" % (a.margin_before, a.margin_after))
        bym = defaultdict(dict)
        for p, s, e, r, k in markers:
            if e in ("B", "E"):
                bym[r][e] = p
        sids = set(atk["session_id"].astype(str)) - {""}
        msids = {s for _p, s, *_ in markers}
        if sids and msids and sids != msids:
            say("FALHA", "session_id do CSV %s difere do dos marcadores %s" % (sids, msids))
        windows = []                    # (ini, fim, run, rc, src, alvo, origem)
        for r in atk.itertuples():
            m = bym.get(int(r.run_id), {})
            if "B" in m and "E" in m:
                w0, w1, how = m["B"], m["E"], "marcador"
            else:
                corr = off if off is not None else 0.0
                w0, w1, how = r.start_epoch - corr, r.end_epoch - corr, "csv"
                say("ALERTA", "execução %d sem par de marcadores B/E: usando o CSV" % r.run_id)
            windows.append((w0 - a.margin_before, w1 + a.margin_after, int(r.run_id), int(r.rc),
                            int(str(r.src_ip).split(".")[-1]), targets_of(r.target), how))
        windows.sort()
        starts = [w[0] for w in windows]
        inside = defaultdict(Counter)
        outside, wrong_src = [], Counter()
        for ts, so, do in scan_pkts:
            i = bisect.bisect_right(starts, ts) - 1
            hit = None
            for j in (i, i - 1):        # as janelas não se sobrepõem, mas a margem pode encostar
                if 0 <= j < len(windows) and windows[j][0] <= ts <= windows[j][1]:
                    hit = windows[j]
                    break
            if hit is None:
                outside.append((ts, so, do))
                continue
            inside[hit[2]][(so, do)] += 1
            if so != hit[4]:
                wrong_src[(hit[2], so)] += 1
        print(" run  rc  origem   alvo  pacotes_origem->alvo  duração  fonte")
        for w0, w1, run, rc, src, tgt, how in sorted(windows, key=lambda w: w[2]):
            n = sum(c for (s_, d_), c in inside[run].items() if s_ == src and d_ in tgt)
            if src in BENIGN_IN_SCAN:   # .53 misto: pacotes fora das portas do tráfego normal
                n = sum(1 for t, s_, d_ in benign_nb if s_ == src and d_ in tgt and w0 <= t <= w1)
            tname = tname_of(tgt)
            print(" %3d %3d  .%-6d %-8s %18d %7.0fs  %s" % (run, rc, src, tname, n, w1 - w0, how))
            if rc == 0 and n == 0:
                level = "FALHA" if GEN_PRIMARY in tgt else "ALERTA"
                say(level, "execução %d (alvo %s) sem pacotes capturados%s" % (
                    run, tname, ": a SENSOR não vê o tráfego para a GEN (promíscuo?)" if GEN_PRIMARY in tgt else ""))
            if rc != 0:
                say("ALERTA", "execução %d com rc=%d: janela inteira descartada" % (run, rc))
        if wrong_src:
            say("ALERTA", "origem no pcap difere do CSV (vale a do pcap): %s" % dict(wrong_src))
        if outside:
            say("FALHA", "%d pacotes de .50-.53 fora de qualquer janela (contaminação, descartar). Primeiros: %s" % (
                len(outside), ["%s .%d->%s" % (utc(t), s, ".%d" % d if d >= 0 else "externo") for t, s, d in outside[:5]]))
        else:
            print("nenhum pacote de .50-.53 fora das janelas")
        if MIXED_GEN:
            check_mix(sdir, bym, mixed_pkts, a.margin_before, a.margin_after)

    # ---------------- gerador ----------------
    print("== gen_actions")
    gpath = os.path.join(sdir, "gen_actions.csv")
    with open(gpath) as fh:
        bad = sum(1 for line in fh if line.count(",") != 7)
    if bad:
        say("FALHA", "%d linhas do gen_actions.csv sem 8 colunas" % bad)
    gen = pd.read_csv(gpath)
    fails = gen[gen["rc"] != 0]
    print("ações=%d  rc!=0=%d  antes do 1º pacote=%d" % (len(gen), len(fails),
                                                       int((gen["start_epoch"] < first_ts).sum())))
    if len(fails):
        say("ALERTA", "ações com rc != 0 (nunca rotular como normal): %s" %
            dict(Counter(zip(fails["profile"], fails["action"], fails["rc"]))))
    bpath = os.path.join(sdir, "benign_actions_kali.csv")
    if BENIGN_IN_SCAN and os.path.exists(bpath):
        print("== benign_actions_kali (kali53)")
        with open(bpath) as fh:
            bad = sum(1 for line in fh if line.count(",") != 7)
        if bad:
            say("FALHA", "%d linhas do benign_actions_kali.csv sem 8 colunas" % bad)
        b = pd.read_csv(bpath)
        bf = b[b["rc"] != 0]
        print("ações=%d  rc!=0=%d  por ação: %s" % (len(b), len(bf), dict(Counter(b["action"]))))
        if len(bf):
            say("ALERTA", "kali53 com rc != 0: %s" % dict(Counter(zip(bf["action"], bf["rc"]))))
    elif BENIGN_IN_SCAN:
        say("ALERTA", "sem benign_actions_kali.csv")
    return finish()


def targets_of(t):
    """'10.10.10.2' -> {2}; '10.10.10.20-39' -> {20..39}."""
    last = str(t).split(".")[-1]
    if "-" in last:
        lo, hi = last.split("-")
        return set(range(int(lo), int(hi) + 1))
    return {int(last)}


def tname_of(tgt):
    return ".%d" % min(tgt) if len(tgt) == 1 else ".%d-%d" % (min(tgt), max(tgt))


def check_mix(sdir, bym, mixed_pkts, mb, ma):
    """Execuções do mix_scan.sh (.17): janela pelos marcadores do .61 e pacotes .17 -> alvo nela."""
    path = os.path.join(sdir, "mix_actions.csv")
    print("== mix_actions (.17)")
    if not os.path.exists(path):
        say("FALHA", "sem mix_actions.csv")
        return
    mx = pd.read_csv(path)
    print("execuções=%d  rc: %s" % (len(mx), dict(Counter(mx["rc"]))))
    print(" run  rc  alvo     pacotes_.17->alvo  duração  scan_type")
    for r in mx.itertuples():
        m = bym.get(int(r.run_id), {})
        if "B" not in m or "E" not in m:
            say("FALHA", "execução %d do .17 sem par de marcadores B/E" % r.run_id)
            continue
        w0, w1 = m["B"] - mb, m["E"] + ma
        tgt = targets_of(r.target)
        n = sum(1 for t, s, d in mixed_pkts if s == 17 and d in tgt and w0 <= t <= w1)
        print(" %3d %3d  %-8s %17d %7.0fs  %s" % (r.run_id, r.rc, tname_of(tgt), n, w1 - w0, r.scan_type))
        if r.rc == 0 and n == 0:
            say("FALHA", "execução %d do .17 sem pacotes" % r.run_id)


def finish():
    print("== resultado: %d FALHA, %d ALERTA" % (status["FALHA"], status["ALERTA"]))
    print("FALHA" if status["FALHA"] else "OK")
    return 1 if status["FALHA"] else 0


if __name__ == "__main__":
    sys.exit(main())

#!/bin/bash
# run_zeek.sh <pasta da sessão ou dos pcaps> <pasta de saída> [scripts/redefs extras...]
# Zeek 9.0.2 extraído do .deb oficial (OBS security:zeek, xUbuntu_26.04) em tools/zeek/root, sem instalar.
# Carrega o scan.zeek do Zeek 5.2.0 (retirado da distribuição no Zeek 6). Logs em JSON. -C: ignora checksum.
set -eu
T=$(cd "$(dirname "$0")" && pwd); Z=$T/root/opt/zeek
export ZEEKPATH=.:$Z/share/zeek:$Z/share/zeek/policy:$Z/share/zeek/site:$Z/share/zeek/builtin-plugins
IN=$(realpath "$1"); OUT=$2; shift 2
F=$(ls "$IN"/cap_*.pcap 2>/dev/null || ls "$IN"/pcap/cap_*.pcap)
mkdir -p "$OUT"; cd "$OUT"
TMP=${TMPDIR:-/tmp}/zeek_merged_$$.pcap
mergecap -w "$TMP" $F
"$Z/bin/zeek" -C -r "$TMP" "${SCAN_ZEEK:-$T/scan.zeek}" LogAscii::use_json=T "$@"
rm -f "$TMP"
ls -la

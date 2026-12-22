#!/bin/bash
# clock_offset.sh (host): mede o desvio do relógio de GEN e Kali em relação à SENSOR,
# cujo relógio é o do pcap. Usa ssh multiplexado (RTT ~20 ms) e N amostras por VM.
#
# Uso:  scripts/lab/clock_offset.sh [amostras=7]
# Saída: as medidas por VM e, na última linha, o texto do evento para o session_events.csv,
#        a ser registrado com a operação mark. O evento não tem vírgulas.
# Código de saída: 0 se |gen|, |kali| e |sensor x host| < 0,05 s; 1 se passar; 2 se o ssh falhar.
set -u
N=${1:-7}
LIMIT=0.05
CTL=$(mktemp -d)
cleanup() {
  for s in "$CTL"/*; do [ -S "$s" ] && ssh -S "$s" -O exit dummy >/dev/null 2>&1; done
  rm -rf "$CTL"
}
trap cleanup EXIT

declare -A PORT=([sensor]=2223 [gen]=2222 [kali]=2224)
declare -A LOGIN=([sensor]=vmsensor [gen]=vmgen [kali]=kali)

# measure <vm>: imprime "<offset_mediano_vs_host> <rtt_mediano>" em segundos
measure() {
  local vm=$1 p=${PORT[$1]} u=${LOGIN[$1]} s="$CTL/$1"
  ssh -o BatchMode=yes -o ConnectTimeout=5 -fN -M -S "$s" -p "$p" "$u@127.0.0.1" || return 1
  local k h0 r h1
  for k in $(seq "$N"); do
    h0=$(date +%s.%N)
    r=$(ssh -S "$s" -p "$p" "$u@127.0.0.1" date +%s.%N) || return 1
    h1=$(date +%s.%N)
    echo "$h0 $r $h1"
  done | python3 -c '
import sys, statistics as st
o, t = [], []
for line in sys.stdin:
    h0, r, h1 = map(float, line.split())
    o.append(r - (h0 + h1) / 2); t.append(h1 - h0)
print("%+.4f %.4f" % (st.median(o), st.median(t)))'
}

declare -A RES
for vm in sensor gen kali; do
  RES[$vm]=$(measure "$vm") || { echo "FALHA: ssh para $vm"; exit 2; }
  echo "$vm vs host: offset=${RES[$vm]% *} s  rtt=${RES[$vm]#* } s"
done

python3 - "${RES[sensor]}" "${RES[gen]}" "${RES[kali]}" "$LIMIT" <<'PY'
import sys
s, g, k = (float(x.split()[0]) for x in sys.argv[1:4])
rtt = max(float(x.split()[1]) for x in sys.argv[1:4])
lim = float(sys.argv[4])
gen, kali = g - s, k - s
ok = abs(gen) < lim and abs(kali) < lim and abs(s) < lim
print("clock_offset ref=sensor gen=%+.4f kali=%+.4f sensor_vs_host=%+.4f rtt_max=%.3f" % (gen, kali, s, rtt))
sys.exit(0 if ok else 1)
PY

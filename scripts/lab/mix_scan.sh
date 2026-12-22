#!/bin/bash
# mix_scan.sh (VM-GEN, usuário vmgen, sem sudo): os scans do host misto 10.10.10.17.
# O .17 gera tráfego normal o tempo todo (perfil "mixed" do gen_v5.py) e, durante a Fase B,
# este script faz 3 connect scans (-sT, pilha TCP do Ubuntu) a partir dele.
#
# Uso:  ~/mix_scan.sh <SID>          sessão (Fase B)
#       ~/mix_scan.sh selftest       só com a captura PARADA: 1 scan curto em 2 portas da SENSOR
#
# - Marcadores "LM <sid> <ev> <run> <epoch_gen>" de 10.10.10.61 para 10.10.10.2:9, como os da
#   Kali (que usa o .60). run_id 101-103, para não colidir com o 1-10 da Kali.
#   S (run 100) no início, B/E por execução, F no fim, X se abortado.
# - Log ~/mix_actions_<SID>.csv, com as mesmas colunas do atk_actions_<SID>.csv.
# - O -sT não precisa de root: o nmap usa connect() e faz bind() no endereço do -S.
set -u
SRC=10.10.10.17
MARK_SRC=10.10.10.61
MARK_DST=10.10.10.2
MARK_PORT=9
IF=enp0s8
H=10.10.10.20-39

die() { echo "FALHA: $*"; exit 1; }
for ip in "$SRC" "$MARK_SRC"; do
  ip -4 addr show dev $IF | grep -q "inet $ip/" || die "falta o IP $ip em $IF"
done
command -v nmap >/dev/null || die "falta nmap (sudo apt install nmap)"

if [ "${1:-}" = selftest ]; then
  # Esperado: 80/tcp open e 8081/tcp closed. A SENSOR confere a origem .17 com tcpdump.
  nmap -n -sT -Pn -S "$SRC" -p 80,8081 10.10.10.2 2>&1 | grep -E '^(80|8081)/tcp|WARNING|ERROR|QUITTING'
  exit 0
fi

SID=${1:-}
[[ $SID =~ ^s[0-9]{8}[a-z]$ ]] || die "uso: $0 <SID>|selftest"
LOG=$HOME/mix_actions_$SID.csv
[ -e "$LOG" ] && die "$LOG já existe: use outro SID"

SCANS=(
  "m_sT_top100|10.10.10.2|-sT -T3 --top-ports 100"
  "m_sT_h3p|$H|-sT -T3 -p 22,80,443"
  "m_sT_slow15|10.10.10.2|-sT --scan-delay 15s -p 21,22,23,25,53,80,110,143,443,445,3306,3389"
)

mark() {
  python3 -c '
import socket, sys, time
src, dst, port, sid, ev, run = sys.argv[1:7]
msg = "LM %s %s %s %.6f" % (sid, ev, run, time.time())
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((src, 0))
s.sendto(msg.encode(), (dst, int(port)))
' "$MARK_SRC" "$MARK_DST" "$MARK_PORT" "$SID" "$1" "$2" 2>/dev/null
}

echo "session_id,run_id,start_epoch,end_epoch,attack,scan_type,target,mark_rc,args,src_ip,rc" > "$LOG"
run=100
trap 'mark X "$run"; echo "abortado na execução $run" >&2; exit 130' INT TERM HUP
mark S "$run" || die "falha ao enviar o marcador inicial de $MARK_SRC"

sleep $((RANDOM % 360 + 120))            # 2 a 8 min depois do attacks_start
n=${#SCANS[@]}
for i in $(seq 0 $((n - 1)) | shuf); do
  run=$((run + 1))
  e="${SCANS[$i]}"
  label="${e%%|*}"; rest="${e#*|}"
  t="${rest%%|*}"; a="${rest#*|}"
  mark B "$run"; mb=$?
  t0=$(date +%s.%N)
  nmap -n $a -S "$SRC" -Pn $t > /dev/null 2>&1
  rc=$?
  t1=$(date +%s.%N)
  mark E "$run"; me=$?
  echo "$SID,$run,$t0,$t1,portscan,$label,$t,$(( mb || me )),\"$a\",$SRC,$rc" >> "$LOG"
  [ "$run" -lt $((100 + n)) ] && sleep $((RANDOM % 240 + 180))   # 3 a 7 min
done
mark F "$run"

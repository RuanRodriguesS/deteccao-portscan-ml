#!/bin/bash
# atk_portscan_v3.sh (VM_KALI): sessão "difícil", só para teste. 10 execuções, cada uma com o
# seu alvo: scans horizontais (20 IPs extras da SENSOR), scans lentos com --scan-delay e 4 scans
# de referência iguais aos das sessões a, b e d.
#
# Instalado em /usr/local/sbin/atk_portscan_v3.sh (dono root, 755), como a v2.
# Rodar com:  sudo /usr/local/sbin/atk_portscan_v3.sh <session_id>
#
# Diferenças para a v2:
#  - Alvos: 10.10.10.2, 10.10.10.10 e a faixa 10.10.10.20-39 (aliases da SENSOR). Muda a regra 1
#    da seção 2 só para esta sessão.
#  - Origens: .50-.53; o .53 sai com peso 2 porque também roda o perfil normal kali53 (host misto).
#  - Cada linha de SCANS é rótulo|alvo|argumentos; uma execução por linha, em ordem embaralhada.
#  - Marcadores, log e colunas iguais aos da v2 (o campo target pode ser uma faixa, sem vírgula).
set -u

SID="${1:-}"
[[ "$SID" =~ ^[A-Za-z0-9_-]{1,16}$ ]] || {
  echo "uso: sudo $0 <session_id>   (letras, números, _ ou -; até 16 caracteres)"; exit 1; }
[ "$(id -u)" -eq 0 ] || { echo "rode com sudo (os scans crus exigem root)"; exit 1; }

IF=eth1
SRCS=(10.10.10.50 10.10.10.51 10.10.10.52 10.10.10.53 10.10.10.53)
MARK_SRC=10.10.10.60
MARK_DST=10.10.10.2
MARK_PORT=9
LOG=/home/kali/atk_actions_${SID}.csv
P15="21,22,23,25,53,80,110,139,143,443,445,3306,3389,5432,8080"
H=10.10.10.20-39

# rótulo|alvo|argumentos
SCANS=(
  "h_sS_6p|$H|-sS -T4 -p 22,80,443,445,3389,8080"
  "h_sS_445|$H|-sS -T4 -p 445"
  "h_sT_3p|$H|-sT -T3 -p 22,80,443"
  "h_sS_slow6|$H|-sS --max-hostgroup 1 --scan-delay 6s -p 22,443"
  "v_sS_slow20|10.10.10.2|-sS --scan-delay 20s -p $P15"
  "v_sT_slow45|10.10.10.10|-sT --scan-delay 45s -p $P15"
  "v_sS_top20|10.10.10.2|-sS -T4 --top-ports 20"
  "sS_T4|10.10.10.2|-sS -T4 -p 1-1000"
  "sT_T4|10.10.10.10|-sT -T4 -p 1-1000"
  "sV_T4|10.10.10.2|-sV -T4 -p 22,53,80,443,5201"
)

[ -e "$LOG" ] && { echo "$LOG já existe: use outro session_id"; exit 1; }
for ip in 10.10.10.50 10.10.10.51 10.10.10.52 10.10.10.53 "$MARK_SRC"; do
  ip -4 addr show dev "$IF" | grep -q "inet $ip/" || { echo "falta o IP $ip em $IF"; exit 1; }
done
for b in nmap python3; do
  command -v "$b" >/dev/null || { echo "falta $b"; exit 1; }
done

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
chown kali:kali "$LOG"

run=0
trap 'mark X "$run"; echo "abortado na execução $run" >&2; exit 130' INT TERM HUP
mark S 0 || { echo "falha ao enviar o marcador inicial de $MARK_SRC"; exit 1; }

n=${#SCANS[@]}
for i in $(seq 0 $((n - 1)) | shuf); do
  run=$((run + 1))
  e="${SCANS[$i]}"
  label="${e%%|*}"; rest="${e#*|}"
  t="${rest%%|*}"; a="${rest#*|}"
  src="${SRCS[RANDOM % ${#SRCS[@]}]}"
  mark B "$run"; mb=$?
  t0=$(date +%s.%N)
  nmap -n $a -S "$src" -e "$IF" -Pn $t > /dev/null 2>&1
  rc=$?
  t1=$(date +%s.%N)
  mark E "$run"; me=$?
  echo "$SID,$run,$t0,$t1,portscan,$label,$t,$(( mb || me )),\"$a\",$src,$rc" >> "$LOG"
  [ "$run" -lt "$n" ] && sleep $((RANDOM % 60 + 30))
done
mark F "$run"

#!/bin/bash
# atk_portscan_v2.sh (VM_KALI): 10 tipos de scan x 2 alvos = 20 execuções,
# com marcadores gravados no pcap e log por sessão.
#
# Instalado em /usr/local/sbin/atk_portscan_v2.sh (dono root, 755), fora do home do kali:
# assim o sudo sem senha para este caminho não deixa o usuário kali trocar o script.
# Rodar com:  sudo /usr/local/sbin/atk_portscan_v2.sh <session_id>   ex.: ... s20261204a
#
# Diferenças para o atk_portscan.sh (v1):
#  - Antes e depois de cada nmap envia 1 datagrama UDP "LM <sid> <ev> <run> <epoch_kali>"
#    de 10.10.10.60 para 10.10.10.2:9. O horário do pacote no pcap vem do relógio da SENSOR,
#    então a janela de cada execução não depende do relógio da Kali.
#    Eventos: S = início da sessão, B = início da execução, E = fim da execução,
#             F = fim da sessão, X = abortado (Ctrl+C, kill ou tmux kill-session).
#  - Log em /home/kali/atk_actions_<sid>.csv com session_id, run_id, scan_type e mark_rc.
#    O rc continua sendo a última coluna ($NF) e o src_ip a penúltima ($(NF-1)).
#    O campo args é entre aspas e pode ter vírgulas: ler com pandas.
#  - Pré-condições checadas: root, IPs .50-.52 e .60 em eth1, log da sessão ainda inexistente.
#
# O 10.10.10.60 é só para marcadores: precisa estar em /etc/network/interfaces.d/labnet
# ("up ip addr add 10.10.10.60/24 dev eth1") e é descartado do dataset.
set -u

SID="${1:-}"
[[ "$SID" =~ ^[A-Za-z0-9_-]{1,16}$ ]] || {
  echo "uso: sudo $0 <session_id>   (letras, números, _ ou -; até 16 caracteres)"; exit 1; }
[ "$(id -u)" -eq 0 ] || { echo "rode com sudo (os scans crus exigem root)"; exit 1; }

IF=eth1
SRCS=(10.10.10.50 10.10.10.51 10.10.10.52)
TARGETS=(10.10.10.2 10.10.10.10)
MARK_SRC=10.10.10.60
MARK_DST=10.10.10.2
MARK_PORT=9
LOG=/home/kali/atk_actions_${SID}.csv

# rótulo|argumentos (mesmos 10 scans da v1; o -sn continua fora de propósito)
SCANS=(
  "sS_T4|-sS -T4 -p 1-1000"
  "sT_T4|-sT -T4 -p 1-1000"
  "sS_T2|-sS -T2 -p 1-1000"
  "sS_T1|-sS -T1 -p 1-30"
  "sU_T4|-sU -T4 --top-ports 50"
  "sV_T4|-sV -T4 -p 22,53,80,443,5201"
  "sF_T4|-sF -T4 -p 1-1000"
  "sX_T4|-sX -T4 -p 1-1000"
  "A_T4|-A -T4 -p 1-1000"
  "sS_T4_all|-sS -T4 -p-"
)

[ -e "$LOG" ] && { echo "$LOG já existe: use outro session_id"; exit 1; }
for ip in "${SRCS[@]}" "$MARK_SRC"; do
  ip -4 addr show dev "$IF" | grep -q "inet $ip/" || { echo "falta o IP $ip em $IF"; exit 1; }
done
for b in nmap python3; do
  command -v "$b" >/dev/null || { echo "falta $b"; exit 1; }
done

# mark <evento> <run_id>: 1 datagrama UDP. A carga tem ~45 bytes e cabe no snaplen 128.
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
# HUP: o stop_attack fecha a sessão tmux, que manda SIGHUP ao script
trap 'mark X "$run"; echo "abortado na execução $run" >&2; exit 130' INT TERM HUP
mark S 0 || { echo "falha ao enviar o marcador inicial de $MARK_SRC"; exit 1; }

for i in $(printf '%s\n' "${!SCANS[@]}" | shuf); do
  for t in "${TARGETS[@]}"; do
    run=$((run + 1))
    label="${SCANS[$i]%%|*}"
    a="${SCANS[$i]#*|}"
    src="${SRCS[RANDOM % ${#SRCS[@]}]}"
    mark B "$run"; mb=$?
    t0=$(date +%s.%N)
    nmap -n $a -S "$src" -e "$IF" -Pn "$t" > /dev/null 2>&1
    rc=$?
    t1=$(date +%s.%N)
    mark E "$run"; me=$?
    echo "$SID,$run,$t0,$t1,portscan,$label,$t,$(( mb || me )),\"$a\",$src,$rc" >> "$LOG"
    sleep $((RANDOM % 60 + 30))
  done
done
mark F "$run"

#!/bin/bash
# mix_scan_v2.sh (VM-GEN, usuário vmgen, sem sudo): scans do host misto 10.10.10.17 na sessão de
# teste inédita (s20261205c). Ferramentas e padrões que não aparecem em nenhuma sessão de treino:
#   201 nc_sweep_h      nc -z (netcat-openbsd) em .20-.39, portas 22 e 3306, sequencial (40 sondas)
#   202 py_slow_rand    connect() em Python: 30 pares (host .20-.39, porta) sorteados, 8 a 12 s entre
#                       sondas (~5 min); "low and slow" espalhado em hosts e portas
#   203 nmap_sT_T2_blk  nmap -sT -T2 em .30-.39 x 10 portas (bloco horizontal+vertical, ~40 s)
#   204 py_fast_v       connect() em Python com 32 threads em .2, portas 1-300 (sem 53/80/443)
# Nenhuma sonda usa 53, 80 ou 443: são as portas do tráfego normal do .17 (perfil browser), e a
# rotulagem do host misto separa o normal pela porta e pelo horário do log.
#
# Uso:  ~/mix_scan_v2.sh <SID>        sessão (Fase B)
#       ~/mix_scan_v2.sh selftest     só com a captura PARADA: 4 sondas curtas (1 por ferramenta)
# Marcadores "LM <sid> <ev> <run> <epoch_gen>" de 10.10.10.61 para 10.10.10.2:9: S (run 200),
# B/E por execução (201-204), F no fim, X se abortado. Log ~/mix_actions_<SID>.csv (colunas do atk).
set -u
SRC=10.10.10.17
MARK_SRC=10.10.10.61
MARK_DST=10.10.10.2
MARK_PORT=9
IF=enp0s8

die() { echo "FALHA: $*"; exit 1; }
for ip in "$SRC" "$MARK_SRC"; do
  ip -4 addr show dev $IF | grep -q "inet $ip/" || die "falta o IP $ip em $IF"
done
for b in nmap nc python3; do command -v $b >/dev/null || die "falta $b"; done

# connect() em Python: pares host:porta na entrada padrão, um por linha
#   $1 = segundos entre sondas (mín), $2 = máx (0 0 = sem pausa), $3 = threads
pyscan() {
  python3 -c '
import socket, sys, time, random
from concurrent.futures import ThreadPoolExecutor
src, dmin, dmax, nth = sys.argv[1], float(sys.argv[2]), float(sys.argv[3]), int(sys.argv[4])
pairs = [l.split(":") for l in sys.stdin.read().split()]
def probe(hp):
    s = socket.socket(); s.settimeout(1.0)
    try:
        s.bind((src, 0)); s.connect((hp[0], int(hp[1]))); return 1
    except OSError:
        return 0
    finally:
        s.close()
if nth > 1:
    with ThreadPoolExecutor(nth) as ex:
        res = list(ex.map(probe, pairs))
else:
    res = []
    for i, hp in enumerate(pairs):
        res.append(probe(hp))
        if dmax > 0 and i < len(pairs) - 1:
            time.sleep(random.uniform(dmin, dmax))
print("abertas=%d de %d" % (sum(res), len(res)))
' "$SRC" "$1" "$2" "$3"
}

if [ "${1:-}" = selftest ]; then
  echo "-- nc (esperado: 22 aberta, 3306 fechada)"
  nc -z -w 1 -s "$SRC" 10.10.10.20 22; echo "nc 22 rc=$?"
  nc -z -w 1 -s "$SRC" 10.10.10.20 3306; echo "nc 3306 rc=$?"
  echo "-- python (esperado: abertas=1 de 2)"
  printf '10.10.10.21:22\n10.10.10.21:3306\n' | pyscan 0 0 1
  echo "-- nmap (esperado: 22 open, 3306 closed)"
  nmap -n -sT -Pn -S "$SRC" -p 22,3306 10.10.10.30 2>&1 | grep -E '^(22|3306)/tcp|ERROR|QUITTING'
  exit 0
fi

SID=${1:-}
[[ $SID =~ ^s[0-9]{8}[a-z]$ ]] || die "uso: $0 <SID>|selftest"
LOG=$HOME/mix_actions_$SID.csv
[ -e "$LOG" ] && die "$LOG já existe: use outro SID"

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

# execuções: rótulo|alvo|descrição; o corpo de cada uma está em run_scan
SCANS=(
  "nc_sweep_h|10.10.10.20-39|nc -z -w 1 portas 22,3306"
  "py_slow_rand|10.10.10.20-39|python connect 30 pares aleatorios 8-12s"
  "nmap_sT_T2_blk|10.10.10.30-39|nmap -sT -T2 -p 21,22,23,25,110,139,445,3389,5900,8081"
  "py_fast_v|10.10.10.2|python connect 32 threads portas 1-300 sem 53/80/443"
)

run_scan() {
  case $1 in
    nc_sweep_h)
      for h in $(seq 20 39); do for p in 22 3306; do
        nc -z -w 1 -s "$SRC" 10.10.10.$h $p 2>/dev/null
      done; done; return 0 ;;
    py_slow_rand)
      python3 -c '
import random
ports = [21, 22, 23, 25, 110, 139, 445, 3306, 3389, 5900]
pairs = random.sample([(h, p) for h in range(20, 40) for p in ports], 30)
print("\n".join("10.10.10.%d:%d" % hp for hp in pairs))' | pyscan 8 12 1 ;;
    nmap_sT_T2_blk)
      nmap -n -sT -T2 -Pn -S "$SRC" -p 21,22,23,25,110,139,445,3389,5900,8081 10.10.10.30-39 > /dev/null 2>&1 ;;
    py_fast_v)
      seq 1 300 | grep -vxE '53|80|443' | sed 's/^/10.10.10.2:/' | pyscan 0 0 32 ;;
  esac
}

echo "session_id,run_id,start_epoch,end_epoch,attack,scan_type,target,mark_rc,args,src_ip,rc" > "$LOG"
run=200
trap 'mark X "$run"; echo "abortado na execução $run" >&2; exit 130' INT TERM HUP
mark S "$run" || die "falha ao enviar o marcador inicial de $MARK_SRC"

sleep $((RANDOM % 240 + 120))            # 2 a 6 min depois do attacks_start
n=${#SCANS[@]}
for i in $(seq 0 $((n - 1)) | shuf); do
  run=$((run + 1))
  e="${SCANS[$i]}"
  label="${e%%|*}"; rest="${e#*|}"
  t="${rest%%|*}"; a="${rest#*|}"
  mark B "$run"; mb=$?
  t0=$(date +%s.%N)
  run_scan "$label" > /dev/null 2>&1
  rc=$?
  t1=$(date +%s.%N)
  mark E "$run"; me=$?
  echo "$SID,$run,$t0,$t1,portscan,$label,$t,$(( mb || me )),\"$a\",$SRC,$rc" >> "$LOG"
  [ "$run" -lt $((200 + n)) ] && sleep $((RANDOM % 180 + 180))   # 3 a 6 min
done
mark F "$run"

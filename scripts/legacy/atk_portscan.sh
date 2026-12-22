#!/bin/bash
# Rodar com: sudo ~/atk_portscan.sh
LOG=/home/kali/atk_actions.csv
IF=eth1
[ -f "$LOG" ] || echo "start_epoch,end_epoch,attack,target,args,src_ip,rc" > "$LOG"

SRCS=(10.10.10.50 10.10.10.51 10.10.10.52)
TARGETS=(10.10.10.2 10.10.10.10)
SCANS=(
  "-sS -T4 -p 1-1000"
  "-sT -T4 -p 1-1000"
  "-sS -T2 -p 1-1000"
  "-sS -T1 -p 1-30"
  "-sU -T4 --top-ports 50"
  "-sV -T4 -p 22,53,80,443,5201"
  "-sF -T4 -p 1-1000"
  "-sX -T4 -p 1-1000"
  "-A -T4 -p 1-1000"
  "-sS -T4 -p-"
)

for i in $(printf '%s\n' "${!SCANS[@]}" | shuf); do
  for t in "${TARGETS[@]}"; do
    a="${SCANS[$i]}"
    src="${SRCS[RANDOM % ${#SRCS[@]}]}"
    t0=$(date +%s.%N)
    nmap -n $a -S "$src" -e "$IF" -Pn "$t" > /dev/null 2>&1
    rc=$?
    t1=$(date +%s.%N)
    echo "$t0,$t1,portscan,$t,\"$a\",$src,$rc" >> "$LOG"
    sleep $((RANDOM % 60 + 30))
  done
done

#!/bin/bash
# gen_start_v4.sh (VM-GEN): sobe os 5 perfis do gen_v4.py para uma sessão.
# Uso:  ~/gen_start_v4.sh <SID> <PORTA_ALTA> <FECHADA1,FECHADA2>
#  ex.: ~/gen_start_v4.sh s20261204a 23817 8081,9090
# O log é ~/gen_actions_<SID>.csv e precisa ainda não existir (dispensa o R3 na GEN).
set -u
SID=${1:-}; ALT=${2:-}; CLOSED=${3:-}
die() { echo "FALHA: $*"; exit 1; }
[[ $SID =~ ^s[0-9]{8}[a-z]$ ]] || die "SID inválido (formato sAAAAMMDD<letra>)"
[[ $ALT =~ ^[0-9]{4,5}$ ]] || die "porta alta inválida"
[[ $CLOSED =~ ^[0-9]{2,5},[0-9]{2,5}$ ]] || die "informe 2 portas fechadas: P1,P2"
for p in ${CLOSED//,/ }; do
  [ "$p" = "$ALT" ] || [ "$p" = 8080 ] && die "porta fechada $p coincide com uma porta aberta"
done

LOG=$HOME/gen_actions_$SID.csv
IF=enp0s8
for ip in 10.10.10.11 10.10.10.12 10.10.10.13 10.10.10.14 10.10.10.15; do
  ip -4 addr show dev $IF | grep -q "inet $ip/" || die "falta o IP $ip em $IF"
done
[ -e "$LOG" ] && die "$LOG já existe: use outro SID"
pgrep -af '[g]en_v3\.py|[g]en_v4\.py' && die "gerador já ativo"

echo "start_epoch,end_epoch,action,rc,pid,src_ip,profile,session" > "$LOG"
export LAB_SID=$SID LAB_ALT_PORT=$ALT LAB_CLOSED_PORTS=$CLOSED
for p in web dns admin backup noisy; do
  nohup python3 "$HOME/gen_v4.py" "$p" > /dev/null 2>&1 < /dev/null &
done
sleep 1
pgrep -af '[g]en_v4\.py'

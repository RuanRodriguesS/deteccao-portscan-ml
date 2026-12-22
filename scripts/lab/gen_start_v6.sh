#!/bin/bash
# gen_start_v6.sh (VM-GEN): sobe os 7 perfis do gen_v6.py para a sessão de teste inédita.
# Uso:  ~/gen_start_v6.sh <SID> <PORTA_ALTA> <FECHADA1,FECHADA2>
#  ex.: ~/gen_start_v6.sh s20261205c 23817 8081,41000
# Perfis: web dns admin backup noisy monitor2 (.16) browser (.17). Log: ~/gen_actions_<SID>.csv (não pode existir).
# A Kali continua com o gen_start_v5.sh kali (perfil kali53).
set -u
SID=${1:-}; ALT=${2:-}; CLOSED=${3:-}
die() { echo "FALHA: $*"; exit 1; }
IF=enp0s8; LOG=$HOME/gen_actions_$SID.csv
PROFS="web dns admin backup noisy monitor2 browser"
IPS="10.10.10.11 10.10.10.12 10.10.10.13 10.10.10.14 10.10.10.15 10.10.10.16 10.10.10.17"
[[ $SID =~ ^s[0-9]{8}[a-z]$ ]] || die "SID inválido (formato sAAAAMMDD<letra>)"
[[ $ALT =~ ^[0-9]{4,5}$ ]] || die "porta alta inválida"
[[ $CLOSED =~ ^[0-9]{2,5},[0-9]{2,5}$ ]] || die "informe 2 portas fechadas: P1,P2"
for p in ${CLOSED//,/ }; do
  [ "$p" = "$ALT" ] || [ "$p" = 8080 ] && die "porta fechada $p coincide com uma porta aberta"
done
for ip in $IPS; do
  ip -4 addr show dev $IF | grep -q "inet $ip/" || die "falta o IP $ip em $IF"
done
[ -e "$LOG" ] && die "$LOG já existe: use outro SID"
pgrep -af '[g]en_v3\.py|[g]en_v4\.py|[g]en_v5\.py|[g]en_v6\.py' && die "gerador já ativo"

echo "start_epoch,end_epoch,action,rc,pid,src_ip,profile,session" > "$LOG"
export LAB_SID=$SID LAB_ALT_PORT=$ALT LAB_CLOSED_PORTS=$CLOSED
for p in $PROFS; do
  nohup python3 "$HOME/gen_v6.py" "$p" > /dev/null 2>&1 < /dev/null &
done
sleep 1
pgrep -af '[g]en_v6\.py'

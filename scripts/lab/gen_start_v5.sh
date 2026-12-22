#!/bin/bash
# gen_start_v5.sh (VM-GEN ou VM_KALI): sobe os perfis do gen_v5.py do host para uma sessão.
# Uso:  ~/gen_start_v5.sh <gen|kali> <SID> <PORTA_ALTA> <FECHADA1,FECHADA2>
#  ex.: ~/gen_start_v5.sh gen  s20261205a 23817 8081,29764     (7 perfis, .11-.17)
#       ~/gen_start_v5.sh kali s20261205a 23817 8081,29764     (perfil kali53, .53)
# Log: ~/gen_actions_<SID>.csv na GEN e ~/benign_actions_<SID>.csv na Kali; precisa não existir.
set -u
HOSTK=${1:-}; SID=${2:-}; ALT=${3:-}; CLOSED=${4:-}
die() { echo "FALHA: $*"; exit 1; }
case $HOSTK in
  gen)  IF=enp0s8; LOG=$HOME/gen_actions_$SID.csv
        PROFS="web dns admin backup noisy monitor mixed"
        IPS="10.10.10.11 10.10.10.12 10.10.10.13 10.10.10.14 10.10.10.15 10.10.10.16 10.10.10.17" ;;
  kali) IF=eth1; LOG=$HOME/benign_actions_$SID.csv
        PROFS="kali53"; IPS="10.10.10.53" ;;
  *)    die "uso: $0 <gen|kali> <SID> <PORTA_ALTA> <F1,F2>" ;;
esac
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
pgrep -af '[g]en_v3\.py|[g]en_v4\.py|[g]en_v5\.py' && die "gerador já ativo"

echo "start_epoch,end_epoch,action,rc,pid,src_ip,profile,session" > "$LOG"
export LAB_SID=$SID LAB_ALT_PORT=$ALT LAB_CLOSED_PORTS=$CLOSED
for p in $PROFS; do
  nohup python3 "$HOME/gen_v5.py" "$p" > /dev/null 2>&1 < /dev/null &
done
sleep 1
pgrep -af '[g]en_v5\.py'

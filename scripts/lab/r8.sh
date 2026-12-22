#!/bin/bash
# r8.sh (host): R8 somente leitura de uma sessão. Imprime uma linha; "ALERTA:" quando algo sai do esperado.
# Uso:  scripts/lab/r8.sh <SID> [desde="AAAA-MM-DD HH:MM:SS" para contar os "time jump" do chrony da GEN]
# Critérios de alerta: tcpdump != 1, alt_server != 1, gerador != 5, falhas do gerador que não sejam
# dns rc=9 (timeout do upstream), linhas com NF != 8, |desvio| de GEN ou Kali >= 50 ms.
# Estado do chrony da GEN (leap, jumps) é só informativo: o critério é o clock_offset.
SID=${1:?sid}
SINCE=${2:-today}
O="-o BatchMode=yes -o ConnectTimeout=5"
DIR=$(cd "$(dirname "$0")" && pwd)
t=$(date -u +%T)
s=$(ssh $O -p 2223 vmsensor@127.0.0.1 "
  n=\$(pgrep -c -x tcpdump); a=\$(pgrep -fc '[a]lt_server.py')
  f=\$(ls /data/pcap/$SID | wc -l); last=\$(ls -t /data/pcap/$SID | sed -n 2p)
  sz=\$( [ -n \"\$last\" ] && stat -c %s /data/pcap/$SID/\$last || echo 0)
  d=\$(df --output=pcent / | tail -1 | tr -d ' %')
  echo \"tcpdump=\$n alt=\$a arquivos=\$f ultimo_fechado=\$last(\${sz}B) disco=\$d%\"" 2>&1)
g=$(ssh $O -p 2222 vmgen@127.0.0.1 "
  n=\$(pgrep -fc '[g]en_v4.py'); L=~/gen_actions_$SID.csv
  tot=\$(( \$(wc -l < \$L) - 1 )); fal=\$(awk -F, 'NR>1 && \$4!=0' \$L | wc -l)
  fo=\$(awk -F, 'NR>1 && \$4!=0 && !(\$3==\"dns\" && \$4==9)' \$L | wc -l)
  nf=\$(awk -F, 'NF!=8' \$L | wc -l)
  cs=\$(cat /sys/devices/system/clocksource/clocksource0/current_clocksource)
  lp=\$(chronyc tracking | awk -F': ' '/Leap/{print \$2}' | tr ' ' _)
  j=\$(journalctl -u chrony --since '$SINCE' --no-pager | grep -c 'time jump')
  d=\$(df --output=pcent / | tail -1 | tr -d ' %')
  echo \"gen=\$n acoes=\$tot falhas=\$fal outras=\$fo nf_ruim=\$nf clk=\$cs leap=\$lp jumps=\$j disco=\$d%\"" 2>&1)
k=$(ssh $O -p 2224 kali@127.0.0.1 "
  n=\$(pgrep -c -x nmap); d=\$(df --output=pcent / | tail -1 | tr -d ' %')
  l=\$( [ -f ~/atk_actions_$SID.csv ] && wc -l < ~/atk_actions_$SID.csv || echo 0)
  echo \"nmap=\$n atk_linhas=\$l disco=\$d%\"" 2>&1)
c=$(bash "$DIR/clock_offset.sh" 2>&1 | tail -1)
alert=""
[[ $s =~ tcpdump=1\  ]] || alert+=" tcpdump"
[[ $s =~ alt=1\  ]] || alert+=" alt"
[[ $g =~ gen=5\  ]] || alert+=" gen"
[[ $g =~ outras=0\  ]] || alert+=" falhas"
[[ $g =~ nf_ruim=0\  ]] || alert+=" nf"
python3 -c 'import sys,re
m=dict(re.findall(r"(gen|kali)=([+-][0-9.]+)", sys.argv[1]))
sys.exit(0 if m and all(abs(float(v))<0.05 for v in m.values()) else 1)' "$c" || alert+=" relogio"
echo "$t ${alert:+ALERTA:$alert |} SENSOR $s | GEN $g | KALI $k | $c"

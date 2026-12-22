#!/bin/bash
# r8_dificil.sh (host): R8 somente leitura da sessão difícil. Uma linha.
# Uso:  scripts/lab/r8_dificil.sh <SID> [desde="AAAA-MM-DD HH:MM:SS" para os "time jump" da GEN]
# ALERTA: tcpdump != 1, alt_server != 1, gen_v5 na GEN != 7, kali53 != 1, falhas que não sejam
# dns rc=9 (GEN ou Kali; health_check rc=98 conta), NF != 8, |desvio| de GEN ou Kali >= 50 ms.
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
  n=\$(pgrep -fc '^python3 [^ ]*[g]en_v[56][.]py'); L=~/gen_actions_$SID.csv
  tot=\$(( \$(wc -l < \$L) - 1 )); fal=\$(awk -F, 'NR>1 && \$4!=0' \$L | wc -l)
  fo=\$(awk -F, 'NR>1 && \$4!=0 && !(\$3==\"dns\" && \$4==9)' \$L | wc -l)
  hc=\$(awk -F, 'NR>1 && \$3 ~ /^health_check/' \$L | wc -l)
  nf=\$(awk -F, 'NF!=8' \$L | wc -l)
  M=~/mix_actions_$SID.csv; ml=\$( [ -f \$M ] && wc -l < \$M || echo 0)
  mx=\$(pgrep -fc '^/bin/bash [^ ]*[m]ix_scan(_v2)?[.]sh'); nm=\$(pgrep -c -x nmap)
  j=\$(journalctl -u chrony --since '$SINCE' --no-pager | grep -c 'time jump')
  d=\$(df --output=pcent / | tail -1 | tr -d ' %')
  echo \"gen=\$n acoes=\$tot falhas=\$fal outras=\$fo health=\$hc nf_ruim=\$nf mix=\$mx mix_linhas=\$ml nmap=\$nm jumps=\$j disco=\$d%\"" 2>&1)
k=$(ssh $O -p 2224 kali@127.0.0.1 "
  n=\$(pgrep -c -x nmap); d=\$(df --output=pcent / | tail -1 | tr -d ' %')
  l=\$( [ -f ~/atk_actions_$SID.csv ] && wc -l < ~/atk_actions_$SID.csv || echo 0)
  b=\$(pgrep -fc '^python3 [^ ]*[g]en_v5[.]py'); B=~/benign_actions_$SID.csv
  bt=\$(( \$(wc -l < \$B) - 1 )); bo=\$(awk -F, 'NR>1 && \$4!=0 && !(\$3==\"dns\" && \$4==9)' \$B | wc -l)
  bn=\$(awk -F, 'NF!=8' \$B | wc -l)
  echo \"nmap=\$n atk_linhas=\$l kali53=\$b benign=\$bt b_outras=\$bo b_nf=\$bn disco=\$d%\"" 2>&1)
c=$(bash "$DIR/clock_offset.sh" 2>&1 | tail -1)
alert=""
[[ $s =~ tcpdump=1\  ]] || alert+=" tcpdump"
[[ $s =~ alt=1\  ]] || alert+=" alt"
[[ $g =~ gen=7\  ]] || alert+=" gen"
[[ $g =~ outras=0\  ]] || alert+=" falhas"
[[ $g =~ nf_ruim=0\  ]] || alert+=" nf"
[[ $k =~ kali53=1\  ]] || alert+=" kali53"
[[ $k =~ b_outras=0\  ]] || alert+=" b_falhas"
[[ $k =~ b_nf=0\  ]] || alert+=" b_nf"
python3 -c 'import sys,re
m=dict(re.findall(r"(gen|kali)=([+-][0-9.]+)", sys.argv[1]))
sys.exit(0 if m and all(abs(float(v))<0.05 for v in m.values()) else 1)' "$c" || alert+=" relogio"
echo "$t ${alert:+ALERTA:$alert |} SENSOR $s | GEN $g | KALI $k | $c"

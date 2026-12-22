#!/bin/bash
LOG=$HOME/gen_actions.csv
IF=enp0s8
for ip in 10.10.10.11 10.10.10.12 10.10.10.13 10.10.10.14 10.10.10.15; do
  ip -4 addr show dev $IF | grep -q "inet $ip/" || { echo "falta o IP $ip em $IF"; exit 1; }
done
[ -f "$LOG" ] || echo "start_epoch,end_epoch,action,rc,pid,src_ip,profile,session" > "$LOG"
for p in web dns admin backup noisy; do
  nohup python3 $HOME/gen_v3.py $p > /dev/null 2>&1 &
done
sleep 1
pgrep -af gen_v3.py

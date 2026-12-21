#!/bin/bash
# run_all_scans.sh - Tai lap tu dong toan bo 5 kich ban Nmap + bat goi pcap + Python scanner + NSE
# Nhom 3 - Hoc vien Ky thuat Mat ma (HVKTMM)
set -e

if [ "$(id -u)" -ne 0 ]; then
    echo "[!] Vui long chay voi quyen root: sudo ./scripts/run_all_scans.sh"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT="$ROOT_DIR/run_outputs"
mkdir -p "$OUT/reports"

echo "=== [1/7] Kich ban 1: Host Discovery (-PR, -PE, -PS, -PA, -PU) + tcpdump ==="
tcpdump -i br-nmaplab -w /tmp/kb1_discovery.pcap -q 2>/dev/null &
TD_PID=$!
sleep 1
nmap -sn -PR --reason 192.168.56.0/24 -oN "$OUT/kb1_arp.nmap"
nmap -sn -PE --send-ip --reason 192.168.56.102 192.168.56.103
nmap -sn -PS22,80 --send-ip --reason 192.168.56.102 192.168.56.103
nmap -sn -PA22,80 --send-ip --reason 192.168.56.102
nmap -sn -PU40125 --send-ip --reason 192.168.56.102
sleep 1; kill $TD_PID 2>/dev/null || true; wait $TD_PID 2>/dev/null || true
mv /tmp/kb1_discovery.pcap "$OUT/kb1_discovery.pcap"

echo "=== [2/7] Kich ban 2a: So sanh TCP SYN (-sS) vs TCP Connect (-sT) + tcpdump ==="
tcpdump -i br-nmaplab -w /tmp/kb2_syn_connect.pcap -q 2>/dev/null &
TD_PID=$!
sleep 1
nmap -sS -p 21,22,80,81 --reason 192.168.56.102 -oN "$OUT/kb2_syn.nmap"
nmap -sT -p 21,22,80,81 --reason 192.168.56.102 -oN "$OUT/kb2_connect.nmap"
sleep 1; kill $TD_PID 2>/dev/null || true; wait $TD_PID 2>/dev/null || true
mv /tmp/kb2_syn_connect.pcap "$OUT/kb2_syn_connect.pcap"
nmap -sS -T4 192.168.56.102 -oN "$OUT/syn_scan_1000.nmap"

echo "=== [3/7] Kich ban 2b: UDP Scan (-sU) & TCP FIN Scan (-sF) + tcpdump ==="
tcpdump -i br-nmaplab -w /tmp/kb2_udp_fin.pcap -q 2>/dev/null &
TD_PID=$!
sleep 1
nmap -sU -p 53,67,69,111,137,161,514,2049,9999 --reason 192.168.56.102 -oN "$OUT/kb2_udp.nmap"
nmap -sF -p 21,22,80,81 --reason 192.168.56.102 -oN "$OUT/kb2_fin.nmap"
sleep 1; kill $TD_PID 2>/dev/null || true; wait $TD_PID 2>/dev/null || true
mv /tmp/kb2_udp_fin.pcap "$OUT/kb2_udp_fin.pcap"

echo "=== [4/7] Kich ban 3: Nhan dien dich vu (-sV) & he dieu hanh (-O) ==="
nmap -sS -sV -O --osscan-guess -p 21,22,23,25,80,111,139,445,3306,5432,5900,8009 \
  192.168.56.102 -oA "$OUT/lab_kichban3_service_os"

echo "=== [5/7] Kich ban 4: Ra quet lo hong NSE (--script vuln & nmap-vulners) ==="
nmap -sS -sV --script vuln --script-timeout 15s -p 21,25,80,139,445,5432 \
  192.168.56.102 -oA "$OUT/lab_kichban4_vuln"
nmap -sV --script nmap-vulners/vulners.nse --script-args mincvss=7.0 -p 21,22,80,3306 \
  192.168.56.102 -oN "$OUT/lab_kichban4_vulners.nmap" || true

echo "=== [6/7] Kich ban 5: Tuong lua Stateful iptables & thu nghiem ne tranh (-sA, -f, -D) ==="
docker exec target2-fw bash -c "
iptables -F
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -p tcp --dport 22 -j ACCEPT
iptables -A INPUT -p tcp --dport 80 -j ACCEPT
"
docker exec target2-fw iptables -L INPUT -n -v --line-numbers
tcpdump -i br-nmaplab -w /tmp/kb5_evasion.pcap -q 2>/dev/null &
TD_PID=$!
sleep 1
nmap -sS -Pn -p 21,22,23,80,443,3306 --reason 192.168.56.103 -oN "$OUT/kb5_syn_fw.nmap"
nmap -sA -Pn -p 21,22,80,443 --reason 192.168.56.103 -oN "$OUT/kb5_ack_fw.nmap"
nmap -sS -Pn -f -p 22,80,443 192.168.56.103
nmap -sS -Pn -D 192.168.56.50,192.168.56.60,ME -p 22,80 192.168.56.103
sleep 1; kill $TD_PID 2>/dev/null || true; wait $TD_PID 2>/dev/null || true
mv /tmp/kb5_evasion.pcap "$OUT/kb5_evasion.pcap"

echo "=== [7/7] Chay cong cu Python tu dong hoa & tap lenh NSE tuy bien ==="
python3 "$ROOT_DIR/nmap_auto_scanner.py" -t 192.168.56.102 -m vuln \
  -p 21,22,25,139,445,3306,5432 -o "$OUT/reports"
nmap -sS -p 80 --script "$ROOT_DIR/custom_scripts/http-sec-headers.nse" \
  192.168.56.102 -oN "$OUT/custom_nse_headers.nmap"

if [ -n "$SUDO_USER" ]; then
    chown -R "$SUDO_USER:$SUDO_USER" "$OUT"
fi
chmod 644 "$OUT"/*.pcap 2>/dev/null || true
echo "[OK] Hoan tat toan bo kich ban! Ket qua luu tai: $OUT"

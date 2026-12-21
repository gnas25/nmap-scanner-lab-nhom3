#!/bin/bash
# setup_docker_lab.sh - Dung moi truong Lab Nmap co lap (Kali + Docker Bridge 192.168.56.0/24)
# Nhom 3 - Hoc vien Ky thuat Mat ma (HVKTMM)
set -e

if [ "$(id -u)" -ne 0 ]; then
    echo "[!] Vui long chay voi quyen root: sudo ./scripts/setup_docker_lab.sh"
    exit 1
fi

REAL_USER="${SUDO_USER:-$USER}"

echo "=== [1/6] Kiem tra va cai dat docker.io, git, nmap, tcpdump ==="
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq docker.io git curl nmap tcpdump
systemctl enable --now docker
if [ -n "$REAL_USER" ] && [ "$REAL_USER" != "root" ]; then
    usermod -aG docker "$REAL_USER" || true
fi

echo "=== [2/6] Tao mang cau noi co lap br-nmaplab (192.168.56.0/24) ==="
docker rm -f target1-msf2 target2-fw 2>/dev/null || true
docker network rm nmap_lab_net 2>/dev/null || true
docker network create \
  --driver=bridge \
  --subnet=192.168.56.0/24 \
  --gateway=192.168.56.1 \
  -o com.docker.network.bridge.name=br-nmaplab \
  nmap_lab_net

echo "=== [3/6] Tai container images (tleemcjr/metasploitable2 & ubuntu:22.04) ==="
docker pull tleemcjr/metasploitable2
docker pull ubuntu:22.04

echo "=== [4/6] Khoi chay target1-msf2 (192.168.56.102) ==="
docker run -d --name target1-msf2 \
  --hostname metasploitable2 \
  --network nmap_lab_net \
  --ip 192.168.56.102 \
  -it tleemcjr/metasploitable2 \
  sh -c "/bin/services.sh; tail -f /dev/null"

echo "=== [5/6] Khoi chay target2-fw (192.168.56.103) kem SSH, Nginx, iptables ==="
docker run -d --name target2-fw \
  --hostname ubuntu-fw \
  --network nmap_lab_net \
  --ip 192.168.56.103 \
  --cap-add=NET_ADMIN \
  ubuntu:22.04 \
  sleep infinity

docker exec target2-fw bash -c "export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq openssh-server nginx iptables iproute2 iputils-ping && service ssh start && service nginx start"

echo "=== [6/6] Cai dat tap lenh nmap-vulners NSE ==="
if [ ! -d /usr/share/nmap/scripts/nmap-vulners ]; then
    git clone --depth 1 https://github.com/vulnersCom/nmap-vulners.git /usr/share/nmap/scripts/nmap-vulners || true
    nmap --script-updatedb || true
fi

sleep 5
echo "=== KIEM TRA TRANG THAI LAB ==="
docker ps --format "table {{.Names}}\t{{.Image}}\t{{.Status}}"
ip -br addr show br-nmaplab
ping -c 2 192.168.56.102 || true
ping -c 2 192.168.56.103 || true
echo "[OK] Hoan tat cai dat moi truong Lab Nmap!"

#!/usr/bin/env bash
# تدقيق للقراءة فقط: ما يغيّر أي شي. شغّله من جذر المشروع: sudo bash scripts/audit.sh | tee logs/audit-$(date +%F).txt
set -u
sec() { printf '\n===== %s =====\n' "$*"; }
sec "المشروع"; pwd; ls -la; echo; ls -la config network_lab scripts services tests 2>&1
sec "الملفات الموجودة (compose/Dockerfile)"; ls -la compose.y*ml docker-compose.y*ml .env 2>&1 | sed 's/^/  /'
sec "git"; git status --short 2>&1 | head -20
sec "الشبكة: namespaces"; ip netns list
sec "الشبكة: bridge nls-br0"; ip -d -br link show nls-br0 2>&1; ip -br link show master nls-br0 2>&1; ip -br addr show nls-br0 2>&1
for ns in nls-host1 nls-host2 nls-host3 nls-host4; do echo "-- $ns"; ip netns exec "$ns" ip -br addr 2>&1; ip netns exec "$ns" ip route 2>&1; done
sec "الشبكة: الواجهات الرئيسية"; ip -br addr show eth0 eth1 docker0 2>&1
sec "الشبكة: routes الرئيسية"; ip route
sec "subnets مستعملة (لتجنب التعارض مع Docker)"; ip -4 -o addr show | awk '{print $2, $4}'; docker network ls 2>&1; docker network inspect $(docker network ls -q) --format '{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}' 2>&1
sec "Firewall (سياسات فقط، قراءة)"; iptables -S 2>&1 | grep -E '^-P' ; iptables -S FORWARD 2>&1 | head -15
sec "br_netfilter"; cat /proc/sys/net/bridge/bridge-nf-call-iptables 2>&1; lsmod | grep br_netfilter
sec "systemd"; systemctl is-enabled netlab-sentinel.service 2>&1; systemctl is-active netlab-sentinel.service 2>&1; systemctl cat netlab-sentinel.service 2>&1
sec "اختبار المختبر"; python3 -m network_lab status 2>&1; python3 -m network_lab test 2>&1
sec "Docker"; docker version --format '{{.Server.Version}}' 2>&1; docker compose version 2>&1; docker ps -a --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}' 2>&1; docker volume ls 2>&1
sec "الموارد"; free -h; df -h / /var/lib/docker 2>&1; nproc
sec "UID/GID"; id kali 2>&1
sec "المنافذ المفتوحة"; ss -tulpn 2>&1 | head -30

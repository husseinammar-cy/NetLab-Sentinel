#!/bin/bash

set -u

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
LOG_DIR="$PROJECT_DIR/logs"
LOG_FILE="$LOG_DIR/restore.log"

mkdir -p "$LOG_DIR"

log() {
    printf '[%s] %s\n' "$(date '+%F %T')" "$*" >> "$LOG_FILE"
}

if [[ $EUID -ne 0 ]]; then
    log "ERROR: Run this script with sudo."
    echo "شغّل السكربت باستخدام sudo."
    exit 1
fi

if [[ ! -f "$PROJECT_DIR/config/network.json" ]]; then
    log "ERROR: Network configuration not found."
    exit 1
fi

cd "$PROJECT_DIR" || exit 1

log "Checking NetLab Sentinel network."

if python3 -m network_lab status >> "$LOG_FILE" 2>&1; then
    :
else
    log "ERROR: Network status check failed."
    exit 1
fi

# لا ننشئ الشبكة تلقائياً إذا كانت الموارد موجودة جزئياً.
BRIDGE_EXISTS=0
NAMESPACE_COUNT=0

if ip link show dev nls-br0 >/dev/null 2>&1; then
    BRIDGE_EXISTS=1
fi

for host in nls-host1 nls-host2 nls-host3 nls-host4; do
    if ip netns list | awk '{print $1}' | grep -Fxq "$host"; then
        NAMESPACE_COUNT=$((NAMESPACE_COUNT + 1))
    fi
done

if [[ "$BRIDGE_EXISTS" -eq 1 && "$NAMESPACE_COUNT" -eq 4 ]]; then
    log "Network lab already exists. No changes made."
    echo "المختبر موجود؛ ما احتجنا نغيّر أي شيء."
    exit 0
fi

if [[ "$BRIDGE_EXISTS" -eq 0 && "$NAMESPACE_COUNT" -eq 0 ]]; then
    log "Network lab missing. Starting creation."
    if python3 -m network_lab up >> "$LOG_FILE" 2>&1; then
        log "Network lab creation command completed."
        echo "تم تنفيذ أمر إنشاء المختبر. افحص الحالة للتأكد من نجاحه."
        exit 0
    else
        log "ERROR: Network lab creation failed."
        echo "فشل إنشاء المختبر. راجع logs/restore.log"
        exit 1
    fi
fi

log "WARNING: Partial network state detected. Automatic changes refused."
echo "اكتُشفت موارد جزئية؛ لم نغيّر الشبكة لتجنب حذف أو استبدال موارد موجودة."
exit 2

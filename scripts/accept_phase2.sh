#!/usr/bin/env bash
set -Eeuo pipefail

cd "$(dirname "$0")/.." || exit 1

export NLS_UID="${SUDO_UID:-1000}"
export NLS_GID="${SUDO_GID:-1000}"

PORT="${NLS_CORE_PORT:-8088}"
EXPECTED_NETWORK="nls-core-net"
EXPECTED_BRIDGE="nls-dkr0"
EXPECTED_SUBNET="172.29.77.0/24"

pass=0
fail=0
started_by_test=0

chk() {
    local label="$1"
    shift

    if "$@"; then
        echo "[PASS] $label"
        pass=$((pass + 1))
    else
        echo "[FAIL] $label"
        fail=$((fail + 1))
    fi
}

wait_healthy() {
    local i

    for i in $(seq 1 30); do
        if [[ "$(docker inspect -f '{{.State.Health.Status}}' nls-core 2>/dev/null || true)" == "healthy" ]]; then
            return 0
        fi

        sleep 2
    done

    echo "[FAIL] لم تصبح nls-core بحالة healthy خلال 60 ثانية." >&2
    docker logs --tail 80 nls-core >&2 || true
    return 1
}

snapshot() {
    {
        echo "# namespaces"
        ip netns list | sort

        echo "# original bridge"
        ip -d -br link show nls-br0 2>&1 || true
        ip -br addr show nls-br0 2>&1 || true
        ip -br link show master nls-br0 2>&1 | sort

        echo "# original host namespaces"
        for n in nls-host1 nls-host2 nls-host3 nls-host4; do
            echo "[$n]"
            ip netns exec "$n" ip -br addr 2>&1 || true
            ip netns exec "$n" ip route 2>&1 || true
        done

        echo "# main interfaces excluding expected Docker links"
        ip -br addr show 2>&1 |
            awk '$1 !~ /^nls-dkr0(@|$)/ && $1 !~ /^veth[^@]*(@|$)/'

        echo "# main routes excluding expected Docker subnet"
        ip route show 2>&1 |
            grep -vE '^172\.29\.77\.0/24 dev nls-dkr0([[:space:]]|$)' || true

        echo "# firewall policies"
        iptables -S 2>&1 | grep -E '^-P' || true

        echo "# openhands"
        docker inspect -f '{{.Name}} {{.State.Status}} {{.Id}}' openhands 2>&1 || true
    }
}

cleanup() {
    local rc=$?

    trap - EXIT

    if [[ "$started_by_test" -eq 1 ]]; then
        echo "إيقاف خدمة الاختبار nls-core..."
        docker compose stop core >/dev/null 2>&1 || true
    fi

    exit "$rc"
}
trap cleanup EXIT

if [[ "$EUID" -ne 0 ]]; then
    echo "شغّل السكربت باستخدام sudo." >&2
    exit 1
fi

echo "== فحص مسبق =="

docker compose config -q

services="$(docker compose config --services)"
if [[ "$services" != "core" ]]; then
    echo "رفض التشغيل: ملف Compose يجب أن يحتوي على خدمة core فقط." >&2
    printf 'الخدمات المكتشفة:\n%s\n' "$services" >&2
    exit 1
fi

# معالجة الحاوية المتوقفة السابقة فقط إذا ثبت أنها تخص هذا المشروع.
if docker container inspect nls-core >/dev/null 2>&1; then
    running="$(docker inspect -f '{{.State.Running}}' nls-core)"
    service_label="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' nls-core)"
    workdir_label="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' nls-core)"

    if [[ "$running" == "true" ]]; then
        echo "رفض التشغيل: nls-core تعمل حالياً. لن نوقف حاوية موجودة." >&2
        exit 1
    fi

    if [[ "$service_label" != "core" || "$workdir_label" != "$PWD" ]]; then
        echo "رفض التشغيل: لم نتمكن من إثبات أن الحاوية المتوقفة تخص هذا المشروع." >&2
        echo "لن نحذف أي حاوية غير مؤكدة." >&2
        exit 1
    fi

    echo "إزالة حاوية الاختبار القديمة المتوقفة فقط؛ ملفات البيانات لن تُحذف."
    docker rm nls-core >/dev/null
fi

# نتحقق من عدم استخدام المنفذ المطلوب.
if ss -ltnH "sport = :$PORT" | grep -q .; then
    echo "رفض التشغيل: المنفذ $PORT مستخدم حالياً." >&2
    exit 1
fi

mkdir -p data/core logs
chown "$NLS_UID:$NLS_GID" data/core

snapshot > logs/phase2-before.txt

if ! python3 -m network_lab status >/dev/null; then
    echo "[FAIL] فشل فحص المختبر قبل البدء." >&2
    exit 1
fi

echo "[PASS] المختبر سليم قبل البدء"

echo "== بناء وتشغيل الخدمة =="

# تفعيل التنظيف قبل محاولة التشغيل، حتى لو فشل الإنشاء جزئياً.
started_by_test=1
docker compose up -d --build

if ! wait_healthy; then
    exit 1
fi

chk "استجابة healthz" \
    curl -fsS "http://127.0.0.1:$PORT/healthz"

chk "المنفذ منشور على localhost فقط" \
    bash -c 'docker port nls-core | grep -q "127.0.0.1" &&
             ! docker port nls-core | grep -q "0.0.0.0"'

chk "الحاوية ليست root" \
    bash -c 'test "$(docker exec nls-core id -u)" != 0'

chk "كل capabilities محذوفة" \
    bash -c 'test "$(docker inspect -f "{{.HostConfig.CapDrop}}" nls-core)" = "[ALL]"'

chk "الحاوية ليست privileged" \
    bash -c 'test "$(docker inspect -f "{{.HostConfig.Privileged}}" nls-core)" = false'

chk "شبكة Docker والعنوان والمسار صحيحون" \
    bash -c '
        docker network inspect nls-core-net >/dev/null &&
        ip -4 -o addr show dev nls-dkr0 |
            grep -q "inet 172\.29\.77\.1/24 " &&
        ip route show 172.29.77.0/24 |
            grep -q "dev nls-dkr0"
    '

count_events() {
    curl -fsS "http://127.0.0.1:$PORT/status" |
        python3 -c 'import json,sys; print(json.load(sys.stdin)["persisted_events"])'
}

echo "== اختبار الاستمرارية بعد restart =="

N1="$(count_events)"
docker compose restart core

if ! wait_healthy; then
    exit 1
fi

N2="$(count_events)"

if [[ "$N2" -gt "$N1" ]]; then
    echo "[PASS] البيانات استمرت بعد restart ($N1 -> $N2)"
    pass=$((pass + 1))
else
    echo "[FAIL] البيانات بعد restart لم تزد ($N1 -> $N2)"
    fail=$((fail + 1))
fi

echo "== اختبار إعادة إنشاء الحاوية =="

docker compose down
started_by_test=0

if docker container inspect nls-core >/dev/null 2>&1; then
    echo "[FAIL] الحاوية بقيت بعد compose down"
    fail=$((fail + 1))
else
    echo "[PASS] الحاوية أزيلت"
    pass=$((pass + 1))
fi

if [[ -s data/core/events.jsonl ]]; then
    echo "[PASS] ملف الأحداث ما زال موجوداً"
    pass=$((pass + 1))
else
    echo "[FAIL] ملف الأحداث مفقود أو فارغ"
    fail=$((fail + 1))
fi

started_by_test=1
docker compose up -d

if ! wait_healthy; then
    exit 1
fi

N3="$(count_events)"

if [[ "$N3" -gt "$N2" ]]; then
    echo "[PASS] البيانات استمرت بعد إعادة إنشاء الحاوية ($N2 -> $N3)"
    pass=$((pass + 1))
else
    echo "[FAIL] البيانات بعد إعادة الإنشاء لم تزد ($N2 -> $N3)"
    fail=$((fail + 1))
fi

chk "سجل الخدمة موجود في Docker logs" \
    bash -c 'docker logs nls-core 2>&1 | grep -q service_start'

echo "== مقارنة حالة الشبكة الأصلية =="

snapshot > logs/phase2-after.txt

if diff -u logs/phase2-before.txt logs/phase2-after.txt > logs/phase2-diff.txt; then
    echo "[PASS] حالة الشبكة الأصلية وسياسات الجدار الناري لم تتغير"
    pass=$((pass + 1))
else
    echo "[FAIL] اختلاف غير متوقع في حالة الشبكة الأصلية؛ راجع logs/phase2-diff.txt"
    fail=$((fail + 1))
    cat logs/phase2-diff.txt
fi

echo "== فحص المختبر بعد الاختبار =="

if python3 -m network_lab status >/dev/null &&
   python3 -m network_lab test >/dev/null; then
    echo "[PASS] المختبر ما زال يعمل والاتصالات ناجحة"
    pass=$((pass + 1))
else
    echo "[FAIL] فشل فحص المختبر بعد الاختبار"
    fail=$((fail + 1))
fi

echo
echo "النتيجة: pass=$pass fail=$fail"

if [[ "$fail" -eq 0 ]]; then
    echo "اكتملت الاختبارات بنجاح."
else
    echo "توجد اختبارات فاشلة؛ راجع السجلات قبل أي خطوة إضافية."
    exit 1
fi

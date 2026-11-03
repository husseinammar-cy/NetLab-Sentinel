# تحديثات 2026-11-02 / 2026-11-03

- شبكة: bridge_ip=10.77.0.1/24 بـ network.json، وdrop-in لـ Docker (10-netlab-order.conf). اختُبر بإعادة التشغيل.
- Dashboard: /api/incident?id=ID، لوحة تفاصيل الحادثة، فلاتر الخطورة والحالة (الاختبار البصري مؤجّل).
- كشف: SSH_BRUTE_FORCE (HIGH، 5 فشلات cowrie.login.failed خلال 5 دقائق). اختُبر.
- توقيت: Cowrie يكتب وقت EST مع Z، والمعالجة داخل Dashboard (normalize وcowrie_time). مؤجّل: TZ=UTC لـ Cowrie.
- Honeypot: صفحات عربية RTL، ومسارات /backup و/.env و/wp-admin تسجّل sensitive_path_probe (ترد 404).
- نسخ احتياطية: backups/<التاريخ>/
- التالي: صفحة Attackers (/api/attackers)، قاعدة Multi-Stage، Suspicious Command Execution، اختبارات آلية، AI Analyzer، سكربتات محاكاة.

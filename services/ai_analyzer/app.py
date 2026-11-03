import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("AI_PORT", "8091"))


def safe_int(value, default=0, maximum=100000):
    try:
        number = int(value)
        return max(0, min(number, maximum))
    except (ValueError, TypeError, OverflowError):
        return default


def analyze(data):
    rule = str(data.get("event_type", "security_incident"))[:80].upper()
    severity = str(data.get("severity", "UNKNOWN")).upper()[:20]

    logins = safe_int(data.get("login_attempts"))
    probes = safe_int(data.get("sensitive_probes"))
    requests = safe_int(data.get("request_count"))
    paths = safe_int(data.get("unique_paths"))
    methods = safe_int(data.get("unique_methods"))

    findings = []
    recommendations = []

    # Brute-force detection
    if logins >= 5:
        findings.append(
            f"تم تسجيل {logins} محاولة تسجيل دخول، "
            "وهو مؤشر على احتمال تنفيذ هجوم تخمين كلمات المرور."
        )
        recommendations.extend([
            "تطبيق rate limiting على محاولات تسجيل الدخول.",
            "مراجعة سجلات المصادقة ومراقبة الحسابات المستهدفة."
        ])

    # Sensitive path probing
    if probes >= 3:
        findings.append(
            f"تم تسجيل {probes} محاولات للوصول إلى مسارات حساسة، "
            "وهذا يشير إلى احتمال تنفيذ استطلاع أو فحص للمسارات."
        )
        recommendations.extend([
            "مراجعة المسارات التي جرى استهدافها.",
            "منع الوصول غير المصرح به إلى الموارد الحساسة."
        ])

    # Combined activity
    if logins >= 5 and probes >= 3:
        attack_type = "نشاط مشترك: Brute Force وSensitive Path Probing"
        risk = "CRITICAL"
        explanation = (
            "اجتمعت محاولات تخمين تسجيل الدخول مع فحص المسارات الحساسة. "
            "هذا يزيد من خطورة النشاط، لكنه لا يثبت نجاح الاختراق."
        )
    elif logins >= 5:
        attack_type = "احتمال Brute Force"
        risk = "HIGH"
        explanation = (
            "عدد محاولات تسجيل الدخول تجاوز حد الكشف المحدد. "
            "لا توجد أدلة كافية وحدها لإثبات نجاح الدخول."
        )
    elif probes >= 3:
        attack_type = "احتمال Sensitive Path Probing"
        risk = "HIGH"
        explanation = (
            "تكررت محاولات الوصول إلى مسارات حساسة، "
            "وقد تكون جزءاً من مرحلة استطلاع."
        )
    elif requests > 0:
        attack_type = "نشاط HTTP مسجل"
        risk = "LOW"
        explanation = (
            "تم تسجيل طلبات HTTP، لكن المؤشرات المتاحة "
            "لا تكفي لتصنيفها كهجوم."
        )
    else:
        attack_type = "لا توجد مؤشرات كافية"
        risk = "INFO"
        explanation = "لم يتم توفير أدلة كافية لتحديد نشاط مشبوه."

    if not recommendations:
        recommendations.append(
            "الاستمرار بمراقبة الأحداث وجمع أدلة إضافية قبل اتخاذ إجراء."
        )

    if severity in {"CRITICAL", "HIGH"} and risk == "LOW":
        explanation += (
            " مستوى الخطورة الأصلي مرتفع، لكن الأرقام المرسلة "
            "لا تؤكد سبب هذا التصنيف."
        )

    recommendations = list(dict.fromkeys(recommendations))

    return {
        "attack_type": attack_type,
        "risk_level": risk,
        "original_severity": severity,
        "explanation": explanation,
        "evidence": {
            "login_attempts": logins,
            "sensitive_probes": probes,
            "request_count": requests,
            "unique_paths": paths,
            "unique_methods": methods
        },
        "findings": findings,
        "recommendations": recommendations,
        "limitations": (
            "النتيجة مبنية على قواعد ومؤشرات متاحة، "
            "ولا تثبت نجاح الهجوم أو هوية المهاجم."
        )
    }


class Handler(BaseHTTPRequestHandler):
    def send_json(self, status, data):
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/healthz":
            self.send_json(200, {
                "status": "ok",
                "service": "nls-ai-analyzer",
                "engine": "local-rule-based",
                "external_model": False
            })
        else:
            self.send_json(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/analyze":
            self.send_json(404, {"error": "not found"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))

            if length <= 0 or length > 8192:
                self.send_json(400, {"error": "invalid request size"})
                return

            data = json.loads(self.rfile.read(length))

            if not isinstance(data, dict):
                self.send_json(400, {"error": "JSON object required"})
                return

            result = analyze(data)

            self.send_json(200, {
                "status": "success",
                "engine": "local-rule-based",
                "analysis": result
            })

        except (ValueError, json.JSONDecodeError):
            self.send_json(400, {"error": "invalid JSON"})
        except Exception as exc:
            self.send_json(500, {
                "status": "error",
                "error": str(exc)[:200]
            })

    def log_message(self, fmt, *args):
        print("[AI Analyzer] " + fmt % args, flush=True)


if __name__ == "__main__":
    print(f"Local Intelligence Analyzer listening on {PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()

import json
import logging
import os
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

HOST = "0.0.0.0"
PORT = int(os.environ.get("HONEYPOT_PORT", "8089"))
DATA_DIR = Path(os.environ.get("HONEYPOT_DATA_DIR", "/data"))
EVENTS_FILE = DATA_DIR / "events.jsonl"
CORE_EVENTS_URL = os.environ.get(
    "NLS_CORE_EVENTS_URL",
    "http://nls-core:8088/events",
)

logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger("nls-honeypot")


def record_event(event_type, handler, **extra):
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "source_ip": handler.client_address[0],
        "method": handler.command,
        "path": urlsplit(handler.path).path[:512],
        "user_agent": handler.headers.get("User-Agent", "")[:256],
        **extra,
    }

    line = json.dumps(event, ensure_ascii=False)

    # حفظ الحدث محلياً أولاً
    with EVENTS_FILE.open("a", encoding="utf-8") as file:
        file.write(line + "\n")

    logger.info(line)

    # إرسال نسخة إلى Core
    try:
        payload = json.dumps(event).encode("utf-8")
        request = urllib.request.Request(
            CORE_EVENTS_URL,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )

        with urllib.request.urlopen(request, timeout=2) as response:
            if response.status != 202:
                logger.warning(json.dumps({
                    "event_type": "core_forward_failed",
                    "status": response.status,
                }))

    except (OSError, urllib.error.URLError, TimeoutError) as exc:
        logger.warning(json.dumps({
            "event_type": "core_forward_failed",
            "error": str(exc)[:200],
        }))


def page(title, body):
    return (
        '<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<title>' + title + ' - شركة الرافدين للخدمات</title>'
        '<style>body{font-family:Tahoma,Arial,sans-serif;background:#eef2f7;margin:0;color:#1f2937}'
        'header{background:#1e3a5f;color:#fff;padding:16px 6%}'
        '.box{max-width:420px;margin:60px auto;background:#fff;padding:28px;border-radius:10px;'
        'box-shadow:0 2px 10px rgba(0,0,0,.1)}'
        'input{width:100%;padding:10px;margin:8px 0 14px;border:1px solid #cbd5e1;border-radius:6px;box-sizing:border-box}'
        'button{width:100%;padding:11px;background:#1e3a5f;color:#fff;border:0;border-radius:6px;cursor:pointer}'
        'a{color:#1e3a5f}.err{color:#b91c1c}</style></head><body>'
        '<header><strong>شركة الرافدين للخدمات</strong> | بوابة الموظفين</header>'
        + body + '</body></html>'
    )


HOME_HTML = page("الرئيسية", '<div class="box"><h2>مرحباً بكم في بوابة الموظفين</h2>'
    '<p>يرجى تسجيل الدخول للوصول إلى الخدمات الداخلية.</p><p><a href="/login">تسجيل الدخول</a></p></div>')

LOGIN_HTML = page("تسجيل الدخول", '<div class="box"><h2>تسجيل الدخول</h2>'
    '<form method="POST" action="/login"><label>اسم المستخدم</label><input name="username" autocomplete="off">'
    '<label>كلمة المرور</label><input name="password" type="password" autocomplete="off">'
    '<button type="submit">دخول</button></form></div>')

LOGIN_FAIL_HTML = page("تسجيل الدخول", '<div class="box"><h2>تسجيل الدخول</h2>'
    '<p class="err">اسم المستخدم أو كلمة المرور غير صحيحة.</p>'
    '<p><a href="/login">المحاولة مرة أخرى</a></p></div>')

ADMIN_HTML = page("لوحة الإدارة", '<div class="box"><h2>لوحة الإدارة</h2>'
    '<p class="err">الوصول مقيّد. يلزم تسجيل الدخول بحساب مدير.</p>'
    '<p><a href="/login">تسجيل الدخول</a></p></div>')

NOTFOUND_HTML = page("غير موجود", '<div class="box"><h2>الصفحة غير موجودة</h2>'
    '<p><a href="/">العودة للرئيسية</a></p></div>')


class HoneypotHandler(BaseHTTPRequestHandler):
    server_version = "NLS-Web/1.0"
    sys_version = ""

    def respond(self, status, body):
        data = json.dumps(body).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()

        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def respond_html(self, status, html):
        data = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        path = urlsplit(self.path).path

        record_event("http_request", self)

        if path == "/":
            self.respond_html(200, HOME_HTML)

        elif path == "/login":
            self.respond_html(200, LOGIN_HTML)

        elif path == "/admin":
            record_event("sensitive_path_probe", self)
            self.respond_html(401, ADMIN_HTML)

        elif path in ("/backup", "/.env", "/wp-admin"):
            record_event("sensitive_path_probe", self)
            self.respond_html(404, NOTFOUND_HTML)

        elif path == "/healthz":
            self.respond(200, {
                "status": "ok",
            })

        else:
            self.respond_html(404, NOTFOUND_HTML)

    def do_POST(self):
        path = urlsplit(self.path).path

        record_event("http_request", self)

        if path == "/login":
            record_event("login_attempt", self)
            self.respond_html(401, LOGIN_FAIL_HTML)
        else:
            self.respond_html(404, NOTFOUND_HTML)

    def log_message(self, format_string, *args):
        pass


def main():
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    logger.info(json.dumps({
        "event_type": "honeypot_start",
        "port": PORT,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }))

    server = ThreadingHTTPServer((HOST, PORT), HoneypotHandler)

    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

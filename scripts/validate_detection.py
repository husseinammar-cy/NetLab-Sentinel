import json
import time
import urllib.request
import urllib.error

HONEYPOT = "http://127.0.0.1:8089"
DASHBOARD = "http://127.0.0.1:8090"

def request(url, method="GET", data=None):
    headers = {"Content-Type": "application/json"}
    body = json.dumps(data).encode() if data else None

    req = urllib.request.Request(
        url, data=body, headers=headers, method=method
    )

    try:
        with urllib.request.urlopen(req, timeout=5) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code

print("[1] Starting local attack simulation...")

# Five login attempts
for i in range(5):
    request(
        HONEYPOT + "/login",
        "POST",
        {"username": "test", "password": "invalid"}
    )

# Three sensitive-path probes
for path in ["/admin", "/.env", "/backup"]:
    request(HONEYPOT + path)

print("[2] Simulation completed.")
print("[3] Waiting for event processing...")

time.sleep(2)

req = urllib.request.Request(
    DASHBOARD + "/api/summary",
    headers={"Cache-Control": "no-cache"}
)

with urllib.request.urlopen(req, timeout=5) as response:
    summary = json.loads(response.read())

incidents = summary.get("incidents", [])

detected = any(
    incident.get("rule") == "COMBINED_BRUTE_FORCE_AND_PROBING"
    and incident.get("status") != "RESOLVED"
    for incident in incidents
)

print("\n========== VALIDATION RESULT ==========")
print("Total events:", summary.get("total"))
print("Login attempts:", summary.get("login_attempts"))
print("Sensitive probes:", summary.get("sensitive_probes"))
print("Open incidents:", summary.get("open_incidents"))

if detected:
    print("\n[PASS] Combined attack detected successfully.")
else:
    print("\n[CHECK] Combined incident not detected.")
    print("Check Honeypot logs and Detection Engine.")
print("======================================")

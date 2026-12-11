#!/usr/bin/env python3
"""End-to-end smoke test against a running stack (docker compose up).

Usage: python3 scripts/smoke_test.py [BASE_URL]   (default http://localhost:5173)
Standard library only. Uses the demo accounts created by the seed (ENV=development);
the password is read from DEMO_ADMIN_PASSWORD or the local .env file.
"""

import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://localhost:5173").rstrip("/")
API = f"{BASE}/api/v1"


def demo_password() -> str:
    if pwd := os.environ.get("DEMO_ADMIN_PASSWORD"):
        return pwd
    env = Path(__file__).resolve().parents[1] / ".env"
    for line in env.read_text().splitlines():
        if line.startswith("DEMO_ADMIN_PASSWORD="):
            return line.split("=", 1)[1].strip()
    sys.exit("DEMO_ADMIN_PASSWORD non trovato")


PASSWORD = demo_password()
results: list[tuple[bool, str]] = []


def call(method, path, token=None, body=None, raw=False, headers=None):
    url = path if path.startswith("http") else f"{API}{path}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            payload = resp.read()
            return resp.status, (payload if raw else json.loads(payload or b"null")), resp.headers
    except urllib.error.HTTPError as err:
        payload = err.read()
        try:
            parsed = json.loads(payload)
        except ValueError:
            parsed = payload
        return err.code, parsed, err.headers


def check(cond: bool, label: str) -> None:
    results.append((cond, label))
    print(("  PASS " if cond else "  FAIL ") + label)


def login(email: str) -> dict:
    status, body, _ = call("POST", "/auth/login", body={"email": email, "password": PASSWORD})
    assert status == 200, f"login {email}: {status} {body}"
    return body


print(f"== ShieldNIS2 smoke test @ {BASE}")

print("-- health & frontend")
status, body, hdr = call("GET", f"{BASE}/", raw=True)
check(status == 200 and b'<div id="app">' in body, "frontend index servito")
check("default-src 'self'" in (hdr.get("Content-Security-Policy") or ""), "CSP presente sul frontend")
check(hdr.get("X-Frame-Options") == "DENY" and hdr.get("X-Content-Type-Options") == "nosniff",
      "X-Frame-Options / nosniff presenti")
status, _, _ = call("GET", f"{BASE}/scans/qualsiasi", raw=True)
check(status == 200, "SPA fallback per route profonde")
status, body, _ = call("GET", "http://localhost:8000/health")
check(status == 200 and body == {"status": "ok"}, "backend /health (DB raggiungibile)")

print("-- autenticazione")
status, body, _ = call("POST", "/auth/login", body={"email": "admin@demo-msp.it", "password": "sbagliata"})
check(status == 401 and body["detail"] == "Credenziali non valide", "password errata -> 401 generico")
status, _, _ = call("GET", "/me")
check(status == 401, "endpoint protetto senza token -> 401")
admin = login("admin@demo-msp.it")
tok = admin["access_token"]
status, me, _ = call("GET", "/me", tok)
check(status == 200 and me["role"] == "msp_admin" and "password_hash" not in me, "/me senza campi sensibili")
status, rotated, _ = call("POST", "/auth/refresh", body={"refresh_token": admin["refresh_token"]})
check(status == 200 and rotated["refresh_token"] != admin["refresh_token"], "refresh con rotazione")
status, _, _ = call("POST", "/auth/refresh", body={"refresh_token": admin["refresh_token"]})
check(status == 401, "riuso refresh token ruotato -> 401")
status, _, _ = call("POST", "/auth/refresh", body={"refresh_token": rotated["refresh_token"]})
check(status == 401, "reuse detection revoca l'intera famiglia di token")
tok = login("admin@demo-msp.it")["access_token"]

print("-- organizzazioni, dashboard, domini")
status, orgs, _ = call("GET", "/organizations", tok)
check(status == 200 and len(orgs) == 2, "admin MSP vede 2 PMI demo")
rossi = next(o for o in orgs if o["name"].startswith("Officine"))
bianchi = next(o for o in orgs if o["name"].startswith("Studio"))
status, dash, _ = call("GET", f"/organizations/{rossi['id']}/dashboard", tok)
check(status == 200 and dash["latest_scan"]["status"] == "completed" and len(dash["history"]) >= 3,
      f"seed: scansione completata + storico ({len(dash['history'])} punti)")
status, doms, _ = call("GET", f"/organizations/{rossi['id']}/domains", tok)
domain = doms[0]
check(status == 200 and not domain["verified"] and domain["verification_record"].startswith("shieldnis2-verify="),
      "dominio demo non verificato con record TXT")
for bad in ("http://evil.it/x", "10.0.0.1", "localhost"):
    status, _, _ = call("POST", f"/organizations/{rossi['id']}/domains", tok, {"hostname": bad})
    check(status == 422, f"dominio non valido rifiutato: {bad}")

print("-- RBAC e isolamento tenant")
client_tok = login("titolare@officine-rossi.it")["access_token"]
status, corgs, _ = call("GET", "/organizations", client_tok)
check(status == 200 and [o["id"] for o in corgs] == [rossi["id"]], "client_readonly vede solo la propria PMI")
status, _, _ = call("GET", f"/organizations/{bianchi['id']}/dashboard", client_tok)
check(status == 404, "client_readonly su altra PMI -> 404")
status, _, _ = call("POST", f"/organizations/{rossi['id']}/scans", client_tok, {"domain_id": domain["id"]})
check(status == 403, "client_readonly non può avviare scansioni -> 403")
analyst_tok = login("analista@demo-msp.it")["access_token"]
status, _, _ = call("POST", "/organizations", analyst_tok, {"name": "Test Srl"})
check(status == 403, "analyst non può creare organizzazioni -> 403")

print("-- scansione reale (worker)")
status, scan, _ = call("POST", f"/organizations/{rossi['id']}/scans", analyst_tok, {"domain_id": domain["id"]})
check(status == 202 and scan["status"] == "queued", "avvio scansione -> 202 queued")
status, _, _ = call("POST", f"/organizations/{rossi['id']}/scans", analyst_tok, {"domain_id": domain["id"]})
check(status == 409, "seconda scansione concorrente -> 409")
deadline = time.time() + 120
while time.time() < deadline:
    _, scan, _ = call("GET", f"/scans/{scan['id']}", analyst_tok)
    if scan["status"] in ("completed", "failed"):
        break
    time.sleep(2)
check(scan["status"] == "completed" and isinstance(scan["score"], int), f"scansione completata (score {scan['score']})")
status, findings, _ = call("GET", f"/scans/{scan['id']}/findings", analyst_tok)
plugins = {f["plugin"] for f in findings}
check(status == 200 and findings and all(f["nis2_article"] and f["remediation_steps"] for f in findings),
      f"{len(findings)} finding con articolo NIS2 e rimedi")
incomplete = [f["evidence"] for f in findings if f["check_id"] == "SCAN.PLUGIN.INCOMPLETE"]
check(not incomplete, f"tutti i plugin completati {sorted(plugins)}" + (f" - incompleti: {incomplete}" if incomplete else ""))
check(any(f["check_id"] == "EXPOSURE.PORTS.SKIPPED_UNVERIFIED" for f in findings),
      "port check NON eseguito su dominio non verificato")
status, filtered, _ = call("GET", f"/scans/{scan['id']}/findings?severity=low&severity=info", analyst_tok)
check(status == 200 and all(f["severity"] in ("low", "info") for f in filtered), "filtro severità multiplo")
status, pdf, hdr = call("GET", f"/scans/{scan['id']}/report.pdf", client_tok, raw=True)
check(status == 200 and pdf[:4] == b"%PDF" and "attachment" in hdr.get("Content-Disposition", ""),
      f"report PDF scaricabile dal cliente ({len(pdf)} byte)")

print("-- rate limit login (10/min per IP e per email)")
codes = [call("POST", "/auth/login", body={"email": "ratelimit@test.it", "password": "x"})[0] for _ in range(11)]
check(codes[0] in (401, 429) and codes[-1] == 429,
      f"tentativi ripetuti -> 429 ({codes})")
spoofed = call("POST", "/auth/login", body={"email": "admin@demo-msp.it", "password": "x"},
               headers={"X-Forwarded-For": "203.0.113.77"})[0]
check(spoofed == 429, "X-Forwarded-For falsificato non aggira il limite per IP")

failed = [label for ok, label in results if not ok]
print(f"\n== {len(results) - len(failed)}/{len(results)} controlli superati")
sys.exit(1 if failed else 0)

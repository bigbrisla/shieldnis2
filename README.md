# ShieldNIS2

SaaS B2B multi-tenant per MSP, consulenti di cybersecurity e PMI europee: valuta in modo
**non intrusivo** la superficie esterna dei domini, mappa i rilievi sugli obblighi tecnici
della Direttiva NIS2 (art. 21.2), calcola un **NIS2 Readiness Score (0–100)** e genera un
report PDF pronto per l'audit.

## Funzionalità

- **Multi-tenancy e RBAC**: MSP → organizzazioni (PMI) → utenti; ruoli `msp_admin`, `analyst`, `client_readonly`
- **Autenticazione**: JWT access + refresh con rotazione e reuse detection, Argon2id, TOTP predisposto
- **Scansioni asincrone** (worker ARQ su Redis), plugin non intrusivi:
  - Email: SPF, DMARC, DKIM
  - TLS: validità e scadenza del certificato, TLS 1.0/1.1, redirect HTTP → HTTPS
  - Header HTTP: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy
  - Esposizione: sottodomini da Certificate Transparency, porte critiche (solo su domini verificati)
- **Mapping NIS2**: severità, articolo, impatto in linguaggio non tecnico, rimedi passo-passo
- **Dashboard** Vue 3: gauge dello score, storico, rilievi filtrabili, avanzamento in tempo reale
- **Report PDF** con executive summary e checklist tecnica

## Avvio rapido

Requisiti: Docker con Docker Compose.

```bash
cp .env.example .env
docker compose up --build
```

- Applicazione: http://localhost:5173
- API (OpenAPI): http://localhost:8000/docs
- Account demo (solo `ENV=development`): `admin@demo-msp.it` / valore di `DEMO_ADMIN_PASSWORD`

## Test

```bash
make test                         # pytest backend
make lint                         # ruff + mypy --strict
python3 scripts/smoke_test.py     # verifica end-to-end sullo stack avviato
```

## Documentazione

Architettura, schema del database, motore di scansione, scoring, API e convenzioni:
[ARCHITECTURE.md](ARCHITECTURE.md).

## Uso responsabile

Lo scanner esegue solo controlli passivi e connessioni TCP senza payload. Il controllo delle
porte richiede la verifica della proprietà del dominio tramite record DNS TXT. Usalo solo su
domini che possiedi o per cui hai un'autorizzazione esplicita.

# ShieldNIS2 — Architettura e convenzioni

SaaS B2B multi-tenant per MSP/consulenti e PMI europee: scansioni esterne **non intrusive** dei domini, mapping dei finding agli obblighi NIS2 (Art. 21.2), **NIS2 Readiness Score (0–100)** e report PDF audit-ready.

> Fonte di verità per architettura e convenzioni. Aggiornare questo file quando cambiano schema, struttura o comandi.

---

## 1. Stack

| Livello | Tecnologia |
|---|---|
| API | Python 3.12, FastAPI, Pydantic v2, pydantic-settings |
| ORM / DB | SQLAlchemy 2.0 async (asyncpg), Alembic, PostgreSQL 16 |
| Worker / Queue | **ARQ** su Redis 7 (async-native, condivide engine e client HTTP con l'API) |
| Scanner | dnspython (async), httpx, `ssl` + `asyncio` stdlib |
| Auth | PyJWT (HS256), argon2-cffi, pyotp (TOTP predisposto) |
| PDF | ReportLab (puro Python, nessuna libreria di sistema) |
| Frontend | Vue 3 (`<script setup lang="ts">`), TypeScript strict, Vite 6, Tailwind CSS v4 (`@tailwindcss/vite`, tema in `src/style.css`), Pinia, Vue Router, axios, lucide-vue-next, vue-chartjs |
| Infra | Docker Compose: `db`, `redis`, `backend`, `worker`, `frontend` (nginx) |

Stato real-time della scansione: **polling** `GET /api/v1/scans/{id}` ogni 2s.

---

## 2. Mappa delle directory

```
.
├── ARCHITECTURE.md             # questo documento
├── docker-compose.yml          # db, redis, backend, worker, frontend (+ healthcheck)
├── .env.example                # unico template di configurazione; .env NON va committato
├── Makefile                    # up, down, logs, test, lint, migrate, seed
├── backend/
│   ├── Dockerfile              # utente non-root
│   ├── pyproject.toml
│   ├── alembic.ini
│   ├── alembic/versions/       # 0001_initial.py, 0002_user_management.py, ...
│   ├── app/
│   │   ├── main.py             # app factory, CORS, router, healthcheck
│   │   ├── core/
│   │   │   ├── config.py       # Settings (env), validazione secret in production
│   │   │   ├── security.py     # argon2, JWT access/refresh, TOTP, policy password
│   │   │   └── deps.py         # current_user (blocca must_change_password), require_role, TenantScope
│   │   ├── db/                 # base.py (DeclarativeBase, mixin), session.py
│   │   ├── models/             # partner, organization, user, refresh_token, domain, scan, finding, asset, audit_event
│   │   ├── schemas/            # Pydantic I/O (mai esporre i modelli ORM direttamente)
│   │   ├── api/v1/             # auth, me, users, organizations, domains, scans, findings, reports, dashboard
│   │   ├── services/
│   │   │   ├── nis2_catalog.py # check_id -> severity, articolo, impatto business, rimedi
│   │   │   ├── scoring.py      # NIS2 Readiness Score (funzione pura)
│   │   │   ├── scan_service.py # creazione scan, esecuzione (worker), persistenza risultati
│   │   │   ├── queue.py        # ARQ pool + client Redis condiviso
│   │   │   ├── rate_limit.py   # rate limit login (Redis, fail-open)
│   │   │   ├── domain_service.py # verifica TXT della proprietà del dominio
│   │   │   ├── user_service.py # regole gestione utenti (scope ruolo, ultimo admin, revoca token)
│   │   │   ├── audit.py
│   │   │   └── report_pdf.py   # generazione PDF
│   │   ├── scanner/
│   │   │   ├── base.py         # ScanPlugin ABC, ScanContext, FindingDraft, registry, runner
│   │   │   ├── netguard.py     # validazione hostname + anti-SSRF
│   │   │   ├── dns_client.py   # facade DNS (fallback UDP→TCP), sostituibile nei test
│   │   │   └── plugins/
│   │   │       ├── email_security.py   # SPF, DMARC, DKIM
│   │   │       ├── tls_cert.py         # certificato, scadenza, TLS 1.0/1.1, redirect HTTP->HTTPS
│   │   │       ├── http_headers.py     # HSTS, CSP, XFO, XCTO, Referrer-Policy
│   │   │       └── exposure.py         # crt.sh (fallback graceful) + TCP connect porte critiche
│   │   ├── worker/             # settings ARQ, task run_scan
│   │   └── seed.py             # dati demo idempotenti
│   └── tests/
│       ├── unit/               # plugin (DNS/HTTP mockati), scoring, netguard, security
│       └── api/                # auth, RBAC, isolamento tenant
└── frontend/
    ├── Dockerfile              # build Node 22 -> nginx-unprivileged (porta 8080)
    ├── nginx.conf              # SPA fallback, proxy /api -> backend:8000, security header (CSP, XFO, ...)
    ├── vite.config.ts          # alias @ -> src, proxy /api in dev
    └── src/
        ├── api/                # types.ts, client.ts (axios + refresh single-flight), endpoints.ts
        ├── stores/             # auth.ts, org.ts (org selezionata in localStorage), scans.ts (polling 2s)
        ├── router/             # route + guard per ruolo (meta.roles)
        ├── composables/        # format.ts (date, etichette, scoreBand), nis2.ts (titoli articoli)
        ├── views/              # LoginView, DashboardView, ScanDetailView, OrganizationsView,
        │                       # UsersView, AccountView, ChangePasswordView
        └── components/         # ScoreGauge, ScanHistoryChart, ArticleBars, FindingsTable, ScanLauncher,
                                # SeverityBadge, SeveritySwatch, StatTile, OrgSelector, BaseModal,
                                # PasswordChangeForm, TemporaryPasswordDialog, TwoFactorSettings
```

---

## 3. Modello multi-tenant e RBAC

Gerarchia: **Partner (MSP)** → **Organization (PMI)** → **Users**.

| Ruolo | Scope | Permessi |
|---|---|---|
| `msp_admin` | tutte le org del proprio partner | CRUD org, domini, utenti; avvio scansioni; report |
| `analyst` | tutte le org del proprio partner | lettura, gestione domini, avvio scansioni, report |
| `client_readonly` | solo la propria organization | sola lettura (dashboard, finding, report) |

- Ogni accesso a dati passa da `TenantScope` (`core/deps.py`), che filtra per `partner_id` o `organization_id`.
- Risorsa fuori scope ⇒ **404** (non 403) per non rivelarne l'esistenza.
- JWT: access token 15 min, refresh token 7 giorni **con rotazione** (`jti` salvato in `refresh_tokens`, revocato a ogni uso/logout). Riuso di un refresh revocato ⇒ revoca di tutti i token dell'utente.
- TOTP: `POST /auth/totp/enroll` + `/auth/totp/verify`; se `totp_enabled`, il login richiede `otp`. Disattivazione con `/auth/totp/disable` (password + codice).

### Gestione utenti
- Solo `msp_admin`, sempre nel proprio partner (`TenantScope.get_managed_user`, fuori scope ⇒ 404). Un `client_readonly` deve avere un'org del partner; i ruoli staff hanno `organization_id = NULL`.
- Creazione e reset password generano una **password temporanea** mostrata una sola volta e impostano `must_change_password`: finché è attivo, ogni endpoint autenticato tranne `/me` e `/auth/password` risponde **403 `password_change_required`** e il frontend forza `/change-password`.
- Policy password (`core/security.py::check_password_policy`): 12–128 caratteri, almeno 4 caratteri distinti, non in lista comune, non contiene la parte locale dell'email.
- `POST /auth/password`: verifica la password attuale (rate limit), revoca tutti i refresh token e restituisce una nuova coppia di token.
- Regole (`services/user_service.py`, violazione ⇒ 409): nessun admin cambia il proprio ruolo, si disattiva o si reimposta la password da qui; deve restare almeno un `msp_admin` attivo. Disattivazione, reset password e reset 2FA revocano i refresh token (l'access token in corso viene rifiutato perché l'utente risulta inattivo).

---

## 4. Schema relazionale (PostgreSQL 16)

Convenzioni: PK `UUID` (`gen_random_uuid()`), `created_at`/`updated_at` `timestamptz` su tutte le tabelle, enum come `VARCHAR` + CHECK (più semplici da migrare), FK con `ON DELETE` esplicito.

```
partners
  id PK, name, slug UNIQUE

organizations
  id PK, partner_id FK->partners (CASCADE), name, vat_number NULL, sector NULL,
  nis2_entity_type CHECK IN ('essential','important','out_of_scope')

users
  id PK, partner_id FK->partners (CASCADE), organization_id FK->organizations NULL (CASCADE),
  email UNIQUE (lowercase), password_hash, full_name,
  role CHECK IN ('msp_admin','analyst','client_readonly'),
  is_active, must_change_password, totp_secret NULL, totp_enabled, last_login_at NULL
  CHECK (role <> 'client_readonly' OR organization_id IS NOT NULL)

refresh_tokens
  id PK, user_id FK->users (CASCADE), jti UNIQUE, expires_at, revoked_at NULL

domains
  id PK, organization_id FK->organizations (CASCADE), hostname, verified BOOL,
  verification_token, verified_at NULL
  UNIQUE (organization_id, hostname)

scans
  id PK, organization_id FK (CASCADE), domain_id FK->domains (CASCADE), triggered_by FK->users NULL (SET NULL),
  status CHECK IN ('queued','running','completed','failed'), progress INT 0..100,
  score INT NULL, severity_counts JSONB, error TEXT NULL, started_at NULL, finished_at NULL
  INDEX (organization_id, created_at DESC)

findings
  id PK, scan_id FK->scans (CASCADE), plugin, check_id, title,
  severity CHECK IN ('critical','high','medium','low','info'),
  nis2_article, nis2_article_title, business_impact TEXT, remediation_steps JSONB (list[str]),
  evidence JSONB, asset
  INDEX (scan_id, severity)

assets
  id PK, organization_id FK (CASCADE), domain_id FK (CASCADE),
  kind CHECK IN ('subdomain','open_port'), value, first_seen, last_seen
  UNIQUE (domain_id, kind, value)

audit_events
  id PK, user_id FK NULL (SET NULL), organization_id NULL, action, details JSONB
  (colonna `details`: `metadata` è un nome riservato da SQLAlchemy declarative)
```

---

## 5. Motore di scansione

- **Plugin**: `class ScanPlugin(ABC)` con `name`, `timeout_s`, `async def run(ctx: ScanContext) -> list[FindingDraft]`. Registrazione tramite registry in `scanner/base.py`; integrazioni future (`nuclei`, `subfinder`) = nuovo plugin che wrappa il binario, senza toccare il runner.
- **Runner**: `asyncio.gather` dei plugin, ognuno in `asyncio.wait_for`. Timeout/eccezione di un plugin ⇒ finding `info` `SCAN.PLUGIN.INCOMPLETE`, la scansione prosegue. `progress` aggiornato per plugin completato.
- **Plugin MVP**:
  1. `email_security`: SPF (assente, `+all`/`?all`, >10 lookup), DMARC (assente, `p=none|quarantine|reject`, `rua`), DKIM su selettori comuni (`default`, `google`, `selector1`, `selector2`, `k1`, `mail`, `dkim`, ...).
  2. `tls_cert`: validità catena, giorni a scadenza (≤0 critical, ≤14 high, ≤30 medium), hostname mismatch, accettazione TLS 1.0/1.1, redirect HTTP→HTTPS.
  3. `http_headers`: HSTS (presenza, `max-age` ≥ 15552000), CSP, X-Frame-Options (o `frame-ancestors`), X-Content-Type-Options `nosniff`, Referrer-Policy.
  4. `exposure`: sottodomini da crt.sh (timeout, errore ⇒ finding info, nessun fallimento); TCP connect-only su 21, 22, 23, 25, 445, 3389, 5432, 6379, 27017 (timeout 3s, concorrenza limitata, nessun payload).
- **Catalogo NIS2** (`services/nis2_catalog.py`): ogni `check_id` (es. `EMAIL.DMARC.POLICY_NONE`) ha severity, `nis2_article`, titolo articolo, `business_impact` in italiano non tecnico e `remediation_steps` passo-passo. I plugin non scrivono testi: emettono `check_id` + evidence.
- **Mapping articoli** (Art. 21.2 Dir. UE 2022/2555):
  - email/spoofing → 21.2.g (igiene informatica) / 21.2.j (comunicazioni protette)
  - certificati, TLS, HSTS, redirect → 21.2.h (crittografia)
  - security header → 21.2.e (sicurezza in acquisizione, sviluppo e manutenzione)
  - servizi esposti, superficie d'attacco → 21.2.a (analisi dei rischi) / 21.2.i (controllo accessi: RDP, SMB, DB)

### Guardrail di sicurezza dello scanner
- `netguard.py`: hostname validato (RFC 1123, niente IP, porte, path); ogni IP risolto deve essere pubblico (blocco private, loopback, link-local, CGNAT 100.64/10, multicast, riservati, IPv6 ULA).
- Port check TCP **solo su domini `verified`** (TXT `shieldnis2-verify=<token>`), salvo `SCAN_REQUIRE_DOMAIN_VERIFICATION=false` (solo sviluppo). I check passivi (DNS, HTTP, CT) girano sempre.
- DNS dello scanner (`scanner/dns_client.py`): resolver configurabili via `SCAN_DNS_NAMESERVERS` (vuoto = sistema) con **fallback automatico UDP → TCP**: alcune reti aziendali bloccano il DNS su UDP, e il DNS interno di Docker Desktop è lento sulle risposte TXT. I lookup DKIM usano una concorrenza limitata (4); un errore su un singolo selettore non fa fallire il plugin.
- Il TLS e il port check si connettono all'**IP già validato** da netguard (con SNI = hostname), non a un nome risolto di nuovo: questo limita il DNS rebinding.
- User-Agent dello scanner generico e identificabile (`ShieldNIS2-Scanner/0.1`), nessun brute force, nessun payload di exploit.

---

## 6. NIS2 Readiness Score

Funzione pura `services/scoring.py::compute_score(findings) -> int`:

```
penalità: critical 25 · high 12 · medium 5 · low 2 · info 0
score = max(0, 100 − Σ penalità)
se ≥1 critical: score = min(score, 49)
se ≥1 high:     score = min(score, 79)
```
Fasce UI: 0–49 rosso "Non conforme", 50–79 ambra "Parzialmente pronto", 80–100 verde "Buona readiness".

---

## 7. API (`/api/v1`)

| Metodo | Path | Ruoli |
|---|---|---|
| POST | `/auth/login`, `/auth/refresh`, `/auth/logout` | pubblico / autenticato |
| POST | `/auth/totp/enroll`, `/auth/totp/verify`, `/auth/totp/disable` | autenticato |
| POST | `/auth/password` | autenticato (anche con `must_change_password`) |
| GET | `/me` | tutti |
| GET/POST | `/users` (`?organization_id=`) | msp_admin |
| PATCH | `/users/{id}` (nome, ruolo, org, `is_active`) | msp_admin |
| POST | `/users/{id}/reset-password`, `/users/{id}/reset-2fa` | msp_admin |
| GET/POST | `/organizations` | GET tutti · POST msp_admin |
| GET/POST | `/organizations/{id}/domains` | GET tutti · POST msp_admin, analyst |
| POST | `/domains/{id}/verify` | msp_admin, analyst |
| POST | `/organizations/{id}/scans` (202) | msp_admin, analyst |
| GET | `/organizations/{id}/scans`, `/scans/{id}` | tutti |
| GET | `/scans/{id}/findings?severity=&article=&q=` | tutti |
| GET | `/scans/{id}/report.pdf` | tutti |
| GET | `/organizations/{id}/dashboard` | tutti |

Errori: formato `{"detail": "..."}`; 401 token mancante/scaduto, 404 fuori scope, 403 `password_change_required`, 409 scansione già in corso sullo stesso dominio / email duplicata / regola utenti violata, 422 password non conforme, 429 rate limit login.

---

### Note di deploy (production)
- `ENV=production`: la guardia in `core/config.py` impedisce l'avvio con valori di esempio; gli errori di validazione non stampano gli input (`hide_input_in_errors`).
- IP client: nginx **sovrascrive** `X-Forwarded-For` con `$remote_addr` e il backend si fida del proxy (`FORWARDED_ALLOW_IPS`). In production **non pubblicare la porta 8000**: l'API va raggiunta solo tramite il reverse proxy, altrimenti l'header è falsificabile e il rate limit per IP aggirabile.
- HSTS va impostato sul reverse proxy che termina TLS (nginx interno serve HTTP).
- `/docs` è disabilitato in production.

## 8. Convenzioni di codice

**Python**
- `ruff` (lint + format) e `mypy --strict`; type hints ovunque; async end-to-end (niente I/O bloccante nell'event loop).
- Router sottili: validazione + autorizzazione, la logica sta in `services/`.
- Schemi Pydantic v2 con `ConfigDict(from_attributes=True)`; mai restituire modelli ORM.
- Configurazione solo da env via `core/config.py`. **Nessun secret nel codice.** In `ENV=production` l'app non parte se `JWT_SECRET` < 32 caratteri o se restano valori di default.
- Test: `pytest` + `pytest-asyncio`; nessuna chiamata di rete reale nei test (DNS con `tests/fakes.FakeDns`, HTTP con `respx`). Coda e rate limiter vengono sostituiti tramite `app.dependency_overrides`.
- Async SQLAlchemy: niente lazy load implicito. `Scan.domain` è `lazy="joined"`; i figli si aggiungono con `db.add_all(...)` e FK esplicita, non assegnando collezioni non caricate. `dict(result)` va fatto su `result.tuples().all()`.

**TypeScript / Vue**
- `strict: true`, `<script setup lang="ts">`, componenti PascalCase, store Pinia setup-style, tipi API in `src/api/types.ts`.
- Token di accesso in memoria, refresh token in `localStorage` (MVP; da migrare a cookie httpOnly).
- Icone solo da `lucide-vue-next`. I colori di severità/stato sono riservati (`--color-status-*` in `style.css`) e vanno **sempre** accompagnati da icona + etichetta (`SeverityBadge`, `ScoreGauge`); serie dati singola = `--color-series`. Il testo usa sempre i colori testo, mai il colore della serie.
- Grafici: un solo asse, nessuna legenda per serie singola, tooltip con crosshair, toggle "Tabella" come vista accessibile.
- Il frontend chiama sempre `/api/v1` relativo (stessa origine): in Docker lo instrada nginx, in dev il proxy di Vite. Le mappe `NIS2_ARTICLES` e `scoreBand` rispecchiano il backend: aggiornarle insieme.

**Generali**
- Testi UI e report in italiano; identificativi e codice in inglese.
- Commit convenzionali (`feat:`, `fix:`, `chore:`, `test:`, `docs:`).

---

## 9. Comandi

```bash
# Avvio completo (migrazioni + seed automatici all'avvio del backend)
cp .env.example .env
docker compose up --build

# Test e qualità backend (i test API creano e usano il DB `<POSTGRES_DB>_test`)
make test        # = docker compose run --rm backend pytest -q -p no:cacheprovider
make lint        # ruff + mypy --strict

# Smoke test end-to-end sullo stack avviato (31 controlli: auth, RBAC, tenant, scansione reale, PDF, rate limit, header)
python3 scripts/smoke_test.py            # azzera prima i contatori: redis-cli --scan --pattern 'ratelimit:*' | xargs redis-cli del

# Migrazioni
docker compose exec backend alembic revision --autogenerate -m "descrizione"
docker compose exec backend alembic upgrade head

# Seed manuale (idempotente)
docker compose exec backend python -m app.seed

# Frontend in sviluppo locale (hot reload su :5173, con il backend Docker attivo su :8000)
docker compose stop frontend
cd frontend && npm install && npm run dev
npm run type-check && npm run build
```

- Frontend: http://localhost:5173 (nginx in Docker) · API docs: http://localhost:8000/docs · porte esposte solo su 127.0.0.1
- Account demo (solo `ENV=development`): `admin@demo-msp.it` / password da `DEMO_ADMIN_PASSWORD` in `.env` (default di esempio `DemoPass123!`). Il seed crea 1 MSP (`admin@`, `analista@demo-msp.it`), 2 PMI e un utente `client_readonly` (`titolare@officine-rossi.it`), tutti con la stessa password demo. Per Officine Rossi crea 3 scansioni storiche completate, con finding sintetici marcati `evidence.demo=true` (nessun accesso alla rete).
- I domini demo sono `example.com` / `example.org` (domini IANA riservati alla documentazione) e restano **non verificati**: una scansione reale lanciata dalla UI esegue solo i controlli passivi, mai il port check.

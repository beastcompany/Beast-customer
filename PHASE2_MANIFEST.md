# BEAST MONEY TRANSFER — Phase 2 Manifest

**Scope:** Controlled ~1-week test platform uniting the **BEAST Customer App** (Cloudflare Pages) and **BEAST Owner Panel** (Render) on one shared Express + Neon PostgreSQL backend operating **exclusively with simulated test funds** (zero real money rails, deposits, or provider integrations).

**Safety Boundaries Enforced:** No live database migrations executed, no GitHub commits/pushes made, no Render/Cloudflare deployments triggered, and no `/app/applet` workspace or `phase1/` artifact files modified.

---

## 1. Deliverable Inventory & Repository Mapping

Copy each generated file below into its corresponding target path in `beastcompany/Beast-customer`:

| Artifact Path (under `phase2/`) | Target Path in Repo | Bytes | Purpose |
|---|---|---:|---|
| `server/database/migrations/004_phase2_platform_ledger.sql` | `server/database/migrations/004_phase2_platform_ledger.sql` | 14,333 | Admin RBAC, TOTP/Owner-Key/WebAuthn tables, idempotency records, dual-approval workflows, `SIM-TREASURY-*` accounts, funding requests, security alerts, `security_settings`, and hash-chained `audit_logs` columns. |
| `server/.env.example` | `server/.env.example` | 1,302 | Required server environment variable keys (no real secrets stored). |
| `server/src/auditService.js` | `server/src/auditService.js` | 6,782 | Parameterized hash-chained audit writer (`pg_advisory_xact_lock`), `verifyAuditChain`, `redactDetails`, and `createSecurityAlert`. |
| `server/src/ledger.js` | `server/src/ledger.js` | 38,326 | Integer minor-unit math (`parseMajorToMinor`, `formatMinorToMajor`, `dbNumericToMinor`), idempotent wrapper (`runIdempotent`), double-entry simulated funding (`SIM-TREASURY-*`), same-currency zero-fee P2P transfer with PIN verification + lockout + deterministic locking, and dual-approved reversals. |
| `server/src/adminSecurity.js` | `server/src/adminSecurity.js` | 26,899 | 5-role RBAC permission matrix, scrypt passphrase & peppered Owner Key hashing, AES-256-GCM TOTP encryption + RFC 6238 verification, HMAC challenge tickets, pure-Node CBOR + ECDSA/RSA WebAuthn verification, idle-timeout middleware, and `428 STEP_UP_REQUIRED` enforcement. |
| `server/src/walletRoutes.js` | `server/src/walletRoutes.js` | 15,312 | Customer wallet endpoints (`/api/wallet/overview`, `/recipient`, `/transfer`, `/transactions`, `/transactions/:reference`). |
| `server/src/adminAuthRoutes.js` | `server/src/adminAuthRoutes.js` | 54,979 | Root OWNER bootstrap (`/bootstrap-status`, `/bootstrap/start`, `/bootstrap/complete`), invites (`/invites`, `/invites/:token/info`, `/invites/claim`), 4-factor login (`/login/passphrase`, `/login/totp`, `/login/owner-key`, `/login/webauthn*`), `/me`, `/step-up`, `/sessions`, secret rotation, and WebAuthn enrollment. |
| `server/src/adminRoutes.js` | `server/src/adminRoutes.js` | 67,614 | RBAC-gated admin endpoints (`/overview`, `/customers*`, `/reveal-pii`, `/wallets*`, `/funding`, `/transactions*`, `/export.csv`, `/reverse`, `/approvals*`, `/audit*`, `/alerts*`, `/staff*`, `/security-settings*`, `/emergency`). |
| `server/src/auth.js` | `server/src/auth.js` | 31,723 | Customer registration/login (Country + Phone + Password), server-side `BEAST-######` sequence allocation, HMAC-scrypt PIN storage, manual National ID validation (no camera scanning/images), and wallet/ledger account provisioning on registration. |
| `server/src/server.js` | `server/src/server.js` | 7,254 | Express server wiring `/api/*`, CORS + CSRF Origin/`Sec-Fetch-Site` guard, CSP headers, `/shared`, `/customer`, and `/owner`. |
| `public/shared/beast-api.js` | `public/shared/beast-api.js` | 8,803 | Shared same-origin `/api/*` client with `credentials: 'same-origin'`, `Idempotency-Key` helper, and full `auth`, `wallet`, `adminAuth`, and `admin` namespaces. |
| `functions/api/[[path]].js` | `functions/api/[[path]].js` | 5,286 | Cloudflare Pages first-party `/api/*` reverse proxy stripping upstream `Domain=` cookie attributes and blocking cross-site mutations. |
| `public/customer/sw.js` | `public/customer/sw.js` | 714 | Updated Customer Service Worker (`beast-shell-v4`) avoiding caching `/api/*` or HTML auth/wallet state. |
| `public/owner/sw.js` | `public/owner/sw.js` | 608 | Owner Panel Service Worker (`beast-owner-shell-v2`) excluding HTML and `/api/*` from cache. |
| `public/customer/index.html` | `public/customer/index.html` | 267,810 | Preserves original BEAST branding, CSS, 10-country auth, and `TRAVEL_APP_HTML`; integrates live simulated wallet balance, `BEAST_API` recipient verification, currency-exponent P2P transfer with review modal & receipt, live filters/statements, and `PROTOTYPE / NOT CONNECTED` labels for Phase 3–5 tabs. |
| `public/owner/index.html` | `public/owner/index.html` | 97,559 | Replaces client-side demo auth/role preview with real server authentication (bootstrap, invite claim, passphrase, TOTP, Owner Key, WebAuthn), `428` step-up modal retry, server-synced idle timer, live dashboard/funding/approvals/ledger/wallets/audit/alerts/customers/KYC/staff/vault/emergency controls, and Phase 3–5 roadmap disclosure. |

### Unchanged Repository Files
Keep these original / Phase 1 repository files unchanged:
- `server/package.json` and lockfile
- `server/src/db.js`, `server/src/migrate.js`
- `server/database/migrations/001_*`, `002_*`, `003_*`
- Customer & Owner `manifest.webmanifest` and PNG icon assets (`icon-192.png`, `icon-512.png`, etc.)

---

## 2. Server-Enforced 5-Role RBAC Matrix

Enforced strictly on the server in `server/src/adminSecurity.js` (`hasPermission`, `requirePermission`) and `server/src/adminRoutes.js`:

| Role | Granted Capabilities | Explicit Restrictions |
|---|---|---|
| **OWNER** | Full wildcard (`*`): customer PII reveal (with step-up + 8+ char reason + 30s UI auto-mask), emergency pause/lockdown switches, staff invites, role-change requests, immediate staff revocation, security threshold change requests, auto-executed simulated funding within limits, peer approvals. | Cannot approve own dual-approval requests; cannot change own role; cannot revoke last active OWNER; policy & role changes require a 2nd OWNER to approve. |
| **FINANCE** | `dashboard.view`, `customers.view`, `wallets.view`, `treasury.view`, `tx.view`, `tx.export`, `funding.view`, `funding.request`, `funding.approve_peer`, `reversals.request`, `reversals.approve_peer`, `approvals.view`. | Cannot auto-execute funding (always queues dual approval), cannot approve own requests, cannot reveal full phone PII, cannot freeze wallets or change staff/emergency settings. |
| **COMPLIANCE** | `dashboard.view`, `customers.view`, `customers.restrict`, `kyc.update`, `wallets.view`, `wallets.freeze`, `tx.view`, `shield.view`, `shield.act`, `audit.view`, `alerts.view`, `alerts.act`, `approvals.view`, `compliance.view`. | Cannot issue simulated funding, cannot export CSV, cannot reveal unmasked phone PII, cannot manage staff or emergency controls. |
| **SUPPORT** | `dashboard.view`, `customers.view` (masked PII only), `wallets.view`, `tx.view`, `support.view`. | Read-only operational support; cannot suspend accounts, update KYC, freeze wallets, issue/reverse funds, or view audit logs/treasury totals. |
| **DEVELOPER** | `dashboard.view` (health-only `DEVELOPER` scope), `system.view`, `health.view`. | Restricted server-side: `/api/admin/overview` omits customer counts, balances, wallets, and transfers. No customer, funding, transaction, or audit access. |

---

## 3. Double-Entry Simulated Ledger Architecture

- **No Real Money Rails:** Every transfer and treasury credit carries `environment = 'simulated_test'`. Customer deposits/withdrawals via mobile money/banks remain excluded and labeled **Prototype / Not Connected (Phase 3–5)**.
- **Zero-Sum Double-Entry Postings:** Every simulated funding debits `SIM-TREASURY-<CUR>` and credits `CUST-<user>-<CUR>`; every P2P transfer debits sender and credits receiver in exact integer minor units (`minor_unit_exponent`: `KES:2`, `TZS:2`, `UGX:0`, `RWF:0`, etc.). Reversals post compensating inverse journal entries (`simulated_reversal`).
- **Concurrency & Replay Protection:** Wallets lock in sorted UUID order (`SELECT ... FOR UPDATE`), `runIdempotent` enforces single execution per `(user_id, operation, idempotency_key)` with `409 IDEMPOTENCY_CONFLICT` on mismatched payloads, and wrong transfer PIN attempts increment `pin_failed_attempts` outside the ledger rollback boundary.

---

## 4. Deployment & Operations Runbook (Render + Neon + Cloudflare)

1. **Configure Render Environment Variables:**
   Copy keys from `phase2/server/.env.example` into your Render service environment:
   - `DATABASE_URL` (Neon connection string with SSL)
   - `NODE_ENV=production`
   - `ALLOWED_ORIGINS=https://beast-customer.pages.dev,https://beast-money-transfer-f0iy.onrender.com`
   - `BEAST_JWT_SECRET`, `BEAST_PIN_SECRET`, `BEAST_ADMIN_TOTP_KEY`, `BEAST_OWNER_KEY_PEPPER` (each random 32+ chars)
   - `BEAST_ADMIN_BOOTSTRAP_SECRET` (random 24+ chars — remove or keep offline after Owner bootstrap)
2. **Run Database Migrations on Neon:**
   Ensure Migrations `001` through `004_phase2_platform_ledger.sql` are applied (`npm run migrate` inside `server/` or execute `004_phase2_platform_ledger.sql` against Neon).
3. **Deploy Backend & Owner Panel (Render) + Customer App (Cloudflare Pages):**
   - Push the updated files to `main` on GitHub (`beastcompany/Beast-customer`), letting Render deploy `server/` + `public/owner/` + `public/shared/` and Cloudflare Pages deploy `public/customer/`, `public/shared/`, and `functions/api/[[path]].js`.
4. **Bootstrap the Root OWNER Account:**
   - Open `https://beast-money-transfer-f0iy.onrender.com/owner/`.
   - Because zero active `OWNER` rows exist, the server-gated **Root OWNER Bootstrap** screen appears.
   - Enter `BEAST_ADMIN_BOOTSTRAP_SECRET`, Owner email, display name, strong passphrase (`>=12` chars with 3 classes or `>=18` chars), and Owner Security Key (`>=16` chars with 3 classes), then scan/enter the generated TOTP secret and confirm with a 6-digit authenticator code.
5. **Invite Testing Team Members:**
   - Sign in as OWNER -> open **Staff & Invites** -> create single-use 48-hour invite links for `FINANCE`, `COMPLIANCE`, `SUPPORT`, `DEVELOPER`, or a co-`OWNER` (required if testing dual-OWNER approvals for role changes or security threshold updates).

---

## 5. Verification Summary

### Verified Locally (Passed)
- **JS Syntax (`node --check`):** Passed across all 12 Phase 2 `.js` deliverables (`server/src/*.js`, `public/shared/beast-api.js`, `functions/api/[[path]].js`, `public/customer/sw.js`, `public/owner/sw.js`).
- **Inline HTML Script Compilation (`vm.Script`):** Passed for all inline `<script>` blocks inside `phase2/public/customer/index.html` and `phase2/public/owner/index.html`.
- **Behavioral & Security Unit Suite (`node --test`, 6/6 subtests passed against real Phase 2 modules with mocked SQL client/fetch):**
  1. HTML safety invariants (no `localStorage` Owner auth, no `#roleSel`, no `idFrontImage`/`getUserMedia`, valid `connect-src 'self'`, `TRAVEL_APP_HTML` preserved).
  2. Minor-unit precision (`UGX` exp `0` decimal rejection, `KES` exp `2` exact parsing/formatting).
  3. Audit log PII redaction (`pin`, `ownerKey`, `national_id`) and SHA-256 chain verification + tamper detection.
  4. Double-entry simulated funding (`SIM-TREASURY-KES` -> customer wallet), wrong-PIN increment (`401 PIN_INVALID`), P2P transfer, idempotent replay (`idempotentReplay: true`), conflicting key (`409 IDEMPOTENCY_CONFLICT`), transfer reversal balance restoration, and zero-sum posting verification (`debits === credits`).
  5. 5-role RBAC permission matrix, `428 STEP_UP_REQUIRED` enforcement, and real ECDSA P-256 CBOR WebAuthn attestation + assertion signature verification (including challenge mismatch rejection).
  6. Cloudflare `functions/api/[[path]].js` path-validation (`404`), `sec-fetch-site: cross-site` block (`403`), and upstream `Set-Cookie` `Domain=` stripping.

### Pending Live Deployment Verification
- Live Neon PostgreSQL migration execution (`004_phase2_platform_ledger.sql`) and live Express route end-to-end calls against real `pg` + `express`.
- End-to-end browser testing on live Render (`https://beast-money-transfer-f0iy.onrender.com/owner/`) and Cloudflare Pages (`https://beast-customer.pages.dev/customer/`) with real `Set-Cookie` proxy behavior and hardware WebAuthn passkeys.

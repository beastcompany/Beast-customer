# BEAST MONEY TRANSFER — AI PROJECT HANDOVER

Generated: Thu Nov 26 18:36:01 EAT 2026
Project directory: /data/data/com.termux/files/home/beast
Environment: Android Termux, Node.js

## INSTRUCTIONS FOR THE NEXT AI

Continue the existing BEAST project. Do not rebuild it from scratch.
Preserve existing interfaces and features unless changes are requested.
Use small, safe, copy-paste Termux commands.
Back up files before editing.
Never request or expose .env credentials.
Do not claim simulated money is real.

## PROJECT GOAL

BEAST is intended to be a multi-country money transfer platform.
Customers register independently and access private database-backed accounts.
Each customer has a database wallet.
A private owner panel will manage and monitor the platform.
Real-money operations must remain disabled until security, compliance and provider integrations are complete.

## COMPLETED WORK

- Project structure created.
- Neon PostgreSQL database configured.
- Database connection verified previously.
- Financial core migration 001 created and applied.
- Ten countries and currencies configured.
- Backend Express server created.
- Backend authentication module server/src/auth.js created.
- Registration, login, session lookup and logout endpoints implemented.
- Customer wallet creation included in registration transaction.
- Auth router connected in server/src/server.js.
- Customer and owner static routes configured.
- Customer authentication frontend patch was tested for syntax and HTTP serving.
- Previous customer interface and shared API client were subsequently restored from backup.

## IMPORTANT CURRENT STATE

The customer frontend authentication patch is NOT currently installed.
The shared API client was also restored to its earlier version.
The backend authentication module remains in the project.
Actual customer registration has NOT yet been fully tested end-to-end.
Do not assume the customer frontend is currently database-connected.
The last known customer backup is backups/customer-auth-20261126-180817.

## CUSTOMER REQUIREMENTS

- Restore identity card field and upload/camera option.
- Restore name scanner button, with manual name correction.
- Show a review/confirmation screen before account creation.
- Issue short sequential BEAST customer numbers beginning 000001.
- Generate numbers safely on the server/database.
- Create a real database wallet for each customer.
- Load actual customer account data after login.
- Customers must only see their own private records.
- Remove fake sample names, balances, transactions and account numbers.
- Do not store ID images or sensitive identity data insecurely.

## OWNER PANEL REQUIREMENTS

- Connect private owner panel to central database.
- Show customers, wallets, transfers and account activity.
- Add secure owner authentication and role permissions.
- Never display passwords, PINs or authentication secrets.
- Add audit logs.

## FINANCIAL SAFETY

No real deposits, withdrawals, transfers or payment-provider settlement are currently approved.
Keep financial actions disabled until secure ledger APIs, authorization, reconciliation, compliance and licensed provider integrations are complete.

## PROJECT FILES

- [FOUND] server/src/server.js
- [FOUND] server/src/auth.js
- [FOUND] server/src/db.js
- [FOUND] public/customer/index.html
- [FOUND] public/shared/beast-api.js
- [FOUND] public/owner/index.html
- [FOUND] server/database/migrations/001_financial_core.sql

## BACKUPS

backups/customer-auth-20261126-174015/beast-api.js
backups/customer-auth-20261126-174015/customer-index.html
backups/customer-auth-20261126-174015/server.js
backups/customer-auth-20261126-180626/beast-api.js
backups/customer-auth-20261126-180626/customer-index.html
backups/customer-auth-20261126-180817/beast-api.js
backups/customer-auth-20261126-180817/customer-index.html
backups/customer-before-real-accounts-20261126-173306/beast-api.js
backups/customer-before-real-accounts-20261126-173306/index.html
backups/pre-api-connection-20261126-170101/customer-index.html
backups/pre-api-connection-20261126-170101/owner-index.html
backups/pre-api-connection-20261126-170101/server.js
backups/pre-upgrade-20261126-151829/customer-index.html
backups/pre-upgrade-20261126-151829/db.js
backups/pre-upgrade-20261126-151829/index.html
backups/pre-upgrade-20261126-151829/owner-index.html
backups/pre-upgrade-20261126-151829/package.json
backups/pre-upgrade-20261126-151829/schema.sql
backups/pre-upgrade-20261126-151829/server.js

## SERVER HEALTH

{"success":true,"application":"BEAST MONEY TRANSFER","status":"running","database":"connected"}

## API CLIENT CURRENT CONTENT

```javascript
(function () {
  'use strict';

  const API_BASE = '/api';

  async function request(endpoint, options = {}) {
    const path = String(endpoint).replace(/^\/+/, '');
    const url = new URL(API_BASE + '/' + path, window.location.origin);

    if (url.origin !== window.location.origin ||
        !url.pathname.startsWith(API_BASE + '/')) {
      throw new Error('Invalid BEAST API endpoint');
    }

    const headers = new Headers(options.headers || {});
    headers.set('Accept', 'application/json');

    let body = options.body;

    if (body && typeof body !== 'string' &&
        !(body instanceof FormData)) {
      headers.set('Content-Type', 'application/json');
      body = JSON.stringify(body);
    }

    const response = await fetch(url, {
      ...options,
      headers,
      body,
      credentials: 'same-origin'
    });

    const result = await response.json().catch(() => ({}));

    if (!response.ok) {
      throw new Error(result.message || 'BEAST API request failed');
    }

    return result;
  }

  window.BEAST_API = Object.freeze({
    baseUrl: API_BASE,
    request,
    health: () => request('health')
  });

  console.info('BEAST API client loaded');
})();
```

## AUTHENTICATION ROUTES

153:router.get('/countries', async (req, res, next) => {
168:router.post('/register', async (req, res, next) => {
272:router.post('/login', async (req, res, next) => {
356:router.get('/me', authenticate, async (req, res, next) => {
385:router.post('/logout', async (req, res, next) => {

## SERVER ROUTE CONNECTIONS

8:import authRouter from './auth.js';
44:app.use('/api/auth', authRouter);

## GIT STATUS

Git is not configured for this project.

## NEXT TASK

Resume by examining the restored customer registration screen and backend auth response.
Then implement the requested ID card, scanner, review screen and sequential BEAST number.
Do not repeat broad inspections or rebuild existing project files.

## SECURITY WARNING

This handover intentionally excludes .env, database URLs, passwords, tokens and private keys.
Never share those secrets with another AI.

## BUILD ROADMAP (agreed priority order)

### Phase 1 - Customer registration and account opening
- Generate short sequential BEAST numbers starting with 000001
- Connect registration and login fully to the database
- Automatically create a wallet for each registered customer
- Test registration, login, logout and account recovery

### Phase 2 - Customer dashboard
- Display actual customer name, phone and BEAST number
- Display actual database wallet balance
- Display real account activity and transaction history
- Ensure customers can only access their own information
- Remove all fake balances, identities and transaction records
- Complete customer profile and account settings

### Phase 3 - Owner panel
- Connect the private owner panel to the database
- Build secure owner login
- Display registered customers, wallets, balances
- Display transfers, deposits and withdrawals
- Display agents and merchants
- Add account management and activity monitoring
- Add owner permissions and audit logs

### Phase 4 - Money movement
- Build deposit and withdrawal workflows
- Integrate mobile money and banking providers
- Implement exchange rates and currency conversion
- Add transaction PIN and authorization security
- Add transaction reconciliation and fraud monitoring

### Phase 5 - Security and compliance
- Phone number verification
- Identity verification and KYC
- Anti-money-laundering controls
- Data protection and privacy
- Secure owner access and account recovery
- Complete regulatory and payment-provider approvals

### Phase 6 - Testing and launch
- Test with multiple independent customers
- Test customer privacy and security
- Test owner access and reporting
- Test all supported countries and currencies
- Fix bugs and performance problems
- Deploy the public customer application
- Launch after required approvals

### RULES FOR EVERY PHASE
- Work on public/customer/index.html and server/src/ (the live app), NOT the old prototype
- Back up every file to ~/beast/backups/<name>-<timestamp>/ before modifying
- Avoid backslashes in pasted patch scripts (Termux strips them)
- Never launch with simulated balances or fake transactions still active

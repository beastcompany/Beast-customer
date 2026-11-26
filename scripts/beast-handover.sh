#!/data/data/com.termux/files/usr/bin/bash

cd ~/beast || exit 1

OUT="BEAST_AI_HANDOVER.md"

{
echo "# BEAST MONEY TRANSFER — AI PROJECT HANDOVER"
echo
echo "Generated: $(date)"
echo "Project directory: $PWD"
echo "Environment: Android Termux, Node.js"
echo
echo "## INSTRUCTIONS FOR THE NEXT AI"
echo
echo "Continue the existing BEAST project. Do not rebuild it from scratch."
echo "Preserve existing interfaces and features unless changes are requested."
echo "Use small, safe, copy-paste Termux commands."
echo "Back up files before editing."
echo "Never request or expose .env credentials."
echo "Do not claim simulated money is real."
echo
echo "## PROJECT GOAL"
echo
echo "BEAST is intended to be a multi-country money transfer platform."
echo "Customers register independently and access private database-backed accounts."
echo "Each customer has a database wallet."
echo "A private owner panel will manage and monitor the platform."
echo "Real-money operations must remain disabled until security, compliance and provider integrations are complete."
echo
echo "## COMPLETED WORK"
echo
echo "- Project structure created."
echo "- Neon PostgreSQL database configured."
echo "- Database connection verified previously."
echo "- Financial core migration 001 created and applied."
echo "- Ten countries and currencies configured."
echo "- Backend Express server created."
echo "- Backend authentication module server/src/auth.js created."
echo "- Registration, login, session lookup and logout endpoints implemented."
echo "- Customer wallet creation included in registration transaction."
echo "- Auth router connected in server/src/server.js."
echo "- Customer and owner static routes configured."
echo "- Customer authentication frontend patch was tested for syntax and HTTP serving."
echo "- Previous customer interface and shared API client were subsequently restored from backup."
echo
echo "## IMPORTANT CURRENT STATE"
echo
echo "The customer frontend authentication patch is NOT currently installed."
echo "The shared API client was also restored to its earlier version."
echo "The backend authentication module remains in the project."
echo "Actual customer registration has NOT yet been fully tested end-to-end."
echo "Do not assume the customer frontend is currently database-connected."
echo "The last known customer backup is backups/customer-auth-20261126-180817."
echo
echo "## CUSTOMER REQUIREMENTS"
echo
echo "- Restore identity card field and upload/camera option."
echo "- Restore name scanner button, with manual name correction."
echo "- Show a review/confirmation screen before account creation."
echo "- Issue short sequential BEAST customer numbers beginning 000001."
echo "- Generate numbers safely on the server/database."
echo "- Create a real database wallet for each customer."
echo "- Load actual customer account data after login."
echo "- Customers must only see their own private records."
echo "- Remove fake sample names, balances, transactions and account numbers."
echo "- Do not store ID images or sensitive identity data insecurely."
echo
echo "## OWNER PANEL REQUIREMENTS"
echo
echo "- Connect private owner panel to central database."
echo "- Show customers, wallets, transfers and account activity."
echo "- Add secure owner authentication and role permissions."
echo "- Never display passwords, PINs or authentication secrets."
echo "- Add audit logs."
echo
echo "## FINANCIAL SAFETY"
echo
echo "No real deposits, withdrawals, transfers or payment-provider settlement are currently approved."
echo "Keep financial actions disabled until secure ledger APIs, authorization, reconciliation, compliance and licensed provider integrations are complete."
echo
echo "## PROJECT FILES"
echo
for f in \
  server/src/server.js \
  server/src/auth.js \
  server/src/db.js \
  public/customer/index.html \
  public/shared/beast-api.js \
  public/owner/index.html \
  server/database/migrations/001_financial_core.sql
do
  if [ -f "$f" ]; then echo "- [FOUND] $f"; else echo "- [MISSING] $f"; fi
done
echo
echo "## BACKUPS"
echo
if [ -d backups ]; then
  find backups -maxdepth 2 -type f | sort
else
  echo "No backups directory."
fi
echo
echo "## SERVER HEALTH"
echo
curl -fsS http://127.0.0.1:3000/api/health 2>/dev/null || echo "Server not running or unavailable."
echo
echo
echo "## API CLIENT CURRENT CONTENT"
echo
if [ -f public/shared/beast-api.js ]; then
  echo '```javascript'
  cat public/shared/beast-api.js
  echo '```'
fi
echo
echo "## AUTHENTICATION ROUTES"
echo
if [ -f server/src/auth.js ]; then
  grep -nE "router\\.(get|post)|router\\.(put|delete)" server/src/auth.js || true
fi
echo
echo "## SERVER ROUTE CONNECTIONS"
echo
grep -nE "authRouter|app.use\\('/api/auth'" server/src/server.js 2>/dev/null || true
echo
echo "## GIT STATUS"
echo
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  git status --short
else
  echo "Git is not configured for this project."
fi
echo
echo "## NEXT TASK"
echo
echo "Resume by examining the restored customer registration screen and backend auth response."
echo "Then implement the requested ID card, scanner, review screen and sequential BEAST number."
echo "Do not repeat broad inspections or rebuild existing project files."
echo
echo "## SECURITY WARNING"
echo
echo "This handover intentionally excludes .env, database URLs, passwords, tokens and private keys."
echo "Never share those secrets with another AI."
} > "$OUT"

echo "======================================"
echo "BEAST AI HANDOVER CREATED"
echo "======================================"
echo "$PWD/$OUT"
echo
wc -l "$OUT"
echo
echo "Give BEAST_AI_HANDOVER.md to the next AI."

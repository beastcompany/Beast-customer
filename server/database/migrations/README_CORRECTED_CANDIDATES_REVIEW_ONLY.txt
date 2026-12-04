BEAST MONEY TRANSFER — CORRECTED MIGRATION REVIEW CANDIDATES
Created from the supplied BEAST_CORRECTION_INPUT.zip and BEAST_BACKEND_REVIEW.zip.

FILES
- migrations/002_accounting_integrity.sql
- migrations/003_customer_auth.sql
- migrations/004_phase2_platform_ledger.sql

CORRECTIONS INCLUDED

002
- Keeps the wallet/account preflight and restrictive-state handling.
- Checks that each still-unlinked wallet has exactly one matching customer-wallet ledger account AFTER the missing-account insert and BEFORE assigning the link.
- Retains the foundation's uniqueness constraints and final complete-link verification.

003
- Accepts numeric legacy forms such as BEAST-1.
- Rejects unsupported formats, zero/out-of-range values, and numeric collisions BEFORE normalization.
- Normalizes safe existing numeric identifiers to the canonical minimum-six-digit format.
- Retains sequence synchronization and unique-index protections.

004
- Keeps funding approval_request_id nullable, matching the existing direct OWNER funding path in adminRoutes.js / ledger.js.
- Explicitly drops NOT NULL for an already-existing funding_requests.approval_request_id column.
- Requires a distinct approver and matching approved request when an approval_request_id is supplied.
- Allows a missing approval request only for an active OWNER initiator and requires approver_admin_id to be NULL.
- Skips approval-result synchronization for direct OWNER funding.
- Uses row-level FOR UPDATE locks for wallet, journal, and approval rows during funding validation.
- Adds a transfer reversal trigger requiring a one-time completed-to-reversed transition, a posted simulated_reversal journal, matching transfer ID/reference metadata, and exact principal reversal between the receiver and sender ledger accounts.
- Allows the original sender debit to exceed the receiver principal credit where a separate fee is present, while requiring the reversal to equal the receiver principal amount.

IMPORTANT LIMITATIONS / REVIEW STATUS
- These are review candidates, not production-approved migrations.
- They have NOT been executed against Neon or tested against a live PostgreSQL instance.
- Static inspection is not a substitute for PostgreSQL parsing, transaction testing, concurrency testing, and a staging-database dry run.
- Migration 003 is explicitly a reconstruction, not the missing original Phase 1 artifact. Preserve that provenance.
- The direct OWNER funding path is additionally protected by the backend's existing approval-threshold logic. This SQL candidate validates OWNER status but does not independently reproduce the backend's KES-equivalent threshold calculation.
- The transfer reversal trigger is aligned to the supplied backend implementation, which stores reversedTransferId and reversedTransferRef in the reversal journal metadata and reverses the receiver principal amount.

DO NOT
- Do not overwrite the repository's original migration files yet.
- Do not run these migrations against Neon yet.
- Do not merge into main or deploy until the candidates pass a PostgreSQL/staging review.

NEXT
1. Compare each candidate against the current repository originals.
2. Run SQL parser/static checks.
3. Test migrations in a disposable PostgreSQL database with representative legacy and concurrency cases.
4. Only then copy into the review branch, commit, and push.

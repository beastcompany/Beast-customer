import 'dotenv/config';
import fs from 'node:fs/promises';

const TEST_HOST = 'ep-floral-wind-be3g4trq-pooler.c-9.us-east-2.aws.neon.tech';
const APPLY = process.argv.includes('--apply');
const MIGRATIONS = [
  '002_accounting_integrity.sql',
  '003_customer_auth.sql',
  '004_phase2_platform_ledger.sql'
];

// This runner deliberately has no production mode. It ignores DATABASE_URL.
const testUrl = process.env.BEAST_TEST_DATABASE_URL;
if (!testUrl) {
  console.error('STOP: Set BEAST_TEST_DATABASE_URL privately in server/.env to the dedicated Neon test branch.');
  process.exit(1);
}

let parsed;
try {
  parsed = new URL(testUrl);
} catch {
  console.error('STOP: BEAST_TEST_DATABASE_URL is not a valid URL.');
  process.exit(1);
}

if (parsed.hostname !== TEST_HOST) {
  console.error('STOP: Database hostname does not match the approved Neon test branch endpoint.');
  process.exit(1);
}

process.env.DATABASE_URL = testUrl;
const { pool } = await import('./db.js');

if (!pool) {
  console.error('STOP: Test database pool could not be created.');
  process.exit(1);
}

let client;
let lockHeld = false;

try {
  client = await pool.connect();

  const identity = await client.query(`
    SELECT
      current_database() AS database_name,
      current_user AS connected_role,
      inet_server_addr()::text AS server_address,
      current_setting('server_version') AS server_version
  `);

  console.log('===== VERIFIED TEST DATABASE =====');
  console.log('Database:', identity.rows[0].database_name);
  console.log('Role:', identity.rows[0].connected_role);
  console.log('Server version:', identity.rows[0].server_version);
  console.log('Endpoint:', TEST_HOST);

  const tracking = await client.query(
    `SELECT to_regclass('public.schema_migrations') IS NOT NULL AS present`
  );
  if (!tracking.rows[0].present) {
    throw new Error('schema_migrations is absent. This guarded runner will not bootstrap schema.sql.');
  }

  const appliedRows = await client.query(
    'SELECT migration_name FROM public.schema_migrations'
  );
  const applied = new Set(appliedRows.rows.map((row) => row.migration_name));

  if (!applied.has('001_financial_core.sql')) {
    throw new Error(
      'Required baseline migration 001_financial_core.sql is not recorded. No migrations will be applied.'
    );
  }

  console.log('BASELINE OK: 001_financial_core.sql is recorded.');

  console.log('===== BEAST TEST MIGRATION STATUS =====');
  const pending = [];
  for (const name of MIGRATIONS) {
    const state = applied.has(name) ? 'APPLIED' : 'PENDING';
    console.log(state.padEnd(8), name);
    if (!applied.has(name)) pending.push(name);
  }

  if (!APPLY) {
    console.log('READ-ONLY CHECK ONLY. No database changes were made.');
    console.log('After reviewing this output, --apply is required to run pending migrations.');
  } else {
    await client.query('SELECT pg_advisory_lock(7319042026)');
    lockHeld = true;

    for (const name of pending) {
      // Recheck immediately before each migration while holding the advisory lock.
      const check = await client.query(
        'SELECT 1 FROM public.schema_migrations WHERE migration_name = $1',
        [name]
      );
      if (check.rowCount) {
        console.log('SKIP', name, '(recorded by another runner)');
        continue;
      }

      const sql = await fs.readFile(
        new URL(`../database/migrations/${name}`, import.meta.url),
        'utf8'
      );

      console.log('APPLY', name);
      await client.query(sql);

      const verify = await client.query(
        'SELECT 1 FROM public.schema_migrations WHERE migration_name = $1',
        [name]
      );
      if (!verify.rowCount) {
        throw new Error(`${name} finished without recording itself in schema_migrations.`);
      }
      console.log('OK', name);
    }

    console.log('TEST MIGRATION RUN FINISHED. No production database was targeted.');
  }
} catch (error) {
  if (client) await client.query('ROLLBACK').catch(() => {});
  console.error('Migration runner stopped:', error.message);
  process.exitCode = 1;
} finally {
  if (client && lockHeld) {
    await client.query('SELECT pg_advisory_unlock(7319042026)').catch(() => {});
  }
  if (client) client.release();
  await pool.end();
}

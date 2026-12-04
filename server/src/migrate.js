import 'dotenv/config';
import fs from 'node:fs/promises';
import { pool } from './db.js';

const APPLY = process.argv.includes('--apply');
const MIGRATIONS = [
  '001_financial_core.sql',
  '002_accounting_integrity.sql',
  '003_customer_auth.sql',
  '004_phase2_platform_ledger.sql'
];

if (!pool) {
  console.error('DATABASE_URL is missing. Configure the database connection first.');
  process.exit(1);
}

let client;
let lockHeld = false;

try {
  client = await pool.connect();

  if (!APPLY) {
    const tracking = await client.query(
      `SELECT to_regclass('public.schema_migrations') IS NOT NULL AS exists`
    );

    if (!tracking.rows[0].exists) {
      console.log('Migration tracking table is not present yet.');
      console.log('Pending order: schema.sql, then ' + MIGRATIONS.join(', '));
    } else {
      const result = await client.query(
        'SELECT migration_name FROM public.schema_migrations ORDER BY migration_name'
      );
      const applied = new Set(result.rows.map((row) => row.migration_name));

      console.log('===== BEAST MIGRATION STATUS (READ-ONLY) =====');
      for (const name of MIGRATIONS) {
        console.log(`${applied.has(name) ? 'APPLIED' : 'PENDING'}  ${name}`);
      }
      console.log('No database changes were made.');
    }
  } else {
    await client.query('SELECT pg_advisory_lock(7319042026)');
    lockHeld = true;

    const schema = await fs.readFile(
      new URL('../database/schema.sql', import.meta.url),
      'utf8'
    );
    console.log('Applying idempotent base schema.sql ...');
    await client.query(schema);

    for (const name of MIGRATIONS) {
      const tracking = await client.query(
        `SELECT to_regclass('public.schema_migrations') IS NOT NULL AS exists`
      );

      let alreadyApplied = false;
      if (tracking.rows[0].exists) {
        const status = await client.query(
          'SELECT 1 FROM public.schema_migrations WHERE migration_name = $1',
          [name]
        );
        alreadyApplied = status.rowCount > 0;
      }

      if (alreadyApplied) {
        console.log(`SKIP  ${name} (already recorded)`);
        continue;
      }

      const sql = await fs.readFile(
        new URL(`../database/migrations/${name}`, import.meta.url),
        'utf8'
      );

      console.log(`APPLY  ${name}`);
      await client.query(sql);

      const verify = await client.query(
        'SELECT 1 FROM public.schema_migrations WHERE migration_name = $1',
        [name]
      );
      if (!verify.rowCount) {
        throw new Error(`${name} completed without recording itself in schema_migrations.`);
      }
      console.log(`OK     ${name}`);
    }

    console.log('All pending BEAST migrations completed.');
  }
} catch (error) {
  if (client) {
    await client.query('ROLLBACK').catch(() => {});
  }
  console.error('Migration process failed:', error.message);
  process.exitCode = 1;
} finally {
  if (client && lockHeld) {
    await client.query('SELECT pg_advisory_unlock(7319042026)').catch(() => {});
  }
  if (client) client.release();
  await pool.end();
}

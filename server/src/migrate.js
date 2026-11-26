import 'dotenv/config';
import fs from 'node:fs/promises';
import { pool } from './db.js';

if (!pool) {
  console.error('DATABASE_URL is missing. Configure Neon first.');
  process.exit(1);
}

try {
  const schema = await fs.readFile(
    new URL('../database/schema.sql', import.meta.url),
    'utf8'
  );

  await pool.query(schema);
  console.log('BEAST database schema applied successfully.');
} catch (error) {
  console.error('Migration failed:', error.message);
  process.exitCode = 1;
} finally {
  await pool.end();
}

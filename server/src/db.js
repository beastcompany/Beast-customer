import pg from 'pg';

const { Pool } = pg;

function buildVerifiedConnectionOptions(connectionString) {
  // Remove URL TLS parameters so they cannot silently override the explicit
  // certificate-verification policy below.
  const parsed = new URL(connectionString);
  for (const key of [
    'sslmode',
    'ssl',
    'sslrootcert',
    'sslcert',
    'sslkey'
  ]) {
    parsed.searchParams.delete(key);
  }

  return {
    connectionString: parsed.toString(),
    ssl: { rejectUnauthorized: true }
  };
}

export const pool = process.env.DATABASE_URL
  ? new Pool(buildVerifiedConnectionOptions(process.env.DATABASE_URL))
  : null;

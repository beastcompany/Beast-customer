import 'dotenv/config';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { pool } from './db.js';
import authRouter from './auth.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = process.env.PORT || 3000;

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '1mb' }));

app.use('/api', rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 200,
  standardHeaders: 'draft-8',
  legacyHeaders: false
}));

app.get('/api/health', async (req, res) => {
  let database = 'not_configured';

  if (pool) {
    try {
      await pool.query('SELECT 1');
      database = 'connected';
    } catch {
      database = 'error';
    }
  }

  res.json({
    success: true,
    application: 'BEAST MONEY TRANSFER',
    status: 'running',
    database
  });
});

app.use('/api/auth', authRouter);

app.use('/shared', express.static(path.resolve(__dirname, '../../public/shared')));
// BEAST_CUSTOMER_EXPLICIT_PAGE_V1
app.get(['/customer', '/customer/'], (req, res) => {
  res.sendFile(path.resolve(__dirname, '../../public/customer/index.html'));
});

app.use('/customer', express.static(path.resolve(__dirname, '../../public/customer')));
app.use('/owner', express.static(path.resolve(__dirname, '../../public/owner')));

app.get('/', (req, res) => {
  res.redirect('/customer/');
});

app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: 'Resource not found'
  });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`BEAST server running on port ${PORT}`);
});

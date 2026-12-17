
require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const path = require('path');
const pool = require('./db/database');

const sqlGuard = require('./middleware/sqlGuard');
const authRoutes = require('./routes/auth');
const dataRoutes = require('./routes/data');

const app = express();
const PORT = process.env.PORT || 3000;

// Render sits behind a proxy: needed to see each visitor's real IP
app.set('trust proxy', 1);

// Security headers, including Content-Security-Policy
app.use(helmet());
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Rate limiting (brute-force protection)
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100,
  message: { error: 'Too many requests, please try again later.' }
});
// Serve frontend (static files do not count towards the rate limit)
app.use(express.static(path.join(__dirname, 'public')));

// Health check: placed before the guard so uptime pings do not fill the access log
app.get('/api/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ status: 'online', database: 'connected', security: 'double-layer active' });
  } catch (err) {
    console.error('Health check failed:', err.message);
    res.status(503).json({ status: 'degraded', database: 'unreachable' });
  }
});

app.use('/api', limiter);

// Public totals (no IPs or usernames). Before the guard so page refreshes are not counted
app.get('/api/data/stats', async (req, res) => {
  const { rows } = await pool.query(
    `SELECT COUNT(*)::int AS total,
            COUNT(*) FILTER (WHERE blocked = 1)::int AS blocked
     FROM access_log`
  );
  res.json({ success: true, ...rows[0] });
});

// Apply SQL injection guard to all API routes (Layer 1)
app.use('/api', sqlGuard);

// Routes
app.use('/api/auth', authRoutes);
app.use('/api/data', dataRoutes);

// Unknown API route
app.use('/api', (req, res) => res.status(404).json({ error: 'Not found.' }));

// Central error handler: always answer in JSON, never leak internals
app.use((err, req, res, next) => {
  console.error(err.message);
  const status = err.status || 500;
  res.status(status).json({ error: status < 500 ? 'Invalid request.' : 'Something went wrong.' });
});

app.listen(PORT, () => {
  console.log(`\n🛡️  SQL Injection Detection System running on port ${PORT}`);
  console.log(`🔐 Layer 1: SQL Guard - ACTIVE`);
  console.log(`🔑 Layer 2: Capability Code Gate - ACTIVE`);
  console.log(`🔒 AES-256 Encryption - ACTIVE\n`);
});
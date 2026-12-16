const pool = require('../db/database');

// Patterns that indicate SQL injection attempts
const SQL_PATTERNS = [
  /(\s|^)(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|ALTER|CREATE|TRUNCATE)\s/i,
  /--/,
  /;.*(DROP|DELETE|INSERT|UPDATE)/i,
  /'\s*OR\s*'?\d/i,
  /'\s*OR\s*'[^']*'\s*=\s*'/i,
  /\/\*.*\*\//,
  /xp_/i,
  /EXEC\s*\(/i,
  /CAST\s*\(/i,
  /CONVERT\s*\(/i,
  /CHAR\s*\(\d/i,
  /0x[0-9a-fA-F]+/,
];

function detectSQLInjection(value) {
  if (typeof value !== 'string') return false;
  return SQL_PATTERNS.some(pattern => pattern.test(value));
}

function scanObject(obj) {
  for (const key in obj) {
    if (detectSQLInjection(String(obj[key]))) {
      return { detected: true, field: key, value: obj[key] };
    }
  }
  return { detected: false };
}

// A logging failure must not crash the server
async function logAccess(sql, values) {
  try {
    await pool.query(sql, values);
  } catch (err) {
    console.error('Access log failed:', err.message);
  }
}

module.exports = async function sqlGuard(req, res, next) {
  const sources = [req.body, req.query, req.params];
  const ip = req.ip || req.connection.remoteAddress;

  for (const source of sources) {
    const result = scanObject(source || {});
    if (result.detected) {
      // Log the threat to database
      await logAccess(
  'INSERT INTO access_log (ip, endpoint, threat_detected, blocked) VALUES ($1, $2, $3, $4)',
  [ip, req.path, `SQL injection in field: ${result.field}`, 1]
    );

      return res.status(403).json({
        error: 'Forbidden',
        message: 'SQL injection attempt detected and blocked.',
        layer: 'Layer 1 - SQL Guard'
      });
    }
  }

  // Log clean request
  await logAccess(
  'INSERT INTO access_log (ip, endpoint, threat_detected, blocked) VALUES ($1, $2, $3, $4)',
  [ip, req.path, 'none', 0]
  );

  next();
};
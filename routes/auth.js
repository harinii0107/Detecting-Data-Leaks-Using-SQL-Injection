const express = require('express');
const router = express.Router();
const CryptoJS = require('crypto-js');
const bcrypt = require('bcryptjs');
const pool = require('../db/database');
require('dotenv').config();

const KEY = process.env.ENCRYPTION_KEY;

function encrypt(text) {
  return CryptoJS.AES.encrypt(text, KEY).toString();
}
function decrypt(ciphertext) {
  return CryptoJS.AES.decrypt(ciphertext, KEY).toString(CryptoJS.enc.Utf8);
}

// REGISTER
router.post('/register', async (req, res) => {
  const { username, password, email } = req.body || {};
  if (![username, password, email].every(v => typeof v === 'string' && v.trim()))
    return res.status(400).json({ error: 'All fields required.' });

  try {
    await pool.query(
      'INSERT INTO users (username, encrypted_password, encrypted_email) VALUES ($1, $2, $3)',
      [username, await bcrypt.hash(password, 10), encrypt(email)]
    );
    res.json({ success: true, message: 'User registered. Password hashed, email encrypted.' });
  } catch (err) {
    if (err.code === '23505')
      return res.status(409).json({ error: 'Username already exists.' });
    res.status(500).json({ error: 'Registration failed.' });
  }
});

// LOGIN
router.post('/login', async (req, res) => {
  const { username, password } = req.body || {};
  if (![username, password].every(v => typeof v === 'string' && v))
    return res.status(400).json({ error: 'Username and password required.' });

  try {
    const result = await pool.query('SELECT * FROM users WHERE username = $1', [username]);
    if (result.rows.length === 0)
      return res.status(401).json({ error: 'Invalid credentials.' });

    const user = result.rows[0];
    if (!(await bcrypt.compare(String(password), user.encrypted_password)))
      return res.status(401).json({ error: 'Invalid credentials.' });

    res.json({
      success: true,
      message: 'Login successful.',
      user: {
        id: user.id,
        username: user.username,
        email: decrypt(user.encrypted_email),
        created_at: user.created_at
      }
    });
  } catch (err) {
    res.status(500).json({ error: 'Login failed.' });
  }
});

module.exports = router;
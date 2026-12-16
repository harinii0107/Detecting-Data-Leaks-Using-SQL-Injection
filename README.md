# SQL Injection Detection System

Blocks common SQL injection patterns and logs attempts. Built for the CodeAlpha internship.

**Live demo:** https://codealpha-rokt.onrender.com/

## Features

- Pattern-based request screening
- Parameterised database queries
- bcrypt password hashing and AES-encrypted email
- Admin logs protected by a secret code
- Rate limiting and security headers

## Tech stack

Node.js, Express, PostgreSQL (Supabase)

## Run locally

```bash
git clone https://github.com/harinii0107/CodeAlpha_DetectingDataLeaksUsingSQLInjection.git
cd CodeAlpha_DetectingDataLeaksUsingSQLInjection
npm install
cp .env.example .env   # fill in every value
npm start
```

## Limitations

- Pattern matching can be bypassed and can flag harmless text. Parameterised queries are the real protection.

# SQL Injection Detection System

A cloud-deployed web application that screens API requests for SQL injection attempts, blocks and logs them, and protects stored user data with hashing and AES-256 encryption.

**Live site:** https://codealpha-rokt.onrender.com/
(Free hosting: the first visit after an idle period can take up to a minute.)

## Pages

- **Overview:** what the system does, with live counters
- **Playground:** send attack strings and inspect the server response
- **Demo account:** the protected register and login flow
- **Admin dashboard:** blocked attacks and users, behind an access code

## Features

- **Regex detection middleware** screens the body and query of API requests (the health check is exempt)
- **Parameterised queries** for every database call that takes input
- **AES-256 encryption** of email addresses; **bcrypt** hashing of passwords
- **Admin-gated** logs and user list, using a secret code compared in constant time
- Rate limiting, security headers with Content-Security-Policy, XSS-safe rendering
- Public counters for requests screened and attacks blocked

## Architecture

```mermaid
flowchart LR
  B[Browser] -->|HTTPS| S
  subgraph Render
    S[Helmet and rate limiter] --> G{SQL guard}
    G -->|clean| R[Auth and data routes]
    G -->|suspicious| X[403 Blocked]
  end
  R -->|parameterised SQL| P[(Supabase PostgreSQL<br/>transaction pooler)]
  G -->|log entry| P
```

## How a request works

```mermaid
sequenceDiagram
  participant U as User
  participant G as SQL guard
  participant R as Route
  participant D as PostgreSQL
  U->>G: API request
  alt matches an injection pattern
    G->>D: log as blocked
    G-->>U: 403 Forbidden
  else clean
    G->>D: log as allowed
    G->>R: pass on
    R->>D: parameterised query
    R-->>U: response
  end
```

## Data model

```mermaid
erDiagram
  users {
    int id PK
    text username UK
    text encrypted_password "bcrypt hash"
    text encrypted_email "AES-256"
    timestamp created_at
  }
  access_log {
    int id PK
    text ip
    text endpoint
    text threat_detected
    int blocked
    timestamp timestamp
  }
```

## API

| Method | Endpoint | Access | Purpose |
|---|---|---|---|
| GET | `/api/health` | Public | Server and database status |
| GET | `/api/data/stats` | Public | Screened and blocked totals |
| POST | `/api/auth/register` | Public | Create an account |
| POST | `/api/auth/login` | Public | Log in |
| GET | `/api/data/threats` | Admin | Last 50 blocked requests |
| GET | `/api/data/logs` | Admin | Last 100 requests |
| GET | `/api/data/users` | Admin | Registered users |

Admin endpoints need the `x-capability-code` header.

## Project structure

```
server.js       app setup, security middleware, error handling
middleware/     sqlGuard.js, capabilityCheck.js
routes/         auth.js, data.js
db/             database.js (connection and tables)
public/         index.html, styles.css, app.js
```

## Run locally

```bash
git clone https://github.com/harinii0107/Detecting-Data-Leaks-Using-SQL-Injection.git
cd Detecting-Data-Leaks-Using-SQL-Injection
npm install
cp .env.example .env   # fill in every value
npm start              # http://localhost:3000
```

## Deployment notes

Hosted on Render with Supabase PostgreSQL. The direct database port was blocked from the host, so `DATABASE_URL` uses Supabase's **transaction pooler** connection string.

## Limitations

- Pattern matching can be bypassed and can flag harmless text. Parameterised queries are the real protection.
- AES uses a passphrase-based key through CryptoJS; a production system would use an authenticated mode such as AES-GCM with managed keys.

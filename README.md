# SentinelX — AI-Powered Cloud Security Platform

A production-quality cloud security monitoring and incident response platform with a Next.js dashboard and FastAPI backend. SentinelX simulates an enterprise SOC environment with realistic Azure infrastructure telemetry, automated threat detection, MITRE ATT&CK mapping, and AI-generated investigation reports.

![SentinelX](https://img.shields.io/badge/SentinelX-v2.0-b6f36b?style=flat-square&logo=shield&logoColor=white)
![Next.js](https://img.shields.io/badge/Next.js-15.2-000?style=flat-square&logo=next.js)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?style=flat-square&logo=fastapi)
![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=flat-square&logo=python&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-19%20passed-b6f36b?style=flat-square)

---

## Architecture

```
┌─────────────────────────────┐       ┌──────────────────────────────┐
│   Next.js 15 Frontend       │       │   FastAPI Backend             │
│                             │       │                              │
│  app/login       → Auth     │◄─────►│  POST /api/v1/auth/login     │
│  app/dashboard   → Overview │       │  GET  /api/v1/overview       │
│  app/incidents   → CRUD     │       │  GET  /api/v1/events         │
│  app/activity    → Events   │       │  GET  /api/v1/incidents      │
│  app/identities  → Identity │       │  GET  /api/v1/identity       │
│  app/assets      → Cloud    │       │  GET  /api/v1/assets         │
│  app/audit       → Logs     │       │  GET  /api/v1/audit          │
│                             │       │                              │
│  Tailwind CSS 4 · Recharts  │       │  SQLAlchemy · SQLite         │
│  Lucide React · DM Sans     │       │  JWT Auth · Detection Engine │
└─────────────────────────────┘       │  AI Analyst · MITRE ATT&CK  │
                                      └──────────────────────────────┘
```

## Features

### Security Operations Dashboard
- **KPI cards** — Open incidents, 24h events, identity risk score, security coverage
- **Event volume chart** — 24-hour area chart of security events
- **Threat landscape** — Severity breakdown donut chart
- **Active incidents table** — Priority-sorted with severity badges and MITRE references
- **Live activity feed** — Real-time security events with risk scoring

### Threat Detection Engine
| Rule | MITRE ATT&CK | Severity | Trigger |
|------|---------------|----------|---------|
| Brute Force | T1110 | Critical | 5+ failed sign-ins from same user |
| Suspicious Login | T1078 Valid Accounts | High | High-risk score from unusual location |
| Privilege Escalation | T1098 Account Manipulation | Critical | Role assignment / permission change |
| Abnormal Activity | T1078.004 Cloud Accounts | Medium | Multiple IPs for same user |
| Data Exfiltration | T1530 Data from Cloud Storage | High | Unusual data access patterns |
| Persistence | T1556 Modify Authentication | High | Conditional access policy changes |

### AI Security Analyst
Deterministic AI analyst generates structured investigation reports with:
- Executive summary and timeline
- Indicators of compromise (IOCs)
- Risk assessment with scoring
- MITRE ATT&CK technique mapping
- Numbered remediation steps

### Identity Security
- Role and privilege analysis
- MFA enforcement status
- Risk scoring per identity
- Standing vs eligible privilege classification

### Additional Features
- **Cloud assets inventory** — 12+ Azure resources across 3 subscriptions
- **Searchable audit trail** — Full action logging with pagination
- **Incident management** — Status workflow (open → investigating → resolved)
- **Role-based access** — Admin and analyst roles with permission boundaries
- **JWT authentication** — Login page with secure token management
- **Responsive design** — Mobile-friendly with collapsible sidebar

---

## Quick Start

### Prerequisites
- **Node.js 20+** and **npm**
- **Python 3.11+** and **pip**

### 1. Start the Backend

```bash
cd backend
python -m venv .venv

# Windows
.venv\Scripts\activate

# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

The API server starts at **http://localhost:8000**. The SQLite database is auto-created and seeded with realistic demo data on first run.

### 2. Start the Frontend

```bash
cd frontend
npm install
npm run dev
```

The dashboard opens at **http://localhost:3000**.

### 3. Sign In

| Email | Password | Role |
|-------|----------|------|
| `admin@sentinelx.io` | `admin123` | Admin (full access) |
| `analyst@sentinelx.io` | `analyst123` | Analyst (read + investigate) |

---

## Configuration

Copy `backend/env.example` to `backend/.env`:

```env
SENTINELX_JWT_SECRET=your-long-random-secret-here
SENTINELX_JWT_ALGORITHM=HS256
SENTINELX_ACCESS_TOKEN_EXPIRE_MINUTES=60
SENTINELX_DATABASE_URL=sqlite:///./sentinelx.db
CORS_ORIGINS=http://localhost:3000
```

The frontend reads `NEXT_PUBLIC_API_URL` (defaults to `http://localhost:8000`).

---

## Project Structure

```
sentinelx/
├── backend/
│   ├── app/
│   │   ├── routers/          # API route modules
│   │   │   ├── auth.py       # Login, JWT, /me
│   │   │   ├── overview.py   # Dashboard stats
│   │   │   ├── events.py     # Security events CRUD
│   │   │   ├── incidents.py  # Incident management
│   │   │   ├── identity.py   # Identity security
│   │   │   ├── audit.py      # Audit trail
│   │   │   └── assets.py     # Cloud asset inventory
│   │   ├── ai_analyst.py     # AI investigation report generator
│   │   ├── auth.py           # JWT + password utilities
│   │   ├── config.py         # Environment settings
│   │   ├── database.py       # SQLAlchemy engine + session
│   │   ├── detection.py      # Threat detection engine
│   │   ├── main.py           # FastAPI app, middleware, startup
│   │   ├── models.py         # SQLAlchemy ORM models
│   │   ├── schemas.py        # Pydantic request/response schemas
│   │   └── seed.py           # Demo data seeder
│   ├── tests/
│   │   ├── conftest.py       # Shared fixtures
│   │   ├── test_api.py       # API endpoint tests
│   │   ├── test_auth.py      # Authentication tests
│   │   └── test_detection.py # Detection engine tests
│   ├── env.example
│   ├── requirements.txt
│   └── pytest.ini
├── frontend/
│   ├── app/
│   │   ├── login/page.tsx
│   │   ├── dashboard/
│   │   │   ├── layout.tsx          # Sidebar + topbar layout
│   │   │   ├── page.tsx            # Overview dashboard
│   │   │   ├── incidents/page.tsx
│   │   │   ├── incidents/[id]/page.tsx
│   │   │   ├── activity/page.tsx
│   │   │   ├── identities/page.tsx
│   │   │   ├── assets/page.tsx
│   │   │   ├── audit/page.tsx
│   │   │   ├── settings/page.tsx
│   │   │   └── docs/page.tsx
│   │   ├── globals.css
│   │   ├── layout.tsx
│   │   └── page.tsx
│   ├── components/           # 15 reusable UI components
│   ├── lib/
│   │   ├── api.ts            # Typed API client
│   │   ├── auth.ts           # Auth context + hooks
│   │   ├── types.ts          # TypeScript interfaces
│   │   ├── utils.ts          # Utilities
│   │   └── constants.ts      # App constants
│   ├── package.json
│   ├── tsconfig.json
│   └── next.config.ts
└── README.md
```

---

## API Reference

All endpoints except `/health` require a JWT bearer token.

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| GET | `/health` | — | Health check |
| POST | `/api/v1/auth/login` | — | Authenticate, returns JWT |
| GET | `/api/v1/auth/me` | ✓ | Current user info |
| GET | `/api/v1/overview` | ✓ | Dashboard metrics |
| GET | `/api/v1/events` | ✓ | Paginated events (?q=&outcome=&source=&page=&limit=) |
| GET | `/api/v1/events/{id}` | ✓ | Single event detail |
| GET | `/api/v1/incidents` | ✓ | List incidents (?status=&severity=) |
| GET | `/api/v1/incidents/{id}` | ✓ | Incident with AI analysis |
| PATCH | `/api/v1/incidents/{id}` | Admin | Update incident status |
| GET | `/api/v1/identity` | ✓ | Identity security list |
| GET | `/api/v1/audit` | ✓ | Audit trail (?q=&page=&limit=) |
| GET | `/api/v1/assets` | ✓ | Cloud asset inventory |

Interactive API docs: **http://localhost:8000/docs**

---

## Tests

```bash
cd backend
pip install -r requirements.txt
pytest -v
```

**19 tests** covering:
- Authentication (login, JWT, roles, token expiry)
- Threat detection (all 6 rules + edge cases)
- API endpoints (CRUD, pagination, authorization)

---

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Frontend | Next.js 15, React 19, Tailwind CSS 4, Recharts, Lucide React |
| Backend | FastAPI, SQLAlchemy 2.0, Pydantic v2 |
| Database | SQLite (demo) — schema supports PostgreSQL migration |
| Auth | JWT (python-jose), bcrypt (passlib) |
| Fonts | DM Sans, DM Mono, Space Grotesk |

---

## Production Hardening

For production deployment, add:
- PostgreSQL with Alembic migrations
- Async SQLAlchemy sessions
- OIDC/SAML integration
- Row-level security and tenant isolation
- Azure Event Hub and Microsoft Graph connectors
- Rate limiting and structured logging
- LLM-powered AI analyst (replace deterministic templates)
- Signed audit trails and retention policies

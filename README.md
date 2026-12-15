# KOLLIVO MVP v1

A bilingual (English/Arabic) early MVP for a global project-collaboration platform.
Built with FastAPI, SQLite, Jinja2, and vanilla CSS/JavaScript.

## Included
- Registration and login with password hashing
- Session-based authentication
- Create, browse, and view collaboration projects
- Join-request workflow (project owner can review requests)
- Basic profile page
- English/Arabic UI toggle with RTL support
- CSRF protection for form submissions
- Persistent per-IP throttling for login and registration attempts
- Basic security headers and production secret checks

## Important limitations
This is a development-ready MVP foundation, not a production-certified service.
Before public launch, add HTTPS deployment, email verification, password reset,
distributed rate limiting, spam/report moderation, backups, privacy/legal documents, monitoring,
and a security review. It does not process payments and does not include AI matching.

## Run locally
Python 3.11+ recommended.

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Set a long random SECRET_KEY in .env before production.
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000

## Environment
- `SECRET_KEY`: required in production; use at least 32 characters.
- `DATABASE_PATH`: optional SQLite path. Default: `./data/kollivo.db`
- `APP_ENV`: set to `production` for production checks.

## Deployment notes
Use a persistent disk/volume for SQLite. Do not deploy SQLite on an ephemeral
filesystem. For a larger production deployment, migrate to PostgreSQL and use
managed secrets, backups, HTTPS, and a proper email provider.

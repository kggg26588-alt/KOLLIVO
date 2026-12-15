import os
import hashlib
import hmac
import time
from contextlib import asynccontextmanager
from pathlib import Path
from dotenv import load_dotenv

# Load .env before importing app.db, which reads DATABASE_PATH at module import.
load_dotenv()

from fastapi import FastAPI, Request, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from app.db import get_conn, init_db, INTEGRITY_ERRORS, INTEGRITY_ERRORS
from app.security import hash_password, verify_password, csrf_token, check_csrf
from app.i18n import TEXT, CATEGORIES

ENV = os.getenv("APP_ENV", "development").lower()
SECRET = os.getenv("SECRET_KEY", "")
if ENV == "production" and len(SECRET) < 32:
    raise RuntimeError("Set SECRET_KEY to a random value of at least 32 characters.")
if len(SECRET) < 32:
    SECRET = "dev-only-change-this-secret-key-before-deployment-123456"


@asynccontextmanager
async def lifespan(_app):
    init_db()
    yield


app = FastAPI(title="KOLLIVO", docs_url=None if ENV == "production" else "/docs", lifespan=lifespan)
app.add_middleware(SessionMiddleware, secret_key=SECRET, same_site="lax", https_only=(ENV == "production"))


class SecurityHeaders(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = "default-src 'self'; base-uri 'self'; object-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'"
        if ENV == "production":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response


app.add_middleware(SecurityHeaders)
BASE = Path(__file__).resolve().parent
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(directory=BASE / "templates")


def check_auth_rate_limit(request: Request, action: str, limit: int = 10, window_seconds: int = 900):
    """Apply a persistent per-IP limit to authentication endpoints."""
    host = request.client.host if request.client else "unknown"
    ip_hash = hmac.new(SECRET.encode("utf-8"), host.encode("utf-8"), hashlib.sha256).hexdigest()
    now = int(time.time())
    with get_conn() as conn:
        conn.execute("DELETE FROM auth_attempts WHERE attempted_at < ?", (now - window_seconds,))
        count = conn.execute(
            "SELECT COUNT(*) FROM auth_attempts WHERE ip_hash=? AND action=? AND attempted_at>=?",
            (ip_hash, action, now - window_seconds),
        ).fetchone()[0]
        if count >= limit:
            raise HTTPException(status_code=429, detail="Too many attempts. Please try again later.")
        conn.execute(
            "INSERT INTO auth_attempts(ip_hash,action,attempted_at) VALUES(?,?,?)",
            (ip_hash, action, now),
        )


def current_user(request):
    uid = request.session.get("user_id")
    if not uid:
        return None
    with get_conn() as conn:
        row = conn.execute("SELECT id,name,email,bio,skills FROM users WHERE id=?", (uid,)).fetchone()
        return dict(row) if row else None


def lang(request):
    chosen = request.session.get("lang", "en")
    return chosen if chosen in TEXT else "en"


def render(request, name, context=None, status_code=200):
    language = lang(request)
    data = {"request": request, "t": TEXT[language], "lang": language,
            "dir": "rtl" if language == "ar" else "ltr",
            "user": current_user(request), "csrf": csrf_token(request),
            "categories": CATEGORIES}
    if context:
        data.update(context)
    return templates.TemplateResponse(request, name, data, status_code=status_code)


@app.get("/language/{code}")
def set_language(request: Request, code: str):
    if code not in ("en", "ar"):
        raise HTTPException(404)
    request.session["lang"] = code
    # Never redirect to an arbitrary external Referer URL.
    from urllib.parse import urlsplit
    parsed = urlsplit(request.headers.get("referer", ""))
    same_origin = not parsed.netloc or (parsed.netloc == request.url.netloc and parsed.scheme == request.url.scheme)
    safe_path = parsed.path if same_origin and parsed.path.startswith("/") and not parsed.path.startswith("//") else "/"
    if parsed.query:
        safe_path += "?" + parsed.query
    return RedirectResponse(safe_path, status_code=303)


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    with get_conn() as conn:
        projects = [dict(r) for r in conn.execute("""
            SELECT p.*, u.name AS owner_name FROM projects p
            JOIN users u ON u.id=p.owner_id WHERE p.status='open'
            ORDER BY p.created_at DESC LIMIT 8
        """).fetchall()]
    return render(request, "home.html", {"projects": projects})


@app.get("/register", response_class=HTMLResponse)
def register_page(request: Request):
    if current_user(request):
        return RedirectResponse("/", status_code=303)
    return render(request, "auth.html", {"mode": "register"})


@app.post("/register")
def register(request: Request, name: str = Form(...), email: str = Form(...),
             password: str = Form(...), csrf: str = Form(...)):
    check_csrf(request, csrf)
    check_auth_rate_limit(request, "register", limit=5)
    name, email = name.strip()[:80], email.strip().lower()[:254]
    if not name or "@" not in email or len(password) < 10 or len(password) > 72:
        return render(request, "auth.html", {"mode": "register", "error": TEXT[lang(request)]["required"]}, 400)
    try:
        with get_conn() as conn:
            cur = conn.execute("INSERT INTO users(name,email,password_hash) VALUES(?,?,?) RETURNING id",
                               (name, email, hash_password(password)))
            uid = cur.fetchone()["id"]
    except INTEGRITY_ERRORS:
        return render(request, "auth.html", {"mode": "register", "error": TEXT[lang(request)]["email_used"]}, 400)
    request.session.clear()
    request.session["user_id"] = uid
    csrf_token(request)
    return RedirectResponse("/profile", status_code=303)


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return render(request, "auth.html", {"mode": "login"})


@app.post("/login")
def login(request: Request, email: str = Form(...), password: str = Form(...), csrf: str = Form(...)):
    check_csrf(request, csrf)
    check_auth_rate_limit(request, "login")
    with get_conn() as conn:
        user = conn.execute("SELECT id,password_hash FROM users WHERE LOWER(email)=LOWER(?)",
                            (email.strip(),)).fetchone()
    if not user or len(password) > 72 or not verify_password(password, user["password_hash"]):
        return render(request, "auth.html", {"mode": "login", "error": TEXT[lang(request)]["bad_login"]}, 400)
    request.session.clear()
    request.session["user_id"] = user["id"]
    csrf_token(request)
    return RedirectResponse("/", status_code=303)


@app.post("/logout")
def logout(request: Request, csrf: str = Form(...)):
    check_csrf(request, csrf)
    request.session.clear()
    return RedirectResponse("/", status_code=303)


@app.get("/projects", response_class=HTMLResponse)
def projects_page(request: Request, q: str = ""):
    with get_conn() as conn:
        rows = conn.execute("""
            SELECT p.*,u.name AS owner_name FROM projects p JOIN users u ON u.id=p.owner_id
            WHERE p.status='open' AND (p.title LIKE ? OR p.description LIKE ? OR p.category LIKE ?)
            ORDER BY p.created_at DESC LIMIT 100
        """, (f"%{q[:80]}%",) * 3).fetchall()
    return render(request, "projects.html", {"projects": [dict(r) for r in rows], "q": q})


@app.get("/projects/new", response_class=HTMLResponse)
def new_project_page(request: Request):
    if not current_user(request):
        return RedirectResponse("/login", status_code=303)
    return render(request, "project_form.html")


@app.post("/projects/new")
def create_project(request: Request, title: str = Form(...), description: str = Form(...),
                   category: str = Form(...), budget: str = Form(""),
                   collaboration_type: str = Form("open"), csrf: str = Form(...)):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    check_csrf(request, csrf)
    allowed = {c[0] for c in CATEGORIES}
    title, description = title.strip()[:120], description.strip()[:4000]
    if not title or len(description) < 20 or category not in allowed or collaboration_type not in ("open", "paid"):
        return render(request, "project_form.html", {"error": TEXT[lang(request)]["required"]}, 400)
    with get_conn() as conn:
        conn.execute("""INSERT INTO projects(owner_id,title,description,category,budget,collaboration_type)
                        VALUES(?,?,?,?,?,?)""",
                     (user["id"], title, description, category, budget.strip()[:100], collaboration_type))
    return RedirectResponse("/projects", status_code=303)


@app.get("/projects/{project_id}", response_class=HTMLResponse)
def project_detail(request: Request, project_id: int):
    with get_conn() as conn:
        row = conn.execute("""SELECT p.*,u.name AS owner_name FROM projects p
                              JOIN users u ON u.id=p.owner_id WHERE p.id=?""", (project_id,)).fetchone()
        if not row:
            raise HTTPException(404)
        project = dict(row)
        requests = []
        user = current_user(request)
        if user and user["id"] == project["owner_id"]:
            requests = [dict(r) for r in conn.execute("""
                SELECT jr.*,u.name,u.email FROM join_requests jr JOIN users u ON u.id=jr.user_id
                WHERE jr.project_id=? ORDER BY jr.created_at DESC
            """, (project_id,)).fetchall()]
        own_request = None
        if user:
            r = conn.execute("SELECT status FROM join_requests WHERE project_id=? AND user_id=?",
                             (project_id, user["id"])).fetchone()
            own_request = r["status"] if r else None
    return render(request, "project_detail.html", {"project": project, "requests": requests, "own_request": own_request})


@app.post("/projects/{project_id}/join")
def join_project(request: Request, project_id: int, message: str = Form(""), csrf: str = Form(...)):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    check_csrf(request, csrf)
    with get_conn() as conn:
        project = conn.execute("SELECT owner_id,status FROM projects WHERE id=?", (project_id,)).fetchone()
        if not project or project["status"] != "open":
            raise HTTPException(404)
        if project["owner_id"] == user["id"]:
            raise HTTPException(400, "You own this project.")
        try:
            conn.execute("INSERT INTO join_requests(project_id,user_id,message) VALUES(?,?,?)",
                         (project_id, user["id"], message.strip()[:1000]))
        except INTEGRITY_ERRORS:
            # A duplicate join request is harmless; do not hide unrelated database errors.
            return RedirectResponse(f"/projects/{project_id}", status_code=303)
    return RedirectResponse(f"/projects/{project_id}", status_code=303)


@app.post("/requests/{request_id}/{decision}")
def decide_request(request: Request, request_id: int, decision: str, csrf: str = Form(...)):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    check_csrf(request, csrf)
    if decision not in ("accept", "decline"):
        raise HTTPException(400)
    with get_conn() as conn:
        row = conn.execute("""SELECT jr.id,p.owner_id,p.id AS project_id FROM join_requests jr
                              JOIN projects p ON p.id=jr.project_id WHERE jr.id=?""", (request_id,)).fetchone()
        if not row or row["owner_id"] != user["id"]:
            raise HTTPException(404)
        conn.execute("UPDATE join_requests SET status=? WHERE id=?",
                     ("accepted" if decision == "accept" else "declined", request_id))
    return RedirectResponse(f"/projects/{row['project_id']}", status_code=303)


@app.get("/people", response_class=HTMLResponse)
def people_page(request: Request):
    with get_conn() as conn:
        people = [dict(r) for r in conn.execute("""
            SELECT id,name,bio,skills FROM users ORDER BY created_at DESC LIMIT 100
        """).fetchall()]
    return render(request, "people.html", {"people": people})


@app.get("/profile", response_class=HTMLResponse)
def profile_page(request: Request):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    return render(request, "profile.html", {"profile": user})


@app.post("/profile")
def update_profile(request: Request, bio: str = Form(""), skills: str = Form(""), csrf: str = Form(...)):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    check_csrf(request, csrf)
    with get_conn() as conn:
        conn.execute("UPDATE users SET bio=?,skills=? WHERE id=?", (bio.strip()[:1000], skills.strip()[:500], user["id"]))
    return RedirectResponse("/profile", status_code=303)


@app.exception_handler(404)
def not_found(request: Request, exc):
    return render(request, "error.html", {"message": TEXT[lang(request)]["not_found"]}, 404)

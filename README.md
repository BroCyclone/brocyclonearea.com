# ControlView by BroCyclone

A fresh responsive administration dashboard for brocyclonearea.com using vanilla HTML/CSS/JavaScript, Netlify Functions and PostgreSQL.

## Features
- Admin authentication with bcrypt password hashing and signed HTTP-only session cookies.
- Server-side role checks: owner, admin, support and viewer.
- Database-backed overview, user account directory, administrator accounts, device access, announcements, audit trail and maintenance setting.
- Responsive sidebar, dark/light theme and mobile-first layout.
- No secrets in browser code and no fake dashboard metrics.

## Setup
1. Create a PostgreSQL database (Neon, Supabase or managed PostgreSQL).
2. Run database/schema.sql in the database SQL editor.
3. In Netlify environment variables set DATABASE_URL, JWT_SECRET (32+ random characters), BOOTSTRAP_KEY (one-time strong key) and COOKIE_SECURE=true.
4. Connect this repository to Netlify. Publish directory is the repository root; functions directory is netlify/functions; build command is npm run build.
5. Once deployed, create the first owner using POST /api/setup with JSON containing bootstrapKey, name, email and a unique password of at least 12 characters. The endpoint only works while the admins table is empty.
6. Remove BOOTSTRAP_KEY from Netlify environment variables immediately after owner creation.

## Local development
Install Node.js 20+, run npm install, copy .env.example to .env, fill in local values, then run npm run dev.

## API
POST /api/setup; POST /api/login; POST /api/logout; GET /api/me; GET /api/dashboard; GET/POST /api/users; PATCH/DELETE /api/users/:id; GET/POST /api/admins; PATCH /api/admins/:id; GET /api/devices; PATCH /api/devices/:id; GET/POST /api/notifications; GET /api/activity; GET/PUT /api/settings.

All management endpoints require an authenticated session. Mutating requests require a CSRF token. Database and JWT secrets must remain server-side.

## Production notes
Announcements are persisted but require a configured delivery provider to send push/email messages. Maintenance mode is persisted; the public-facing app must read and enforce it. Configure database backups, HTTPS, provider rate limiting/WAF and appropriate data-retention policies before production use.

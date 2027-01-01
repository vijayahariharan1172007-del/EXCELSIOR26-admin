# EXCELSIOR'27 Admin Portal

A separate React/Vite admin console for EXCELSIOR'27 using Supabase Database/Storage and Vercel Functions.

## Admin access

Administrators sign in using a one-time 6-digit code sent to their registered Gmail address. Only enabled rows in `admin_accounts` can request or use a code. Codes expire after 10 minutes, are single-use, and are limited to five verification attempts with a 60-second resend cooldown. Successful login creates an 8-hour signed admin session. Disabling an account blocks new logins and invalidates access to subsequent admin API requests.

## Vercel deployment

1. Import the repository into Vercel.
2. Framework: Vite. Build command: `npm run vercel-build`. Output: `dist`.
3. Use Node.js 24.x.
4. Add these server environment variables in Vercel Project Settings → Environment Variables:
   - `SUPABASE_URL`
   - `SUPABASE_SERVICE_ROLE_KEY`
   - `ADMIN_SESSION_SECRET` (recommended; if omitted, the server-only Supabase secret key is used)
   - `ADMIN_OWNER_EMAIL` (optional; defaults to the current owner Gmail)
   - `GMAIL_SENDER`
   - `GMAIL_APP_PASSWORD`
5. Redeploy after adding/changing variables.

The service-role key and Gmail app password are server-only. They are never bundled into browser code. The OTP sender uses the existing Gmail SMTP configuration from server environment variables, with the existing `system_settings` Gmail sender settings as fallback.

## Admin API

Vercel Functions:
- `/api/admin-login` — Gmail OTP request, verification, session restore and logout
- `/api/admin-api` — admin operations and audit logging
- `/api/admin-credentials-pdf` — legacy credentials PDF endpoint (password login is no longer used)
- `/api/send-qr-email` — QR email delivery

Every authenticated admin API action is recorded in `admin_audit` with the logged-in operator.

## Included admin areas

Overview, Pre-Registration Review, Event Registration, Profiles, Abstract Review + secure download, Brochure, Contact/site content editor, Email Delivery Monitor, QR Gmail, QR Scanner, and Admin Management.

## Local development

```bash
npm install
npm run dev
```

Copy `.env.example` to `.env` and fill the local values. Do not commit real secrets.

## Security

- Admin login uses single-use, short-lived email OTPs; no admin password is required.
- OTPs are stored as HMAC hashes and are never returned to the browser.
- Admin sessions are signed server-side and expire after 8 hours.
- Enabled status is checked against `admin_accounts` on every authenticated API request.
- Every admin API action is audited with the logged-in operator.
- Service-role credentials and Gmail credentials stay server-side.
- Private abstract files are served through expiring signed URLs.

# EXCELSIOR'27 Admin Portal

A separate React/Vite administration console for EXCELSIOR'27. The frontend is hosted on Vercel and its serverless API functions use the existing Supabase project.

## Current working branch

Use `excelsior27-admin-build` for the EXCELSIOR'27 admin work. The repository's `main` branch is not changed by this work.

## Admin authentication

- Ten assigned operator identities are defined server-side; the first identity is the owner.
- Passwords are checked by the server and persisted in the `admin_credentials` table.
- New password records use salted scrypt hashes. Existing legacy SHA-256 hashes are upgraded to scrypt after a successful login.
- Sessions are signed with `ADMIN_SESSION_SECRET`, stored in an HTTP-only, Secure, SameSite=Strict cookie and expire after eight hours.
- If an operator has a matching `admin_accounts` row marked disabled, login and subsequent API access are blocked.
- The owner can enable or disable provisioned `admin_accounts` rows. Adding an arbitrary directory row does not create a new login; only the ten assigned identities can authenticate.

## Deployment

1. Import this repository into Vercel.
2. Set the project root to the repository root.
3. Framework: Vite; build command: `npm run vercel-build`; output directory: `dist`.
4. Use Node.js 24.
5. Configure the server-only variables listed in `.env.example`.
6. Ensure the Supabase schema and Storage buckets described below exist.
7. Deploy a preview first and run the integration checklist before promoting it.

Never expose `SUPABASE_SERVICE_ROLE_KEY`, `ADMIN_SESSION_SECRET`, `EMAIL_VERIFICATION_SECRET`, `CONFIG_ENCRYPTION_SECRET`, or `GMAIL_APP_PASSWORD` to browser code.

## Supabase requirements

The portal expects these tables and the columns used by the relevant APIs to exist:

- `admin_credentials`: `username`, `password_hash`, and `updated_at`.
- `admin_accounts`: `email`, `display_name`, `enabled`, `created_by`, `updated_at`.
- `admin_audit`: `admin_phone`, `actor_name`, `actor_email`, `action`, `meta`.
- `master_registrations`, `event_registrations`, `abstract_submissions`, `registration_portals`, `site_content`, `system_settings`, `qr_credentials`, `qr_gmail_queue`, `qr_verifications`, and `event_team_members`.

Storage buckets:
- `excelsior-brochure` (public brochure download).
- `excelsior-site-assets` (the asset uploader creates or updates this as a public image bucket).

The API uses the existing event and registration schema. This README is not a database migration; verify the actual Supabase schema before deployment.

## QR email integration

- The admin sends a clickable link to the public site's `qr-code.html` page. The email does not attach or embed a QR image.
- The QR page calls the public site's `/api/qr-view` endpoint to resolve the random QR credential.
- The admin signer reads the effective `email_verification_secret` from `system_settings`, including decrypting the encrypted setting with `CONFIG_ENCRYPTION_SECRET`, matching the public site's proof verifier.
- The admin and public website must use the same Supabase project and effective signing secret.
- QR view links expire after 30 days.

## Admin areas

Overview, Master Registration review, Event Registration and payment review, event configuration, participant profiles, abstract review and secure downloads, payment settings, brochure replacement, contact/site content, visual assets, QR email delivery, QR scanner, owner-only administrator controls, password change, and audit logs.

## Validation checklist

Before live use, test with a preview deployment and non-production/test records:

1. Owner and one regular admin login; wrong password; disabled admin; logout; session expiry.
2. Dashboard counts and all list views.
3. Master registration and event/payment approve/reject flows.
4. Event configuration changes appear on the public site.
5. UPI ID update appears in the public registration payment flow.
6. Contact details and visual asset uploads appear on the public site.
7. Brochure download and replacement use `brochure/excelsior27-brochure.pdf`.
8. Abstract review and signed PDF download.
9. QR preview, email delivery, public QR link opening, and QR scanner validation.
10. Confirm audit records for administrative actions.

## Local development

```bash
npm install
cp .env.example .env
npm run dev
```

Do not commit real credentials or production data.

# Nearby marketplace

Nearby is a multi-shop marketplace prototype with an Express API, SQLite persistence, and the existing browser UI.

## Run locally

1. Install Node.js 20 or 22. The deployment uses Node.js 22 for native SQLite compatibility.
2. A local `.env` is included for development. Before hosting, set `JWT_SECRET` to a random secret with at least 32 characters and configure production settings.
3. Install packages and start the app:

   ```sh
   npm install
   npm start
   ```

4. Open `http://localhost:3000`.

The database is created at `data/nearby.sqlite` by default. Keep the `data` directory persistent and backed up.

## Accounts and verification codes

- Shop owners register with an email, account password, Shop ID, and Shop Login Code. Account and login-code passwords are stored as bcrypt hashes.
- An owner can register multiple Shop IDs under the same email/account. Each shop has its own Login Code.
- Shop workers use the unique Worker ID and password created by the owner. Worker passwords are never returned by the API.
- Customers sign in with a one-time code sent to their email or phone. Configure Resend (recommended) or SMTP for email and/or Twilio for SMS using `.env.example`. Resend requires a verified sender domain; keep its API key in Railway Variables, not in source control. Phone numbers should include their country code (for example `+919876543210`).
- For local testing only, set `OTP_DEV_MODE=true` while `NODE_ENV=development`; the code is printed in the server console. Never enable this in a hosted production deployment.

## Hosting with SQLite

Set `NODE_ENV=production`, `JWT_SECRET`, `DB_PATH`, and `COOKIE_SECURE=true` in the host's environment. Serve the app over HTTPS. If the host is behind a trusted reverse proxy, set `TRUST_PROXY=true` so rate limiting sees client IP addresses correctly.

SQLite is appropriate for a single app instance on a host with a persistent writable disk. Do not run multiple app replicas against a local SQLite file. For horizontal scaling, move to a shared database such as PostgreSQL.

Use the platform's persistent disk for the directory containing `DB_PATH`; ephemeral container filesystems lose the database on redeploy. Back up the database file and its SQLite WAL state using a SQLite-aware backup procedure rather than copying a live file blindly.

### Deploy to Railway

The included `Dockerfile` configures the Node.js runtime and start command. The service uses Node.js 22 for native SQLite compatibility. In Railway, attach a persistent volume mounted at `/app/data` and set these service variables:

- `NODE_ENV=production`
- `JWT_SECRET` to a new random secret of at least 32 characters
- `DB_PATH=/app/data/nearby.sqlite`
- `COOKIE_SECURE=true`
- `TRUST_PROXY=true`

Keep the service to one replica when using SQLite. To enable customer sign-in codes in production, configure Resend or SMTP for email and/or Twilio for SMS as described in `.env.example`. For Resend, add `RESEND_API_KEY` and `RESEND_FROM` to Railway's service variables after verifying your sender domain. Do not upload `.env` or paste secrets into chat.

## API overview

- `POST /api/auth/owner/register`, `POST /api/auth/owner/login`
- `POST /api/auth/worker/login`
- `POST /api/auth/customer/request-otp`, `POST /api/auth/customer/verify-otp`
- `POST /api/auth/logout`, `GET /api/auth/me`
- `GET /api/shops`, `GET /api/shops/:shopId`
- `GET /api/owner/dashboard`, `POST /api/owner/products`, `PUT|DELETE /api/owner/products/:productId`
- `POST /api/owner/workers`, `DELETE /api/owner/workers/:workerId`, `PUT /api/owner/shop`
- `GET /api/worker/dashboard`, `POST /api/worker/sales`
- `GET /api/health`

Authenticated routes use a short-lived HttpOnly, SameSite cookie. The API validates shop ownership and worker discount limits server-side.

## Important limitations

This is the first backend iteration, not a fully audited commerce system. Customer accounts use OTP verification; owner email addresses are not yet verified. Sales are records only (no payments, stock deduction, tax invoices, refunds, or order workflow). Add monitoring, backups, email verification, and operational policies before production use.

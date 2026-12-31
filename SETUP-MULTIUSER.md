# Augustine Bank multi-user authentication setup

This update keeps the existing Express website and Google AI chat page. It adds Neon-backed users,
PostgreSQL-backed Express sessions, a shared OTP destination, and a personalized dashboard greeting.

## 1. Back up the current Render deployment

Keep the current GitHub repository and Render service unchanged until the updated version passes testing.
Do not delete or overwrite the current deployment.

## 2. Run the database schema in Neon

Open the correct Neon project, open SQL Editor, and run the contents of `db/schema.sql`.
This creates only the new `users` table and its case-insensitive username index. It does not alter
the existing demo tables.

## 3. Render environment variables

Keep the existing values for:
- `SESSION_SECRET` (at least 32 characters)
- `OTP_EMAIL` (the one shared inbox that receives every user's OTP)
- `RESEND_API_KEY`
- `RESEND_FROM` (optional; keep your current verified sender setting if configured)

Add:
- `DATABASE_URL` = Neon PostgreSQL connection string (prefer the pooled connection string)

Remove the old single-user variables:
- `AUTH_USER`
- `AUTH_PASSWORD`

Never put the Neon connection string, Resend API key, or session secret in source files or commit them to GitHub.

## 4. Create the first user

Run locally from this project folder after setting `DATABASE_URL` in your terminal environment:

```bash
npm install
npm run create-user
```

The script asks for username, display name, and password. It hashes the password with bcrypt before
saving it. Use a password of at least 10 characters. The script can be run again to add more users.
If the same username is entered again, its password and display name are updated and the account is reactivated.

For PowerShell, set the database URL only in the current terminal session before running the script:

```powershell
$env:DATABASE_URL = "YOUR_NEON_CONNECTION_STRING"
npm install
npm run create-user
Remove-Item Env:DATABASE_URL
```

Do not paste the real connection string into chat or commit it to a file.

## 5. Deploy and test

Deploy the updated project to Render only after the Neon schema and first user are ready.
Then test:
1. Correct username/password sends OTP to the shared inbox.
2. Correct OTP opens the dashboard and displays `Welcome, <full name>`.
3. A second user can sign in in a separate browser/incognito session and sees their own name.
4. Logout returns to the login page.
5. A disabled user cannot log in.

## Important

This is a demonstration portal, not a real banking system. Do not use real customer credentials,
real financial data, or production banking transactions. The existing Google AI chat widget is
preserved; user-specific authorization for data returned by that agent is a separate future task.

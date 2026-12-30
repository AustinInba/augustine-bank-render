# Augustine Bank — Render starter

This is a fresh Node.js/Express application. It preserves the supplied Augustine Bank homepage and poster asset, and adds a username/password → email OTP → protected homepage flow.

## Render setup

Create a **Web Service** from the GitHub repository containing these files.

- Runtime: Node
- Build command: `npm install`
- Start command: `npm start`

Add these environment variables in Render:

- `SESSION_SECRET`: a long random value (at least 32 characters)
- `AUTH_USER`: initial demo username
- `AUTH_PASSWORD`: initial demo password
- `OTP_EMAIL`: the Gmail inbox that should receive every OTP
- `RESEND_API_KEY`: your Resend API key
- `RESEND_FROM` (optional): verified sender, e.g. `Augustine Bank Demo <onboarding@resend.dev>`

Do not put secrets in GitHub, HTML, or this README.

## Notes

- OTP is 6 digits, expires after 5 minutes, and allows at most 5 attempts.
- The first version uses in-memory OTP and Express session storage. A Render restart clears these. This is for a demo only.
- Add persistent PostgreSQL-backed users, OTP/session storage, CSRF protection, and production-grade session storage before treating this as anything other than a demo.
- The homepage's existing Google Agent Studio widget configuration is preserved from the supplied HTML.

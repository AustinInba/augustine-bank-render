# Augustine Bank Admin Dashboard update

This update assumes the Neon `users` table already has a `role` column and that username `1234567890` has `role = 'admin'`.

## Files changed
- `server.js`: loads role at login; adds server-side admin authorization and APIs for listing users, creating users, resetting passwords, and activating/deactivating non-admin accounts.
- `public/index.html`: shows an Admin link only to users whose signed-in session role is `admin`.
- `public/admin.html`: new user-management page.

## Deploy
Upload/commit the contents of this project to the existing GitHub repository, preserving folder paths. Do not upload `node_modules`, `.env`, or secrets. Render should auto-deploy.

## Verify
1. Sign in as `1234567890`, complete OTP, and confirm the Admin link appears.
2. Open `/admin` and check that the 10 users are listed.
3. Sign in as a normal user in a separate browser/private window and verify `/admin` is denied.
4. Create a test user and confirm it appears in Neon.

The Admin page supports user creation, password reset, and activation/deactivation for non-admin accounts. Admin accounts cannot be deactivated from this page. Passwords are hashed with bcrypt before storage.

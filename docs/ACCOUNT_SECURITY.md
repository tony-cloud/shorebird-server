# Set up account security

## Sign in as the first administrator

Before starting a new database, set `DEFAULT_ADMIN_EMAIL` to a mailbox you
control and `DEFAULT_ADMIN_PASSWORD` to a unique random password in the
service's private environment. `DEFAULT_ADMIN_NAME` sets the display name.
If the installer created these settings, use its bootstrap record. Keep
access to the dashboard restricted until you finish setup.

Set `SERVER_BASE_URL` to the public HTTPS origin before sending account
links. HTTP invitation links work only on loopback. Open `/dashboard` at
the configured origin and sign in with the initial password. Enter the new
password twice and choose **Update password** to continue.

The server creates a verified global administrator only when the `users`
table is empty. Changing the bootstrap settings cannot reset an existing
password or add another administrator. If you change the administrator's
email in the dashboard, restarting the server leaves the account at its
new address.

Older versions may recreate the original administrator with the initial
password if no user has the address in `DEFAULT_ADMIN_EMAIL`. During a
[self-update](SELF_UPDATE.md#transaction-trial-and-rollback) from an untagged
or `policy1` build, the server rejects email and administrator role changes
with HTTP 503. Retry after the trial succeeds. The watchdog can restore the
old build if the trial fails. The updater excludes it from manual rollback.

Reinstalling an older binary by hand bypasses this protection. Before a
deliberate downgrade, stop the service and its supervisor. Restore the
matching database backup and set `DEFAULT_ADMIN_EMAIL` to the current address
of an existing administrator in that database. Restart the entire service.
Restarting only the child can leave it with the supervisor's old environment.

## Configure outgoing email

Use a dedicated sender account. A global administrator who controls SMTP
routing can redirect account links and login codes. Limit that role to
trusted operators and protect their accounts with passkeys.

1. Provision `SMTP_MASTER_KEY` once in the service environment. Use 32
   random bytes encoded as standard base64, generated independently of the
   JWT and patch signing secrets. For example, capture the output of
   `openssl rand -base64 32` directly in your secret store. Restrict an
   environment file to the service owner (mode `0600`). Restart the service
   after changing its environment.
2. Open **Settings** and find **Outgoing email (SMTP)**. Use the hostname
   on the mail server's certificate, the sender address and the provider's
   credentials. Choose STARTTLS on port 587 or implicit TLS on port 465.
   For a private CA, set `SMTP_CA_FILE` to a trusted PEM bundle readable by
   the service. Certificate verification stays enabled.
3. Choose **Save SMTP settings**, enter a test recipient and choose
   **Send test email**. Check the inbox before sending invitations or
   enabling email login codes.
   Acceptance by the relay does not guarantee delivery. Check the provider's
   delivery status and the recipient's spam folder if the message is missing.

The dashboard never displays the saved password. Re-enter it when changing
the host, port, username or TLS mode.

The server encrypts saved SMTP settings in the database. Back up the key
separately with access restricted to authorized operators. Restore the
matching key with the database. Anyone with both can read the SMTP secret.
Changing the key alone leaves existing settings unreadable and stops mail.

Without a saved configuration the server uses `SMTP_HOST`, `SMTP_PORT`,
`SMTP_FROM`, `SMTP_USERNAME` and `SMTP_PASSWORD`. Omit both credentials
only for a relay configured to accept unauthenticated mail from this host.
`SMTP_TLS_MODE` accepts `starttls` or `tls`. The default is `tls` for port
465 and `starttls` otherwise. Environment-only delivery works without a
master key. Saving dashboard settings requires the key. An unreadable saved
configuration blocks delivery even if environment settings are present.
The server does not print account links or codes to the log.

## Review registration on upgrade

If you manage PostgreSQL migrations yourself (`DB_AUTO_MIGRATE=off`), apply
[018_account_security.sql](../internal/db/migrations/018_account_security.sql)
with the other pending migrations before deploying the new server.
Public password registration and SSO registration are disabled on new
databases and when the account security migration first runs on an existing
database. Review both settings after upgrade. Keep them off for an
invitation-only service.

## Invite a user

In **Users**, choose **Invite user**, enter the address and choose
**Send invitation**. The recipient opens the single-use link within 24
hours, chooses a name and enters the password twice. Accepting the
invitation verifies that mailbox. Sending a replacement invitation
invalidates the earlier link. Grant access to existing organizations separately.

### Verify registered users

If you allow public password registration, users enter their password
twice during registration. They must open their verification
link within 24 hours before signing in. For an unverified account, resend
the email with **Users** > **Resend verification**. Allow the dashboard
and `POST /auth/email/confirm` through the proxy for the link to work.

For Casdoor, configure the provider in **Settings** and register the public
origin plus `/auth/sso/callback` as the callback. Keep cookies enabled during
sign-in. A first link requires a provider identity and verified email.
New SSO users must also confirm their mailbox through the server's email
link. Enabling SSO-only registration blocks password registration.

### When mail cannot reach a user

A global administrator must first confirm the user's identity and address
through an independent trusted channel. A failed delivery never triggers
an automatic exception. The server logs these actions in **Users**.

- For a new user, choose **Invite user**, enter the address and choose
  **Create private link**. Confirm the address and identity check, then
  choose **Create link**. Use **Copy link** before closing the dialog.
  The link appears once and expires in one hour. Give it directly to the
  recipient in a private channel. Anyone with the link can set the password.
- If the pending account's address is correct, choose **Mark verified**. Check the
  target address and confirm the identity check before approving. The
  user still needs their usual sign-in method and any enrolled second factor.
- If the address must change and the user cannot receive a code, use
  [administrator recovery](#change-an-address-without-a-code).

For API clients, a private invitation requires `delivery` set to `manual`
and `confirm_verified` set to `true` alongside the recipient's `email` in
`POST /api/v1/admin/invitations`. To approve an existing account, send the
target's `email` and `confirm_verified: true` to
`POST /api/v1/admin/users/{userId}/verify-email`. Both actions require a
global administrator's dashboard session.

### Change an address without a code

A verified global administrator can change a pending or verified account's
address without SMTP, including their own. First confirm the user's identity
and control of the new address through an independent trusted channel.
If email codes are the only second factor, make sure the user can receive
mail at the new address or has a recovery code before proceeding.

1. In **Users**, check the user ID and current address. Choose **Change email**.
2. Enter the new address and your own administrator password. Confirm the
   identity and address check, then choose **Change and verify email**.
3. Have the user sign in again. The server revokes the account's managed
   sessions and refresh tokens. Changing your own address signs you out.
   Legacy access tokens without a server-side session remain valid until expiry.

The user keeps their ID, password, roles, memberships, personal API keys,
linked SSO identities, passkeys and recovery codes. Future email codes go
to the new address and still require working SMTP.

From a verified global administrator's dashboard session, send
`POST /api/v1/admin/users/{userId}/email` with the account's exact current
`email`, `new_email`, the administrator's `current_password` and
`confirm_verified: true`. The response includes the saved `email` and
`email_verified: true`.

## Change your sign-in details

Open **Account** > **Sign-in details** to see your numeric **User ID**,
email address and verification status. Use the ID to identify the account
even if its address changes.

- Choose **Change password**, enter your current password and type the new
  password twice. Choose **Change password** to save it.
- Choose **Change email**, enter the new address and your current password,
  then choose **Send code**. Enter the six-digit code sent to the new
  address within five minutes and choose **Verify and change email**.
  Your old address stays in use until you confirm the code. If the button
  is unavailable, ask an administrator to configure [SMTP](#configure-outgoing-email).

After confirmation, use the new address to sign in. The server marks it
verified and sends future email codes there. It also tries to notify the
old address. A failed notice leaves the change in place.
Your user ID, roles, enrolled
factors and active sessions stay the same. The change invalidates pending
two-step verification challenges. Restart any sign-in or enrollment in progress.

## Manage server administrators

In **Users**, find the verified account and choose **Grant server admin**.
Check the email and numeric user ID before confirming. This grants access
across the server, including SMTP settings and account recovery. Organization
roles are separate.

Choose **Revoke server admin** to remove that access. The server requires
at least one verified administrator to remain. Before handing over access,
have the new administrator sign in and check that they can open **Users**.

## Protect an existing account

Open **Account** > **Two-step verification** in a signed-in browser. Choose
**Add passkey** or **Enable email codes**. Enter your current password,
check the address shown and tick the box to confirm enrollment.

- For a passkey, give it a name, choose **Create passkey** and approve
  the prompt on your device.
- For email codes, choose **Send code**, enter the six-digit code sent
  to your account address and choose **Verify and enable**. This requires
  [working SMTP](#configure-outgoing-email).

SSO users without a local password need to set one through password
reset first, which requires access to the reset routes.

Save the ten recovery codes shown on first enrollment in a password manager.
Keep your administrator session open while you test a fresh sign-in in a
private window. If you lose your device or cannot receive email, choose
**Use a recovery code** after the first sign-in step. Each code works once.
**Generate new codes** invalidates the old set. Removing your last second
factor also invalidates the codes.

Use the configured HTTPS origin consistently. Passkeys require user
verification by the authenticator. For local development, use
`http://localhost:<port>`. Email codes have six digits. Wait a minute
before requesting another. Challenges expire after five minutes and live
in the server process. Run a single instance for these flows. Start again
if the process restarts or you exhaust the five attempts.

For `shorebird login`, complete the second factor in the browser before the
CLI receives an authorization code. Keep the CLI running on the machine
with your browser so the loopback callback can reach it.
For unattended jobs use [service account keys or GitHub Actions OIDC](ENTERPRISE_DIRECTORY.md#using-a-key-in-ci).

## Recover an account after losing every second factor

If no passkey, email code or recovery code is available, ask a global
administrator to reset two-step verification. A locked-out administrator
needs another signed-in global administrator to help.

1. Confirm the user's identity through an independent trusted channel.
   In **Users**, find the account by email and choose **Reset 2FA**.
2. Check the target email, enter your own administrator password and confirm
   the identity check. Choose **Reset 2FA**. The server records the
   administrator and target user IDs.
3. Have the user sign in again with their usual password or SSO provider.
   In **Account** > **Two-step verification**, enroll a new passkey or
   enable email codes, save the new recovery codes and test sign-in.

The reset removes every passkey, disables email codes and invalidates all
recovery codes. It cancels pending sign-in challenges and CLI authorization
codes and revokes the user's server-managed sessions, including refresh
tokens. Resetting your own account signs you out too.

The user's password, email verification status, roles and personal API keys
stay unchanged. Review personal keys separately if a device was lost.
Legacy access tokens without a server-side session remain valid until expiry.

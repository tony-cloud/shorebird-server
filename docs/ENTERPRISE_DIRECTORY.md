# Enterprise directory

A new installation has no enterprises. Server administrators see only enterprises where they have an active membership. Organization membership and email domains never enroll a user automatically.

## Provision an enterprise

Run the server migrations first (PostgreSQL through migration 017 or SQLite startup). Back up the database and use a privileged SQL connection. On SQLite, enable foreign keys on the connection with `PRAGMA foreign_keys = ON;` before opening a transaction.

Look up the existing users and organizations.

```sql
SELECT id, email FROM users ORDER BY id;
SELECT id, name FROM organizations ORDER BY id;
```

Create the enterprise and keep the transaction open. The example uses PostgreSQL or SQLite with `RETURNING` support.

```sql
BEGIN;
INSERT INTO enterprises (name) VALUES ('Example Company') RETURNING id;
```

Replace `17` below with the returned enterprise ID. Replace `42` and `43` with the owner and member user IDs and `8` with the organization ID. Only associate an organization after confirming that the enterprise administrators may read its people, apps and access history. Each organization belongs to at most one enterprise.

```sql
INSERT INTO enterprise_memberships (enterprise_id, user_id, role)
VALUES (17, 42, 'owner'), (17, 43, 'member');
INSERT INTO enterprise_organizations (enterprise_id, organization_id)
VALUES (17, 8);
INSERT INTO enterprise_domains (enterprise_id, domain)
VALUES (17, 'example.org');
SELECT m.role, u.email FROM enterprise_memberships m
JOIN users u ON u.id = m.user_id WHERE m.enterprise_id = 17;
SELECT o.id, o.name FROM enterprise_organizations e
JOIN organizations o ON o.id = e.organization_id WHERE e.enterprise_id = 17;
```

Run `COMMIT;` after checking both lists. Use `ROLLBACK;` to discard the transaction if an ID is wrong. Omit the domain insert if there is no verified domain to display. A domain is descriptive and never authorizes sign-in.

## Access and audit

- Owners manage enterprise roles. The role API requires at least one active owner. Direct SQL bypasses that safeguard.
- Owners and admins read the directory, the associated organizations and their apps, service accounts and access events. These roles confer no organization membership or app permissions.
- Members can list their own enterprises. A billing manager can also read billing status. The self-hosted server has no enterprise billing account, plan or paid organizations.
- A guest is someone outside the directory with a membership in an associated organization. There is no restrictive guest policy, separate per-app grant system, or sign-in and activity tracking here. The API reports empty grants and unknown timestamps.
- Audit records cover enterprise role changes through the API, organization membership writes while linked, and service account and trust rule changes. Membership events recorded by database triggers lack an actor ID. Moving an organization preserves previous records in the original enterprise. Direct edits of enterprise directory tables bypass API audit.
- Removing a directory association or marking a membership removed in SQL does not revoke organization access or invalidate existing credentials. Manage those separately. The CLI's external console removal flow has no self-hosted equivalent.

## Service accounts

Only the organization's own owners and admins can manage its service accounts. Sign in to the console and open `/orgs/{orgId}/settings/service-accounts/{serviceAccountId}` to issue a key. A human CLI login can list and revoke service keys and manage accounts and trust rules. API keys cannot change accounts, trust rules or keys.

The server checks the account's current organization and role on each request. A service account never inherits its creator's permissions. Deleting the account revokes all its keys. The directory records service key creation and revocation by ID.

| Role | Access within the account's organization |
| --- | --- |
| `viewer` | Read organization metadata, apps and ordinary app data. |
| `developer` (default) | Viewer access plus release, patch, channel, build, symbol, asset, patch group and selection writes. Can obtain a managed signing key's public metadata. |
| `appManager` | Developer access plus app creation, renaming, deletion, archiving, unarchiving and settings changes. New apps default to the account's organization. |
| `auditor` | Reserved for organization audit. This server has no organization audit endpoint. The role cannot read apps or enterprise audit records. |

Service accounts cannot manage users, organizations, membership, credentials or billing, transfer apps, access the enterprise directory or use server administration routes. Archive restrictions, signing requirements and protocol 3 authority checks still apply.

## API keys

Use `/auth/api/api-keys` for personal keys and `/api/v1/organizations/{orgId}/service-accounts/{serviceAccountId}/keys` for service keys.

- Send `POST` from a console session with a body such as `{"name":"release runner","expires_in_days":90}`. The server rejects control characters before trimming whitespace. The trimmed name must contain 1 to 64 Unicode characters. Omit the lifetime for 365 days, use an integer from 1 to 365, or send `null` for no expiration. The server rejects duplicate fields and extra fields such as `scopes`.
- Copy `api_key` from the 201 response into a secret store. The server stores only a digest. Use the complete `sb_api_` value as a bearer token or set `SHOREBIRD_TOKEN` in CI. Every key has scope `["api"]`. Personal keys use the holder's current permissions.
- `GET` lists unrevoked keys newest first, including expired keys. The response field is `api_keys` for personal keys and `keys` for service keys. It includes creation, last use and expiration times. If you lose the secret, issue a replacement and revoke the old key.
- Append `/{keyId}` to the collection URL and send `DELETE` to revoke a key immediately. Personal key revocation requires a console login. Signing out leaves API keys active.

### Using a key in CI

Inject the complete service key as `SHOREBIRD_TOKEN` from your CI secret store. Set both URLs in the same job, replacing `your.example` with the server hostname. The CLI checks both URLs for HTTPS before a protocol 3 release or patch, even when it authenticates with an API key.

```bash
export SHOREBIRD_HOSTED_URL=https://your.example
export AUTH_SERVICE_URL=https://your.example/auth
```

## GitHub trust rules

Creating a GitHub rule requires outbound HTTPS access to `api.github.com`. The server resolves the login and pins the returned numeric owner ID. A failed lookup leaves the account unchanged. To trust a replacement owner, delete the obsolete rule and create a new one.

## GitHub Actions OIDC

GitHub Actions can sign in as a service account without a stored Shorebird secret. Exchange is off by default. Before enabling it, review **all existing trust rules** and remove broad or obsolete grants. Protect the branch, workflow files and deployment environment. Give the account the least privilege it needs.

### Configure the server and rule

Apply PostgreSQL migration 017 or start the updated SQLite server. Set `SERVER_BASE_URL=https://your.example` to the public HTTPS origin. Use a lowercase DNS host and omit the default HTTPS port `:443`. Keep any nondefault port, for example `https://your.example:8443`. The server accepts a trailing slash on `SERVER_BASE_URL`. Credentials, other paths, queries and fragments are rejected when OIDC is enabled. Allow outbound HTTPS to `token.actions.githubusercontent.com/.well-known/jwks` for signing keys.

On an administrator's workstation, set both [CLI URLs](#using-a-key-in-ci) and sign in as an organization owner or admin. For an existing account named `release-bot` in organization 42, run the following command.

```bash
shorebird service-accounts trust add release-bot --org-id 42 \
  --github-repo acme/app --workflow release.yml \
  --ref main --environment production
```

This rule requires a [reusable workflow](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-with-reusable-workflows) in the caller's repository. The signed [GitHub claims](https://docs.github.com/en/actions/reference/security/oidc) must meet these conditions.

- `job_workflow_ref` names `acme/app/.github/workflows/release.yml@<ref-or-sha>`. The workflow path is case-sensitive. A missing claim or a workflow in another repository fails. The caller's `workflow_ref` cannot substitute for it.
- The caller's `ref` is `refs/heads/main`. The server ignores the called workflow's `@` suffix for this check. Ref patterns match exactly or use a single final `*` for a case-sensitive prefix, such as `refs/tags/v*`.
- The job's `environment` is `production`. Owner, repository and environment names ignore case. Omitting either the ref or environment constraint leaves that field unrestricted.

Set `GITHUB_ACTIONS_OIDC_ENABLED=true` and restart every server instance. Only GitHub's `https://token.actions.githubusercontent.com` issuer is supported.

### Configure the job

Grant `id-token: write` to the calling job and the reusable workflow job. In the reusable workflow, include these job settings alongside any other required permissions.

```yaml
permissions:
  contents: read
  id-token: write
environment: production
env:
  SHOREBIRD_HOSTED_URL: https://your.example
  AUTH_SERVICE_URL: https://your.example/auth
  SHOREBIRD_PROJECT_ID: '42'
```

Use the organization ID printed by `trust add` as the project ID. It selects the organization's rules. GitHub's ID token audience must match `AUTH_SERVICE_URL` exactly. To match Dart's URI formatting, remove any trailing slash from the origin before appending `/auth`, for example `https://your.example:8443/auth`. The CLI sends a separate [exchange audience](UPSTREAM_COMPATIBILITY.md#github-actions-token-exchange) for the project.

Run the CLI on a clean runner without `shorebird login` or `SHOREBIRD_TOKEN`. The CLI prefers that token, then configured GitHub Actions OIDC, then stored login. Verify a permitted read and the rule's last-use time before revoking the old CI key. Keep tokens and request bodies out of logs.

### Revoke access

Each GitHub ID token can be exchanged once. Matching multiple accounts fails. If several rules match one account, the oldest matching rule binds the 15-minute bearer. Role changes apply on the next request. Delete the bound rule or account to invalidate the bearer immediately. Remove all overlapping rules to prevent a new exchange. Recreating a rule cannot restore an old bearer.

Disabling OIDC on every instance blocks exchange and bearer use while disabled. Existing API keys and human sessions remain independent.

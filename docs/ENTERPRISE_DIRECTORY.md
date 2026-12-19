# Enterprise directory

A new installation has no enterprises. Server administrators see only enterprises where they have an active membership. Organization membership and email domains never enroll a user automatically.

## Provision an enterprise

Run the server migrations first (PostgreSQL migration 014 or SQLite startup). Back up the database and use a privileged SQL connection. On SQLite, enable foreign keys on the connection with `PRAGMA foreign_keys = ON;` before opening a transaction.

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

## Service accounts and GitHub trust rules

Only an organization's own admins or owners manage its service accounts. Account roles are `viewer`, `developer`, `appManager` and `auditor`. The default is `developer`. The server stores these identities separately from human logins. The API rejects writes presented with the `sb_api_` prefix. This prefix is an alias for a signed human session on this server, so it cannot enforce a separate credential policy.

Creating a GitHub rule requires outbound HTTPS access to `api.github.com`. The server resolves the login and pins the returned numeric owner ID. A failed lookup leaves the account unchanged. To trust a replacement owner, delete the obsolete rule and create a new one.

The directory records configuration only. This server does not mint service account keys or exchange GitHub OIDC tokens. The key list is empty and attempts to revoke unknown keys return 404. A stored trust rule cannot authenticate a CI job.

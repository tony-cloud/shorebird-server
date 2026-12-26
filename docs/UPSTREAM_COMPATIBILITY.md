# Upstream CLI compatibility

This guide uses Shorebird CLI 1.6.162 (upstream main at `9789b051`) as the reference for
management requests. The [OpenAPI reference](../internal/api/handlers/openapi.yaml)
lists the routes and payloads. Management paths start at `/api/v1`. Paths starting with `/auth` are absolute. App operations
are relative to `/apps/{appId}` unless otherwise specified.

## Accounts and access

- Use `account whoami`, `account update` and `account notifications` to inspect
  your profile, change your display name and save the email preference. A
  forced password change allows only `GET /users/me` and `PATCH /users/me/password`
  until you change it.
- Organization members can view apps. Organization admins and global admins
  can manage them. The API reports a local read-only member as `viewer`.
  Organization admins can rename their organization. For enterprise
  membership, audit access, service accounts, trust rules and API keys,
  see [Enterprise directory](ENTERPRISE_DIRECTORY.md).
- There is no billing provider. Plan lookup, billing portal creation and
  overage changes return `501 billing_unavailable`. Send profile edits
  separately from billing changes.

### Sessions and personal keys

Open `/account` in the console to review live sessions or sign out a device.
Open `/account/api-keys` to issue or revoke a personal key. A human CLI login
can list sessions and personal keys with `GET /auth/api/sessions` and
`GET /auth/api/api-keys`. Only a console login can change them. API keys
cannot use these routes or refresh a login. For CI, see
[service account roles and key management](ENTERPRISE_DIRECTORY.md#service-accounts).

JSON password login and web SSO start console sessions. Exchanging a CLI
authorization code starts a CLI session, including when SSO completes login.
Form refresh at `POST /auth/token` and JSON refresh at `POST /auth/refresh`
rotate the refresh token for the same session. Save the replacement token.
Refresh extends the lifetime by 30 days and preserves the original login type.

To sign out a CLI session, send its latest refresh token as the form field
`token` to `POST /auth/revoke`. Unknown or previously revoked tokens also
return 200. A console login can send `DELETE /auth/api/sessions/{id}` for
any of its user's sessions or use `current` for itself. Revocation immediately
invalidates that session's access and refresh tokens. Other logins stay active.

Pre-upgrade JWTs without a session ID still work until expiry and have no
current session to revoke. Renewing one or exchanging an unused pre-upgrade
refresh token creates a legacy session. Sign in again through the console
to manage credentials. Older `sb_api_<JWT>` aliases still work on compatible
routes. The prefix does not hide the JWT or give it a separate lifetime.
A wrapped JWT cannot perform console actions or renew a console session.

### GitHub Actions token exchange

With [GitHub Actions OIDC](ENTERPRISE_DIRECTORY.md#github-actions-oidc) enabled,
the CLI posts four form fields to `/auth/token` using the
[RFC 8693 exchange](https://www.rfc-editor.org/rfc/rfc8693.html#section-2.2).

| Field | Value |
| --- | --- |
| `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange` |
| `subject_token_type` | `urn:ietf:params:oauth:token-type:id_token` |
| `subject_token` | Single-use GitHub ID token with the public `AUTH_SERVICE_URL` as its sole audience |
| `audience` | `urn:shorebird:project:<id>` where `<id>` is the service account's organization ID |

The response contains a 900-second service bearer and no refresh token.
Each renewal needs a fresh GitHub ID token. An HTTP 400 response can indicate
a disabled grant (`unsupported_grant_type`), a malformed project audience
(`invalid_target`) or a rejected request, token or rule match (`invalid_request`).
If the server cannot obtain required signing keys, it returns HTTP 503.

## Apps and releases

`apps archive` keeps the app and its history, hides it from default listings
and blocks publication. Use `GET /apps?includeArchived=true` to find it and
`apps unarchive` to resume. Protocol 1 checks return no patch. Protocols 2
and 3 deny new selections for archived apps. Archiving does not uninstall
code already on a device.

`releases production` reads and sets the status of an existing Android or
iOS release platform. Choose `production` to record `source: user`,
`not_production` to exclude it or `automatic` to clear the override.
The server has no store feed. Automatic status has no production source,
even when the platform is active. These settings do not change delivery.

### Patch group membership

Pass `--patch-group beta --patch-group internal` to `shorebird release` to add
the release to both groups when it becomes active. With this fork's CLI, pass
the flags to `shorebird release-finalize` when you activate a staged release.

Inspect membership with `shorebird patch-groups list` and
`shorebird patch-groups info`. Change it later with `shorebird patch-groups add`
or `shorebird patch-groups remove`. The API accepts release IDs or versions
at `POST /patch-groups/{groupName}/releases`.

Membership applies to the whole release across all platforms and selection
protocols. The server creates missing groups and keeps existing memberships.
The limits are 10 groups per release and 50 releases per group.
Only protocol 1 supports group delivery actions.

This fork extends the protocol 3 activation PATCH with optional `patch_groups`.
Send the names alongside the authority generation, digest, request ID and
complete architecture set.
Supply 1 to 10 names or omit the field. Activation and membership commit
together. The receipt echoes the submitted names in order, including repeats.
Retry with the same request ID and body to recover the original receipt.
Read the release for its current memberships.

## Patch controls by selection protocol

**Protocol 1** supports mutable channel and platform controls.

- **Link platforms within a release.** Use `shorebird patch --patch-key` with
  the same key for separate platform builds, or `--no-link` to opt out.
  Linked patches share a number and retain separate patch IDs. Check the
  creation response's `link.result` and `reason` before assuming a match.
  A rolled-back number or a newer patch on that platform can prevent linking.
- **Stage delivery.** Set the initial percentage at promotion (default 100).
  Use `patches rollout` to increase it, from 0.01 to 100 with up to two
  decimal places. Partial rollouts require a stable `client_id`. The cohort
  is fixed per app, release and channel. For a schedule, supply 2 to 10
  increasing `rollout_steps`, each with a positive `duration_minutes` except
  the final 100% step. Weekend pause moves weekend deadlines to Monday
  midnight in `rollout_timezone` (default UTC).
- **Deliver to a group.** Group promotion, percentage rollout,
  rollback and rollforward act atomically on the latest uploaded patch for
  each selected active release platform. Check for mismatched channels or
  patch states if the action fails. Group rollback skips unpatched members
  and rejects known Flutter versions through 3.22.3. Group rollout accepts
  a percentage only.

**Protocol 2** uses variant mappings and assignments for selection.
Rollback and rollforward apply to the entire patch number. Platform links,
percentage rollout and group delivery actions require protocol 1.

**Protocol 3** uses the [signed update authority](SELECTION_V3.md).
Read the release's `update-authority` before posting to
`/releases/{releaseId}/patches/{patchId}/{action}`. Send `version: 3`,
`expected_generation`, `expected_delegation_sha256`, a UUIDv4 `request_id`
and the matching `action` (`promote`, `rollback` or `rollforward`). Promotion
and rollforward require verified artifacts for active targets. These actions
change eligibility. Device selection still depends on mappings and
assignments. Upstream channel promotion, rollout and empty rollback requests
cannot replace these authority checks.

## Build history and transfers

`POST /runs` records a release or patch attempt. Read history with `GET /runs`
and attach a successful, non-dry-run release build later with
`PATCH /runs/{buildRunId}`. A patch run requesting a debug bundle gets an
upload URL only with explicit sharing or, for failures, the organization
setting `organization.{orgId}.share_debug_info=true` (off by default).

Debug bundles, symbols and asset blobs use resumable PUT URLs. Keep the
URLs private and redact query tokens and asset grant paths from proxy logs.
Send `Content-Range: bytes START-END/TOTAL` in chunks up to 8 MiB. A
`308` acknowledges progress via `Range`. Probe with an empty PUT and
`Content-Range: bytes */TOTAL`. Completion returns `200`. Sessions expire
after 24 hours. Ordinary release and patch artifacts use the separate
[multipart upload flow](../README.md#multipart-uploads-with-local-or-s3-storage).

### Private storage and cleanup

Completed files stay in the private release bucket or local
`STORAGE_LOCAL_DIR/releases/`. Grant expiry does not delete objects. Restrict
direct reads to the server and authorized storage operators. Set cleanup
rules separately under `builds/{appId}/` for each type.

| Prefix | Access and retention |
| --- | --- |
| `debug_bundle/` | App readers see run metadata and upload status. The API has no bundle download route. Set a deletion schedule for these potentially sensitive archives. |
| `release/` and `patch/` | The server reads symbol files for crash imports. Expire `*.sbsymbols.gzip` and `*.sbsymbols.zstd` after 90 days. |
| `asset/` | Devices receive bearer grants for the manifest and blobs valid for at most 30 minutes. Keep published blobs while patches reference them. |

Avoid a blanket expiry rule on `builds/`. It can break published patches.

## Asset patches

Asset patching defaults to off. Set `SHOREBIRD_ASSET_FLUTTER_REVISIONS`
to a comma-separated list of exact Flutter revisions you have verified with
an asset-capable updater. Only protocol 1 with `PATCH_DELIVERY_ENCRYPTION=off`
qualifies. Keep required encryption enabled where your deployment needs it.

Upload the patch's code artifacts for one platform first. Request blob URLs
at `/patches/{patchId}/assets/uploads`, upload the blobs and commit the
manifest at `/patches/{patchId}/assets/commit` before promotion. The server
checks sizes and SHA-256 hashes, limits unique blobs to 100 MiB total and
applies the release signing policy. A device must advertise
`supports_assets: true` on the matching platform to receive the patch.

## Crash imports and symbols

An organization or global admin enables reporting with `PUT /crashes/settings` and
`{"crash_reporting_enabled":true}`. Upload matching release or patch
`sbsymbols` (gzip or zstd, up to 100 MiB) before importing reports. The
server looks up symbols by platform and architecture for 90 days. Unresolved
frames retain their raw offsets.

A trusted importer with app management access sends `POST /crashes` with
release ID, platform, architecture, patch number (0 for base), occurrence
time and raw frames. Enabling reporting does not start automatic device
telemetry. Keep administrative credentials out of shipped apps. Use
`crashes list` and `crashes view` to inspect groups. The summary reports a
null crash rate because there is no launch counter.

## Updating the server

The [DaliMaster-style signed updater](SELF_UPDATE.md) requires a native
versioned build with a pinned update key on a supported platform. As a global
admin, check `GET /admin/server/update` for `mode: active` and
`install_writable: true`. Back up the database before migrations.

1. POST to `/admin/server/update/check`, then poll status for `available_version`.
2. POST that exact version in the `version` field to `/admin/server/update/install`.
   Verify `current_version` after restart and watch `journal_state` progress
   from `trial` to `healthy`. The watchdog can restore the previous binary
   during trial.
3. For manual rollback, use the reported `current_version` and `rollback_version`
   with password re-authentication at `POST /admin/server/update/rollback`.
   Database migrations remain applied. For `managed_externally` deployments,
   update or roll back the image through the deployment manager.

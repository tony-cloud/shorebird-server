# Hardened release service

Create a release with integer `selection_protocol: 3`. Its package and supplement uploads use the authenticated release artifact endpoint. An upload starts in private staging. A hardened signed package may include a flat `update_service_ca_der` scalar. Admission validates its canonical HTTPS base and single, currently valid DER root. The update-authority PUT verifies the packaged YAML, signed build manifest, root history and actual staged bytes. Only the resulting immutable objects can back an admitted target. Organization admins and server admins can download pending package bytes while the platform is in draft. Other organization members can download packages once admission binds their immutable IDs. The package listing is separate from device activation. Use the authority GET to retrieve their release artifact IDs. Activate a platform with its complete architecture set.

`SHOREBIRD_SELECTION_V3_CONFIG` names a private JSON file with mode 0600. Its `audience` is the exact lowercase HTTPS provisioning origin. The `apps` object maps each authorized app UUID to its padded-base64 canonical root payload, minimum build-delegations version and per-release service configuration.

```json
{
  "audience": "https://updates.example.org",
  "apps": {
    "<app UUID>": {
      "root": "<base64 root payload>",
      "minimum_build_delegations": 1,
      "releases": {
        "<release version>": {
          "online_key_id": "sha256:<online public key digest>",
          "signer": ["/opt/signers/online-selection", "<release-specific reference>"],
          "native_master": "<base64 of 32 random bytes>",
          "interpreter_provider_url": "https://keys.example.org/resolve",
          "interpreter_provider_token": "<publisher service credential>"
        }
      }
    }
  }
}
```

Configure `SERVER_TLS_CERT_FILE`, `SERVER_TLS_KEY_FILE` and the matching HTTPS `SERVER_BASE_URL` on the serving process. The challenge and redemption handlers require direct TLS and check the configured audience against the request host. The signer receives `--role online-selection --key-id <id> --message <domain and digest>` and returns one standard padded base64 signature. Its key policy must enforce the release and the online-selection domain.

If the device loses its enrollment response, it requests a fresh enrollment challenge and proves possession of the same key for the current backend-approved binding revision. Replacing the key requires another authenticated binding update. An inactive platform still serves an existing installation its signed BASE retirement decision. It refuses enrollment and content keys.

For a provider using a private CA, add `interpreter_provider_ca_der` to its per-release configuration. Supply standard padded base64 for one self-signed unconstrained DER root and configure the exact HTTPS provider URL and token. The resolver uses only that root, checks its validity on every call and refuses redirects. Restart the server to change the provider root.

The interpreter provider receives a credentialed HTTPS POST at the configured URL. Its JSON body carries the validated `app_id`, `release_version`, `target_id`, `statement_sha256`, `artifact_sha256`, `entitlement_revision`, `installation_key_id`, `binding_revision`, `requested_key_id` and `client_id_hash`. A successful provider returns exactly 32 binary bytes. The service rechecks the entitlement and consumes the challenge before returning a key. The native provisioner derives a key from the private delivery master and stored grant-bound delivery. Configure a master for native delivery and a publisher connection for interpreter delivery.

The normal storage credentials need conditional PUT, read and stat access to the private `immutable-v3/` prefix. Restrict unconditional writes and deletes on this prefix at the bucket boundary. The service sends `If-None-Match: *` in a single S3 PUT, retries 409 conditionally and verifies the existing object's actual digest and length on 412. Both adapters issue bounded staging grants that accept raw PUT or multipart POST with a `file` part.

The OpenAPI document and frozen JSON Schema are served at `/api/v1/openapi.yaml` and `/api/v1/schemas/selection-v3.json`. Set `SHOREBIRD_TEST_POSTGRES_DSN` to a disposable PostgreSQL database and `SHOREBIRD_REQUIRE_POSTGRES=1` when running the service migration and concurrency gates.

### Linked iOS AOT releases

Use `ios-aot-link` for both the signed YAML `aot_patch_runtime_mode` and the v3 target's `runtime_profile`. Admission requires `hardened`, platform `ios`, architecture `aarch64`, an `xcarchive` primary and an `ios_supplement` supplement. Set `host_abi_hash` and `diversification_profile_id` to null in the signed scope. Omit `aot_patch_base_snapshot_hash` and `aot_patch_host_abi` from YAML. Leave structural updates and full replacement disabled.

The publisher sets `base_artifact_hash` to the SHA-256 of the exact `ios_linker diff-base` output, the release data image followed by its text image. The signed statement uses format `ios-aot-link-vmcode-v1`, encryption `transport-aes-256-gcm` and a null `artifact_key_id`. Its `artifact` identifies the complete OSBVMC v1 file. Its `transport` identifies the bidiff/zstd bytes uploaded before delivery encryption. The signed native patch size limit applies to the reconstructed file, and the compressed transport limit is 128 MiB.

The server verifies the signed scope and the uploaded package and transport digests. The publisher and updater check the reconstructed VMcode against the release. Configure `native_master` for this profile. A device needs a current assignment and a valid installation proof for the `native-key` challenge to obtain its delivery key.

### SQLite upgrades

The SQLite migration archives rows left by a release deleted while foreign keys were disabled. Tables named `legacy_deleted_release_<source table>` retain each archived row's original column names, rowid and SQLite storage classes. Query `legacy_deleted_release_archive_summary` for the committed source table names, archive names and row counts. The service leaves the referenced storage objects, release-version reservations and object-key reservations in place. To inspect historical rows, open a backup of the database and query the archive table by the original ID. The service does not serve archive rows.

An unrelated foreign key violation, a custom trigger on an affected table or a failed archive verification aborts the upgrade transaction. Inspect `PRAGMA foreign_key_check` on a backup, repair the affected references and restart. Existing v3 databases always undergo the full foreign key check.

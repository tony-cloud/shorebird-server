# P4 first-party TLS fixtures

`manifest.json` version 1 records independent certificate, configuration and route cases. `files_sha256` binds every generated input by its path relative to this directory. All keys here are public disposable test keys derived from fixed inputs. Use them only for isolated tests. The certificates and route examples use loopback IP addresses and reserved `.test` names.

Evaluate the case at `validation_time`, unless `inputs.now` sets a boundary time. Inputs that name a file use a path relative to the manifest.

| `operation` | Inputs and expected result |
| --- | --- |
| `ca` | Read `value_file` as the scalar bytes. Accept one bounded, canonical base64 DER root suitable for a private transport at the specified time. |
| `yaml` | Read `yaml_file` as an already authenticated YAML prefix. Evaluate the optional signed CA field and its policy. `yaml-absent` retains ordinary trust. |
| `origin` | Parse `base_url` as a private base. For accepted cases, `origin` is the canonical provisioning audience and `prefix` is the path without its terminal slash. |
| `delivery` | Starting with the signed `hops[0]`, evaluate private trust across the listed destinations for the verified `kind` and `wire_sha256`. An accepted case stays private throughout. A rejected case cannot use private trust at its last hop. |
| `tls` | Start the peer with `chain_pem_file` and `key_pem_file`. Use only `ca_der_file` for trust and verify `host` with the specified clock. Rejections cover peer identity, chain, usage, leaf time and admitted CA time. |

`certificates/ip-leaf.pem` serves `127.0.0.1` under `update-ca`, and `provider-ip-leaf.pem` serves the same IP under the independent `provider-ca`. The fixtures provide matching PKCS#8 keys and DER certificate twins. The DNS leaf for `p4-foreign.example.test` establishes that the update CA can authenticate an unrelated host in TLS. The corresponding delivery vector denies it private trust because its origin differs from the signed base. The wrong-port delivery vector uses the same hostname and path at a different effective port.

Regenerate with `python scripts/first_party_tls_fixtures.py` using `cryptography` with deterministic ECDSA support. The generator uses the same certificate bytes on every run. The separate `testdata/selection-v3` corpus retains its existing manifest and signed wire evidence.

# Shared fixtures from KyPost-Server

Copied unchanged from https://github.com/Busnes-app/KyPost-Server at commit
`dc2a70eb3a5288be64dd5e08482844a80dfb8969` (merge of PR #199), `testdata/` directory.
Every scalar, IV and key in them is public test data; none may appear in production defaults.

| File | SHA-256 |
| --- | --- |
| `device-envelope-v3.json` | `0ce8d5ac20ec94bcc35facff6e76fcf78ec0d66f666aabc2dcef1965408e9c3a` |
| `pgp-keyring-v1.json` | `bba7d8fde4206be91e57a4953b3b56ff915ecb24f9a0f581b7098bdc6dfcb7cc` |
| `hpke-cfrg-p256-aes256.json` | `a9d0c155b22d18e647f790594a9494e62ac8999f3b0b0f219f0e31f6085b865a` |
| `files-in-text.json` | `77e1c136d7fb3de06e56d5b375620fe89056bfd8655d3694230db5020d65908f` |

`files-in-text.json` is from commit `9dc207811509af641bc10f70ead6d72a4439ecea` (PR #1063).

`hpke-cfrg-p256-aes256.json` is from commit `fb5c282f94d8fcc3bfdbb174628da118e63db811`. Its `vector`
is the CFRG entry for mode 0 / KEM 16 / KDF 1 / AEAD 2 of
`https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/b1f7cb0cdeab6906c61b3d6574e8bdfdbe1cd3fb/test-vectors.json`
(SHA-256 `61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6`), re-checked
against that upstream file as the only matching entry, unmodified, on 2026-10-27.

`recipient-addresses.json` (SHA-256 `471cb88235c5792f50137d416b38887a64896e2f44c17ea9808652572c1171a9`) is PR #1042's with the
cases of its follow-up, which carries the same bytes. A second copy is in `src/androidTest/resources/kypost-server`.

`address-key-v1.json` (SHA-256 `f86620df19b1e7d8d302d2d817a7ab097a0e739cc711e3edaedb7aa55b03cc85`) is
`addresskey/testdata/address-key-v1.json` of https://github.com/Busnes-app/ky-primitives at commit
`a308d5f7041a1fa114d3bbb83a5bbef9491ae4a2` (PR #125).

Independent framing references at the same commit, not copied:
`backend/internal/cryptutil/device_envelope_v3_test.go` and
`frontend/src/lib/deviceEnvelopeV3.test.ts`. `FixtureProvenanceTest` pins the checksums.

## Spec A PQC fixtures

`device-envelope-xwing.json`, `device-envelope-xwing-browser.json` and `openpgp-v6/`
were copied byte-for-byte from KyPost-Server commit
`4eb06d13e8b04993e74deacc1b1888f8e4e556e0` (PR #755, `spec-a-p2`).
`PQC-SHA256SUMS` pins every copied file; `FixtureProvenanceTest` verifies it. These keys
and seeds are public test secrets. The RFC 9980 files originate in server P0 and were
independently checked by its `testdata/openpgp-v6/crosscheck/BcCheck.java` with BC 1.87.
The Android tests run the production parser, decryptor, verifier and X-Wing adapter.

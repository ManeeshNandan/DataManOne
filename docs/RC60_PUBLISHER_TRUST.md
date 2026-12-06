# RC60 — Publisher key pinning and verified signing snapshots

RC59 passed all 13 Tests jobs (47609318454) and Release validation (47609318485). Native qualification remained pending at staging. Its secure Kafka archive 15970248847 (751 bytes) matched SHA-256 6501a514f0c4cf6e575623aa4e6c7bc78af1bc12813ecd95c150d176deb857d0 and the report confirmed the live certificate validity, ACL retirement and encrypted failover checks. No production approval is claimed.

RC60 signs the exact bytes returned by source manifest verification, rechecks the source before signing and rejects a changed manifest during key loading. It no longer signs a fresh unverified read of the manifest. Private and public key reads are bounded to 64 KiB and require regular non-symlink key files. The optional publisher fingerprint is the lowercase SHA-256 of the DER SubjectPublicKeyInfo encoding of the Ed25519 public key, not the PEM file hash. Signing, verification and local production-gate evaluation can check an independently obtained expected fingerprint. Wrong keys or malformed pins are rejected; a pin without a public key cannot qualify verification. Existing key-only calls remain supported.

Example, from a trusted, clean release checkout with separately obtained publisher key and pin:

    python -m operations.release verify --public-key /trusted/publisher.pem --publisher-sha256 EXPECTED_LOWERCASE_SHA256
    python -m operations.production_gate --out /private/new-gates --public-key /trusted/publisher.pem --publisher-sha256 EXPECTED_LOWERCASE_SHA256 --online

A publisher must establish its own trust anchor outside the repository and keep the signing key private. The disposable CI signature rehearsal now verifies correct and incorrect fingerprints using an ephemeral key; this does not authenticate the actual publisher. Regression tests cover wrong pins, changed manifests during signing, and oversized keys. A trusted, quiescent checkout and operator environment are still required; this is not a filesystem race sandbox or HSM integration. No mandatory dependency or database migration. RC60 exact CI, full evidence assessment, independent VAPT, external infrastructure qualification and owner acceptance remain pending.

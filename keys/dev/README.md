# Development signing keys — INSECURE

The keys in this directory are public: anyone can sign an image that a device provisioned with
them accepts. They exist so that every development build, local or in CI, is signed and verified
with the same keys, and so that the tests can sign images with a known key. Never provision them
on a device that leaves development.

Production keys are generated offline and are never committed.

## b0 keys

| File | Provision data entry | Use |
|------|----------------------|-----|
| `b0_signing_private.pem` | 0 | Signs MCUboot for b0 |
| `b0_reserve_1_public.pem` | 1 | Reserve key, provisioned but not used for signing |
| `b0_reserve_2_public.pem` | 2 | Reserve key, provisioned but not used for signing |
| `b0_reserve_1_private.pem`, `b0_reserve_2_private.pem` | — | Only for the tests that sign with a reserve key. Production reserve keys stay offline |

The build reads them through `app/sysbuild.conf`. There is no public key file for the signing
key: the build derives it from the private key.

How b0 uses them:

- The provision data holds the truncated SHA-256 hash (16 bytes) of each public key, in the order
  above. The signed MCUboot image carries the public key it was signed with.
- b0 accepts the image when the hash of that public key matches a provisioned entry that is not
  revoked, and the signature verifies with it.
- An image verified with entry *n* revokes entries 0 to *n* − 1, permanently. Signing MCUboot with
  a reserve key replaces a compromised signing key.

The keys are ECDSA P-256 in PEM format, generated with the NCS key generator:

```bash
python3 deps/nrf/scripts/bootloader/keygen.py --private --out <name>_private.pem
python3 deps/nrf/scripts/bootloader/keygen.py --public --in <name>_private.pem --out <name>_public.pem
```

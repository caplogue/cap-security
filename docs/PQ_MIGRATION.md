# CAP SECURITY — Post-quantum migration plan (OWASP ASVS 5.0 V11.1.4)

Status: **plan, 2026-12-25** (#3634). Reviewed once a year with the crypto policy
(operator ISMS document 07). The machine-checked part is `docs/crypto-inventory.json`:
every entry has `pq` (`done` | `planned` | `not-needed` | `waiting`) and `pq_why`, and
`npm run lint:crypto` (`scripts/crypto-inventory.mjs`) fails on an entry without them.
The key-sharing half is designed in [PQ_SHARING.md](PQ_SHARING.md); this file is the
whole map.

## 1. The rule used to sort every use

- **Key exchange and sealing to a public key** (ECDH, X25519, RSA-OAEP) are
  *harvest now, decrypt later*: a copy of the ciphertext taken today opens once a
  large quantum computer exists. These must move to a hybrid (classical + ML-KEM)
  form. In CAP SECURITY the hybrid is **X-Wing** (ML-KEM-768 + X25519,
  draft-connolly-cfrg-xwing-kem) from `packages/core/src/xwing.ts`.
- **Signatures** (ECDSA, Ed25519, RSA) are not: a signature forged later does not
  open anything recorded today. They move when the other side (WebAuthn
  authenticators, the OS, Sigstore, the stores, the IdP) supports a post-quantum
  signature. We do not ship our own ML-DSA before that.
- **Symmetric primitives** (AES-256-GCM, HKDF-SHA-256, HMAC-SHA-256, SHA-256,
  Argon2id) keep enough margin (Grover halves the effective strength: 256-bit keys
  stay at 128 bits). They do not change.
- **Moving form**: every new form has a **version prefix** in the data; readers accept
  the old and the new form, writers write the new one only when both ends can.
  An old form is cut only by a **sticky flag** that a server cannot clear (as
  `vault.v1_off`), never by a date alone.

## 2. Every use, one line each

| use | today | harvest now? | moves to | version mark | old form read until | cut when | task |
|---|---|---|---|---|---|---|---|
| Shared-vault keys sealed to members (`keys.ts`, `client.ts`) | X25519 ECDH + HKDF + AES-256-GCM (v1) **and** X-Wing v2 | yes | X-Wing v2 — **done** | seal `x2.` / labels `cap/v2/*` | always (old exports, offline copies) | per vault: phase 3 `vault.v1_off` (sticky, migration 0059) once every member has a pinned v2 key | #1759–#1765 (PQ_SHARING tasks 1–8, 10) |
| Emergency access keys (`client.ts`, `keys.ts`) | same as above | yes | X-Wing v2 — **done** | `x2.` / `cap/v2/emergency` | always | grant re-sealed after the emergency upgrade tag | #1763–#1765 |
| Account key pair, private half wrapped under the vault (`wrapPrivateKeyV2`) | AES-256-GCM wrap | no (symmetric) | — | `cap/v2/sk` | — | — | — |
| Service accounts (`service.ts`) | X25519 v1; X-Wing seed from HKDF since #1818 | yes | X-Wing v2 — **done for new accounts** | `cap/v2/sa-xwing` | until the account is made again | the operator screen counts pre-#1818 accounts and asks to make them again | #1818, counting #3640 |
| Vaults not yet rotated to v2 / with a person still on v1 | v1 seals still in D1 | yes | phase-2 rotation by the owner | — | until rotated | owner presses rotate (the server cannot, it has no key) | counting and notice #3640 |
| Phone approval answer (`approve.ts`) | `cap-approval-v2` (#3638): the request carries an ephemeral X-Wing public key under a second P-256 signature (`sig2`); a v2 phone seals the vault key under HKDF(P-256 ECDH secret ∥ X-Wing secret ∥ keys); an old phone checks `sig` only and answers v1 | yes | X-Wing + P-256 — **done** (both ends v2) | `cap-approval-v2`, answer `v: 2` with `ct` | as long as any device of the account speaks only v1 | every device reports v2 (needs a per-device version record), then `APPROVAL_V1_OFF` / `openUnlockAnswer({ v1Off })` refuses v1 answers. A server that strips `pq_pub` + `sig2` only gets a v1 answer (today's strength) until then | #3638 (done); release of the clients #3641 |
| Push of phone approvals (`webpush.ts`, RFC 8291) | ECDH P-256 aes128gcm to the browser | no secret inside (kind and computer name only; the vault-key answer is the row above) | follows the Web Push standard | — | — | — | not needed |
| **Daily backup of CAP SECURITY** (`apps/server/src/cloud/backup.ts`) | ECDH P-256 + HKDF + AES-256-GCM, `CAPBAK01` | **yes** (stored copies) | `CAPBAK02`: P-256 and X-Wing shared secrets mixed in HKDF | magic `CAPBAK02` | 01 always (old copies stay) | write 02 as soon as the X-Wing public key is configured; without it 01 is still written | **#3851** (code and tests done; key #3641) |
| **Operator D1 backups** (operator tooling outside this repository, `d1-backup.py`) | same, `KDBBAK01` | **yes** | `KDBBAK02` | magic | 01 always | as above | **#3639** |
| **caplogue-cloud append-only backups** (`mods/backup/core.ts`, `tools/backup/caplogue-backup.mjs`) | same, `CLBAK01` | **yes** | `CLBAK02` | magic | 01 always | new vaults get both key pairs and write 02 (2026-12-26); vaults made before keep 01 | **#3852** (done) |
| Items, attachments, manifest, export, device key, keep-open, TOTP seeds (`crypto.ts`, `attach.ts`, `manifest.ts`, `export.ts`, `devicekey.ts`, `dkstore.ts`, `second.ts` …) | AES-256-GCM, HKDF-SHA-256, Argon2id, HMAC | no (symmetric) | unchanged | `cap/v1/*` labels | — | — | not needed |
| Server tokens, auth hashes, audit chain (`util.ts`, `http.ts`, `auditchain.ts` …) | SHA-256, HMAC-SHA-256, CSPRNG | no | unchanged | — | — | — | not needed |
| Device-bound sessions (`proof.ts`) | ECDSA P-256 (non-extractable WebCrypto key) | no (signature) | a post-quantum signature in WebCrypto | — | — | — | waiting (signal 1) |
| Passkeys the vault keeps and makes (`passkey.ts`, desktop/iOS/Android providers, `cxf.ts`), WebAuthn sign-in (`passkeys.ts`, `seckeys.ts`, `keypin.ts`) | ES256 | no (signature) | what the sites and authenticators accept | — | — | — | waiting (signal 1) |
| CTAP2 hmac-secret with a security key (`Ctap.swift`, `Ctap.java`) | P-256 ECDH of the FIDO PIN/UV protocol, local USB/NFC | low (local link) | what FIDO defines | — | — | — | waiting (signal 1) |
| Release signatures (`sigstore.mjs`, store uploads) | Sigstore ECDSA, store JWTs | no (signature) | Sigstore's default | — | — | — | waiting (signal 2) |
| Third-party tokens we verify (Cloudflare Access, App Store, Google, IdPs: `access.ts`, `applejws.ts`, `pushauth.ts`, `store.ts`, `sso.ts`) and our ID tokens (`auth-broker/oidc.ts`) | RS256 / ES256 | no (signature) | what the issuer / the relying parties switch to | — | — | — | waiting (signal 3) |
| SSH keys in items and the CLI agent (`ssh.ts`, `sshagent.ts`) | Ed25519 / ECDSA / RSA | no (signature) | OpenSSH's post-quantum signatures | — | — | — | waiting (signal 3) |
| TLS to the vault | the platform's and Cloudflare's TLS (hybrid ML-KEM key exchange at the edge); we only pin CA keys by SHA-256 (`vault-pins.mjs`) | handled by the platform | — | — | — | — | not needed |

Per-file status: `docs/crypto-inventory.json` (`pq`, `pq_why`). Counts on 2026-12-25:
done 6, planned 1, not-needed 88, waiting 21 (after #3638).

## 3. Signals to watch for the "waiting" rows (checked at the yearly review)

1. Major browsers and OS authenticators (Windows Hello, iCloud Keychain, Google
   Password Manager, YubiKey firmware) offer a post-quantum COSE algorithm for
   WebAuthn, or WebCrypto ships ML-DSA.
2. Sigstore (Fulcio / Rekor) changes its default signing algorithm.
3. IETF JOSE/COSE register ML-DSA and the issuers we verify (Cloudflare Access,
   Apple, Google, the IdPs) publish such keys; OpenSSH ships a post-quantum signature
   key type.

When one fires, open a task per affected row; the version-prefix rule of §1 applies.

## 4. What this plan does not do

- No change to cryptographic code in this plan itself: the `planned` rows were #3638 (done 2026-12-25) and #3639,
  the counting of not-yet-moved vaults and service accounts is #3640.
- Creating the X-Wing backup keys (kept only in the operator's vault) is a person's
  step on the operator's PC (#3641).
- Approval of this plan is the operator's yearly review of the crypto policy.

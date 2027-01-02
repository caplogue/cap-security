# CAP SECURITY — technical documentation under the EU Cyber Resilience Act

Regulation (EU) 2024/2847 (CRA), Article 31 and Annex VII. Sections follow the order of Annex VII.
Text of the Regulation: https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=OJ:L_202402847

Status (31 December 2026): working draft. The conformity assessment has **not** been carried out, so there is
**no EU declaration of conformity and no CE marking** for any part of CAP SECURITY. Section 7 stays empty until it
has been. Paths are relative to this repository unless they start with `caplogue-site/` (the product website).

## 1. General description (Annex VII, 1)

### (a) Intended purpose
A password and passkey manager: it keeps passwords, passkeys, notes and files and fills them in on websites and
apps. Items are encrypted on the user's device with a key derived from the master password; the server stores only
ciphertext and cannot read it (`docs/DESIGN.md`, `docs/crypto-inventory.json`).
Class: important product, Annex III Class I, point 3 (password managers).

### (b) Versions that affect compliance
| Part | Where it is built | Where users get it |
|---|---|---|
| Server and web vault | `apps/server`, `apps/web` | vault.caplogue.com (always the current build; signed hash lists on each release, `.github/workflows/release.yml`) |
| Browser extensions | `apps/extension` | Chrome Web Store, Edge Add-ons, Firefox Add-ons, Safari |
| Android app | `apps/android` | Google Play |
| iPhone / iPad / Mac app | `apps/ios` | App Store (not yet published) |
| Desktop app | `apps/desktop` | Microsoft Store (MSIX), caplogue.com/apps (Windows installer), GitHub releases (Linux AppImage, .deb) |
| CLI and local MCP server | `apps/cli`, `apps/mcp-local` | GitHub releases (`cap-security-cli.tgz`) |

The versions people can get now are kept in one place: `apps/server/src/appversion.ts` (`LATEST_APP`, `MIN_APP`).

### (c) Hardware
Not applicable (software only).

### (d) User information and instructions (Annex II)
One page: https://caplogue.com/en/product-information/ (source `caplogue-site/src/product-info-en.mjs`).
It gives the manufacturer, the contact for vulnerabilities, the product, the intended purpose, known risks, the
support period, secure use, how updates are installed and turned off, how data is removed and where the SBOM is.

## 2. Design, development, production and vulnerability handling (Annex VII, 2)

### (a) Design and architecture
`docs/DESIGN.md` (architecture, key hierarchy, sync), `docs/OPAQUE.md` (planned move of sign-in to OPAQUE; design only),
`docs/RELAY.md`, `docs/OUTBOUND.md` (every outbound connection the server may make, enforced by
`apps/server/src/outbound.ts`), `docs/DANGEROUS.md` and `docs/danger-inventory.json` (dangerous operations and
their guards), `docs/THREAT_MODEL.md`.

### (b) Vulnerability handling
- Coordinated vulnerability disclosure policy and contact: `SECURITY.md` (security@caplogue.com, GitHub private
  vulnerability reporting; receipt in 3 business days, fixes for critical/high in 30 days, others in 90 days),
  `/.well-known/security.txt` on the vault and on caplogue.com.
- Fixed vulnerabilities are published as GitHub security advisories (`SECURITY.md`, "Advisories and CVE IDs").
- Components from third parties: when we find a vulnerability in a component we ship, we report it to its maintainer
  and share any fix (Article 13(6); internal procedure ISMS-13).
- SBOM: CycloneDX, dependencies that ship (`npm sbom --omit dev`). Made on every CI run (`.github/workflows/ci.yml`,
  job `sbom`, kept 90 days) and attached to every release from the release after 31 December 2026
  (`cap-security-sbom-<version>.cdx.json`, `.github/workflows/release.yml`).
- Secure distribution of updates: section 2(c) below and Annex I Part II (7).

### (c) Production and monitoring
CI on every change (`.github/workflows/ci.yml`: tests, type checks, `npm audit`, gitleaks, crypto inventory, SBOM)
and CodeQL (`.github/workflows/codeql.yml`). Releases are built by `.github/workflows/release.yml`: Sigstore keyless
signatures, SLSA build provenance for every file, and a second person must approve publishing (environment
"release"). The hosted instance's served files are signed after each deploy and checked by the extension
(`apps/extension/src/integrity.ts`).

## 3. Cybersecurity risk assessment and Annex I (Annex VII, 3)

Risk assessment: `docs/THREAT_MODEL.md`. How each essential requirement applies:

### Annex I, Part I — properties of the product
| # | Requirement (short) | Applies | How CAP SECURITY meets it | Evidence |
|---|---|---|---|---|
| (2)(a) | No known exploitable vulnerabilities when made available | Yes | `npm audit` on every change and weekly on an unchanged lockfile; CodeQL | `.github/workflows/ci.yml` (job `audit`), `.github/workflows/codeql.yml` |
| (2)(b) | Secure by default, reset to original state | Yes | Encryption on, server holds ciphertext only, no telemetry; a new account starts with no items; deleting the account returns to nothing | `docs/DESIGN.md`, `apps/server/test/account-delete.test.ts` |
| (2)(c) | Security updates; automatic by default with opt-out; notification; postpone | Yes | Web vault: always current. Extensions, Android, iOS, Microsoft Store: automatic through the stores (opt-out in the store). Desktop downloaded from caplogue.com (Windows) or GitHub (Linux AppImage, .deb): updates itself (#5728), on by default; the tray menu turns it off ("Install updates automatically") and checks at once; the person is told and asked "Restart and update" or "Later" (asked again after a day, installed on quit). Before anything runs the file is checked: Windows, the SHA-256 in `caplogue.com/apps/windows/latest.json` and the Authenticode signature by the operator's code-signing name (`apps/desktop/src/update-source.mjs`); Linux, `update-linux.json` of the release signed by the release workflow (Sigstore, as build.json) and the SHA-256. Off: only told, with a link. The app is also told of a newer version by `/api/health` and shows a band with a link to the download page (`GET_APP.desktop`, #5694). Every release builds the Linux AppImage and .deb of its own version (`release.yml` job `linux`) | `apps/desktop/src/updater.mjs`, `apps/desktop/test/updater.test.mjs`, `.github/workflows/release.yml` (`linux`), `apps/desktop/scripts/update-list.mjs`, `apps/server/src/appversion.ts`, `apps/web/src/ui/version.ts` |
| (2)(d) | Protection from unauthorised access; report possible unauthorised access | Yes | Sign-in with a key derived on the device by Argon2id (the master password is never sent; OPAQUE is planned, `docs/OPAQUE.md`), passkeys and security keys, second factor, session limits, sign-in rate limits; e-mail notice of new sign-ins and key changes | `docs/THREAT_MODEL.md`, `apps/server/src/routes/passkeys.ts`, `apps/server/src/notify.ts`, `apps/server/test/login-email-limit.test.ts`, `apps/server/test/session-limit.test.ts` |
| (2)(e) | Confidentiality at rest and in transit | Yes | End-to-end encryption on the device (Argon2id, AES-256-GCM, ML-KEM-768; see the inventory); TLS | `docs/crypto-inventory.json`, `docs/DESIGN.md`, `docs/PQ_MIGRATION.md` |
| (2)(f) | Integrity of data, commands, programs, configuration; report corruption | Yes | Authenticated encryption of items; signed releases and served-file hash lists checked by the extension and the desktop app; tamper-evident audit chain | `docs/DESIGN.md`, `.github/workflows/release.yml`, `apps/desktop/src/sigstore.mjs`, `apps/server/src/auditchain.ts`, `apps/server/test/auditchain.test.ts` |
| (2)(g) | Data minimisation | Yes | Only what the service needs; retention limits (audit log 396 days, IP removed after 90 days, sessions 7 days at most) | `docs/LOGGING.md`, https://caplogue.com/en/privacy/ |
| (2)(h) | Availability of essential functions, DoS resilience | Yes | Cloudflare's network; per-key rate limits; daily backups at Exoscale with restore drills | `apps/server/test/limit-atomic.test.ts`, `docs/LOGGING.md` (backup runs) |
| (2)(i) | Limit negative impact on other services | Yes | The server may connect only to an allow-list; no scanning or bulk sending | `docs/OUTBOUND.md`, `apps/server/src/outbound.ts` |
| (2)(j) | Limit attack surfaces | Yes | Inventory of endpoints and dangerous operations, each with a guard and a test | `docs/DANGEROUS.md`, `docs/danger-inventory.json` |
| (2)(k) | Exploitation mitigation | Yes | Strict CSP on the vault, no service worker in the desktop app, key material kept out of the page where the platform allows | `apps/server/src/cspweb.ts`, `apps/server/test/csp-worldid.test.ts`, README "Desktop app" |
| (2)(l) | Record and monitor security-relevant activity, with an opt-out for the user | Yes | Audit log of sign-ins, key changes, sharing and deletions, with a tamper-evident chain. The person may turn it off for their account (Security > Signed-in devices > Activity log, master password asked, audited and mailed; #5728); the screen says what that weakens. Off, only failures and refusals, payments, the operator's actions, recovery, the switch and what other people rely on are still written (`AUDIT_ALWAYS`) | `docs/LOGGING.md` ("When a person turns the audit log off"), `apps/server/src/auditchain.ts`, `apps/server/src/http.ts`, `apps/server/src/routes/auditoff.ts`, `apps/web/src/ui/auditlog.ts`, `apps/server/test/audit-off.test.ts` |
| (2)(m) | Remove all data and settings permanently; transfer securely | Yes | Account deletion removes everything at once (backups within 30 days); export in an encrypted file | `apps/server/src/routes/account.ts`, `apps/server/test/account-delete.test.ts`, `apps/server/test/export.test.ts` |

### Annex I, Part II — vulnerability handling
| # | Requirement (short) | Applies | How | Evidence |
|---|---|---|---|---|
| (1) | Identify components; SBOM (at least top-level dependencies), machine-readable | Yes | CycloneDX from npm on every CI run and on every release (from the release after 31 December 2026) | `.github/workflows/ci.yml` (job `sbom`), `.github/workflows/release.yml` |
| (2) | Remediate without delay; security updates separate from features where feasible | Yes | Deadlines in the policy; a fix can ship as a patch release on its own | `SECURITY.md` |
| (3) | Effective and regular security tests and reviews | Yes | Tests on every change; CodeQL; OWASP ASVS / MASVS self-assessment kept in the ISMS | `.github/workflows/ci.yml`, `.github/workflows/codeql.yml` |
| (4) | Publish fixed vulnerabilities after the update | Yes | GitHub security advisories with affected versions, impact, severity and what to do | `SECURITY.md` ("Advisories and CVE IDs"), `CHANGELOG.md` |
| (5) | Coordinated vulnerability disclosure policy | Yes | Published policy | `SECURITY.md`, https://caplogue.com/security/policy/ |
| (6) | Facilitate reporting, including for third-party components; contact address | Yes | security@caplogue.com, GitHub private reporting, security.txt; we pass on findings in components to their maintainers | `SECURITY.md`, section 2(b) above |
| (7) | Secure distribution of updates, automatic where applicable | Yes | Store signing; Sigstore signatures and SLSA provenance for release files; extension and desktop check signed hash lists | `.github/workflows/release.yml`, `apps/desktop/src/sigstore.mjs` |
| (8) | Disseminate security updates without delay, free of charge, with advisories | Yes | Security updates on every plan including the free plan; notes from `CHANGELOG.md` on each release | `.github/workflows/release.yml` (publish job), https://caplogue.com/en/product-information/ |

## 4. Support period (Annex VII, 4; Article 13(8))
At least 5 years from the release of each version, counted from v1.0 (December 2026): security updates until at
least **December 2031**, the date moving forward as new versions are released. Grounds: the expected time of use of
a password manager is longer than the 5-year minimum of Article 13(8), and the vault keeps users' data for as long as
the account exists; 5 years is the minimum and the date is extended with each release. The value is kept in one place
(`caplogue-site/src/product-info-en.mjs`, `SUPPORT`). Releases stay downloadable on GitHub for at least 10 years
(Article 13(9)).

## 5. Standards and specifications applied (Annex VII, 5)
No harmonised standard under the CRA has been published yet. Applied instead, in part:
OWASP ASVS 5.0 and MASVS (self-assessment), ISO/IEC 27001:2022 Annex A (statement of applicability in the ISMS),
CSA CCM v4.1 / CAIQ (CSA STAR Level 1), RFC 9106 (Argon2), W3C WebAuthn Level 3,
CycloneDX 1.x (SBOM), Sigstore and SLSA build provenance.

## 6. Test reports (Annex VII, 6)
- Server tests: `apps/server/test/` (run by CI on every change).
- Web vault and extension tests: `apps/web/`, `apps/extension/` test suites; desktop end-to-end tests (`apps/desktop`, `npm run e2e`).
- Security reviews: `docs/THREAT_MODEL.md` (audit findings and their status).
- Vulnerability scans: CI `audit` and CodeQL results for each commit.

## 7. EU declaration of conformity (Annex VII, 7)
None yet. To be added after the conformity assessment (Annex VIII).

## 8. SBOM on request (Annex VII, 8)
The SBOM of each release is a release file (section 2(b)); the one for an older build can be made from that tag with
`npm sbom --omit dev --sbom-format cyclonedx --sbom-type application`.

## Open gaps (1 January 2027)
None. The two gaps of 31 December 2026 (Annex I (2)(c) automatic updates of the downloaded desktop app and an
up-to-date Linux build; (2)(l) the user's opt-out of the audit log) were closed by #5728 (rows above).

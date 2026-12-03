# CAP SECURITY compared with other password managers

<!-- generated from docs/comparison/data.json by docs/comparison/render.mjs; edit the JSON, not this file -->

Checked on 2026-12-01. Checked once a year (next: 2027-12-01). Values come only from each vendor's own pages listed under Sources; anything those pages do not state is "unconfirmed", never a guess.

## What is different

- TOTP two-step codes free on every plan
- Zero knowledge: the server stores ciphertext only; import, export and codes run on your device
- Open source (AGPL-3.0 server and web, GPL-3.0 core, CLI, extension)
- Self-host on your own Cloudflare account, with no per-member fee
- Per-site email aliases show which site leaked your address
- Local MCP for AI assistants: metadata by default, secrets only with your per-item approval
- Export always free (encrypted, JSON or CSV)

## Table

| Product | Plan | Price | TOTP codes | Passkeys | Sharing | File attachments | Email aliases | Self-hosting | Export | Open source |
|---|---|---|---|---|---|---|---|---|---|---|
| CAP SECURITY | Self-hosted / cloud Free | Free | Yes (Free on every plan) | Yes (Vault unlock and site passkeys (extension)) | Yes (Shared vaults; self-hosted: no member cap beyond the server limit) | Planned | Yes (Per-site alias shows which site leaked the address) | Yes (Your own Cloudflare account) | Yes (Encrypted, JSON or CSV, always free) | Yes (AGPL-3.0 / GPL-3.0) |
| Bitwarden | Free | Free[1] | No (Integrated authenticator is Premium)[1] | Yes (Passkey management and usage)[1] | Limited (With one other user)[1] | No (Premium)[1] | Yes (Email alias integration)[1] | Unconfirmed | Yes (Encrypted export)[1] | Yes (Open source security)[1] |
| Bitwarden | Premium | US$19.80/year[1] | Yes (Integrated authenticator)[1] | Yes[1] | Limited (With one other user)[1] | Yes (5 GB)[1] | Yes[1] | Yes (Self-host options)[1] | Yes (Encrypted export)[1] | Yes[1] |
| 1Password | Individual (no free plan; 14-day trial) | US$3.99/month (US$2.99 first-year offer)[2] | Unconfirmed (Listed with 2FA and passkeys, not per plan) | Yes[2] | Yes (Share items securely with anyone)[2] | Yes (1 GB)[2] | Unconfirmed | Unconfirmed | Unconfirmed | Unconfirmed |
| Proton Pass | Free | Free[3] | No (Not included)[3] | Yes[3] | Limited (Vault with up to 2 others; no single-item sharing)[3] | No (Not included)[3] | Limited (10 aliases)[3] | Unconfirmed | Unconfirmed | Yes (All Proton Pass apps are open source)[4] |
| Proton Pass | Pass Plus | US$35.88 first 12 months[3] | Yes (Built-in 2FA authenticator)[3] | Yes[3] | Yes (Vault with up to 10 others; items)[3] | Yes[3] | Yes (Unlimited)[3] | Unconfirmed | Unconfirmed | Yes[4] |
| Dashlane | Premium (no free personal plan listed) | unconfirmed (not shown)[5] | Unconfirmed (Page lists 2FA, not a code generator) | Unconfirmed | Yes (Unlimited)[5] | Yes (1 GB document storage)[5] | Unconfirmed | Unconfirmed | Unconfirmed | Unconfirmed |
| Keeper | Personal (30-day trial) | unconfirmed (not shown)[6] | Unconfirmed | Unconfirmed | Yes (Unlimited)[6] | Paid add-on (Secure File Storage add-on)[6] | Unconfirmed | Unconfirmed | Unconfirmed | Unconfirmed |
| NordPass | Free | Free[7] | No (NordPass Authenticator not included)[7] | Yes (Store passkeys with any plan)[8] | No (Not included)[7] | No (Not included)[7] | No (Email Masking not included)[7] | Unconfirmed | Yes (CSV from the desktop app or Web Vault)[9] | Unconfirmed |
| NordPass | Premium | ¥3,360 first 12 months (1-year plan; shown in JPY, excl. VAT)[7] | Unconfirmed (The plans page contradicts itself: the plan card says the Authenticator is not included, the feature table says it is) | Yes (Store passkeys with any plan)[8] | Yes (With other NordPass users, with sharing permissions)[7] | Yes (Up to 3 GB)[7] | Yes (Email Masking)[7] | Unconfirmed | Yes (CSV from the desktop app or Web Vault)[9] | Unconfirmed |
| LastPass | Free | Free (one device type)[10] | Unconfirmed | Unconfirmed | Limited (One password with one person at a time)[10] | Unconfirmed | Unconfirmed | Unconfirmed | Unconfirmed | Unconfirmed |
| LastPass | Premium | unconfirmed (not shown)[10] | Unconfirmed | Yes (Create, store and manage passkeys)[10] | Yes (Multiple users at once; no shared folders)[10] | Yes (1 GB)[10] | Unconfirmed | Unconfirmed | Unconfirmed | Unconfirmed |

CAP SECURITY shows only what is implemented; anything still being built says Planned.

## Sources

1. [Bitwarden pricing](https://bitwarden.com/pricing/) (checked 2026-12-01)
2. [1Password pricing](https://1password.com/pricing/password-manager) (checked 2026-12-01)
3. [Proton Pass pricing](https://proton.me/pass/pricing) (checked 2026-12-01)
4. [Proton Pass security](https://proton.me/pass/security) (checked 2026-12-01)
5. [Dashlane personal pricing](https://www.dashlane.com/pricing-personal) (checked 2026-12-01)
6. [Keeper personal pricing](https://www.keepersecurity.com/pricing/personal-and-family.html) (checked 2026-12-01)
7. [NordPass plans](https://nordpass.com/plans/) (checked 2026-12-01)
8. [NordPass passkeys](https://nordpass.com/passkeys/) (checked 2026-12-01)
9. [NordPass Help Center: How to export passwords from NordPass](https://support.nordpass.com/hc/en-us/articles/360007646477-How-to-export-passwords-from-NordPass) (checked 2026-12-01)
10. [LastPass pricing](https://www.lastpass.com/pricing) (checked 2026-12-01)

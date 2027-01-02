# Security policy

The vulnerability disclosure policy for all CAPLOGUE products and services,
and the list of published advisories, are at
<https://caplogue.com/security/disclosure/> and
<https://caplogue.com/security/advisories/>.

## Reporting a vulnerability

Email **security@caplogue.com**, or use GitHub's private vulnerability
reporting: the **Security** tab of this repository → **Report a vulnerability**.
Both reach the same people. Please do not open a public issue.

Include what you can of:

- the component (server, web vault, extension, CLI, MCP server, core library)
  and version or commit;
- steps to reproduce, or a proof of concept;
- what an attacker gains (for example: reads vault contents, bypasses unlock,
  fills credentials into the wrong site, learns the master password).

You may write in English or Japanese.

## What happens next

| Step | Target |
|---|---|
| We confirm we received the report | 3 business days |
| We tell you whether we can reproduce it and how severe we think it is | 10 business days |
| Fix released for a confirmed critical or high issue | 30 days |
| Fix released for other confirmed issues | 90 days |

We keep you updated while we work on it. When the fix is out we publish an
advisory and, if you wish, credit you by the name you choose. Please give us
until the fix is released (or 90 days, whichever is sooner) before you
publish details.

We will not take legal action against research done in good faith that:
stays within your own accounts and data, does not degrade the service for
others, does not keep or share other people's data, and is reported to us
first.

## Acknowledgments

With your consent, we list everyone who sent a valid report on
<https://caplogue.com/security/thanks/>: the name (or alias) you choose and
the date. If you would rather not be listed, you are not. The page is also
named in our `security.txt` (`Acknowledgments:`).

We do not pay bounties at the moment. We plan to start a bug bounty as an
invitation-only program.

## Advisories and CVE IDs

A confirmed vulnerability gets a GitHub Security Advisory in this repository.
We score it with CVSS v4.0, request a CVE ID through GitHub (a CVE Numbering
Authority) for every confirmed issue in released code, and publish the
advisory with the CVE ID when the fix is out. Every CVE Record we request names the
weakness with its CWE ID and each affected product and version range with
its CPE. If you reported it through
GitHub, you are added to the advisory as a collaborator and can follow the
draft; otherwise we send you the advisory link. If you already hold a CVE ID
for the issue, tell us and we will use it instead of requesting a new one.

## Supported versions

Only the latest release of each component receives security fixes.
Self-hosted servers should track the latest release.

## Scope

In scope: everything in this repository. The design and the assumptions it
relies on are in [docs/DESIGN.md](docs/DESIGN.md) and
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md); "known limitations" listed
there are not vulnerabilities by themselves, but a way to break one of the
stated guarantees is.

Out of scope: denial of service by volume, missing hardening headers with no
demonstrated impact, issues that need a compromised device or browser, and
social engineering.

# Changelog

What changed in each release, for people who run or audit CAP SECURITY.
The GitHub release of a tag `vX.Y.Z` carries the section of the same name
below (`.github/workflows/release.yml`), above the note on its signed files.

Security fixes are listed under **Security** in the release that ships them,
with the advisory and CVE ID (see [SECURITY.md](SECURITY.md)). So far no
release has fixed a vulnerability that has a published advisory or CVE ID.

Add a section for the next version before tagging it:

```
## vX.Y.Z

- What a user or an operator notices, one line each.

### Security

- GHSA-xxxx-xxxx-xxxx / CVE-YYYY-NNNNN: what was wrong, who was affected, what to do.
```

## Next

- Security › Recovery code: make a new recovery code while signed in, without the old one. The master password (and the second step, if the account has one) is asked; the old code keeps working until the new one is typed back from paper. Nothing else changes, and the owner gets a mail.

## v1.0.0

The first stable release of everything listed below (the README's status line).

## Before v1.0

The milestones, by the version that added them (the README describes each one):

- v0.6: items belong to a vault; each account also has an X25519 key pair so shared vault keys can be sealed to members.
- v0.7: emergency access (a trusted contact can request access; it is given when you approve or after the waiting period you chose).
- v0.8: shared vaults, with members added by their contact code after comparing a key fingerprint.
- v0.13: encrypted file attachments.
- v0.16: payment cards, addresses and secure notes.
- v0.17: an installable web vault with an opt-in offline copy.
- v0.25: company sign-in (OpenID Connect) and SCIM provisioning.
- v0.26: `/.well-known/security.txt` for reporting vulnerabilities.
- v0.28: guarded open sign-up (Turnstile and email confirmation).
- v0.29: a trash that keeps deleted items for 30 days.
- v0.30: password history.
- v0.31: favorites.
- v0.32: folders.
- v0.33: a desktop app (Electron) whose vault code ships inside the app.
- v0.35: the desktop app stays in the tray, with a shortcut to open it.
- v0.36: the desktop app opens with Windows Hello or Touch ID.
- v0.37: an Android app whose vault code ships inside the app.
- v0.38: a browser extension for Chrome, Firefox and Safari.
- v0.39: the desktop app for Linux (AppImage and .deb).
- v0.40: the source of an iOS app, built and tested on CI.
- v0.41: an in-app support desk.

# Security Policy

## Status: experimental and unaudited

Blueblood is an independent, unofficial MTProto 2.0 implementation and has **not** undergone an independent cryptographic or security audit. This includes:

- The custom x86-64 AES-NI implementation (`ige_ni`) and C shim in `src/mtproto_crypto.c`
- The encrypted session store in `src/session_store.blood`
- Blood's pre-alpha `std.crypto` primitives and the quarantined `blueblood.unaudited` namespace (benchmarking and reference tests only)

Treat Blueblood as testing-only and keep real Telegram accounts out of production until the stack has been independently reviewed.

## Key trust boundaries

- **Server RSA keys (`ClientConfig.server_keys`):** Leave empty to trust only Telegram's published production or test DC key. Supplying custom keys replaces the defaults; anyone holding a key listed there can impersonate Telegram.
- **Session wrapping key (`ClientConfig.store_key`):** Keep the 32-byte wrapping key outside the session file. `session_store` authenticates headers, `test_mode`, and trusted RSA fingerprints via AES-256-GCM, and refuses newer schema epochs, but does not detect an older valid file being restored (rollback).
- **Live test probes (`BLUEBLOOD_LIVE=1`):** `probe-test-dc` and `probe-test-account` refuse to open a socket unless `BLUEBLOOD_LIVE=1` is set and restrict phone logins to Telegram's reserved `99966XYYYY` test numbers (DCs 1–3).

## Reporting a vulnerability

Please do **not** open a public issue for security vulnerabilities. Report them privately through GitHub Security Advisories:

https://github.com/0xBreadguy/blueblood/security/advisories/new

Include reproduction steps, affected files or commits, and impact.

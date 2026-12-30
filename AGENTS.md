# AGENTS.md

Repository instructions for AI coding agents working on **Blueblood**. [CLAUDE.md](CLAUDE.md) and [GEMINI.md](GEMINI.md) point here so every agent reads the same rules.

## Project overview

Blueblood is a standalone, modular Telegram **MTProto 2.0** protocol core, Layer 233 TL schema parser/codegen, typed client, and C-ABI crypto/handshake shared library written in **Blood `0.0.28`** with statically linked, symbol-prefixed **AWS-LC** (`anomalyco/awslc` `v5.19.0-1`).

- Read [README.md](README.md) for product positioning, API overview, benchmarks, and quickstart.
- Read [package.blood](package.blood) for the pinned Blood FFI archive targets, SHA-256 digests, and exported C symbols.
- Read [NOTICE](NOTICE) before touching any third-party schemas, test vectors, or crypto archives.

## Repository layout

Blood automatically discovers `.blood` modules inside subfolders while keeping `namespace blueblood` (no sub-manifests needed):

- `src/` — Production Blood modules (`auth`, `crypto`, `mtp`, `transport`, `io`, `srp`, `tl`, `tl_parser`, `tl_codegen`, `layer233`, `contracts`, `client`, `pool`, `sender`, `retry`, `peers`, `updates`, `files`, `session_store`, `cabi`, `probe`, `main`) and the C crypto shim (`src/mtproto_crypto.c`).
- `include/` — Companion C11 ABI header (`include/blueblood_abi.h`) with status codes, transport/event constants, and caller contract.
- `tests/` — Offline unit, property, mock-DC, end-to-end suites (`*_tests.blood`), the mock server codec half (`tests/layer233_server_tests.blood`), the external C11 integration test (`tests/cabi_test.c`), and the exact dynamic export allowlist (`tests/cabi_exports.txt`).
- `fixtures/` — Layer 233 TL schemas (`api.tl`, `mtproto.tl`) and synthetic benchmark payloads.
- `bench/` — 3-way interleaved benchmark harness (Python Telethon, Rust `grammers`, Blood) and its unit tests.
- `assets/` — Light/dark transparent brand SVGs and README diagrams.

## Verification commands

Run the checks relevant to your change before finishing (requires **Blood `0.0.28`** and **Clang 16+**, avoiding Clang `23.1.5` at `-O2`/`-O3`; no system OpenSSL or Homebrew required):

```bash
# Typecheck, ownership, and static lints (must be 0 findings, no suppressions)
blood check && blood lint

# Full offline test suite (133 tests including real-socket 3-DC mock Telegram)
BLOOD_NO_VERDICT_CACHE=1 blood test

# AddressSanitizer pass on Linux
BLOOD_NO_VERDICT_CACHE=1 blood test --asan

# CLI build, selftest, and unknown-benchmark error check
BLOOD_CPU=native blood build blueblood.main --opt 3 --lto thin -o ./blueblood
./blueblood selftest
! ./blueblood fixtures nonexistent_benchmark

# C-ABI shared library (.dylib on macOS), header, and external C11 integration test
BLOOD_CPU=native blood build blueblood --opt 3 --lto thin --emit cdylib --emit-header ./blueblood.h -o ./libblueblood.so
clang -std=c11 -O2 -Wall -Wextra -Werror -pthread -I. -Iinclude tests/cabi_test.c -L. -Wl,-rpath,"$PWD" -lblueblood -o ./cabi_test
./cabi_test

# Benchmark runner regression tests
python3 -m unittest discover -s bench
```

Verify builds, lints, and tests strictly by final numeric exit code. Mirror [.github/workflows/ci.yml](.github/workflows/ci.yml) when changing FFI linkage, `package.blood`, `src/mtproto_crypto.c`, or `src/cabi.blood` (especially the fail-closed `NEEDED` / `otool -L` linkage allowlist and exact 36-symbol dynamic export check against `tests/cabi_exports.txt`).

## Engineering invariants

Do not break these without an explicit requirement and updated tests:

1. **Experimental & unaudited honesty:** Never label Blueblood's crypto, custom x86-64 AES-NI `ige_ni`, session store, or C-ABI as "audited". Keep `blueblood.unaudited` quarantined for reference tests and benchmarks only.
2. **Zero system OpenSSL dependency:** All C crypto (`src/mtproto_crypto.c`) links statically against the pinned symbol-prefixed `anomalyco/awslc` archive declared in [package.blood](package.blood). Never leak `bb_*` or `anomaly_awslc_*` dynamic symbols out of `libblueblood.so` / `.dylib`; only the 31 `blueblood_*` and 5 `blood_*` runtime symbols listed in `tests/cabi_exports.txt` may be exported.
3. **Linear ownership & secret wiping:** `AuthKey`, `Aes256Ctr`, `Connection`, `EncryptedMtp`, `OpenStore`, and `Client` are `linear struct`s. Cleanse secret buffers on every error/drop path (`OPENSSL_cleanse` in C, `std.crypto.Secret.wipe` / `zeroize` in Blood).
4. **Session store schema safety (`src/session_store.blood`):** Keep the 8-byte `"BBSS" | epoch LE32` prefix stable, increment `SESSION_EPOCH` on any future incompatible format change, and preserve explicit `epoch > SESSION_EPOCH -> NewerSchema` downgrade refusal on both load and save.
5. **Offline-first testing & live-probe gate:** Normal `blood test` runs must never leave `127.0.0.1`. Keep `probe-test-dc` and `probe-test-account` gated behind exact `BLUEBLOOD_LIVE=1` and reserved `99966XYYYY` (DCs `1..3`) or test bot tokens. Never commit credentials, `.env` files, or `.session` files.
6. **Generated codec parity:** Any edit to `src/tl_parser.blood`, `src/tl_codegen.blood`, or `fixtures/api.tl` must regenerate `src/layer233.blood` and `tests/layer233_server_tests.blood` so `tests/layer233_tests.blood` stays byte-identical.
7. **Documentation & notice hygiene:** Docs describe the current artifact only—never commit AI-review archaeology, wave/round tags, or scratchpad notes. Preserve upstream license/copyright attribution in [NOTICE](NOTICE).

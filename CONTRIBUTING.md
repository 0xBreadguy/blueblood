# Contributing to Blueblood

Thanks for looking at contributing to Blueblood. Keep changes focused, verified offline, and honest about security boundaries.

## Prerequisites

- **Blood `0.0.28`** (pinned in [.github/workflows/ci.yml](.github/workflows/ci.yml)).
- **Clang 16+** (avoid **Clang 23.1.5** at `-O2`/`-O3`, which has a known loop-vectorization miscompile; upgrade to `23.1.8+` or set `BLOOD_CC`).
- No system OpenSSL or Homebrew packages are required: Blood downloads and SHA-256-verifies the pinned static AWS-LC archive (`anomalyco/awslc` `v5.19.0-1`) on first build.

## Running checks locally

Run the checks that cover your change before opening a pull request:

```bash
blood check && blood lint
BLOOD_NO_VERDICT_CACHE=1 blood test
BLOOD_NO_VERDICT_CACHE=1 blood test --asan   # on Linux
BLOOD_CPU=native blood build blueblood.main --opt 3 --lto thin -o ./blueblood
./blueblood selftest
BLOOD_CPU=native blood build blueblood --opt 3 --lto thin --emit cdylib --emit-header ./blueblood.h -o ./libblueblood.so
python3 -m unittest discover -s bench
```

If you change `src/tl_parser.blood`, `src/tl_codegen.blood`, or `fixtures/api.tl`, regenerate `src/layer233.blood` and `tests/layer233_server_tests.blood` using the command in [README.md](README.md) (`tests/layer233_tests.blood` verifies byte-for-byte parity).

## Guidelines

- **Keep tests offline:** All tests in `tests/` must run against `127.0.0.1` mock data centers or in-memory layers with zero external network access.
- **Keep crypto and C-ABI boundaries tight:** Never claim code is audited. Maintain linear ownership and secret wiping on error paths, and do not export internal `bb_*` or `anomaly_awslc_*` symbols from the shared library.
- **Keep docs current-state only:** Update [README.md](README.md) or [AGENTS.md](AGENTS.md) when commands, exports, or architecture change. Do not commit scratchpads or review logs.
- **Preserve attribution:** Keep third-party copyright and license notices accurate in [NOTICE](NOTICE).

## AI agents & security reports

- Automated coding agents should follow [AGENTS.md](AGENTS.md) (referenced by [CLAUDE.md](CLAUDE.md) and [GEMINI.md](GEMINI.md)).
- For security vulnerabilities, see [SECURITY.md](SECURITY.md) instead of opening a public issue.

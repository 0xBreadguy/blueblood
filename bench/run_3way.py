#!/usr/bin/env python3
"""
3-way interleaved MTProto 2.0 benchmark harness:
  Python (Telethon + cryptg/OpenSSL & pure pyaes)
  vs Rust (grammers 0.12 tuned: target-cpu=native, ThinLTO, strip)
  vs Blood (blueblood: pure Blood & AES-NI/AWS-LC EVP FFI)

Runs strictly offline against fixtures/ and localhost 127.0.0.1 loopback.
"""

import json
import math
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "fixtures")
BENCH_DIR = os.path.join(ROOT, "bench")
MEASURE_RSS_C = os.path.join(BENCH_DIR, "measure_rss.c")
MEASURE_RSS_BIN = os.path.join(BENCH_DIR, "measure_rss")
RESULTS_PATH = os.path.join(BENCH_DIR, "results_3way.json")

MEASURE_RSS_SRC = r"""
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    pid_t pid = vfork();
    if (pid < 0) return 1;
    if (pid == 0) {
        execvp(argv[1], &argv[1]);
        _exit(127);
    }
    int status = 0;
    struct rusage ru;
    if (wait4(pid, &status, 0, &ru) != pid) return 1;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double ms = (t1.tv_sec - t0.tv_sec) * 1000.0 + (t1.tv_nsec - t0.tv_nsec) / 1e6;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "child failed status=%d\n", status);
        return 1;
    }
    printf("%.3f %ld\n", ms, ru.ru_maxrss);
    return 0;
}
"""


def run_cmd(cmd: list[str], cwd: str = ROOT, env: dict | None = None) -> tuple[float, str]:
    t0 = time.perf_counter()
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    dt = time.perf_counter() - t0
    if res.returncode != 0:
        raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
    return dt, res.stdout


def summarize(vals: list[float]) -> dict:
    s = sorted(vals)
    return {"n": len(s), "median": statistics.median(s), "min": s[0], "max": s[-1], "values": s}


WORKLOADS = [
    ("mtproto_v2_64B", "mtproto_v2_64B_cryptg", "mtproto_v2_64B_pyaes", "mtproto_v2_64B", "mtproto_v2_64B_aesni", "mtproto_v2_64B_pure"),
    ("mtproto_v2_4KB", "mtproto_v2_4KB_cryptg", "mtproto_v2_4KB_pyaes", "mtproto_v2_4KB", "mtproto_v2_4KB_aesni", "mtproto_v2_4KB_pure"),
    ("mtproto_v2_64KB", "mtproto_v2_64KB_cryptg", "mtproto_v2_64KB_pyaes", "mtproto_v2_64KB", "mtproto_v2_64KB_aesni", "mtproto_v2_64KB_pure"),
    ("mtproto_v2_1MB", "mtproto_v2_1MB_cryptg", None, "mtproto_v2_1MB", "mtproto_v2_1MB_aesni", "mtproto_v2_1MB_pure"),
    ("obfuscated_ctr_64KB", "obfuscated_ctr_64KB_openssl", None, "obfuscated_ctr_64KB", "obfuscated_ctr_64KB_awslc", "obfuscated_ctr_64KB_pure"),
    ("transport_full_64KB", "transport_full_64KB", None, "transport_full_64KB", "transport_full_64KB", None),
    ("transport_abridged_1KB", "transport_abridged_1KB", None, "transport_abridged_1KB", "transport_abridged_1KB", None),
    ("dh_factorize_pq", "dh_factorize_pq", None, "dh_factorize_pq", "dh_factorize_pq", None),
    ("tl_schema_parse", "tl_schema_parse", None, "tl_schema_parse", "tl_schema_parse", None),
    ("tl_gzip_unpack_dialogs", "tl_gzip_unpack_dialogs", None, "tl_gzip_unpack_dialogs", "tl_gzip_unpack_dialogs", None),
    ("tcp_loopback_rpc_500", "tcp_loopback_rpc_500_cryptg", "tcp_loopback_rpc_500_pyaes", "tcp_loopback_rpc_500", "tcp_loopback_rpc_500_aesni", "tcp_loopback_rpc_500_pure"),
]

REQUIRED = {
    "python": {key for row in WORKLOADS for key in row[1:3] if key},
    "rust": {row[3] for row in WORKLOADS} | {"mtp_envelope_roundtrip"},
    "blood": {key for row in WORKLOADS for key in row[4:] if key}
             | {"mtp_envelope_roundtrip_pure", "mtp_envelope_roundtrip_aesni"},
}


def parse_run(side: str, stdout: str, expected: set[str]) -> dict[str, dict]:
    out = {}
    for line in stdout.splitlines():
        if not line.startswith("{"):
            continue
        obj = json.loads(line)
        name = obj["bench"]
        if name in out:
            raise ValueError(f"duplicate workload {side}/{name}")
        if (type(obj.get("checksum")) is not int or type(obj.get("iters")) is not int
                or obj["iters"] <= 0 or obj["total_ns"] <= 0 or obj["per_iter_ns"] <= 0
                or not math.isclose(obj["total_ns"] / obj["iters"], obj["per_iter_ns"], abs_tol=0.011)):
            raise ValueError(f"invalid measurement {side}/{name}: {obj}")
        out[name] = obj
    missing = expected - out.keys()
    if missing:
        raise ValueError(f"missing workloads for {side}: {sorted(missing)}")
    return out


def verify_parity(batch: dict[str, dict]) -> None:
    for label, py, _, rust, blood, _ in WORKLOADS:
        # Schema parsers differ in built-in filtering and inferred constructor IDs.
        if label == "tl_schema_parse":
            continue
        rows = [batch["python"][py], batch["rust"][rust], batch["blood"][blood]]
        if label == "dh_factorize_pq":
            # Same three inputs per iteration, fewer iterations in Python.
            if any(r["checksum"] % r["iters"] for r in rows):
                raise ValueError("inconsistent per-iteration pq checksum")
            values = [r["checksum"] // r["iters"] for r in rows]
        else:
            values = [(r["iters"], r["checksum"]) for r in rows]
        if len(set(values)) != 1:
            raise ValueError(f"PARITY MISMATCH on {label} (Python, Rust, Blood): {values}")
    for name, expected in (("tcp_loopback_rpc_500", (500, 33000)), ("tl_gzip_unpack_dialogs", (200, 40000))):
        row = batch["rust"][name]
        if (row["iters"], row["checksum"]) != expected:
            raise ValueError(f"incorrect fixture work count for {name}")


def verify_processes(samples: dict[str, list[dict]], reference: dict[str, dict]) -> None:
    """A fresh process must do the same work as its side's full suite run."""
    for target, rows in samples.items():
        side = target.split("_", 1)[0]
        for row in rows:
            want = reference[side][row["bench"]]
            if any(row[k] != want[k] for k in ("iters", "checksum")):
                raise ValueError(f"fresh process {target} did different work: {row}, expected {want}")


PY_BENCH_DEPS = [
    "telethon==1.46.0",
    "cryptg==0.6.1",
    "cryptography==51.0.1",
    "pyaes==1.6.1",
]


def setup_toolchains(offline: bool = False) -> dict:
    meta: dict = {
        "system": platform.system(),
        "machine": platform.machine(),
        "cpus": os.cpu_count(),
        "load_before": subprocess.check_output(["uptime"], text=True).strip(),
    }
    try:
        lscpu = subprocess.check_output(["lscpu"], text=True)
        for line in lscpu.splitlines():
            if line.startswith("Model name:"):
                meta["cpu_model"] = line.split(":", 1)[1].strip()
                break
    except Exception:
        pass

    # 1. Compile measure_rss
    with open(MEASURE_RSS_C, "w") as f:
        f.write(MEASURE_RSS_SRC)
    run_cmd(["cc", "-O2", MEASURE_RSS_C, "-o", MEASURE_RSS_BIN])

    # 2. Build Blueblood (tuned --opt 3 --lto thin, BLOOD_CPU=native)
    env_blood = os.environ.copy()
    env_blood["BLOOD_CPU"] = "native"
    if offline:
        env_blood["BLOOD_OFFLINE"] = "1"
    cdylib_name = "libblueblood.dylib" if platform.system() == "Darwin" else "libblueblood.so"
    print("Building blueblood (tuned --opt 3 --lto thin, BLOOD_CPU=native)...")
    t_blood, _ = run_cmd(["blood", "build", "blueblood.main", "--opt", "3", "--lto", "thin", "-o", "./blueblood"], env=env_blood)
    run_cmd(["blood", "build", "blueblood", "--opt", "3", "--lto", "thin", "--emit", "cdylib", "--emit-header", "./blueblood.h", "-o", f"./{cdylib_name}"], env=env_blood)
    meta["blood_selftest"] = run_cmd([os.path.join(ROOT, "blueblood"), "selftest"])[1].strip()
    meta["blood_build_s"] = round(t_blood, 2)
    meta["blood_version"] = subprocess.check_output(["blood", "--version"], text=True).strip()
    meta["blood_bin_bytes"] = os.path.getsize(os.path.join(ROOT, "blueblood"))
    meta["blood_cdylib_bytes"] = os.path.getsize(os.path.join(ROOT, cdylib_name))

    # 3. Build Rust grammers benchmark (release-tuned: native + ThinLTO + strip)
    env_rust = os.environ.copy()
    env_rust["RUSTFLAGS"] = "-C target-cpu=native"
    print("Building rust_grammers_bench (release-tuned: target-cpu=native, ThinLTO, strip)...")
    cargo_cmd = ["cargo", "build", "--locked", "--profile", "release-tuned"]
    if offline:
        cargo_cmd.insert(2, "--offline")
    t_rust, _ = run_cmd(cargo_cmd, cwd=os.path.join(BENCH_DIR, "rust_grammers"), env=env_rust)
    meta["rust_build_s"] = round(t_rust, 2)
    meta["rustc_version"] = subprocess.check_output(["rustc", "--version"], text=True).strip()
    rust_bin = os.path.join(BENCH_DIR, "rust_grammers/target/release-tuned/rust_grammers_bench")
    meta["rust_bin_bytes"] = os.path.getsize(rust_bin)

    # 4. Prepare Python venv with pinned telethon + cryptg + cryptography + pyaes
    venv_dir = os.path.join(BENCH_DIR, "python_telethon/.venv")
    py_bin = os.path.join(venv_dir, "bin/python")
    if not os.path.exists(py_bin):
        if shutil.which("uv"):
            print("Creating Python benchmark venv via uv (telethon, cryptg, cryptography, pyaes)...")
            venv_cmd = ["uv", "venv", venv_dir]
            pip_cmd = ["uv", "pip", "install", "--python", py_bin, *PY_BENCH_DEPS]
            if offline:
                venv_cmd.insert(2, "--offline")
                pip_cmd.insert(3, "--offline")
            run_cmd(venv_cmd)
            run_cmd(pip_cmd)
        else:
            print("Creating Python benchmark venv via python3 -m venv...")
            run_cmd([sys.executable, "-m", "venv", venv_dir])
            pip_cmd = [py_bin, "-m", "pip", "install", "-q", *PY_BENCH_DEPS]
            if offline:
                pip_cmd.insert(4, "--no-index")
            run_cmd(pip_cmd)
    run_cmd([py_bin, "-c", "import telethon, cryptg, cryptography, pyaes"])
    meta["python_version"] = subprocess.check_output([py_bin, "--version"], text=True).strip()
    meta["python_caps"] = subprocess.check_output([py_bin, os.path.join(BENCH_DIR, "python_telethon/bench_python.py"), "--version"], text=True).strip()
    return meta


def measure_rss(cmd: list[str]) -> tuple[float, int, dict | None]:
    raw = subprocess.check_output([MEASURE_RSS_BIN] + cmd, text=True, cwd=ROOT)
    output, _, stats = raw.rstrip().rpartition("\n")
    row = None
    if cmd[-1] == "--version":
        if not output.strip():
            raise ValueError(f"missing version output from {cmd[0]}")
    else:
        row = parse_run("process", output, {cmd[-1]})[cmd[-1]]
    ms, kib = stats.split()
    return float(ms), int(kib), row


def main() -> None:
    args = [a for a in sys.argv[1:] if a != "--offline"]
    offline = "--offline" in sys.argv[1:] or os.environ.get("BLUEBLOOD_BENCH_OFFLINE") == "1"
    rounds = int(args[0]) if args else 7
    if rounds < 1:
        raise SystemExit("rounds must be positive")
    meta = setup_toolchains(offline=offline) if offline else setup_toolchains()

    blood_bin = os.path.join(ROOT, "blueblood")
    rust_bin = os.path.join(BENCH_DIR, "rust_grammers/target/release-tuned/rust_grammers_bench")
    py_bin = os.path.join(BENCH_DIR, "python_telethon/.venv/bin/python")
    py_script = os.path.join(BENCH_DIR, "python_telethon/bench_python.py")

    # 1. Fresh-process startup & Peak RSS (11 interleaved runs)
    print("\nMeasuring fresh-process startup & peak RSS (11 interleaved runs via vfork/wait4)...")
    proc_targets = {
        "python_version": [py_bin, py_script, "--version"],
        "rust_version": [rust_bin, "--version"],
        "blood_version": [blood_bin, "--version"],
        "python_dialogs_tl": [py_bin, py_script, FIXTURES, "tl_gzip_unpack_dialogs"],
        "rust_dialogs_tl": [rust_bin, FIXTURES, "tl_gzip_unpack_dialogs"],
        "blood_dialogs_tl": [blood_bin, FIXTURES, "tl_gzip_unpack_dialogs"],
        "python_tcp500_cryptg": [py_bin, py_script, FIXTURES, "tcp_loopback_rpc_500_cryptg"],
        "rust_tcp500": [rust_bin, FIXTURES, "tcp_loopback_rpc_500"],
        "blood_tcp500_aesni": [blood_bin, FIXTURES, "tcp_loopback_rpc_500_aesni"],
    }
    proc_raw = {k: {"ms": [], "kib": []} for k in proc_targets}
    proc_rows: dict[str, list[dict]] = {k: [] for k in proc_targets}

    def sample(k: str) -> tuple[float, int]:
        ms, kib, row = measure_rss(proc_targets[k])
        if row:
            proc_rows[k].append(row)
        return ms, kib

    for k in proc_targets:
        sample(k)
    for r in range(11):
        keys = list(proc_targets.keys()) if r % 2 == 0 else list(reversed(list(proc_targets.keys())))
        for k in keys:
            ms, kib = sample(k)
            proc_raw[k]["ms"].append(ms)
            proc_raw[k]["kib"].append(kib)
    rss_divisor = (1024.0 * 1024.0) if platform.system() == "Darwin" else 1024.0
    procs = {
        k: {"wall_ms": summarize(v["ms"]), "rss_mib": summarize([x / rss_divisor for x in v["kib"]])}
        for k, v in proc_raw.items()
    }

    # 2. Interleaved 3-way workload benchmarks
    print(f"\nRunning {rounds} interleaved rounds across Python, Rust (grammers), and Blood (blueblood)...")
    suites = {
        "python": [py_bin, py_script, FIXTURES, "all"],
        "rust": [rust_bin, FIXTURES, "all"],
        "blood": [blood_bin, FIXTURES, "all"],
    }
    runs: dict[str, dict[str, list[float]]] = {k: {} for k in suites}
    reference = {}
    # Validate the warmup too. Every measured round must emit the complete suite.
    for r in range(rounds + 1):
        batch = {}
        order = list(suites) if r % 2 else list(reversed(suites))
        for side in order:
            _, out = run_cmd(suites[side])
            batch[side] = parse_run(side, out, REQUIRED[side])
        verify_parity(batch)
        if not r:
            reference = batch
            verify_processes(proc_rows, reference)
            continue
        for side, items in batch.items():
            if items.keys() != reference[side].keys():
                raise ValueError(f"workload drift in {side} round {r}")
            for name, row in items.items():
                if any(row[k] != reference[side][name][k] for k in ("iters", "checksum")):
                    raise ValueError(f"work count or checksum drift in {side}/{name} round {r}")
                runs[side].setdefault(name, []).append(row["per_iter_ns"])

    benches = {
        side: {name: {**summarize(values), "checksum": reference[side][name]["checksum"],
                      "iters": reference[side][name]["iters"]} for name, values in items.items()}
        for side, items in runs.items()
    }
    meta["load_after"] = subprocess.check_output(["uptime"], text=True).strip()
    meta["parity_ok"] = True
    meta["parity_workloads"] = [row[0] for row in WORKLOADS if row[0] != "tl_schema_parse"]

    payload = {"meta": meta, "procs": procs, "benches": benches}
    with open(RESULTS_PATH, "w") as f:
        json.dump(payload, f, indent=2)

    print(f"\nSaved results to {RESULTS_PATH}")
    print(f"Platform: {meta.get('system', '?')}/{meta.get('machine', '?')} | CPU: {meta.get('cpu_model', '?')} | Parity: ALL IDENTICAL ({len(meta['parity_workloads'])} checks, schema excluded)")
    print(f"Load: {meta['load_before']}  -->  {meta['load_after']}")
    print("\n=== STARTUP & PEAK RSS (n=11 interleaved) ===")
    for k, v in procs.items():
        w = v["wall_ms"]
        r = v["rss_mib"]
        print(f"  {k:24s} wall={w['median']:6.2f} ms [{w['min']:5.2f}..{w['max']:5.2f}]  rss={r['median']:5.2f} MiB")

    print(f"\n=== 3-WAY MTPROTO BENCHMARK (median us, n={rounds} interleaved) ===")
    print(f"  {'Workload':24s} {'Py(C/cryptg)':>13s} {'Py(pure)':>12s} {'Rust(grammers)':>15s} {'Blood(native)':>13s} {'Blood(pure)':>12s}")
    for label, pyc, pyp, rk, bfast, bpure in WORKLOADS:
        def fmt(side, key):
            if not key:
                return "—"
            return f"{benches[side][key]['median'] / 1e3:9.2f} us"
        print(f"  {label:24s} {fmt('python', pyc):>13s} {fmt('python', pyp):>12s} {fmt('rust', rk):>15s} {fmt('blood', bfast):>13s} {fmt('blood', bpure):>12s}")


if __name__ == "__main__":
    main()

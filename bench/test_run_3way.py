"""Regression checks for silent skips and false checksum parity (no builds)."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

import run_3way as runner


class BenchmarkGate(unittest.TestCase):
    def test_missing_even_when_absent_on_every_side(self):
        for side, required in runner.REQUIRED.items():
            for missing in required:
                with self.subTest(side=side, missing=missing):
                    output = "\n".join(
                        json.dumps(dict(bench=name, iters=2, checksum=10, per_iter_ns=5, total_ns=10))
                        for name in required if name != missing
                    )
                    with self.assertRaisesRegex(ValueError, "missing workloads"):
                        runner.parse_run(side, output, required)

    def test_duplicate_is_not_a_second_round(self):
        row = json.dumps(dict(bench="sample", iters=2, checksum=10, per_iter_ns=5, total_ns=10))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            runner.parse_run("test", row + "\n" + row, {"sample"})

    @staticmethod
    def good_batch():
        batch = {}
        for side, names in runner.REQUIRED.items():
            batch[side] = {}
            for name in names:
                if name.startswith("tcp_loopback"):
                    count, checksum = 500, 33000
                elif name == "tl_gzip_unpack_dialogs":
                    count, checksum = 200, 40000
                elif name == "dh_factorize_pq" and side == "python":
                    count, checksum = 1, 5
                else:
                    count, checksum = 2, 10
                batch[side][name] = dict(iters=count, checksum=checksum)
        return batch

    def test_one_wrong_checksum_fails_the_batch(self):
        batch = self.good_batch()
        runner.verify_parity(batch)
        batch["blood"]["mtproto_v2_1MB_aesni"]["checksum"] += 1
        with self.assertRaisesRegex(ValueError, "PARITY MISMATCH"):
            runner.verify_parity(batch)

    def run_main(self, results, **fault):
        """Runs main() with canned child output, applying `fault` to one fresh-process sample."""
        batch = self.good_batch()
        seen = []

        def line(name, row):
            return json.dumps(dict(bench=name, **row, per_iter_ns=5, total_ns=5 * row["iters"]))

        def suite(cmd, **_):
            side = "python" if cmd[-3].endswith(".py") else "rust" if "rust" in cmd[0] else "blood"
            return 0.0, "\n".join(line(name, row) for name, row in batch[side].items())

        def process(cmd, **_):
            if cmd[0] != runner.MEASURE_RSS_BIN:
                return "load\n"
            name = cmd[-1]
            if name == "--version":
                return "v1\n1.0 1024\n"
            row = dict(next(items[name] for items in batch.values() if name in items))
            seen.append(name)
            if len(seen) == 20:
                row.update(fault)
            return line(name, row) + "\n1.0 1024\n"

        meta = {"system": "Linux", "machine": "x86_64", "load_before": ""}
        with (mock.patch.object(runner, "setup_toolchains", return_value=meta),
              mock.patch.object(runner, "run_cmd", side_effect=suite),
              mock.patch.object(runner.subprocess, "check_output", side_effect=process),
              mock.patch.object(runner, "RESULTS_PATH", results),
              mock.patch.object(sys, "argv", ["run_3way.py", "1"]),
              contextlib.redirect_stdout(io.StringIO())):
            runner.main()

    def test_fresh_process_doing_different_work_fails_before_results_are_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            for fault in ({"iters": 7}, {"checksum": 7}):
                with self.subTest(fault=fault):
                    results = os.path.join(tmp, "bad.json")
                    with self.assertRaisesRegex(ValueError, "did different work"):
                        self.run_main(results, **fault)
                    self.assertFalse(os.path.exists(results))
            results = os.path.join(tmp, "good.json")
            self.run_main(results)
            self.assertTrue(os.path.exists(results))


if __name__ == "__main__":
    unittest.main()

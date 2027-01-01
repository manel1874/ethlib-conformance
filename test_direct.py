"""Check the published Noise sessions and the distinction between failures and errors."""

import contextlib
import csv
import io
import json
import unittest
from collections import Counter
from unittest.mock import patch

import direct
import run


class PublishedSessions(unittest.TestCase):
    results = run.ROOT / "results"

    def read_sessions(self, folder):
        with (folder / "noise-direct.csv").open(newline="") as src:
            rows = list(csv.DictReader(src))
        cases = [
            (r["run"], r["source"], r["source_role"], r["other"], int(r["iteration"]))
            for r in rows
        ]
        self.assertEqual(len(set(cases)), 965)
        self.assertEqual(cases, list(direct.schedule("both", 20)))
        return rows

    def test_schedule_and_outcomes(self):
        rows = self.read_sessions(self.results)
        stock = [r for r in rows if r["run"] == "stock"]
        observed = [r for r in rows if r["run"] == "observed"]
        self.assertEqual((len(stock), len(observed)), (405, 560))
        self.assertEqual(sum(r["status"] == "pass" for r in stock), 314)
        self.assertEqual({r["source_signature_s"] for r in stock}, {"unobserved"})
        for row in rows:
            self.assertIn(row["status"], ("pass", "failed"))
            self.assertEqual(
                row["completed_all_echoes"], "yes" if row["status"] == "pass" else "no"
            )
        # These counts describe the archived sample only. Future runs use fresh keys.
        self.assertEqual(
            Counter((r["source_signature_s"], r["status"]) for r in observed),
            {("low", "pass"): 288, ("high", "pass"): 81, ("high", "failed"): 191},
        )
        for row in observed:
            rejected = row["status"] == "failed"
            self.assertEqual(
                rejected,
                row["source_signature_s"] == "high"
                and row["other"] not in ("go", "jvm"),
            )
            expected = direct.SIGNATURE_ERRORS[row["other"]] if rejected else ""
            self.assertEqual(row["other_signature_error"], expected)

    def test_low_s_direct_sessions(self):
        rows = self.read_sessions(self.results / "low-s")
        for row in rows:
            self.assertEqual(row["status"], "pass")
            self.assertEqual(row["completed_all_echoes"], "yes")
            self.assertEqual(row["other_signature_error"], "")
            expected = "low" if row["run"] == "observed" else "unobserved"
            self.assertEqual(row["source_signature_s"], expected)

    def test_low_s_comparison(self):
        def versions(file):
            return json.loads((self.results / file).read_text())["versions"]

        before = versions("noise-direct.json")
        after = versions("low-s/noise-direct.json")
        changed = {
            k for k in before.keys() | after.keys() if before.get(k) != after.get(k)
        }
        self.assertEqual(changed, {"dotnet-libp2p", "zig-libp2p"})

        original = json.loads((self.results / "dotnet-zig-python.json").read_text())
        patched = json.loads((self.results / "low-s/ethlib.json").read_text())
        self.assertEqual(original["versions"]["ethlib"], patched["versions"]["ethlib"])
        for peer, passed in (("dotnet", (52, 43)), ("zig", (45, 45))):
            for report, pins, expected in (
                (original, before, passed),
                (patched, after, (100, 100)),
            ):
                key = f"{peer}-libp2p"
                self.assertEqual(report["versions"][key], pins[key])
                rows = [r for r in report["sessions"] if r["adapter"] == peer]
                self.assertCountEqual(
                    [(r["role"], r["iteration"]) for r in rows],
                    [(role, i) for role in run.ROLES for i in range(1, 101)],
                )
                counts = Counter(r["role"] for r in rows if r["status"] == "pass")
                self.assertEqual((counts["initiator"], counts["responder"]), expected)

    def test_small_observed_run(self):
        cases = list(direct.schedule("observed", 2, ["rust"]))
        self.assertEqual(len(cases), 8)
        self.assertEqual(
            {(s, role) for _, s, role, _, _ in cases},
            {(s, role) for s in direct.SOURCES for role in run.ROLES},
        )


class Observations(unittest.IsolatedAsyncioTestCase):
    def test_reject_ambiguous_or_missing_flag(self):
        for log in (b"", b"LOW_S=maybe", b"LOW_S=false\nLOW_S=true"):
            with self.subTest(log=log), self.assertRaises(ValueError):
                direct.read_observation(log)

    async def test_authenticated_high_s_session_can_pass(self):
        frames = [bytes(n) for n in (32, 207, 176)]
        hashes = [h.hex() for h in run.transcript_hashes(frames)]
        source = json.dumps(
            {
                "local_peer": direct.ONE,
                "remote_peer": direct.TWO,
                "handshake_hashes": hashes,
                "handshake_hash": hashes[-1],
            }
        ).encode()
        other = json.dumps(
            {
                "local_peer": direct.TWO,
                "remote_peer": direct.ONE,
                "handshake_hashes": hashes,
                "handshake_hash": hashes[-1],
            }
        ).encode()
        reply = (0, b"LOW_S=false\n" + source), (0, other), frames[1::2], frames[::2]
        with patch.object(run, "exchange", return_value=reply) as exchange:
            row = await direct.session("observed", "zig", "responder", "go", 1)
        self.assertEqual(row["status"], "pass")
        self.assertEqual(row["source_signature_s"], "high")
        left, right = exchange.await_args.args
        self.assertEqual(left[1:], ["responder", direct.TWO, "--control"])
        self.assertEqual(right, [run.PEERS["go"], "initiator", direct.ONE])

    async def test_peer_reports_signature_error(self):
        for log, marker in ((b"Error: BadSignature", "BadSignature"), (b"EOF", "")):
            reply = (1, b"LOW_S=false\nEOF"), (1, log), [], []
            with (
                patch.object(run, "exchange", return_value=reply),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                row = await direct.session("observed", "dotnet", "initiator", "rust", 1)
            self.assertEqual(row["status"], "failed")
            self.assertEqual(row["other_signature_error"], marker)
            self.assertEqual(row["completed_all_echoes"], "no")

    async def test_wrong_ids_do_not_pass(self):
        reply = (0, b"LOW_S=true\n{}"), (0, b"{}"), [], []
        with (
            patch.object(run, "exchange", return_value=reply),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            row = await direct.session("observed", "zig", "initiator", "go", 1)
        self.assertEqual(row["status"], "error")
        self.assertEqual(row["other_signature_error"], "")

"""Regression tests for the distinction between identity, policy and process failures."""

import hashlib
import json
import unittest
from unittest.mock import patch

import authentication as auth
import run


class Associations(unittest.TestCase):
    def test_require_every_signature_decision_and_both_ids(self):
        case = json.loads(run.AUTH_VECTORS.read_text())["cases"][0]
        ids = [b"one", b"two"]
        for role, value in zip(run.ROLES, ids, strict=True):
            case[role]["peer_id"] = run.base58(value)
        correct = [ids[0], b"\1\0\0", ids[1], b"\1\0\0"]
        with patch.object(run, "records", return_value=correct):
            auth.identity_checks(run.ORACLE, case)
        for i in (0, 2):
            for field, wrong in (
                (i, b"other"),
                (i + 1, b"\0\0\0"),
                (i + 1, b"\1\1\0"),
                (i + 1, b"\1\0\1"),
                (i + 1, b"\1\0"),
            ):
                rows = correct.copy()
                rows[field] = wrong
                with (
                    self.subTest(field=field, wrong=wrong),
                    patch.object(run, "records", return_value=rows),
                    self.assertRaises(ValueError),
                ):
                    auth.identity_checks(run.ORACLE, case)

    def test_reject_incomplete_or_unrelated_control_runs(self):
        path = run.ROOT / "results/authentication/original-sessions.json"
        report = json.loads(path.read_text())
        # Exercise the report parser in both the original and the patched checkout.
        report["versions"] = run.versions(run.ALL_PEERS)
        rows = report["sessions"]
        ids = [rows[0]["adapter_authenticated"], rows[0]["ethlib_authenticated"]]
        for field in run.COMPLETION_CHECKS:
            rows[0]["ethlib_checks"][field] = False
            with self.assertRaisesRegex(ValueError, field):
                auth.controls(report, ids)
            rows[0]["ethlib_checks"][field] = True
        with self.assertRaisesRegex(ValueError, "partial round"):
            auth.controls(dict(report, sessions=rows[:-1]), ids)
        with self.assertRaisesRegex(ValueError, "versions"):
            auth.controls(dict(report, versions={}), ids)


class LocalPolicy(unittest.IsolatedAsyncioTestCase):
    async def test_unrelated_failure_never_counts_as_peer_id_rejection(self):
        for code, log, status in (
            (1, b"Bad address", "inconclusive"),
            (1, b"unexpected EOF", "inconclusive"),
            (-9, b"EXPECTED_PEER_MISMATCH", "inconclusive"),
            (0, b"EXPECTED_PEER_MISMATCH", "failed"),
            (1, b"EXPECTED_PEER_MISMATCH\nunexpected peer ID", "inconclusive"),
            (1, b"EXPECTED_PEER_MISMATCH\nBad address", "rejected"),
        ):
            with (
                self.subTest(code=code, log=log),
                patch.object(
                    run, "exchange", return_value=((1, b""), (code, log), [], [])
                ),
            ):
                result = await auth.policy("cpp", "initiator", "actual", "other")
            self.assertEqual(result["status"], status)
        with patch.object(run, "exchange", side_effect=TimeoutError()):
            result = await auth.policy("cpp", "initiator", "actual", "other")
        self.assertEqual(result["status"], "inconclusive")

    def test_id_argument_does_not_determine_enforcement(self):
        for role in run.ROLES:
            self.assertTrue(auth.supplied("swift", role))
        for log, layer in [
            (b"Swift Noise: remotePeerMismatch", "library"),
            (b"Swift Noise: identityMismatch", "adapter"),
        ]:
            result = auth.id_decision("swift", "responder", log, "actual", "other")
            self.assertEqual(result[0], layer)
        with self.assertRaises(ValueError):
            auth.id_decision(
                "jvm",
                "initiator",
                b"Caused by: io.libp2p.security.InvalidRemotePubKey",
                "actual",
                "other",
            )

    def test_rejects_reversed_ids(self):
        msg = b'Error: "expected peer actual, authenticated other"'
        with self.assertRaises(ValueError):
            auth.id_decision("rust", "initiator", msg, "actual", "other")


class RecordedEvidence(unittest.TestCase):
    def test_matching_controls_and_policy_layers(self):
        results = run.ROOT / "results/authentication"
        fixed = {"c", "dotnet", "zig"}
        pairs = {}
        for stem in ("original", "fixed"):
            summary = json.loads((results / f"{stem}.json").read_text())
            raw = (results / f"{stem}-sessions.json").read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), summary["source_sha256"])
            data = json.loads(raw)
            self.assertEqual(summary["versions"], data["versions"])
            self.assertEqual(summary["versions"]["ethlib"], run.REV)
            self.assertEqual(summary["source_utc"], data["utc"])
            self.assertEqual(summary["ethlib_checks"], list(run.COMPLETION_CHECKS))
            self.assertEqual(
                data["sessions_passed"], 3407 if stem == "original" else 600
            )
            ids = [summary["reference_peer_id"], summary["adapter_peer_id"]]
            self.assertEqual(len({*ids, summary["alternate_expected_id"]}), 3)
            # The fixed report substitutes only the three pins in the separate checkout.
            pins = run.versions(summary["live"])
            source = "xx-fixed" if stem == "fixed" else "xx-all"
            recorded = json.loads((run.ROOT / "results" / f"{source}.json").read_text())
            for peer in fixed:
                pin = peer + "-libp2p"
                pins[pin] = recorded["versions"][pin]
            with patch.object(run, "versions", return_value=pins):
                counts = auth.controls(data, ids)
            self.assertEqual(
                set(counts), fixed if stem == "fixed" else set(run.ALL_PEERS)
            )
            for peer, roles in counts.items():
                for role, values in roles.items():
                    saved = summary["live"][peer][role]
                    outcome = saved["different_expected_id"]
                    self.assertEqual(saved, dict(values, different_expected_id=outcome))
                    self.assertEqual(values["errors"], 0)
                    self.assertEqual(
                        values["passed"] + values["ethlib_identity_rejections"], 100
                    )
                    if stem == "original" and peer in fixed:
                        self.assertEqual(outcome["status"], "blocked")
                        self.assertGreater(values["ethlib_identity_rejections"], 0)
                        continue
                    self.assertEqual(values["passed"], 100)
                    self.assertEqual(outcome["status"], "rejected")
                    self.assertTrue(outcome["evidence"])
                    self.assertIn(outcome["by"], ("library", "adapter"))
                    if outcome["by"] == "library":
                        self.assertTrue(saved["expected_id_supplied"])
                    pairs[peer, role] = outcome["by"]
        self.assertEqual(len(pairs), 38)
        self.assertEqual(list(pairs.values()).count("library"), 17)
        for role in run.ROLES:
            self.assertEqual(pairs["go", role], "library")
            self.assertEqual(pairs["rust", role], "adapter")

    def test_offline_coverage(self):
        data = json.loads(
            (run.ROOT / "results/authentication/original.json").read_text()
        )
        checks = data["identity_fixtures"]
        self.assertEqual(set(checks), set(run.ALL_PEERS) | {"ethlib"})
        cases = run.signed_fixtures()
        self.assertEqual(len(cases), 9)
        for name, result in checks.items():
            if name not in ("ethlib", "go", "rust"):
                self.assertEqual(result, {"status": "unsupported"})
                continue
            self.assertEqual(result["status"], "pass")
            self.assertEqual(result["passed"], 9)
            for case in cases:
                for role in run.ROLES:
                    row = result["cases"][case["name"]][role]
                    self.assertEqual(row["peer_id"], case[role]["peer_id"])
                    self.assertIs(row["signed_association"], True)
                    self.assertIs(row["other_identity"], False)
                    self.assertIs(row["other_static"], False)

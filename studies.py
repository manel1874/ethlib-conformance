"""Run the signed-field-order or stream delivery study on the selected builds."""

import argparse
import asyncio
import hashlib
import itertools
import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import run
import transport


def fixture_fields(payload):
    """Split only the project fixtures. All their tags and field lengths fit one byte."""
    fields = {}
    while payload:
        if len(payload) < 2:
            raise ValueError("incomplete field header")
        tag, size = payload[:2]
        if tag not in (10, 18, 34) or size >= 128 or size + 2 > len(payload):
            raise ValueError("unexpected fixture field or length")
        number = tag >> 3
        if number in fields:
            raise ValueError("repeated fixture field")
        fields[number], payload = payload[: size + 2], payload[size + 2 :]
    if list(fields) not in ([1, 2], [1, 2, 4]):
        raise ValueError("expected the original fixture field order")
    return fields


def permutations():
    cases = {}
    hashes = set()
    for fixture in run.signed_fixtures():
        # EthLib uses identity 1 from the initiator entry in *both* roles.
        endpoint = fixture["initiator"]
        original = bytes.fromhex(endpoint["payload"])
        fields = fixture_fields(original)
        for order in itertools.permutations(fields):
            payload = b"".join(fields[i] for i in order)
            label = fixture["name"] + "/" + "".join(map(str, order))
            digest = hashlib.sha256(payload).hexdigest()
            hashes.add(digest)
            cases[label] = (endpoint, original, payload, digest)
    run.match("distinct encodings", len(hashes), 42)
    return cases


def order_plan():
    variants = permutations()
    # Report the two independent runs for each fixture and 16 fresh controls.
    return list(variants) * 2 + ["fresh"] * 16


async def ordered_session(name, role, ids, label, variants):
    if label == "fresh":
        row = await run.session(name, role, ids)
    else:
        endpoint, original, payload, digest = variants[label]
        run.match("signed fixture identity", endpoint["peer_id"], ids[0])
        other = "responder" if role == "initiator" else "initiator"
        setup = run.framed([bytes.fromhex(endpoint["static"]), original, payload])
        reference, adapter, sent, received = await run.pair(
            [run.ORACLE, other, "--ordered-payload"],
            [run.PEERS[name], role, ids[0]],
            "EthLib",
            name,
            setup,
        )
        run.match(
            "outgoing payload", bytes(reference["ordered_payload_digest"]).hex(), digest
        )
        row = run.validate_session(
            name, role, ids, reference, adapter, sent, received, [6, 256, 4096]
        )
    return {
        "status": "pass",
        "hashes": row["ethlib_and_wire_hashes"],
        "handshake_bytes": row["handshake_message_bytes"],
    }


async def sweep(study, peers, jobs, only_cases=None):
    ids = list(map(run.base58, run.records(run.ORACLE, "ids")))
    run.match("identity count", len(ids), 2)
    result = {
        "utc": datetime.now(UTC).isoformat(),
        "study": study,
        "suite": run.SUITE.decode(),
        "versions": run.versions(peers),
        "peers": list(peers),
        "peer_ids": ids,
        "completion_checks": list(run.COMPLETION_CHECKS),
    }
    if study == "order":
        variants = permutations()
        plan = order_plan()
        result["payload_sha256"] = {k: v[3] for k, v in variants.items()}
        result["echo_bytes"] = [6, 256, 4096]
    else:
        import delivery

        plan = delivery.plan()
        result.update(delivery.settings(peers))
    if only_cases:
        if not set(only_cases).issubset(plan):
            raise ValueError("unknown case")
        plan = only_cases
    result.update(schedule=plan, sessions_per_role=len(plan))
    pool = asyncio.Semaphore(jobs)

    async def attempt(name, role, i, label):
        async with pool:
            try:
                if study == "order":
                    row = await ordered_session(name, role, ids, label, variants)
                else:
                    row = await delivery.session(name, role, ids, label)
            except run.CASE_ERRORS as exc:
                row = transport.failure(role, exc)
                if study == "order" and isinstance(exc, run.ExchangeFailure):
                    row.pop("partial_trace", None)
                    row["handshake_bytes"] = exc.lengths
            if i == 1 or i % 10 == 0 or row["status"] != "pass":
                print(
                    f"{name} {role} #{i} {label} {row['status']} {row.get('error', '')[:160]}",
                    flush=True,
                )
            return {"adapter": name, "role": role, "iteration": i, "case": label, **row}

    rows = await asyncio.gather(
        *(
            attempt(name, role, i, label)
            for i, label in enumerate(plan, 1)
            for name in peers
            for role in run.ROLES
        )
    )
    traces = []
    for row in rows:
        if "trace" in row:
            trace = row["trace"]
            if trace not in traces:
                traces.append(trace)
            row["trace"] = traces.index(trace)
    if traces:
        result["traces"] = traces
    result.update(
        counts=dict(Counter(r["status"] for r in rows)),
        checkpoints=sum(len(r.get("hashes", [])) for r in rows),
        sessions=rows,
    )
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("study", choices=("order", "delivery"))
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--all", action="store_true")
    selection.add_argument(
        "--peers", nargs="+", choices=run.ALL_PEERS, default=run.DEFAULT_PEERS
    )
    parser.add_argument(
        "--cases", nargs="+", help="run only the listed case labels in order"
    )
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    peers = run.ALL_PEERS if args.all else tuple(dict.fromkeys(args.peers))
    report = asyncio.run(sweep(args.study, peers, args.jobs, args.cases))
    args.report.write_text(json.dumps(report, indent=2) + "\n")
    print(
        f"{report['counts']} with {report['checkpoints']} checkpoints in {args.report}"
    )
    return int(report["counts"].get("pass", 0) != len(report["sessions"]))


if __name__ == "__main__":
    raise SystemExit(main())

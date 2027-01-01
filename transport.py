"""Check authenticated Noise record lengths, nonce progression and byte streams."""

import argparse
import asyncio
import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import run

TAG = 16
MAX_BODY = 65535
MAX_PLAIN = MAX_BODY - TAG
SIZES = (1, 255, 256, 257, 4096, 16384, 32751, 32752, 65518, 65519, 65520, 131039)
# These adapters explicitly chunk writes to a one-record API.
RECORD_APIS = {"asm-libp2p", "c", "elixir", "needlefish", "zig"}


def transport_lengths(role, sent, received):
    """Drop the XX messages before looking at transport records in either direction."""
    skip = 1 if role == "initiator" else 2
    return {"sent": sent[skip:], "received": received[3 - skip :]}


def check_lengths(sizes, lengths, nonces, limit=None):
    """Compare encrypted wire lengths against the oracle's cumulative nonce per write."""
    run.match("nonce count", len(nonces), len(sizes))
    start = 0
    for i, (size, stop) in enumerate(zip(sizes, nonces, strict=True), 1):
        if type(stop) is not int or not start < stop <= len(lengths):
            raise ValueError(f"round {i} invalid nonce {stop}")
        frames = lengths[start:stop]
        if not all(TAG <= n <= MAX_BODY for n in frames):
            raise ValueError(f"round {i} invalid body lengths {frames}")
        run.match(f"round {i} plaintext bytes", sum(frames) - TAG * len(frames), size)
        if limit is not None:
            expected = [min(limit, size - off) + TAG for off in range(0, size, limit)]
            run.match(f"round {i} EthLib frames", frames, expected)
        start = stop
    run.match("records accounted for", start, len(lengths))


def check_trace(sizes, trace, limit):
    check_lengths(sizes, trace["sent"], trace["send_nonces"], limit)
    check_lengths(sizes, trace["received"], trace["receive_nonces"])


async def session(name, role, ids, sizes, limit):
    other = "responder" if role == "initiator" else "initiator"
    args = list(map(str, sizes))
    reference, adapter, sent, received = await run.pair(
        [run.ORACLE, other, "--transport", "--frame-limit", str(limit), *args],
        [run.PEERS[name], role, ids[0], "--transport", *args],
        "EthLib",
        name,
    )
    row = run.validate_session(
        name, role, ids, reference, adapter, sent, received, sizes
    )
    trace = transport_lengths(role, sent.lengths, received.lengths)
    for field in ("send_nonces", "receive_nonces"):
        trace[field] = reference[field]
    check_trace(sizes, trace, limit)
    # Store the three common hashes once, after all three sources compare equal.
    return {"status": "pass", "hashes": row["ethlib_and_wire_hashes"], "trace": trace}


def failure(role, error):
    lines = f"{type(error).__name__}: {error}".splitlines()
    causes = [s for s in lines[1:] if s.startswith("Caused by:")]
    row = {"status": "failed", "error": " | ".join([lines[0], *causes])[:480]}
    if isinstance(error, run.ExchangeFailure):
        if error.diagnostic is not None:
            row.update(status="identity_rejected", identity=error.diagnostic)
        elif error.frame_lengths:
            row["partial_trace"] = transport_lengths(role, *error.frame_lengths)
    return row


async def sweep(peers, sizes, limit, repeat, jobs):
    run.match("local frame checks", run.records(run.ORACLE, "frame-checks"), [])
    ids = list(map(run.base58, run.records(run.ORACLE, "ids")))
    result = {
        "utc": datetime.now(UTC).isoformat(),
        "suite": run.SUITE.decode(),
        "versions": run.versions(peers),
        "peers": list(peers),
        "adapter_splits_writes": sorted(RECORD_APIS.intersection(peers)),
        "reference_frame_checks": "pass",
        "peer_ids": ids,
        "sizes": sizes,
        "ethlib_plaintext_limit": limit,
        "repeat_per_role": repeat,
    }
    pool = asyncio.Semaphore(jobs)

    async def attempt(name, role, i):
        async with pool:
            try:
                row = await session(name, role, ids, sizes, limit)
            except run.CASE_ERRORS as exc:
                row = failure(role, exc)
            if i == 1 or i % 10 == 0:
                print(
                    f"{name} {role} #{i} {row['status']} {row.get('error', '')[:130]}",
                    flush=True,
                )
            return {"adapter": name, "role": role, "iteration": i, **row}

    rows = await asyncio.gather(
        *(
            attempt(name, role, i)
            for i in range(1, repeat + 1)
            for name in peers
            for role in run.ROLES
        )
    )
    # Share identical length and nonce sequences without discarding session evidence.
    traces = []
    for row in rows:
        if "trace" in row:
            if row["trace"] not in traces:
                traces.append(row["trace"])
            row["trace"] = traces.index(row["trace"])
    result.update(
        counts=dict(Counter(row["status"] for row in rows)),
        traces=traces,
        sessions=rows,
    )
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--all", action="store_true")
    selection.add_argument(
        "--peers", nargs="+", choices=run.PEERS, default=run.DEFAULT_PEERS
    )
    parser.add_argument("--sizes", nargs="+", type=int, default=SIZES)
    parser.add_argument(
        "--frame-limit",
        type=int,
        default=MAX_PLAIN,
        help="EthLib plaintext bytes per record",
    )
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--report", type=Path, default=Path("report.json"))
    args = parser.parse_args()
    if args.jobs < 1 or args.repeat < 1:
        parser.error("--jobs and --repeat must be positive")
    if not 1 <= args.frame_limit <= MAX_PLAIN:
        parser.error("--frame-limit must be in [1, 65519]")
    if any(not 1 <= n <= 131039 for n in args.sizes):
        parser.error("each size must be in [1, 131039]")
    peers = run.ALL_PEERS if args.all else tuple(dict.fromkeys(args.peers))
    result = asyncio.run(
        sweep(peers, args.sizes, args.frame_limit, args.repeat, args.jobs)
    )
    args.report.write_text(json.dumps(result, indent=2) + "\n")
    print(f"{result['counts']} in {args.report}")
    return int(result["counts"].get("pass", 0) != len(result["sessions"]))


if __name__ == "__main__":
    raise SystemExit(main())

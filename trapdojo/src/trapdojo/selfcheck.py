"""Loopback smoke check; not a rig throughput qualification."""

from concurrent.futures import ThreadPoolExecutor
import secrets
import socket

from trapdojo.core.ledger import SuccessfulSequenceLedger
from trapdojo.core.template import build_template
from trapdojo.core.wire import EpochScope, Identity
from trapdojo.generator.transport import sendto_batch
from trapdojo.generator.worker import run_epoch
from trapdojo.sink.extractor import ExpectedIdentity
from trapdojo.sink.gap_tracker import GapTracker
from trapdojo.sink.listener import receive


def loopback_selfcheck(rate_tps: int, duration_s: float) -> dict[str, object]:
    """Run a bounded loopback smoke check without qualifying the rig."""
    if type(rate_tps) is not int or not 1 <= rate_tps <= 10000:
        raise ValueError("loopback rate must be in 1..10000 packets per second")
    if (type(duration_s) not in (int, float)
            or not 0.1 <= duration_s <= 30):
        raise ValueError("loopback duration must be in 0.1..30 seconds")
    token = secrets.token_bytes(16)
    scope = EpochScope(token, 1)
    identity = Identity(token, 1, 1, 1, 1)
    template = build_template(
        b"trapdojo-selfcheck", "1.3.6.1.6.3.1.1.5.3", identity, 0,
        (("1.3.6.1.4.1.5850.1.1", b"one"),
         ("1.3.6.1.4.1.5850.1.2", b"two"),
         ("1.3.6.1.4.1.5850.1.3", b"three")),
    )
    expected = ExpectedIdentity(token, frozenset({(1, 1)}), frozenset({1}),
                                min((1 << 64) - 1, int(rate_tps * duration_s) + 1024))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", 0))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            with ThreadPoolExecutor(max_workers=1) as pool:
                receiving = pool.submit(receive, receiver, expected, duration_s=duration_s + 0.5)
                result = run_epoch(
                    scope=scope, generator_id=1, stream_id=1, template=template,
                    rate_tps=rate_tps, duration_ns=int(duration_s * 1_000_000_000),
                    batch_size=128, max_retries=3,
                    send=lambda packets: sendto_batch(sender, receiver.getsockname(), packets),
                )
                observed = receiving.result()
    ledger: SuccessfulSequenceLedger = result.ledger
    tracker = observed.trackers.get((1, 1, 1), GapTracker(1, 1, scope))
    deliveries = tracker.reconcile(ledger, generator_id=1)
    balanced = (
        not ledger.abandoned and not observed.rejected
        and deliveries["missing_sequences"] == 0
        and deliveries["duplicate_datagrams"] == 0
        and deliveries["unexpected_datagrams"] == 0
    )
    if not balanced or (observed.socket_drops is not None and observed.socket_drops != 0):
        integrity = "INVALID"
    elif observed.socket_drops is None:
        integrity = "INCOMPLETE"
    else:
        integrity = "PASS"
    return {
        "kind": "loopback_smoke",
        "loopback_integrity": integrity,
        "qualification": "NOT_QUALIFIED",
        "qualification_reason": "Two-host Linux throughput and pcap evidence are required",
        "run_token_hex": token.hex(),
        "requested_rate_tps": rate_tps,
        "achieved_offered_rate_tps": ledger.accepted_count() * 1e9 / result.elapsed_ns,
        "sender_backend": "sendto",
        "receiver_backend": observed.receiver_backend,
        "accepted_sequences": ledger.accepted_count(),
        "abandoned_ranges": ledger.abandoned,
        "deliveries": deliveries,
        "rejected": observed.rejected,
        "socket_drops": observed.socket_drops,
        "drop_evidence_error": observed.drop_evidence_error,
    }

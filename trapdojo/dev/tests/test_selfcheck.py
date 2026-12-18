"""Loopback smoke-check integration tests."""

import errno
from trapdojo.generator.transport import sendto_batch
from trapdojo.selfcheck import loopback_selfcheck


def test_loopback_selfcheck_accounts_for_real_udp_without_qualifying_rig():
    report = loopback_selfcheck(20, 0.2)
    assert report["accepted_sequences"] > 0
    assert report["deliveries"]["missing_sequences"] == 0
    assert report["deliveries"]["unexpected_datagrams"] == 0
    assert report["qualification"] == "NOT_QUALIFIED"
    if report["socket_drops"] is None:
        assert report["loopback_integrity"] == "INCOMPLETE"
        assert report["drop_evidence_error"]
    else:
        assert report["socket_drops"] == 0
        assert report["loopback_integrity"] == "PASS"


def test_sendto_fallback_reports_accepted_prefix_and_errno():
    class Sender:
        calls = 0

        def sendto(self, payload, _destination):
            self.calls += 1
            if self.calls == 2:
                raise OSError(errno.ENOBUFS, "buffer full")
            return len(payload)

    outcome = sendto_batch(Sender(), ("127.0.0.1", 162), [(1, b"a"), (2, b"b")])
    assert outcome.accepted == 1
    assert outcome.reason == f"send_errno_{errno.ENOBUFS}"
    assert not outcome.fatal

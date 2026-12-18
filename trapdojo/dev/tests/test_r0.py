"""Synthetic protocol and accounting checks; no network or TrapNinja required."""

import io
import json
import struct

from hypothesis import given, strategies as st
from pyasn1.codec.ber import decoder, encoder
from pyasn1.type import namedtype, tag, univ
import pytest

from trapdojo.core.ledger import IntervalSet, SuccessfulSequenceLedger
from trapdojo.core.obligation import Obligation, RoutingConfig, TrapKey, build_obligations
from trapdojo.core.template import build_template
from trapdojo.core.wire import IDENTITY_OID, NO_TIMESTAMP, EpochScope, Identity
from trapdojo.reporting.confidence import Confidence
from trapdojo.reporting.reconcile_delivery import reconcile_delivery
from trapdojo.reporting.reconcile_input import reconcile_input
from trapdojo.reporting.verdict import Thresholds, evaluate_epoch


class VarBind(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType("name", univ.ObjectIdentifier()),
        namedtype.NamedType("value", univ.Any()),
    )


class VarBinds(univ.SequenceOf):
    componentType = VarBind()


class TrapPDU(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType("request_id", univ.Integer()),
        namedtype.NamedType("error_status", univ.Integer()),
        namedtype.NamedType("error_index", univ.Integer()),
        namedtype.NamedType("varbinds", VarBinds()),
    )


class Message(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType("version", univ.Integer()),
        namedtype.NamedType("community", univ.OctetString()),
        namedtype.NamedType("pdu", TrapPDU().subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 7))),
    )


def identity(seq=1, epoch=2, timestamp=None):
    return Identity(bytes(range(16)), 1, 2, epoch, seq, timestamp)


def scope(epoch=2):
    return EpochScope(bytes(range(16)), epoch)


def input_totals(offered, *, scope, **counters):
    ledger = SuccessfulSequenceLedger(2, scope)
    if offered:
        ledger.record_accepted(1, offered)
    ledger.finalize()
    return reconcile_input({(1, 2, scope.epoch_id): ledger}, scope=scope, **counters)


def make_delivery(expected, observations, *, offered_traps, forward_failures=None):
    """Construct synthetic routing and ledgers before reconciling observations."""
    traps = {}
    ledgers = {}
    redirected_oids = {}
    redirected_destinations = {}
    blocked_oids = set()
    for index, trap in enumerate(sorted(offered_traps, key=lambda item: (
            item.run_token, item.generator_id, item.stream_id, item.epoch_id, item.seq))):
        oid = f"1.3.6.1.4.1.900.{index + 1}"
        tag_name = f"route-{index}"
        traps[trap] = ("192.0.2.1", oid)
        destinations = tuple(sorted(item.destination for item in expected if item.trap == trap))
        if destinations:
            redirected_oids[oid] = tag_name
            redirected_destinations[tag_name] = destinations
        else:
            blocked_oids.add(oid)
        key = (trap.generator_id, trap.stream_id, trap.epoch_id)
        ledger = ledgers.setdefault(
            key, SuccessfulSequenceLedger(trap.stream_id, EpochScope(trap.run_token, trap.epoch_id)))
        ledger.record_accepted(trap.seq, trap.seq)
    for ledger in ledgers.values():
        ledger.finalize()
    config = RoutingConfig((), blocked_oids=frozenset(blocked_oids),
                           redirected_oids=redirected_oids,
                           redirected_destinations=redirected_destinations)
    first = next(iter(offered_traps)) if offered_traps else identity()
    epoch_scope = EpochScope(first.run_token, first.epoch_id)
    if forward_failures is None:
        forward_failures = {item.destination: 0 for item in expected}
    return reconcile_delivery(traps, config, observations, scope=epoch_scope,
                              ledgers=ledgers, forward_failures=forward_failures)


def test_wire_exact_bytes_and_timestamp_roundtrip():
    item = identity(seq=0x102, timestamp=123456)
    encoded = item.pack()
    assert encoded == struct.pack(">HH16sHHIQq4s", 2, 1, bytes(range(16)),
                                  1, 2, 2, 0x102, 123456, b"TDJ2")
    assert Identity.unpack(encoded) == item
    assert Identity.unpack(identity().pack()).send_ts_tai_ns is None


@pytest.mark.parametrize("offset,value", [
    (0, b"\x00\x03"), (2, b"\x00\x02"), (44, b"NOPE"),
    (28, bytes(8)), (36, struct.pack(">q", 0)),
])
def test_wire_rejects_bad_identity_fields(offset, value):
    encoded = bytearray(identity().pack())
    encoded[offset:offset + len(value)] = value
    with pytest.raises(ValueError):
        Identity.unpack(bytes(encoded))


def test_wire_rejects_timestamp_sentinel_and_wrong_length():
    with pytest.raises(ValueError):
        identity(timestamp=NO_TIMESTAMP).pack()
    with pytest.raises(ValueError):
        Identity.unpack(b"short")


def test_template_is_independently_decodable_and_patchable():
    vendor = (("1.3.6.1.4.1.900.1", b"a" * 140),
              ("1.3.6.1.4.1.900.2", b"b"), ("1.3.6.1.4.1.900.3", b"c"))
    template = build_template(b"lab", "1.3.6.1.4.1.900.42", identity(timestamp=0), 3, vendor)
    updated = template.patch(identity(seq=8, epoch=3, timestamp=42))
    decoded, rest = decoder.decode(updated, asn1Spec=Message())
    assert rest == b""
    assert int(decoded["version"]) == 1
    bindings = decoded["pdu"]["varbinds"]
    assert len(bindings) == 6
    assert str(bindings[2]["name"]) == IDENTITY_OID
    payload, rest = decoder.decode(bytes(bindings[2]["value"]), asn1Spec=univ.OctetString())
    assert rest == b""
    assert Identity.unpack(bytes(payload)) == identity(seq=8, epoch=3, timestamp=42)
    assert updated[template.identity_offset:template.identity_offset + 48] == bytes(payload)
    assert Identity.unpack(template.payload[template.identity_offset:][:48]) == identity(timestamp=0)
    with pytest.raises(ValueError, match="identity patch"):
        template.patch(identity())


def test_template_offset_does_not_confuse_matching_vendor_payload():
    vendor = (("1.3.6.1.4.1.900.1", b"a"),
              ("1.3.6.1.4.1.900.2", b"b"), ("1.3.6.1.4.1.900.3", b"c"))
    initial = build_template(b"lab", "1.3.6.1.4.1.900.42", identity(), 1, vendor)
    decoded, _ = decoder.decode(initial.payload, asn1Spec=Message())
    encoded_binding = encoder.encode(decoded["pdu"]["varbinds"][2])
    matching_vendor = ((vendor[0][0], encoded_binding), *vendor[1:])
    template = build_template(b"lab", "1.3.6.1.4.1.900.42", identity(), 2, matching_vendor)
    updated = template.patch(identity(seq=2))
    decoded, rest = decoder.decode(updated, asn1Spec=Message())
    assert rest == b""
    identity_value, _ = decoder.decode(
        bytes(decoded["pdu"]["varbinds"][2]["value"]), asn1Spec=univ.OctetString())
    vendor_value, _ = decoder.decode(
        bytes(decoded["pdu"]["varbinds"][3]["value"]), asn1Spec=univ.OctetString())
    assert Identity.unpack(bytes(identity_value)).seq == 2
    assert bytes(vendor_value) == encoded_binding


@given(st.lists(st.tuples(st.integers(1, 100), st.integers(1, 100)), max_size=50))
def test_interval_union_matches_a_set(ranges):
    intervals = IntervalSet()
    expected = set()
    for left, right in ranges:
        low, high = sorted((left, right))
        intervals.add(low, high)
        expected.update(range(low, high + 1))
    assert intervals.count() == len(expected)
    assert {number for number in range(1, 101) if intervals.contains(number)} == expected


@given(st.sets(st.integers(1, 100)), st.sets(st.integers(1, 100)))
def test_interval_intersection_and_difference_match_sets(left, right):
    a, b = IntervalSet(), IntervalSet()
    for value in left:
        a.add(value, value)
    for value in right:
        b.add(value, value)
    intersection, difference = a.intersection(b), a.difference(b)
    assert {n for n in range(1, 101) if intersection.contains(n)} == left & right
    assert {n for n in range(1, 101) if difference.contains(n)} == left - right


def test_partial_send_retry_abandonment_and_epoch_isolation():
    epoch = SuccessfulSequenceLedger(4, scope())
    epoch.record_accepted(1, 2)
    epoch.record_accepted(3, 3)
    epoch.record_abandoned(4, 5, "ENOBUFS")
    epoch.record_accepted(6, 8)
    assert epoch.accepted_ranges == ((1, 3), (6, 8))
    assert epoch.abandoned == ((4, 5, "ENOBUFS"),)
    with pytest.raises(ValueError):
        epoch.record_accepted(5, 6)
    with pytest.raises(ValueError):
        epoch.record_abandoned(4, 4, "other")
    output = io.StringIO()
    epoch.flush(output)
    data = json.loads(output.getvalue())
    assert (data["accepted_seq_count"], data["abandoned_seq_count"]) == (6, 2)
    assert data["run_token_hex"] == scope().run_token.hex()
    next_epoch = SuccessfulSequenceLedger(4, scope(epoch=3))
    next_epoch.record_accepted(1, 1)
    assert next_epoch.high_water() == 1
    assert epoch.high_water() == 8


def test_routing_blocked_ip_oid_and_ip_redirect_precedence():
    config = RoutingConfig(
        ("normal",), blocked_destinations=("quarantine",),
        blocked_ips=frozenset({"192.0.2.0/28"}), blocked_oids=frozenset({"blocked"}),
        redirected_ips={"192.0.2.20": "ip"}, redirected_ranges=(("192.0.2.0/24", "range"),),
        redirected_oids={"other": "oid"},
        redirected_destinations={"ip": ("ip-dest",), "range": ("range-dest",),
                                 "oid": ("oid-dest",)},
    )
    assert config.route("192.0.2.1", "blocked") == ((), "filtered")
    assert config.route("192.0.2.20", "blocked") == (("quarantine",), "filtered")
    assert config.route("192.0.2.20", "other") == (("ip-dest",), "redirected")
    assert config.route("192.0.2.21", "other") == (("range-dest",), "redirected")
    assert config.route("198.51.100.1", "other") == (("oid-dest",), "redirected")
    assert config.route("198.51.100.1", "normal") == (("normal",), "normal")


def test_routing_is_frozen_and_duplicate_destinations_are_rejected():
    redirects = {"1.2.3": "group"}
    destination_groups = {"group": ["first"]}
    config = RoutingConfig(("normal",), redirected_oids=redirects,
                           redirected_destinations=destination_groups)
    redirects.clear()
    destination_groups["group"].append("second")
    assert config.route("192.0.2.1", "1.2.3") == (("first",), "redirected")
    with pytest.raises(ValueError, match="duplicate"):
        RoutingConfig(("normal", "normal"))


def test_obligations_fanout_and_blocked_destination():
    first, second = TrapKey.from_identity(identity()), TrapKey.from_identity(identity(seq=2))
    config = RoutingConfig(("a", "b"), blocked_destinations=("quarantine",),
                           blocked_oids=frozenset({"blocked"}))
    ledger = SuccessfulSequenceLedger(2, scope())
    ledger.record_accepted(1, 2)
    ledger.record_abandoned(3, 3, "ENOBUFS")
    ledger.finalize()
    obligations = build_obligations({first: ("192.0.2.1", "ok"),
                                     second: ("192.0.2.1", "blocked")}, config,
                                    scope=scope(), ledgers={(1, 2, 2): ledger})
    assert obligations.expected == {Obligation(first, "a"), Obligation(first, "b"),
                                    Obligation(second, "quarantine")}
    assert obligations.not_expected_filtered == {Obligation(second, "a"),
                                                  Obligation(second, "b")}
    with pytest.raises(ValueError, match="complete set"):
        build_obligations({first: ("192.0.2.1", "ok")}, config,
                          scope=scope(), ledgers={(1, 2, 2): ledger})
    unsent = TrapKey.from_identity(identity(seq=3))
    with pytest.raises(ValueError, match="accepted ledger"):
        build_obligations({unsent: ("192.0.2.1", "ok")}, config,
                          scope=scope(), ledgers={(1, 2, 2): ledger})


def test_redirected_trap_has_no_normal_destination_obligation():
    trap = TrapKey.from_identity(identity())
    ledger = SuccessfulSequenceLedger(2, scope())
    ledger.record_accepted(1, 1)
    ledger.finalize()
    config = RoutingConfig(("normal",), redirected_oids={"oid": "special"},
                           redirected_destinations={"special": ("redirected",)})
    obligations = build_obligations({trap: ("192.0.2.1", "oid")}, config,
                                    scope=scope(), ledgers={(1, 2, 2): ledger})
    assert obligations.expected == {Obligation(trap, "redirected")}
    assert obligations.not_expected_redirected_away == {Obligation(trap, "normal")}


@given(st.lists(st.integers(min_value=1, max_value=10), max_size=40))
def test_duplicates_never_compensate_for_missing_sequences(received):
    expected = frozenset(Obligation(TrapKey.from_identity(identity(seq=seq)), "a")
                         for seq in range(1, 11))
    observations = [Obligation(TrapKey.from_identity(identity(seq=seq)), "a")
                    for seq in received]
    result = make_delivery(expected, observations,
                           offered_traps=frozenset(item.trap for item in expected))
    assert len(result.missing) == 10 - len(set(received))
    assert result.datagrams_received == result.unique_delivery_obligations_satisfied + result.duplicate_datagrams
    assert result.obligations_total == result.unique_delivery_obligations_satisfied + len(result.missing)


def test_duplicate_and_missing_fail_independently_with_aggregate_failure_unassigned():
    a = Obligation(TrapKey.from_identity(identity(seq=1)), "a")
    b = Obligation(TrapKey.from_identity(identity(seq=2)), "a")
    delivery = make_delivery(frozenset((a, b)), [a, a],
                             offered_traps=frozenset((a.trap, b.trap)),
                             forward_failures={"a": 1})
    assert delivery.missing == {b}
    assert delivery.duplicate_datagrams == 1
    assert delivery.forward_failure_confidence == Confidence.TEMPORALLY_CORRELATED
    assert delivery.missing_confidence == Confidence.UNEXPLAINED
    assert delivery.observation_confidence == Confidence.PROVEN
    inputs = input_totals(2, kernel_lost=0, queue_lost=0, parse_rejected=0,
                             blocked=0, accepted_for_forwarding=2, scope=scope())
    assert inputs.stage_confidence == Confidence.AGGREGATE_ACCOUNTED
    thresholds = Thresholds(0, 0, 0, 0, 0, 0, 0, 0)
    verdict = evaluate_epoch(inputs, delivery, thresholds, ledger_final=True,
                             settlement_expired=True,
                             evidence_valid=True, counter_isolated=True, invalid_scope="rig")
    assert verdict.state == "FAIL"
    assert set(verdict.reasons) == {
        "missing:a", "delivery_unexplained:a", "multiple:a", "forward_failures",
    }


def test_unsettled_or_bad_counters_never_pass_or_blame_sut():
    inputs = input_totals(1, kernel_lost=0, queue_lost=0, parse_rejected=0,
                             blocked=0, accepted_for_forwarding=2, scope=scope())
    delivery = make_delivery(frozenset(), [], offered_traps=frozenset())
    limits = Thresholds(0, 0, 0, 0, 0, 0, 0, 0)
    verdict = evaluate_epoch(inputs, delivery, limits, ledger_final=True,
                             settlement_expired=False, evidence_valid=True, counter_isolated=True,
                             invalid_scope="rig")
    assert (verdict.state, verdict.scope) == ("INVALID", "evidence")
    aborted = evaluate_epoch(inputs, delivery, limits, ledger_final=False,
                             settlement_expired=False, evidence_valid=False, counter_isolated=True,
                             invalid_scope="rig", aborted=True)
    assert (aborted.state, aborted.scope) == ("ABORTED", "rig")


def test_unoffered_observation_is_not_credited():
    item = Obligation(TrapKey.from_identity(identity()), "a")
    with pytest.raises(ValueError, match="unoffered"):
        make_delivery(frozenset(), [item], offered_traps=frozenset())


def test_unexpected_delivery_is_a_failure_not_a_success():
    trap = TrapKey.from_identity(identity())
    unexpected = Obligation(trap, "filtered-destination")
    delivery = make_delivery(frozenset(), [unexpected], offered_traps=frozenset({trap}))
    inputs = input_totals(1, kernel_lost=0, queue_lost=0, parse_rejected=0,
                             blocked=1, accepted_for_forwarding=0, scope=scope())
    verdict = evaluate_epoch(inputs, delivery, Thresholds(0, 0, 0, 0, 0, 0, 0, 0),
                             ledger_final=True, settlement_expired=False,
                             evidence_valid=True, counter_isolated=True, invalid_scope="rig")
    assert delivery.unexpected == {unexpected}
    assert verdict.state == "FAIL"
    assert verdict.reasons == ("unexpected_delivery",)


def test_settlement_and_per_destination_thresholds():
    first = TrapKey.from_identity(identity(seq=1, epoch=2))
    next_epoch = TrapKey.from_identity(identity(seq=1, epoch=3))
    a, b = Obligation(first, "a"), Obligation(first, "b")
    other_epoch = Obligation(next_epoch, "a")
    inputs = input_totals(1, kernel_lost=0, queue_lost=0, parse_rejected=0,
                             blocked=0, accepted_for_forwarding=1, scope=scope())
    limits = Thresholds(0, 0, 0, 0, 0, 0, 0, 0)
    offered = frozenset({first})
    incomplete = make_delivery(frozenset({a, b}), [a], offered_traps=offered)
    assert evaluate_epoch(inputs, incomplete, limits, ledger_final=True,
                          settlement_expired=False, evidence_valid=True, counter_isolated=True,
                          invalid_scope="evidence").state == "INVALID"
    result = evaluate_epoch(inputs, incomplete, limits, ledger_final=True,
                            settlement_expired=True, evidence_valid=True, counter_isolated=True,
                            invalid_scope="evidence")
    assert result.reasons == ("missing:b", "delivery_unexplained:b")
    complete = make_delivery(frozenset({a, b}), [a, b], offered_traps=offered)
    assert evaluate_epoch(inputs, complete, limits, ledger_final=True,
                          settlement_expired=False, evidence_valid=True, counter_isolated=True,
                          invalid_scope="rig").state == "PASS"
    with pytest.raises(ValueError, match="unoffered"):
        make_delivery(frozenset({a, b}), [other_epoch], offered_traps=offered)
    with pytest.raises(ValueError, match="requested epoch"):
        make_delivery(frozenset({a, other_epoch}), [a, other_epoch],
                      offered_traps=frozenset({first, next_epoch}))


def test_highest_sequence_arriving_first_does_not_settle_the_epoch():
    first = TrapKey.from_identity(identity(seq=1))
    last = TrapKey.from_identity(identity(seq=2))
    a, b = Obligation(first, "sink"), Obligation(last, "sink")
    expected, offered = frozenset({a, b}), frozenset({first, last})
    inputs = input_totals(2, kernel_lost=0, queue_lost=0, parse_rejected=0,
                          blocked=0, accepted_for_forwarding=2, scope=scope())
    thresholds = Thresholds(0, 0, 0, 0, 0, 0, 0, 0)
    reordered = make_delivery(expected, [b], offered_traps=offered)
    before_timeout = evaluate_epoch(
        inputs, reordered, thresholds, ledger_final=True, settlement_expired=False,
        evidence_valid=True, counter_isolated=True, invalid_scope="evidence",
    )
    assert (before_timeout.state, before_timeout.reasons) == ("INVALID", ("unsettled",))
    after_drain = make_delivery(expected, [b, a], offered_traps=offered)
    assert evaluate_epoch(
        inputs, after_drain, thresholds, ledger_final=True, settlement_expired=False,
        evidence_valid=True, counter_isolated=True, invalid_scope="evidence",
    ).state == "PASS"
    assert evaluate_epoch(
        inputs, reordered, thresholds, ledger_final=True, settlement_expired=True,
        evidence_valid=True, counter_isolated=True, invalid_scope="evidence",
    ).state == "FAIL"


def test_unexplained_inputs_wait_for_timeout_and_unisolated_counters_are_invalid():
    trap = TrapKey.from_identity(identity())
    delivery = make_delivery(frozenset(), [], offered_traps=frozenset({trap}))
    inputs = input_totals(1, kernel_lost=0, queue_lost=0, parse_rejected=0,
                          blocked=0, accepted_for_forwarding=0, scope=scope())
    limits = Thresholds(0, 0, 0, 0, 0, 0, 0, 0)
    before_timeout = evaluate_epoch(
        inputs, delivery, limits, ledger_final=True, settlement_expired=False,
        evidence_valid=True, counter_isolated=True, invalid_scope="evidence",
    )
    assert (before_timeout.state, before_timeout.reasons) == ("INVALID", ("unsettled",))
    ambiguous = evaluate_epoch(
        inputs, delivery, limits, ledger_final=True, settlement_expired=True,
        evidence_valid=True, counter_isolated=False, invalid_scope="rig",
    )
    assert (ambiguous.state, ambiguous.scope) == ("INVALID", "evidence")
    assert "counter_interval_not_isolated" in ambiguous.reasons
    isolated = evaluate_epoch(
        inputs, delivery, limits, ledger_final=True, settlement_expired=True,
        evidence_valid=True, counter_isolated=True, invalid_scope="evidence",
    )
    assert (isolated.state, isolated.reasons) == ("FAIL", ("input_unexplained",))


def test_missing_offered_metadata_invalidates_evidence():
    inputs = input_totals(1, kernel_lost=0, queue_lost=0, parse_rejected=0,
                             blocked=1, accepted_for_forwarding=0, scope=scope())
    delivery = make_delivery(frozenset(), [], offered_traps=frozenset())
    result = evaluate_epoch(inputs, delivery, Thresholds(0, 0, 0, 0, 0, 0, 0, 0),
                            ledger_final=True, settlement_expired=False,
                            evidence_valid=True, counter_isolated=True, invalid_scope="rig")
    assert (result.state, result.scope) == ("INVALID", "evidence")
    assert "offered_count_mismatch" in result.reasons


def test_input_accounting_aggregates_ledgers_once_per_epoch():
    first = SuccessfulSequenceLedger(2, scope())
    second = SuccessfulSequenceLedger(3, scope())
    first.record_accepted(1, 2)
    second.record_accepted(1, 3)
    second.record_abandoned(4, 5, "ENOBUFS")
    first.finalize()
    second.finalize()
    ledgers = {(1, 2, 2): first, (1, 3, 2): second}
    result = reconcile_input(ledgers, kernel_lost=1, queue_lost=0, parse_rejected=0,
                             blocked=1, accepted_for_forwarding=3, scope=scope())
    assert (result.offered, result.accounted, result.unexplained) == (5, 5, 0)
    with pytest.raises(ValueError, match="requested epoch"):
        reconcile_input(ledgers, kernel_lost=0, queue_lost=0, parse_rejected=0,
                        blocked=0, accepted_for_forwarding=5, scope=scope(epoch=3))


def test_negative_counter_delta_invalidates_evidence_without_blaming_sut():
    trap = TrapKey.from_identity(identity())
    item = Obligation(trap, "sink")
    delivery = make_delivery(frozenset({item}), [item], offered_traps=frozenset({trap}))
    inputs = input_totals(1, kernel_lost=-1, queue_lost=0, parse_rejected=0,
                          blocked=0, accepted_for_forwarding=2, scope=scope())
    verdict = evaluate_epoch(
        inputs, delivery, Thresholds(0, 0, 0, 0, 0, 0, 0, 0),
        ledger_final=True, settlement_expired=False, evidence_valid=True,
        counter_isolated=True, invalid_scope="rig",
    )
    assert (verdict.state, verdict.scope, verdict.reasons) == (
        "INVALID", "evidence", ("negative_counter_delta",))


def test_missing_normal_delivery_cannot_pass_with_an_empty_observation_set():
    trap = TrapKey.from_identity(identity())
    ledger = SuccessfulSequenceLedger(2, scope())
    ledger.record_accepted(1, 1)
    ledger.finalize()
    delivery = reconcile_delivery({trap: ("192.0.2.1", "1.2.3")},
                                  RoutingConfig(("sink",)), [],
                                  scope=scope(), ledgers={(1, 2, 2): ledger},
                                  forward_failures={"sink": 0})
    inputs = input_totals(1, kernel_lost=0, queue_lost=0, parse_rejected=0,
                             blocked=0, accepted_for_forwarding=1, scope=scope())
    verdict = evaluate_epoch(inputs, delivery, Thresholds(0, 0, 0, 0, 0, 0, 0, 0),
                             ledger_final=True, settlement_expired=True,
                             evidence_valid=True, counter_isolated=True, invalid_scope="rig")
    assert delivery.missing == {Obligation(trap, "sink")}
    assert (verdict.state, verdict.reasons) == (
        "FAIL", ("missing:sink", "delivery_unexplained:sink"))


def test_missing_and_unexplained_delivery_thresholds_are_independent():
    trap = TrapKey.from_identity(identity())
    item = Obligation(trap, "sink")
    delivery = make_delivery(frozenset({item}), [], offered_traps=frozenset({trap}))
    inputs = input_totals(1, kernel_lost=0, queue_lost=0, parse_rejected=0,
                          blocked=0, accepted_for_forwarding=1, scope=scope())
    verdict = evaluate_epoch(
        inputs, delivery, Thresholds(0, 0, 0, 0, 1, 0, 0, 0),
        ledger_final=True, settlement_expired=True, evidence_valid=True,
        counter_isolated=True, invalid_scope="evidence",
    )
    assert (verdict.state, verdict.reasons) == ("FAIL", ("delivery_unexplained:sink",))


def test_fraction_threshold_at_exact_boundary_does_not_fail_from_float_rounding():
    traps = frozenset(TrapKey.from_identity(identity(seq=seq)) for seq in range(1, 101))
    expected = frozenset(Obligation(trap, "sink") for trap in traps)
    observed = [item for item in expected if item.trap.seq <= 71]
    delivery = make_delivery(expected, observed, offered_traps=traps)
    inputs = input_totals(100, kernel_lost=29, queue_lost=0, parse_rejected=0,
                          blocked=0, accepted_for_forwarding=71, scope=scope())
    verdict = evaluate_epoch(
        inputs, delivery, Thresholds(0, 0.29, 0, 0, 0.29, 0, 0, 0.29),
        ledger_final=True, settlement_expired=True, evidence_valid=True,
        counter_isolated=True, invalid_scope="evidence",
    )
    assert verdict.state == "PASS"


def test_filtered_trap_without_blocked_destination_is_not_missing():
    trap = TrapKey.from_identity(identity())
    ledger = SuccessfulSequenceLedger(2, scope())
    ledger.record_accepted(1, 1)
    ledger.finalize()
    delivery = reconcile_delivery(
        {trap: ("192.0.2.1", "1.2.3")},
        RoutingConfig(("sink",), blocked_oids=frozenset({"1.2.3"})),
        [], scope=scope(), ledgers={(1, 2, 2): ledger}, forward_failures={},
    )
    inputs = input_totals(1, kernel_lost=0, queue_lost=0, parse_rejected=0,
                             blocked=1, accepted_for_forwarding=0, scope=scope())
    verdict = evaluate_epoch(inputs, delivery, Thresholds(0, 0, 0, 0, 0, 0, 0, 0),
                             ledger_final=True, settlement_expired=False,
                             evidence_valid=True, counter_isolated=True, invalid_scope="rig")
    assert delivery.not_expected_filtered == {Obligation(trap, "sink")}
    assert not delivery.missing
    assert verdict.state == "PASS"


def test_identical_totals_from_different_epochs_cannot_pass():
    trap = TrapKey.from_identity(identity())
    item = Obligation(trap, "sink")
    delivery = make_delivery(frozenset({item}), [item], offered_traps=frozenset({trap}))
    inputs = input_totals(1, kernel_lost=0, queue_lost=0, parse_rejected=0,
                             blocked=0, accepted_for_forwarding=1, scope=scope(epoch=3))
    result = evaluate_epoch(inputs, delivery, Thresholds(0, 0, 0, 0, 0, 0, 0, 0),
                            ledger_final=True, settlement_expired=False,
                            evidence_valid=True, counter_isolated=True, invalid_scope="rig")
    assert (result.state, result.scope, result.reasons) == (
        "INVALID", "evidence", ("epoch_scope_mismatch", "ledger_evidence_mismatch"))


def test_equal_counts_from_different_ledgers_cannot_pass():
    trap = TrapKey.from_identity(identity(seq=2))
    item = Obligation(trap, "sink")
    delivery = make_delivery(frozenset({item}), [item], offered_traps=frozenset({trap}))
    inputs = input_totals(1, kernel_lost=0, queue_lost=0, parse_rejected=0,
                          blocked=0, accepted_for_forwarding=1, scope=scope())
    verdict = evaluate_epoch(
        inputs, delivery, Thresholds(0, 0, 0, 0, 0, 0, 0, 0), ledger_final=True,
        settlement_expired=False, evidence_valid=True, counter_isolated=True,
        invalid_scope="evidence",
    )
    assert (verdict.state, verdict.reasons) == ("INVALID", ("ledger_evidence_mismatch",))


def test_reconciliation_requires_finalized_immutable_ledgers():
    ledger = SuccessfulSequenceLedger(2, scope())
    ledger.record_accepted(1, 1)
    with pytest.raises(ValueError, match="finalized"):
        reconcile_input({(1, 2, 2): ledger}, kernel_lost=0, queue_lost=0,
                        parse_rejected=0, blocked=0, accepted_for_forwarding=1,
                        scope=scope())
    ledger.finalize()
    with pytest.raises(RuntimeError, match="finalized"):
        ledger.record_abandoned(2, 2, "stopped")


def test_ledger_from_another_run_is_rejected_even_with_matching_epoch():
    ledger = SuccessfulSequenceLedger(2, EpochScope(bytes(16), 2))
    ledger.record_accepted(1, 1)
    ledger.finalize()
    with pytest.raises(ValueError, match="requested epoch"):
        reconcile_input({(1, 2, 2): ledger}, kernel_lost=0, queue_lost=0,
                        parse_rejected=0, blocked=0, accepted_for_forwarding=1,
                        scope=scope())


def test_missing_or_unrelated_forward_failure_evidence_is_rejected():
    trap = TrapKey.from_identity(identity())
    item = Obligation(trap, "sink")
    with pytest.raises(ValueError, match="exactly the expected destinations"):
        make_delivery(frozenset({item}), [item], offered_traps=frozenset({trap}),
                      forward_failures={})
    with pytest.raises(ValueError, match="exactly the expected destinations"):
        make_delivery(frozenset({item}), [item], offered_traps=frozenset({trap}),
                      forward_failures={"sink": 0, "other": 1})

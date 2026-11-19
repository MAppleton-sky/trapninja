"""Offline catalogue/archive workflows; no native capture, network or credentials service."""

import dataclasses
import hashlib
import io
import json
import os
import struct
import tarfile
from unittest.mock import patch
from uuid import uuid4

import pytest

from fixtures.secrets import new_test_secret
from trapninja.recording.archives import Archives
from trapninja.recording.catalogue import Catalogue, validate_manifest
from trapninja.recording.config import CaptureConfig
from trapninja.recording.snmp import inspect_snmp, oid, Field
from trapninja.recording.storage import atomic_write


def tlv(tag, data):
    """Encode short synthetic BER fields with definite lengths."""
    length = bytes([len(data)]) if len(data) < 128 else b"\x82" + len(data).to_bytes(2, "big")
    return bytes([tag]) + length + data


def notification(version=1, *, encrypted=False, generic=6, trap_oid="1.3.6.1.4.1.9.0.1"):
    """Construct notifications while keeping runtime-generated secret fields local."""
    from trapninja.processing.parser import encode_oid

    integer = lambda number: tlv(2, bytes([number]))
    binding = tlv(0x30, tlv(6, encode_oid("1.3.6.1.6.3.1.1.4.1.0")) + tlv(6, encode_oid(trap_oid)))
    pdu = tlv(0xA7, integer(1) + integer(0) + integer(0) + tlv(0x30, binding))
    if version == 0:
        pdu = tlv(
            0xA4,
            tlv(6, encode_oid("1.3.6.1.4.1.9"))
            + tlv(0x40, bytes([192, 0, 2, 1]))
            + integer(generic)
            + integer(7)
            + tlv(0x43, b"\x01")
            + tlv(0x30, b""),
        )
    if version != 3:
        return tlv(0x30, integer(version) + tlv(4, new_test_secret().encode()) + pdu)
    header = tlv(
        0x30,
        integer(1) + tlv(2, b"\x00\xff\xff") + tlv(4, bytes([3 if encrypted else 0])) + integer(3),
    )
    scoped = tlv(4, os.urandom(24)) if encrypted else tlv(0x30, tlv(4, b"") + tlv(4, b"") + pdu)
    return tlv(0x30, integer(3) + header + tlv(4, os.urandom(24)) + scoped)


def ethernet(payload, *, source=b"\xc0\x00\x02\x0a", vlan=0, fragment=False):
    """Build an IPv4/UDP frame with optional VLAN tags or fragmentation."""
    udp = struct.pack("!HHHH", 50000, 162, len(payload) + 8, 0) + payload
    ip = (
        struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            20 + len(udp),
            1,
            0x2000 if fragment else 0,
            64,
            17,
            0,
            source,
            b"\xc6\x33\x64\x01",
        )
        + udp
    )
    return bytes(12) + (b"\x81\x00\x00\x01" * vlan) + b"\x08\x00" + ip


def pcap(frames, *, linktype=1, endian="<"):
    """Encode deterministic frame timestamps for integrity and inspection tests."""
    return struct.pack(endian + "IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype) + b"".join(
        struct.pack(endian + "IIII", index + 10, 123, len(frame), len(frame)) + frame
        for index, frame in enumerate(frames)
    )


@pytest.fixture
def catalogue(tmp_path):
    """Give each workflow isolated private local capture storage."""
    return Catalogue(
        CaptureConfig(
            storage_root=str(tmp_path / "sessions"),
            metrics_directory=str(tmp_path / "metrics"),
            min_free_bytes=1,
            max_session_bytes=65536,
        )
    )


def add_session(catalogue, frames=(), *, linktype=1, endian="<"):
    """Register a finalized Phase 1-format recording, without needing tcpdump."""
    session_id = str(uuid4())
    directory = catalogue.store.session_path(session_id)
    directory.mkdir(mode=0o700)
    data = pcap(frames, linktype=linktype, endian=endian)
    name = "packets-000001.pcap"
    (directory / name).write_bytes(data)
    (directory / name).chmod(0o600)
    manifest = {
        "schema_version": 1,
        "application_version": "0.11.0",
        "capture_host": "capture-host",
        "id": session_id,
        "name": "router-test",
        "purpose": "offline inspection",
        "state": "complete",
        "quality": "no_reported_loss",
        "created_at": "2020-01-01T00:00:00+00:00",
        "started_at": "2020-01-01T00:00:01+00:00",
        "stopped_at": "2020-01-01T00:01:00+00:00",
        "interface": "test0",
        "sources": ["192.0.2.0/24"],
        "ports": [162],
        "duration_seconds": 60,
        "max_session_bytes": catalogue.config.max_session_bytes,
        "bytes_recorded": len(data),
        "packets_recorded": len(frames),
        "truncated_packets": 0,
        "backend_dropped": 0,
        "failures": 0,
        "stop_reason": "operator_stop",
        "segments": [
            {"filename": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        ],
    }
    catalogue.store.save(manifest)
    return manifest


def archive_members(path):
    """Read only our generated trusted test archives, preserving member order."""
    with tarfile.open(path) as archive:
        return [(item.name, archive.extractfile(item).read()) for item in archive.getmembers()]


def write_archive(path, members):
    """Create a private plain USTAR fixture from explicit byte strings."""
    with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in members:
            item = tarfile.TarInfo(name)
            item.size, item.mode = len(data), 0o777
            archive.addfile(item, io.BytesIO(data))
    path.chmod(0o600)
    return path


def test_inspection_versions_oids_fragments_and_private_index(catalogue):
    """Summaries distinguish observable traps, encrypted v3 and unreassembled fragments."""
    frames = [
        ethernet(notification(0)),
        ethernet(notification(1), vlan=1),
        ethernet(notification(3), vlan=2),
        ethernet(notification(3, encrypted=True)),
        ethernet(notification(1), fragment=True),
        ethernet(b"invalid-payload"),
    ]
    manifest = add_session(catalogue, frames)
    result = catalogue.show(manifest["id"])
    index = result["index"]
    assert index["frames"] == 6
    assert index["devices"]["192.0.2.10"]["frames"] == 6
    assert index["snmp_versions"] == {"v1": 1, "v2c": 1, "v3": 2, "unknown": 1}
    assert index["trap_oids"] == {"1.3.6.1.4.1.9.0.7": 1, "1.3.6.1.4.1.9.0.1": 2}
    assert index["encrypted_v3"] == index["oid_unavailable"] == 1
    assert index["fragment_frames"] == index["malformed_snmp"] == 1
    assert index["first_timestamp_us"] == 10000123
    assert index["last_timestamp_us"] == 15000123
    path = catalogue.store.session_path(manifest["id"]) / "index.json"
    assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("generic", range(6))
def test_snmpv1_generic_notification_uses_standard_oid(generic):
    """RFC 3584 generic traps map to snmpTraps rather than enterprise-specific names."""
    version, name, encrypted = inspect_snmp(notification(0, generic=generic))
    assert (version, name, encrypted) == ("v1", f"1.3.6.1.6.3.1.1.5.{generic + 1}", False)


def test_large_first_oid_subidentifier_is_decoded_correctly():
    """BER packs the first two OID arcs together, potentially across multiple octets."""
    assert oid(Field(6, b"\x88\x37\x03")) == "2.999.3"
    with pytest.raises(ValueError):
        oid(Field(6, b"\x88"))


@pytest.mark.parametrize(
    "payload",
    [
        b"\x30\x80",
        b"\x30\x84\xff\xff\xff\xff",
        b"\x30\x03\x02\x01\x01",
        b"\x30\x06\x02\x01\x03\x04\x01x",
    ],
)
def test_malformed_snmp_is_bounded_and_never_heuristically_named(payload):
    """Malformed envelopes cannot produce apparently valid trap metadata."""
    with pytest.raises(ValueError):
        inspect_snmp(payload)


@pytest.mark.parametrize("linktype", [0, 1, 101, 108, 113, 276])
@pytest.mark.parametrize("endian", ["<", ">"])
def test_supported_native_link_types_and_byte_orders(catalogue, linktype, endian):
    """Linux Ethernet/cooked and raw/loopback frame layouts resolve the same source."""
    frame = ethernet(notification())[14:]
    frame = {
        0: struct.pack("<I", 2) + frame,
        1: bytes(12) + b"\x08\x00" + frame,
        101: frame,
        108: struct.pack("!I", 2) + frame,
        113: bytes(14) + b"\x08\x00" + frame,
        276: b"\x08\x00" + bytes(18) + frame,
    }[linktype]
    manifest = add_session(catalogue, [frame], linktype=linktype, endian=endian)
    assert catalogue.show(manifest["id"])["index"]["devices"]["192.0.2.10"]["frames"] == 1


def test_index_cardinality_overflow_is_visible(catalogue):
    """Bounding summary memory counts omitted devices/OIDs rather than silently dropping them."""
    import ipaddress
    from trapninja.recording.inspection import MAX_SUMMARY_KEYS

    catalogue = Catalogue(dataclasses.replace(catalogue.config, max_session_bytes=1024 * 1024))
    frames = [
        ethernet(
            notification(trap_oid=f"1.3.6.1.4.1.9.0.{item}"),
            source=ipaddress.IPv4Address(0xC0000000 + item).packed,
        )
        for item in range(MAX_SUMMARY_KEYS + 1)
    ]
    manifest = add_session(catalogue, frames)
    index = catalogue.show(manifest["id"])["index"]
    assert len(index["devices"]) == MAX_SUMMARY_KEYS
    assert len(index["trap_oids"]) == MAX_SUMMARY_KEYS
    assert index["other_device_frames"] == 1
    assert index["other_oid_notifications"] == 1
    assert index["summary_limited"] is True
    assert index["frames"] == MAX_SUMMARY_KEYS + 1


def test_community_and_values_never_escape_summary(catalogue, caplog, capsys):
    """Metadata/logging never render community octets or arbitrary value contents."""
    value = new_test_secret()
    payload = tlv(
        0x30,
        tlv(2, b"\x01")
        + tlv(4, value.encode())
        + tlv(0xA7, tlv(2, b"\x01") + tlv(2, b"\x00") * 2 + tlv(0x30, b"")),
    )
    manifest = add_session(catalogue, [ethernet(payload)])
    result = catalogue.show(manifest["id"])
    exposed = json.dumps(result) + caplog.text + capsys.readouterr().out
    if value in exposed:
        pytest.fail("Sensitive field appeared in inspection output", pytrace=False)


def test_plain_archive_round_trip_uses_new_identity_and_local_permissions(catalogue, tmp_path):
    """Transferred scenarios preserve bytes/provenance, not foreign IDs, ownership or pins."""
    manifest = add_session(catalogue, [ethernet(notification())])
    catalogue.pin(manifest["id"], True)
    path = tmp_path / "archives" / "scenario.tar"
    exported = Archives(catalogue.config).export(manifest["id"], str(path))
    assert path.stat().st_mode & 0o777 == 0o600
    assert exported["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    # Import into a different environment with its own storage and configuration.
    other = Catalogue(dataclasses.replace(catalogue.config, storage_root=str(tmp_path / "lab")))
    imported = Archives(other.config).import_archive(str(path))
    assert imported["id"] != manifest["id"]
    assert imported["origin_id"] == manifest["id"]
    result = other.show(imported["id"])
    assert result["manifest"]["pinned"] is False
    assert result["index"]["trap_oids"] == {"1.3.6.1.4.1.9.0.1": 1}
    directory = other.store.session_path(imported["id"])
    assert directory.stat().st_mode & 0o777 == 0o700
    assert all(item.stat().st_mode & 0o777 == 0o600 for item in directory.iterdir())
    original = catalogue.store.session_path(manifest["id"]) / "packets-000001.pcap"
    assert (directory / original.name).read_bytes() == original.read_bytes()


@pytest.mark.parametrize("name", ["../outside", "/tmp/outside", "nested/file", "credentials.json"])
def test_archive_rejects_nonflat_or_unapproved_names(catalogue, tmp_path, name):
    """Archive names cannot address paths outside isolated staging."""
    archive = write_archive(tmp_path / "bad.tar", [(name, b"data")])
    with pytest.raises(ValueError, match="flat regular"):
        Archives(catalogue.config).import_archive(str(archive))
    assert catalogue.store.list_sessions() == []
    assert not list(catalogue.store.root.glob(".import-*"))
    assert not (tmp_path / "outside").exists()


@pytest.mark.parametrize(
    "kind",
    [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE, tarfile.XHDTYPE, tarfile.GNUTYPE_LONGNAME],
)
def test_archive_rejects_links_directories_and_extension_headers(catalogue, tmp_path, kind):
    """No tar parser extension, link or directory is permitted to change extraction semantics."""
    item = tarfile.TarInfo("manifest.json")
    item.type = kind
    item.linkname = "target" if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE) else ""
    path = tmp_path / "bad.tar"
    path.write_bytes(item.tobuf(format=tarfile.USTAR_FORMAT) + bytes(1024))
    path.chmod(0o600)
    with pytest.raises(ValueError):
        Archives(catalogue.config).import_archive(str(path))
    assert not list(catalogue.store.root.glob(".import-*"))


def test_archive_member_sizes_rejected_before_allocation(catalogue, tmp_path):
    """A small tar header cannot force allocation or writes of its enormous declared member."""
    item = tarfile.TarInfo("packets-000001.pcap")
    item.size = 2**32
    path = tmp_path / "oversized.tar"
    path.write_bytes(item.tobuf(format=tarfile.USTAR_FORMAT) + bytes(1024))
    path.chmod(0o600)
    with pytest.raises(ValueError, match="size budget"):
        Archives(catalogue.config).import_archive(str(path))
    assert not list(catalogue.store.root.glob(".import-*"))


@pytest.mark.parametrize("change", ["duplicate", "missing", "extra", "checksum", "index", "schema"])
def test_corrupt_or_inconsistent_archives_never_register(catalogue, tmp_path, change):
    """Import validates every member, schema, checksum and index before publication."""
    manifest = add_session(catalogue, [ethernet(notification())])
    path = tmp_path / "archives" / "good.tar"
    Archives(catalogue.config).export(manifest["id"], str(path))
    members = archive_members(path)
    if change == "duplicate":
        members.append(members[0])
    elif change == "missing":
        members = members[:-1]
    elif change == "extra":
        members.append(("packets-000002.pcap", pcap([])))
    elif change == "checksum":
        name, data = members[-1]
        members[-1] = (name, data[:-1] + bytes([data[-1] ^ 1]))
    elif change == "index":
        members[1] = ("index.json", b'{"schema_version": 1}')
    else:
        changed = json.loads(members[0][1])
        changed["schema_version"] = 99
        members[0] = ("manifest.json", json.dumps(changed).encode())
    bad = write_archive(tmp_path / "bad.tar", members)
    with pytest.raises(ValueError):
        Archives(catalogue.config).import_archive(str(bad))
    assert len(catalogue.store.list_sessions()) == 1
    assert not list(catalogue.store.root.glob(".import-*"))


def test_export_never_overwrites_or_uses_public_directory(catalogue, tmp_path):
    """Explicit export paths require private parent permissions and a new filename."""
    manifest = add_session(catalogue)
    public = tmp_path / "public"
    public.mkdir(mode=0o755)
    with pytest.raises(ValueError, match="0700"):
        Archives(catalogue.config).export(manifest["id"], str(public / "scenario.tar"))
    path = tmp_path / "private" / "scenario.tar"
    archives = Archives(catalogue.config)
    archives.export(manifest["id"], str(path))
    with pytest.raises(ValueError, match="already exists"):
        archives.export(manifest["id"], str(path))


@pytest.mark.parametrize("operation", ["show", "export", "pin", "delete"])
def test_active_session_lock_blocks_management(catalogue, tmp_path, operation):
    """A recorder's ownership, not a stored PID or stale state, protects active files."""
    manifest = add_session(catalogue)
    directory = catalogue.store.session_path(manifest["id"])
    with catalogue.store.lock(directory / "controller.lock"):
        with pytest.raises(RuntimeError, match="active"):
            if operation == "show":
                catalogue.show(manifest["id"])
            elif operation == "export":
                Archives(catalogue.config).export(manifest["id"], str(tmp_path / "out" / "x.tar"))
            elif operation == "pin":
                catalogue.pin(manifest["id"], True)
            else:
                catalogue.delete(manifest["id"], True)
    assert (directory / "packets-000001.pcap").exists()


def test_checksum_change_blocks_inspection_and_export(catalogue, tmp_path):
    """Changed evidence is never presented as a verified scenario."""
    manifest = add_session(catalogue)
    directory = catalogue.store.session_path(manifest["id"])
    with (directory / "packets-000001.pcap").open("ab") as stream:
        stream.write(b"changed")
    with pytest.raises(ValueError, match="checksum"):
        catalogue.show(manifest["id"])
    with pytest.raises(ValueError, match="checksum"):
        Archives(catalogue.config).export(manifest["id"], str(tmp_path / "out" / "x.tar"))


def test_default_retention_preview_pin_and_confirmed_delete(catalogue):
    """Nothing expires by default, and pin/confirmation protections are enforced on deletion."""
    manifest = add_session(catalogue)
    session_id = manifest["id"]
    assert catalogue.prune()["candidates"] == []
    assert catalogue.prune(True, True)["deleted"] == []
    with pytest.raises(ValueError, match="confirmation"):
        catalogue.delete(session_id, False)
    catalogue.pin(session_id, True)
    with pytest.raises(ValueError, match="pinned"):
        catalogue.delete(session_id, True)
    catalogue.pin(session_id, False)
    assert catalogue.delete(session_id, True) == {"id": session_id, "deleted": True}
    assert catalogue.store.list_sessions() == []


def test_pruning_requires_apply_and_confirmation_and_respects_pins(catalogue):
    """Age policy is opt-in; previews leave files untouched and pinned scenarios survive."""
    old = add_session(catalogue)
    pinned = add_session(catalogue)
    catalogue.pin(pinned["id"], True)
    policy = Catalogue(dataclasses.replace(catalogue.config, retention_days=30))
    assert policy.prune()["candidates"] == [old["id"]]
    assert len(policy.store.list_sessions()) == 2
    with pytest.raises(ValueError, match="confirmation"):
        policy.prune(True)
    assert policy.prune(True, True)["deleted"] == [old["id"]]
    assert policy.store.read(pinned["id"])["pinned"] is True


def test_recently_imported_old_scenario_does_not_immediately_expire(catalogue, tmp_path):
    """Retention uses local import time rather than the historical recording date."""
    old = add_session(catalogue)
    path = tmp_path / "archives" / "scenario.tar"
    archives = Archives(catalogue.config)
    archives.export(old["id"], str(path))
    new = archives.import_archive(str(path))
    policy = Catalogue(dataclasses.replace(catalogue.config, retention_days=1))
    assert old["id"] in policy.prune()["candidates"]
    assert new["id"] not in policy.prune()["candidates"]


def test_interrupted_evidence_requires_explicit_deletion(catalogue):
    """Pruning preserves crash evidence; explicit confirmed deletion handles a stale active state."""
    manifest = add_session(catalogue)
    manifest.update(state="recording", stopped_at=None)
    catalogue.store.save(manifest)
    policy = Catalogue(dataclasses.replace(catalogue.config, retention_days=1))
    assert policy.prune()["candidates"] == []
    assert catalogue.delete(manifest["id"], True)["deleted"] is True


def test_delete_refuses_unexpected_directory_contents(catalogue):
    """Deletion is limited to known capture files, not arbitrary directory trees."""
    manifest = add_session(catalogue)
    directory = catalogue.store.session_path(manifest["id"])
    (directory / "unexpected").mkdir()
    with pytest.raises(ValueError, match="Unexpected"):
        catalogue.delete(manifest["id"], True)
    assert (directory / "manifest.json").exists()


@pytest.mark.parametrize(
    "changes",
    [
        {"sources": ["invalid"]},
        {"quality": []},
        {"state": []},
        {"pinned": 1},
        {"created_at": "2020-01-01"},
        {"duration_seconds": float("nan")},
        {"schema_version": True},
        {"credentials": {}},
        {"created_at": "0001-01-01T00:00:00+14:00"},
        {"imported_at": None},
    ],
)
def test_invalid_manifest_types_fail_with_actionable_errors(catalogue, changes):
    """Imported metadata must fail validation rather than trigger accidental coercion or traceback."""
    manifest = add_session(catalogue)
    manifest.update(changes)
    with pytest.raises(ValueError):
        validate_manifest(manifest, catalogue.config.max_session_bytes)


def test_phase_two_commands_execute_through_registry(catalogue, tmp_path, capsys):
    """The actual parser/registry dispatch supports complete inspect/export/import/retention workflows."""
    from trapninja.cli.executor import execute_command
    from trapninja.cli.parsers import create_argument_parser

    manifest = add_session(catalogue, [ethernet(notification())])
    path = tmp_path / "archives" / "scenario.tar"
    parser = create_argument_parser()
    commands = [
        ["show", manifest["id"]],
        ["pin", manifest["id"]],
        ["unpin", manifest["id"]],
        ["export", manifest["id"], "--output", str(path)],
        ["import", str(path)],
        ["prune"],
        ["delete", manifest["id"], "--yes"],
    ]
    with patch("trapninja.cli.capture_commands.CaptureConfig.load", return_value=catalogue.config):
        for argv in commands:
            assert execute_command(parser.parse_args(["--json", "capture", *argv])) == 0
            assert isinstance(json.loads(capsys.readouterr().out), dict)
        assert execute_command(parser.parse_args(["capture", "delete", "not-a-session"])) == 1
        assert "confirmation" in capsys.readouterr().err


def test_pruning_preview_excludes_controller_owned_terminal_snapshot(catalogue):
    """A final manifest can become visible just before the controller releases ownership."""
    manifest = add_session(catalogue)
    policy = Catalogue(dataclasses.replace(catalogue.config, retention_days=1))
    directory = catalogue.store.session_path(manifest["id"])
    with catalogue.store.lock(directory / "controller.lock"):
        assert policy.prune()["candidates"] == []
        assert policy.prune(True, True)["deleted"] == []
    assert directory.exists()


@pytest.mark.parametrize(
    "damage",
    ["truncated", "trailing", "padding", "duplicate_json", "deep_json", "nan", "bool_index"],
)
def test_archive_framing_and_strict_json_fail_without_registering(catalogue, tmp_path, damage):
    """Hostile framing/JSON cannot bypass complete schema and content validation."""
    manifest = add_session(catalogue)
    path = tmp_path / "archives" / "good.tar"
    Archives(catalogue.config).export(manifest["id"], str(path))
    members = archive_members(path)
    if damage == "duplicate_json":
        members[0] = ("manifest.json", b'{"id":1,"id":2}')
    elif damage == "deep_json":
        members[0] = ("manifest.json", b'{"nested":' + b"[" * 1500 + b"]" * 1500 + b"}")
    elif damage == "nan":
        members[0] = ("manifest.json", b'{"value":NaN}')
    elif damage == "bool_index":
        index = json.loads(members[1][1])
        index["frames"] = False
        members[1] = ("index.json", json.dumps(index).encode())
    bad = write_archive(tmp_path / "bad.tar", members)
    data = bad.read_bytes()
    if damage == "truncated":
        data = data[:600]
    elif damage == "trailing":
        data += b"unexpected"
    elif damage == "padding":
        length = len(members[0][1])
        assert length % 512
        data = data[: 512 + length] + b"x" + data[513 + length :]
    bad.write_bytes(data)
    with pytest.raises(ValueError):
        Archives(catalogue.config).import_archive(str(bad))
    assert len(catalogue.store.list_sessions()) == 1
    assert not list(catalogue.store.root.glob(".import-*"))


def test_import_disk_reserve_failure_cleans_private_staging(catalogue, tmp_path):
    """Reserve exhaustion during streaming never registers partially imported data."""
    from collections import namedtuple

    manifest = add_session(catalogue, [ethernet(notification())])
    path = tmp_path / "archives" / "good.tar"
    Archives(catalogue.config).export(manifest["id"], str(path))
    usage = namedtuple("Usage", "total used free")
    readings = iter([usage(10**9, 0, 10**9), usage(10**9, 10**9, 0)])
    with (
        patch(
            "trapninja.recording.archives.shutil.disk_usage",
            side_effect=lambda _path: next(readings),
        ),
        pytest.raises(ValueError, match="disk reserve"),
    ):
        Archives(catalogue.config).import_archive(str(path))
    assert len(catalogue.store.list_sessions()) == 1
    assert not list(catalogue.store.root.glob(".import-*"))


def test_export_failure_removes_temporary_archive(catalogue, tmp_path):
    """Failed archive publication leaves neither a partial final file nor staging debris."""
    manifest = add_session(catalogue)
    path = tmp_path / "archives" / "bad.tar"
    with (
        patch(
            "trapninja.recording.archives.tarfile.TarFile.addfile",
            side_effect=OSError("synthetic archive write failure"),
        ),
        pytest.raises(OSError, match="archive write failure"),
    ):
        Archives(catalogue.config).export(manifest["id"], str(path))
    assert not path.exists()
    assert list(path.parent.iterdir()) == []


@pytest.mark.parametrize("limit_case", ["member_count", "aggregate_bytes", "manifest_bytes"])
def test_archive_limits_enforced_before_registration(catalogue, tmp_path, limit_case):
    """Each independent archive limit is measured, not inferred from a valid round trip."""
    if limit_case == "member_count":
        path = write_archive(
            tmp_path / "many.tar", [(f"packets-{number:06}.pcap", b"") for number in range(1, 68)]
        )
    elif limit_case == "aggregate_bytes":
        catalogue = Catalogue(dataclasses.replace(catalogue.config, max_session_bytes=128))
        path = write_archive(
            tmp_path / "large.tar",
            [
                ("packets-000001.pcap", bytes(100)),
                ("packets-000002.pcap", bytes(100)),
            ],
        )
    else:
        item = tarfile.TarInfo("manifest.json")
        item.size = 65537
        path = tmp_path / "metadata.tar"
        path.write_bytes(item.tobuf(format=tarfile.USTAR_FORMAT) + bytes(1024))
        path.chmod(0o600)
    with pytest.raises(ValueError):
        Archives(catalogue.config).import_archive(str(path))
    assert catalogue.store.list_sessions() == []
    assert not list(catalogue.store.root.glob(".import-*"))


def test_export_rebuilds_index_instead_of_trusting_cached_values(catalogue, tmp_path):
    """Cached summaries are not an avenue for adding arbitrary sensitive fields to exports."""
    manifest = add_session(catalogue)
    directory = catalogue.store.session_path(manifest["id"])
    atomic_write(directory / "index.json", '{"unexpected":"not-exportable"}')
    path = tmp_path / "archives" / "good.tar"
    Archives(catalogue.config).export(manifest["id"], str(path))
    exported_index = json.loads(dict(archive_members(path))["index.json"])
    assert "unexpected" not in exported_index
    assert exported_index["frames"] == 0


@pytest.mark.parametrize("days", [True, -1, 36501, "30"])
def test_invalid_retention_configuration_fails_explicitly(catalogue, tmp_path, days):
    """Retention must not silently coerce invalid or misspelled policy values."""
    data = dataclasses.asdict(catalogue.config)
    data["retention_days"] = days
    (tmp_path / "capture_sessions.json").write_text(json.dumps(data))
    with pytest.raises(ValueError, match="retention_days"):
        CaptureConfig.load(tmp_path)


def test_actual_cli_processes_load_config_and_complete_archive_workflow(catalogue, tmp_path):
    """Separate real CLI invocations share only on-disk configuration/session data."""
    import subprocess
    import sys
    from pathlib import Path

    manifest = add_session(catalogue, [ethernet(notification())])
    config_directory = tmp_path / "config"
    config_directory.mkdir(mode=0o700)
    settings = dataclasses.asdict(catalogue.config)
    settings["retention_days"] = 7
    (config_directory / "capture_sessions.json").write_text(json.dumps(settings))
    source_directory = Path(__file__).resolve().parents[2] / "src"
    environment = {
        **os.environ,
        "PYTHONPATH": str(source_directory),
        "TRAPNINJA_CONFIG": str(config_directory),
    }

    def command(*arguments):
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "trapninja.main",
                "--config-dir",
                str(config_directory),
                "--json",
                "capture",
                *arguments,
            ],
            env=environment,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    assert command("show", manifest["id"])["index"]["frames"] == 1
    path = tmp_path / "archives" / "real-cli.tar"
    assert command("export", manifest["id"], "--output", str(path))["archive"] == str(path)
    imported = command("import", str(path))
    assert imported["id"] != manifest["id"]
    assert command("prune")["candidates"] == [manifest["id"]]
    assert command("pin", manifest["id"])["pinned"] is True
    assert command("prune")["candidates"] == []
    assert command("unpin", manifest["id"])["pinned"] is False
    assert command("delete", manifest["id"], "--yes")["deleted"] is True
    assert [item.name for item in config_directory.iterdir()] == ["capture_sessions.json"]

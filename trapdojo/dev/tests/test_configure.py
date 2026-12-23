"""Verify the interactive lab configuration workflow."""

import json
import secrets
import stat

import pytest

from trapdojo.configure import configure
from trapdojo.core.manifest import load_config


def _answers(*, mode="udp"):
    values = ["APPROVED", "lab", "192.0.2.10", "192.0.2.20", "192.0.2.30",
              "162", "10162", "100", "10", "100", "100", mode]
    if mode == "spoof":
        values.extend(["192.0.2.101,192.0.2.102", "192.0.2.101", "APPROVED"])
    return iter(values)


@pytest.mark.parametrize("mode", ["udp", "spoof"])
def test_configure_writes_valid_private_files_for_both_source_modes(tmp_path, mode):
    """New input files validate and protect the entered community."""
    scenario, inventory = tmp_path / "scenario.json", tmp_path / "inventory.json"
    answers = _answers(mode=mode)
    configure(scenario, inventory, ask=lambda _: next(answers), secret=lambda: secrets.token_urlsafe(16))
    config, _, _ = load_config(scenario, inventory)
    assert config.source_mode == mode
    assert config.generator_ip == "192.0.2.10"
    assert config.sink_ip == "192.0.2.20"
    assert stat.S_IMODE(scenario.stat().st_mode) == 0o600
    assert stat.S_IMODE(inventory.stat().st_mode) == 0o600
    if mode == "spoof":
        assert config.source_ips == ("192.0.2.101",)


def test_configure_does_not_overwrite_existing_files(tmp_path):
    """An existing scenario is preserved and a partial inventory is removed."""
    scenario, inventory = tmp_path / "scenario.json", tmp_path / "inventory.json"
    scenario.write_text("existing")
    answers = _answers()
    with pytest.raises(FileExistsError):
        configure(scenario, inventory, ask=lambda _: next(answers), secret=lambda: secrets.token_urlsafe(16))
    assert scenario.read_text() == "existing"
    assert not inventory.exists()


def test_configure_rejects_unapproved_spoof_sources_before_writing(tmp_path):
    """Requested spoof sources must be in the separately confirmed inventory."""
    scenario, inventory = tmp_path / "scenario.json", tmp_path / "inventory.json"
    answers = list(_answers(mode="spoof"))
    answers[-2] = "192.0.2.250"
    iterator = iter(answers)
    with pytest.raises(ValueError, match="approved lab"):
        configure(scenario, inventory, ask=lambda _: next(iterator), secret=lambda: secrets.token_urlsafe(16))
    assert not scenario.exists() and not inventory.exists()

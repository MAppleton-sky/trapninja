"""Validate shipped configuration templates against their current consumers."""

import importlib
import json
from dataclasses import fields
from pathlib import Path

import pytest

from fixtures.secrets import new_test_secret


ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIRS = ("src/config", "config.example")
HA_TEMPLATES = (
    "src/config/ha_config.json",
    "src/config/ha_config_primary_example.json",
    "src/config/ha_config_secondary_example.json",
    "config.example/ha_config.json",
)


def read_template(relative_path):
    """Read template settings without annotation keys."""
    data = json.loads((ROOT / relative_path).read_text(encoding="utf-8"))
    return {key: value for key, value in data.items() if not key.startswith("_")}


@pytest.mark.parametrize("relative_path", HA_TEMPLATES)
def test_ha_templates_expose_complete_transport_configuration(relative_path):
    """Every deployable HA template exposes TLS controls and validates both modes."""
    from trapninja.ha.config import HAConfig

    data = read_template(relative_path)
    assert set(data) == {field.name for field in fields(HAConfig)}
    config = HAConfig.from_dict(data)
    assert config.to_dict() == data
    config.validate_transport_security()

    config.enabled = True
    config.shared_secret = new_test_secret()
    with pytest.raises(ValueError, match="tls_cert_file"):
        config.validate_transport_security()
    config.tls_enabled = False
    config.validate_transport_security()


@pytest.mark.parametrize("directory", CONFIG_DIRS)
@pytest.mark.parametrize(
    "filename,module_name,class_name,extra_keys",
    [
        ("cache_config.json", "trapninja.cache.redis_backend", "CacheConfig", {"failover_replay"}),
        ("capture_config.json", "trapninja.shadow", "CaptureConfig", {"fragment_reassembly"}),
        ("metrics_config.json", "trapninja.metrics.config", "MetricsConfig", set()),
    ],
)
def test_templates_round_trip_through_current_models(
    directory, filename, module_name, class_name, extra_keys,
):
    """Examples expose current model fields without silently ignored setting names."""
    model = getattr(importlib.import_module(module_name), class_name)
    data = read_template(f"{directory}/{filename}")
    model_fields = {field.name for field in fields(model)}
    assert set(data) == model_fields | extra_keys
    settings = {key: value for key, value in data.items() if key in model_fields}
    assert model.from_dict(settings).to_dict() == settings


@pytest.mark.parametrize("directory", CONFIG_DIRS)
def test_cache_templates_include_replay_settings(directory):
    """Both cache templates include the nested replay settings consumed by the loader."""
    from trapninja.cache.failover.manager import FailoverReplayConfig

    data = read_template(f"{directory}/cache_config.json")["failover_replay"]
    assert set(data) == {field.name for field in fields(FailoverReplayConfig)}
    assert FailoverReplayConfig.from_dict(data).to_dict() == data


@pytest.mark.parametrize("directory", CONFIG_DIRS)
def test_diagnostics_templates_load_without_fallback(directory, monkeypatch):
    """The shipped diagnostics file reaches the actual timing configuration loader."""
    import trapninja.config as config_module
    from trapninja.processing.pipeline_timing import _load_config

    data = read_template(f"{directory}/diagnostics_config.json")["pipeline_timing"]
    data = {key: value for key, value in data.items() if not key.startswith("_")}
    monkeypatch.setattr(config_module, "CONFIG_DIR", str(ROOT / directory))
    ring_size, enabled, percentiles = _load_config()
    assert (ring_size, enabled, percentiles) == (
        data["ring_buffer_size"], data["enabled"], tuple(data["percentiles"]),
    )


def test_shadow_template_matches_compatibility_model():
    """Compatibility settings retain valid names and values without runtime rewiring."""
    from trapninja.shadow import ShadowConfig

    data = read_template("src/config/shadow_config.json")
    assert set(data) == {field.name for field in fields(ShadowConfig)}
    assert ShadowConfig.from_dict(data).to_dict() == data

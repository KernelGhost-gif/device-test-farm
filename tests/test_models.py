import pytest

from dtf.errors import ValidationError
from dtf.models import device_matches, parse_job_spec


def test_parse_valid_job_and_defaults():
    spec = parse_job_spec({"name": "smoke", "steps": [{"argv": ["python3", "--version"]}]})
    assert spec["name"] == "smoke"
    assert spec["max_attempts"] == 1
    assert spec["steps"][0]["adapter"] == "local"
    assert spec["steps"][0]["allow_exit_codes"] == [0]


def test_shell_string_rejected():
    with pytest.raises(ValidationError, match="shell"):
        parse_job_spec({"name": "bad", "steps": [{"shell": "curl bad | sh"}]})


def test_dangerous_direct_executable_rejected():
    with pytest.raises(ValidationError, match="blocked"):
        parse_job_spec({"name": "bad", "steps": [{"argv": ["sudo", "id"]}]})


def test_path_traversal_is_rejected():
    with pytest.raises(ValidationError, match="relative"):
        parse_job_spec({"name": "bad", "steps": [{"argv": ["python3"], "cwd": "../../etc"}]})
    with pytest.raises(ValidationError, match="artifacts"):
        parse_job_spec({"name": "bad", "steps": [{"argv": ["python3"]}], "artifacts": ["../secret"]})


def test_selector_matches_device_metadata():
    device = {"device_id": "sim:one:linux", "kind": "linux", "labels": {"rack": "a"},
              "capabilities": {"arch": "x86_64", "os": "ubuntu", "features": ["simulation"], "toolchains": ["python3"]}}
    assert device_matches({"kind": "linux", "labels": {"rack": "a"}, "arch": "x86_64", "capabilities": ["simulation"]}, device)
    assert not device_matches({"kind": "android"}, device)



def test_job_spec_rejects_executable_path_aliases():
    from dtf.errors import ValidationError
    from dtf.models import parse_job_spec

    with pytest.raises(ValidationError, match="executable name"):
        parse_job_spec({"name": "path-alias", "steps": [{"argv": ["/usr/bin/python3", "--version"]}]})

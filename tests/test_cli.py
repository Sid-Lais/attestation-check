"""CLI-level behaviour of the policy flags."""

import json
from pathlib import Path

from click.testing import CliRunner

from tee_verify.cli import verify

RECEIPT = str(Path(__file__).parent / "fixtures" / "real_ollm_request.json")
NONCE = "f60da25691ac6ed2b2137c1051e6e922519ba229d4febde4e7794f63e6bd8b9d"


def _run(*args):
    return CliRunner().invoke(verify, ["--ollm-json", RECEIPT, "--offline", "--output", "json", *args])


def _errors(result):
    return json.loads(result.output)["errors"]


def test_matching_nonce_adds_no_policy_errors():
    assert _errors(_run("--expected-nonce", NONCE)) == []


def test_wrong_nonce_is_reported_and_fails():
    result = _run("--expected-nonce", "ab" * 32)
    assert result.exit_code == 1
    assert any("nonce" in e for e in _errors(result))


def test_expected_rtmr_is_enforced():
    result = _run("--expected-rtmr", "3=" + "00" * 48)
    assert any("RTMR[3]" in e for e in _errors(result))


def test_malformed_rtmr_flag_is_a_usage_error():
    result = _run("--expected-rtmr", "three")
    assert result.exit_code == 2
    assert "INDEX=HEX" in result.output


def test_offline_banner_says_what_was_skipped():
    result = CliRunner().invoke(verify, ["--ollm-json", RECEIPT, "--offline"])
    assert "provenance only" in result.output

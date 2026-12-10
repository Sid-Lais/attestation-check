"""Tests for the TDX verifier (offline mode).

The genuine quote comes from the real OLLM receipt fixture. Forgeries are
built locally in tests/forge.py and must never verify.
"""

from pathlib import Path

import pytest

from tee_verify.formats.ollm import from_file
from tee_verify.tdx.verifier import verify_tdx_quote

from . import forge

FIXTURES_DIR = Path(__file__).parent / "fixtures"
GENUINE_HEX = from_file(FIXTURES_DIR / "real_ollm_request.json").tdx_quote_hex
GENUINE = bytes.fromhex(GENUINE_HEX)
TRUNCATED_HEX = (FIXTURES_DIR / "tdx_quote.hex").read_text().strip()
GENUINE_NONCE = "f60da25691ac6ed2b2137c1051e6e922519ba229d4febde4e7794f63e6bd8b9d"


def test_genuine_quote_verifies_offline():
    """A real Xeon quote passes the full DCAP chain: pinned root, PCK, QE report, att key."""
    result = verify_tdx_quote(GENUINE_HEX, offline=True)
    assert result.status == "VERIFIED", result.error
    assert result.error is None
    assert result.mrtd.startswith("f06dfda6")
    assert len(result.rtmr) == 4
    assert result.nonce == GENUINE_NONCE
    assert result.tcb_status == "Unknown (offline)"


def test_truncated_quote_fails():
    """A quote missing its certification data must not verify."""
    result = verify_tdx_quote(TRUNCATED_HEX, offline=True)
    assert result.status == "FAILED"
    assert "truncated" in result.error.lower()


def test_self_signed_quote_is_rejected():
    """V21: a fabricated quote signed by its own embedded key was previously VERIFIED."""
    result = verify_tdx_quote(forge.self_signed_quote(), offline=True)
    assert result.status == "FAILED"
    assert result.error


def test_fake_intel_chain_is_rejected():
    """A complete, self-consistent DCAP structure under a look-alike 'Intel' root fails."""
    result = verify_tdx_quote(forge.fake_intel_chain_quote(), offline=True)
    assert result.status == "FAILED"
    assert "pinned root" in result.error


def test_genuine_chain_with_attacker_attestation_key_is_rejected():
    """Re-signing the body under a new key breaks the QE report -> attestation key binding."""
    forged = forge.resign_genuine_quote(GENUINE)
    result = verify_tdx_quote(forged, offline=True)
    assert result.status == "FAILED"
    assert "not bound" in result.error


def test_modified_body_is_rejected():
    """Changing REPORTDATA invalidates the attestation key's signature."""
    tampered = bytearray(GENUINE)
    tampered[48 + 520] ^= 0xFF
    result = verify_tdx_quote(bytes(tampered), offline=True)
    assert result.status == "FAILED"
    assert "signature" in result.error.lower()


def test_trailing_garbage_is_rejected():
    result = verify_tdx_quote(GENUINE + b"\x01", offline=True)
    assert result.status == "FAILED"


def test_trailing_zero_padding_is_tolerated():
    assert verify_tdx_quote(GENUINE + b"\x00" * 16, offline=True).status == "VERIFIED"


@pytest.mark.parametrize("bad", ["deadbeef", ""])
def test_bad_input_fails_closed(bad):
    """Bad input should return FAILED, not raise."""
    result = verify_tdx_quote(bad, offline=True)
    assert result.status == "FAILED"
    assert result.error is not None


def test_non_tdx_tee_type_is_rejected():
    tampered = bytearray(GENUINE)
    tampered[4] = 0x00  # SGX
    assert verify_tdx_quote(bytes(tampered), offline=True).status == "FAILED"

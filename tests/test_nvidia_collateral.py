"""NVIDIA collateral: RIM XML signature and OCSP response authentication.

Fixtures are live NVIDIA responses captured on 2026-12-10, evaluated at a
fixed clock.
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.x509 import ocsp

from tee_verify.formats.ollm import from_file
from tee_verify.nvidia import ocsp as nv_ocsp
from tee_verify.nvidia.parser import parse_cert_chain
from tee_verify.nvidia.rim import RIMError, parse_signed_rim

FIX = Path(__file__).parent / "fixtures"
COL = FIX / "collateral"
AT = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)

RIM = (COL / "rim_driver.xml").read_bytes()
CHAIN = parse_cert_chain(from_file(FIX / "real_ollm_request.json").gpu_certificates[0])


# ── RIM ──────────────────────────────────────────────────────────────────────


def test_genuine_rim_verifies_and_parses():
    rim = parse_signed_rim(RIM, AT)
    assert len(rim) == 22
    assert all(len(h) == 96 for hashes in rim.values() for h in hashes)


def test_rim_with_modified_reference_hash_is_rejected():
    """Editing an expected firmware hash (to match tampered firmware) breaks the digest."""
    marker = b"Hash0=\""
    i = RIM.index(marker) + len(marker)
    flipped = RIM[:i] + (b"0" if RIM[i : i + 1] != b"0" else b"1") + RIM[i + 1 :]
    with pytest.raises(RIMError, match="digest"):
        parse_signed_rim(flipped, AT)


def test_rim_with_modified_signature_is_rejected():
    marker = b"<ds:SignatureValue>"
    i = RIM.index(marker) + len(marker)
    flipped = RIM[:i] + (b"B" if RIM[i : i + 1] != b"B" else b"C") + RIM[i + 1 :]
    with pytest.raises(RIMError):
        parse_signed_rim(flipped, AT)


def test_unsigned_rim_is_rejected():
    start, end = RIM.index(b"<ds:Signature"), RIM.index(b"</ds:Signature>") + len(b"</ds:Signature>")
    with pytest.raises(RIMError, match="exactly one"):
        parse_signed_rim(RIM[:start] + RIM[end:], AT)


def test_rim_with_second_signature_is_rejected():
    start, end = RIM.index(b"<ds:Signature"), RIM.index(b"</ds:Signature>") + len(b"</ds:Signature>")
    doubled = RIM[:end] + RIM[start:end] + RIM[end:]
    with pytest.raises(RIMError, match="exactly one"):
        parse_signed_rim(doubled, AT)


def test_rim_with_dtd_is_rejected():
    with pytest.raises(RIMError, match="DTD"):
        parse_signed_rim(b'<!DOCTYPE x [<!ENTITY e "x">]>' + RIM, AT)


def test_rim_signer_chain_must_be_valid_now():
    with pytest.raises(RIMError, match="validity"):
        parse_signed_rim(RIM, AT.replace(year=2040))


# ── OCSP ─────────────────────────────────────────────────────────────────────


def _der(i):
    return (COL / f"nvidia_ocsp_{i}.der").read_bytes()


@pytest.mark.parametrize("i", [1, 2, 3])
def test_genuine_ocsp_response_is_good(i):
    assert nv_ocsp.evaluate_response(CHAIN[i], CHAIN[i + 1], _der(i), AT)[0] == "good"


def test_ocsp_response_for_other_certificate_is_not_good():
    assert nv_ocsp.evaluate_response(CHAIN[2], CHAIN[3], _der(1), AT)[0] == "unknown"


def test_ocsp_response_with_other_issuer_is_not_good():
    assert nv_ocsp.evaluate_response(CHAIN[1], CHAIN[3], _der(1), AT)[0] == "unknown"


def test_tampered_ocsp_response_is_not_good():
    raw = bytearray(_der(1))
    raw[-5] ^= 0x01  # inside the responder certificate / signature tail
    assert nv_ocsp.evaluate_response(CHAIN[1], CHAIN[2], bytes(raw), AT)[0] == "unknown"


def test_forged_good_response_is_not_good():
    """A response whose bytes decode but whose signature is not NVIDIA's must not pass."""
    resp = ocsp.load_der_ocsp_response(_der(1))
    raw = bytearray(_der(1))
    sig = bytes(resp.signature)
    i = bytes(raw).index(sig)
    raw[i + 10] ^= 0xFF
    assert nv_ocsp.evaluate_response(CHAIN[1], CHAIN[2], bytes(raw), AT)[0] == "unknown"


def test_stale_ocsp_response_is_not_good():
    assert nv_ocsp.evaluate_response(CHAIN[1], CHAIN[2], _der(1), AT + timedelta(days=3))[0] == "unknown"


def test_ocsp_chain_check_skips_leaf_and_root(monkeypatch):
    seen = []
    monkeypatch.setattr(nv_ocsp, "check_ocsp", lambda c, i, **kw: seen.append((c, i)) or ("good", ""))
    nv_ocsp.check_chain_ocsp(CHAIN)
    assert [c for c, _ in seen] == CHAIN[1:-1]

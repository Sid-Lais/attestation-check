"""Tests for NVIDIA GPU attestation parser."""

import base64
from pathlib import Path

import pytest

from tee_verify.formats.ollm import from_file
from tee_verify.nvidia.parser import parse_cert_chain, parse_evidence

from . import forge

FIXTURES_DIR = Path(__file__).parent / "fixtures"

GPU1_CERT_PEM = (FIXTURES_DIR / "gpu1_cert.pem").read_bytes()
GPU1_CERT_B64 = base64.b64encode(GPU1_CERT_PEM).decode()

_receipt = from_file(FIXTURES_DIR / "real_ollm_request.json")
EVIDENCE_B64 = _receipt.gpu_evidences[0]
EVIDENCE_BIN = base64.b64decode(EVIDENCE_B64)
EXPECTED_NONCE = "f60da25691ac6ed2b2137c1051e6e922519ba229d4febde4e7794f63e6bd8b9d"


def test_parse_cert_chain():
    assert len(parse_cert_chain(GPU1_CERT_B64)) >= 1


def test_parse_full_cert_chain():
    """The receipt chain is device cert, three ICAs and the NVIDIA root."""
    assert len(parse_cert_chain(_receipt.gpu_certificates[0])) == 5


def test_cert_subject():
    subject = parse_cert_chain(GPU1_CERT_B64)[0].subject.rfc4514_string()
    assert "NVIDIA" in subject


def test_parse_cert_from_raw_pem():
    assert len(parse_cert_chain(GPU1_CERT_PEM)) >= 1


def test_parse_evidence_nonce_and_records():
    evidence = parse_evidence(EVIDENCE_B64)
    assert evidence.nonce == EXPECTED_NONCE
    assert len(evidence.records) == 64
    assert len(evidence.signature) == 96


def test_parse_evidence_from_bytes():
    assert parse_evidence(EVIDENCE_BIN).nonce == EXPECTED_NONCE


def test_invalid_cert_raises():
    with pytest.raises(ValueError):
        parse_cert_chain(base64.b64encode(b"not a cert").decode())


def test_invalid_evidence_raises():
    with pytest.raises(ValueError):
        parse_evidence(base64.b64encode(b"ab").decode())


def test_evidence_without_request_is_rejected():
    """No GET_MEASUREMENTS request means no signed freshness nonce."""
    with pytest.raises(ValueError):
        parse_evidence(EVIDENCE_BIN[37:])


def test_inconsistent_lengths_are_rejected():
    with pytest.raises(ValueError):
        parse_evidence(EVIDENCE_BIN[:-97] + EVIDENCE_BIN[-96:])


def test_zero_measurement_evidence_parses_to_no_records():
    """Parsing succeeds; it is the verifier that refuses evidence with no measurements."""
    signed, sig = forge.spdm_evidence(
        forge.ec.derive_private_key(0x5001, forge.ec.SECP384R1()), b"\x01" * 32, 0
    )
    assert parse_evidence(signed + sig).records == []

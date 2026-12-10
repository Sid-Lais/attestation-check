"""Tests for the NVIDIA GPU verifier (offline mode).

Genuine evidence comes from the real OLLM receipt fixture; forgeries are built
locally in tests/forge.py and must never verify.
"""

import base64
from pathlib import Path

from tee_verify.formats.ollm import from_file
from tee_verify.nvidia.verifier import verify_gpu
from tee_verify.tdx.parser import parse_quote
from tee_verify.verifier import verify_composite

from . import forge

FIXTURES_DIR = Path(__file__).parent / "fixtures"

_receipt = from_file(FIXTURES_DIR / "real_ollm_request.json")
GPU0_CERT = _receipt.gpu_certificates[0]
GPU0_EVIDENCE = _receipt.gpu_evidences[0]
EXPECTED_NONCE = "f60da25691ac6ed2b2137c1051e6e922519ba229d4febde4e7794f63e6bd8b9d"
NONCE_BYTES = bytes.fromhex(EXPECTED_NONCE)


def test_genuine_gpu_verifies_offline():
    result = verify_gpu(GPU0_CERT, GPU0_EVIDENCE, gpu_index=0, offline=True)
    assert result.status == "VERIFIED", result.error
    assert result.architecture == "HOPPER"
    assert result.cert_chain_valid is True
    assert result.evidence_signature_valid is True
    assert result.measurement_count == 64
    assert result.nonce == EXPECTED_NONCE
    assert result.ocsp_status == "skipped (offline)"


def test_all_genuine_gpus_verify():
    for i, (cert, ev) in enumerate(zip(_receipt.gpu_certificates, _receipt.gpu_evidences)):
        assert verify_gpu(cert, ev, gpu_index=i, offline=True).status == "VERIFIED"


def test_bad_cert_fails():
    result = verify_gpu("bm90YWNlcnQ=", GPU0_EVIDENCE, gpu_index=0, offline=True)
    assert result.status == "FAILED"
    assert result.error is not None


def test_bad_evidence_fails():
    result = verify_gpu(GPU0_CERT, "YWI=", gpu_index=0, offline=True)
    assert result.status == "FAILED"
    assert result.error is not None


def test_self_signed_nvidia_named_cert_is_rejected():
    """V23: a locally generated 'CN=NVIDIA ...' certificate was accepted as a trusted root."""
    cert, evidence = forge.fabricated_gpu(NONCE_BYTES)
    result = verify_gpu(cert, evidence, offline=True)
    assert result.status == "FAILED"
    assert result.cert_chain_valid is False
    assert "pinned root" in result.error
    assert result.nonce == ""


def test_fake_root_reusing_nvidia_subject_is_rejected():
    """Trust comes from the pinned key, not from a matching subject name."""
    cert, evidence = forge.fake_root_gpu(NONCE_BYTES, n_records=3)
    result = verify_gpu(cert, evidence, offline=True)
    assert result.status == "FAILED"
    assert result.cert_chain_valid is False
    assert result.nonce == ""


def test_invalid_evidence_signature_fails():
    """V24: a modified request nonce invalidates the SPDM signature; that must be fatal."""
    raw = bytearray(base64.b64decode(GPU0_EVIDENCE))
    raw[4:36] = bytes(range(32))
    result = verify_gpu(GPU0_CERT, base64.b64encode(raw).decode(), offline=True)
    assert result.status == "FAILED"
    assert result.cert_chain_valid is True
    assert result.evidence_signature_valid is False
    assert result.nonce == ""


def test_tampered_measurement_fails():
    raw = bytearray(base64.b64decode(GPU0_EVIDENCE))
    raw[37 + 8 + 20] ^= 0x01  # inside the measurement record
    assert verify_gpu(GPU0_CERT, base64.b64encode(raw).decode(), offline=True).status == "FAILED"


def test_spliced_gpu_evidence_does_not_bind_to_unrelated_quote():
    """V24 end to end: spliced GPU evidence must not make a composite verdict pass."""
    quote = forge.fake_intel_chain_quote()  # stand-in for an unrelated quote
    target_nonce = bytes.fromhex(parse_quote(quote).report_data[64:128])
    raw = bytearray(base64.b64decode(GPU0_EVIDENCE))
    raw[4:36] = target_nonce
    result = verify_composite(
        tdx_quote_hex=_receipt.tdx_quote_hex,
        nvidia_certs=[GPU0_CERT],
        nvidia_evidences=[base64.b64encode(raw).decode()],
        offline=True,
    )
    assert result.overall_status == "FAILED"
    assert result.nonce_binding_valid is False


def test_unpaired_certificates_and_evidence_fail_composite():
    """A GPU silently dropped by zip-style truncation must fail the verdict."""
    result = verify_composite(
        tdx_quote_hex=_receipt.tdx_quote_hex,
        nvidia_certs=_receipt.gpu_certificates,
        nvidia_evidences=_receipt.gpu_evidences[:3],
        offline=True,
    )
    assert result.overall_status == "FAILED"
    assert result.errors

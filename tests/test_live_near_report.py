"""A real NEAR AI report captured 2026-12-10 from current production infrastructure.

Covers what the older OLLM fixture cannot: fresh quotes (UpToDate platforms), the
TLS-fingerprint signer binding against real REPORTDATA, and live GPU evidence
from a different deployment.
"""

import json
from pathlib import Path

import pytest

from tee_verify.model_identity import BINDING_TLS_HASH, bind_signer_to_report_data
from tee_verify.nvidia.verifier import verify_gpu
from tee_verify.tdx.verifier import verify_tdx_quote

REPORT = json.loads((Path(__file__).parent / "fixtures" / "near_live_report.json").read_text())


@pytest.mark.parametrize("who", ["gateway", "model"])
def test_live_quote_verifies_offline(who):
    result = verify_tdx_quote(REPORT[who]["intel_quote"], offline=True)
    assert result.status == "VERIFIED", result.error
    assert result.nonce == REPORT["nonce"]


@pytest.mark.parametrize("who", ["gateway", "model"])
def test_live_signer_is_bound_through_tls_fingerprint(who):
    """REPORTDATA[0:32] = SHA256(signer || tls fingerprint), exactly as NEAR documents."""
    report = REPORT[who]
    rd = verify_tdx_quote(report["intel_quote"], offline=True).report_data
    fp = report["tls_cert_fingerprint"]
    assert bind_signer_to_report_data(rd, report["signing_address"], fp) == BINDING_TLS_HASH
    assert bind_signer_to_report_data(rd, report["signing_address"]) is None
    assert bind_signer_to_report_data(rd, report["signing_address"], "00" * 32) is None
    # The gateway's key does not bind the model's quote, nor vice versa.
    other = REPORT["model" if who == "gateway" else "gateway"]
    assert bind_signer_to_report_data(rd, other["signing_address"], fp) is None


def test_live_gpu_evidence_verifies_offline():
    gpu = REPORT["gpu"]
    result = verify_gpu(gpu["certificate"], gpu["evidence"], architecture=gpu["arch"], offline=True)
    assert result.status == "VERIFIED", result.error
    assert result.nonce == gpu["nonce"] == REPORT["nonce"]
    assert result.measurement_count > 0

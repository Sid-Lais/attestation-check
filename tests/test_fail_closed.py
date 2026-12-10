"""Verifier-level behaviour: online failures, debug TDs and relying-party policy."""

from pathlib import Path

import pytest
import requests

from tee_verify.formats.ollm import from_file
from tee_verify.models import VerificationPolicy
from tee_verify.nvidia import verifier as nv
from tee_verify.nvidia.rim import RIMError
from tee_verify.tdx import verifier as tdx
from tee_verify.tdx.collateral import CollateralError
from tee_verify.verifier import verify_composite

from . import forge

FIX = Path(__file__).parent / "fixtures"
RECEIPT = from_file(FIX / "real_ollm_request.json")
NONCE = "f60da25691ac6ed2b2137c1051e6e922519ba229d4febde4e7794f63e6bd8b9d"


# ── TDX online ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "tcb, expected",
    [
        ("UpToDate", "VERIFIED"),
        ("SWHardeningNeeded", "VERIFIED"),
        ("OutOfDate", "TCB_OUT_OF_DATE"),
        ("ConfigurationNeeded", "TCB_OUT_OF_DATE"),
        ("Revoked", "FAILED"),
    ],
)
def test_tcb_status_maps_to_verdict(monkeypatch, tcb, expected):
    monkeypatch.setattr(tdx, "_check_collateral", lambda *a, **k: tcb)
    assert tdx.verify_tdx_quote(RECEIPT.tdx_quote_hex).status == expected


@pytest.mark.parametrize(
    "exc", [CollateralError("stale"), requests.ConnectionError("down"), ValueError("junk")]
)
def test_collateral_failure_fails_closed(monkeypatch, exc):
    """Online mode used to report VERIFIED with tcb_status "Unknown (error...)"."""
    def boom(*a, **k):
        raise exc
    monkeypatch.setattr(tdx, "_check_collateral", boom)
    result = tdx.verify_tdx_quote(RECEIPT.tdx_quote_hex)
    assert result.status == "FAILED"
    assert "collateral" in result.error.lower()


def test_debug_td_is_rejected_by_default(monkeypatch):
    quote = forge.fake_intel_chain_quote(td_attributes=bytes([0x01]) + bytes(7))
    monkeypatch.setattr(tdx, "_check_quote_provenance", lambda *a: None)  # isolate the debug rule
    assert tdx.verify_tdx_quote(quote, offline=True).status == "FAILED"
    assert "debug" in tdx.verify_tdx_quote(quote, offline=True).error
    assert tdx.verify_tdx_quote(quote, offline=True, allow_debug=True).status == "VERIFIED"


def test_production_td_is_not_flagged_as_debug(monkeypatch):
    quote = forge.fake_intel_chain_quote()
    monkeypatch.setattr(tdx, "_check_quote_provenance", lambda *a: None)
    assert tdx.verify_tdx_quote(quote, offline=True).status == "VERIFIED"


# ── NVIDIA online ────────────────────────────────────────────────────────────

CERT, EVIDENCE = RECEIPT.gpu_certificates[0], RECEIPT.gpu_evidences[0]


def _matching_rim():
    from tee_verify.nvidia.parser import parse_evidence
    return {r["index"] - 1: [r["hash_value"]] for r in parse_evidence(EVIDENCE).records
            if r.get("hash_value") and set(r["hash_value"]) != {"0"}}


@pytest.fixture
def online_ok(monkeypatch):
    monkeypatch.setattr(nv, "check_chain_ocsp", lambda certs: [("good", "")] * 3)
    monkeypatch.setattr(nv, "fetch_rim", lambda *a, **k: _matching_rim())
    monkeypatch.setattr(nv, "fetch_vbios_rim", lambda *a, **k: _matching_rim())


def test_online_gpu_verifies_when_everything_checks_out(online_ok):
    result = nv.verify_gpu(CERT, EVIDENCE, offline=False)
    assert result.status == "VERIFIED", result.error
    assert result.ocsp_status == "good"
    assert result.rim_valid is True and result.vbios_rim_valid is True


def test_ocsp_revocation_fails(online_ok, monkeypatch):
    monkeypatch.setattr(nv, "check_chain_ocsp", lambda certs: [("good", ""), ("revoked", "x")])
    assert nv.verify_gpu(CERT, EVIDENCE, offline=False).status == "FAILED"


def test_unobtainable_ocsp_fails_closed(online_ok, monkeypatch):
    monkeypatch.setattr(nv, "check_chain_ocsp", lambda certs: [("unknown", "responder down")])
    result = nv.verify_gpu(CERT, EVIDENCE, offline=False)
    assert result.status == "FAILED" and "OCSP" in result.error


@pytest.mark.parametrize("which", ["fetch_rim", "fetch_vbios_rim"])
def test_unavailable_or_unauthentic_rim_fails_closed(online_ok, monkeypatch, which):
    def boom(*a, **k):
        raise RIMError("RIM signature is invalid")
    monkeypatch.setattr(nv, which, boom)
    result = nv.verify_gpu(CERT, EVIDENCE, offline=False)
    assert result.status == "FAILED" and "RIM" in result.error


def test_rim_mismatch_fails(online_ok, monkeypatch):
    rim = _matching_rim()
    first = next(iter(rim))
    rim[first] = ["ab" * 48]
    monkeypatch.setattr(nv, "fetch_rim", lambda *a, **k: rim)
    result = nv.verify_gpu(CERT, EVIDENCE, offline=False)
    assert result.status == "FAILED" and result.rim_valid is False


def test_untrusted_chain_makes_no_network_calls(monkeypatch):
    """A forged chain's AIA URLs are attacker-controlled; nothing should be fetched for it."""
    def forbidden(*a, **k):
        raise AssertionError("network used for an untrusted chain")
    monkeypatch.setattr(nv, "check_chain_ocsp", forbidden)
    monkeypatch.setattr(nv, "fetch_rim", forbidden)
    cert, evidence = forge.fabricated_gpu(bytes.fromhex(NONCE))
    assert nv.verify_gpu(cert, evidence, offline=False).status == "FAILED"


# ── policy ───────────────────────────────────────────────────────────────────


def _composite(policy=None, **kw):
    return verify_composite(
        tdx_quote_hex=RECEIPT.tdx_quote_hex,
        nvidia_certs=RECEIPT.gpu_certificates,
        nvidia_evidences=RECEIPT.gpu_evidences,
        offline=True, policy=policy, **kw,
    )


def test_policy_accepts_matching_expectations():
    from tee_verify.tdx.verifier import verify_tdx_quote
    t = verify_tdx_quote(RECEIPT.tdx_quote_hex, offline=True)
    policy = VerificationPolicy(
        expected_nonce=NONCE, expected_mrtd=t.mrtd, expected_mrconfigid=t.mrconfigid,
        expected_rtmr={3: t.rtmr[3]},
    )
    result = _composite(policy)
    assert result.overall_status == "VERIFIED", result.errors


def test_replayed_evidence_fails_a_fresh_nonce_policy():
    """Genuine old evidence is still genuine; only the relying party's own nonce proves freshness."""
    result = _composite(VerificationPolicy(expected_nonce="11" * 32))
    assert result.overall_status == "FAILED"
    assert any("nonce" in e for e in result.errors)


def test_wrong_measurements_fail_policy():
    for policy in (
        VerificationPolicy(expected_mrtd="00" * 48),
        VerificationPolicy(expected_mrconfigid="11" * 48),
        VerificationPolicy(expected_rtmr={0: "22" * 48}),
    ):
        assert _composite(policy).overall_status == "FAILED"


def test_policy_cannot_be_satisfied_by_a_failed_quote():
    quote = forge.self_signed_quote()
    result = verify_composite(tdx_quote_hex=quote.hex(), offline=True,
                              policy=VerificationPolicy(expected_mrtd="a5" * 48))
    assert result.overall_status == "FAILED"


def test_require_gpu_rejects_tdx_only():
    result = verify_composite(tdx_quote_hex=RECEIPT.tdx_quote_hex, offline=True, require_gpu=True)
    assert result.overall_status == "FAILED"
    assert verify_composite(tdx_quote_hex=RECEIPT.tdx_quote_hex, offline=True).overall_status == "VERIFIED"

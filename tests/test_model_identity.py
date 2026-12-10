"""Tests for model identity: output signature AND binding to attested REPORTDATA (V22)."""

import hashlib
from pathlib import Path

from eth_account import Account
from eth_account.messages import encode_defunct

from tee_verify import verifier
from tee_verify.formats.ollm import from_file
from tee_verify.model_identity import (
    BINDING_PADDED_ADDRESS,
    BINDING_TLS_HASH,
    bind_signer_to_report_data,
    verify_model_identity,
)
from tee_verify.models import OLLMReceipt, TDXVerificationResult
from tee_verify.verifier import verify_from_receipt

FIXTURES_DIR = Path(__file__).parent / "fixtures"
NONCE = "ab" * 32

MODEL = "protected-model"
REQUEST = '{"prompt":"hi"}'
RESPONSE = '{"output":"hello"}'
REQ_HASH = hashlib.sha256(REQUEST.encode()).hexdigest()
RESP_HASH = hashlib.sha256(RESPONSE.encode()).hexdigest()
MESSAGE = f"{MODEL}:{REQ_HASH}:{RESP_HASH}"

MODEL_KEY = Account.from_key(b"\x21" * 32)
ATTACKER = Account.from_key(b"\x22" * 32)


def _sign(account, message=MESSAGE) -> str:
    return "0x" + bytes(Account.sign_message(encode_defunct(text=message), account.key).signature).hex()


def _padded_report_data(account=MODEL_KEY) -> str:
    return bytes.fromhex(account.address[2:]).ljust(32, b"\0").hex() + NONCE


def _verify(account=MODEL_KEY, signer=None, report_data=None, **kw):
    return verify_model_identity(
        report_data=report_data or _padded_report_data(),
        ecdsa_signature=_sign(account),
        message_signer=signer or account.address,
        message_text=MESSAGE,
        signed_model=MODEL,
        **kw,
    )


# ── binding contract ─────────────────────────────────────────────────────────


def test_binding_padded_address():
    assert bind_signer_to_report_data(_padded_report_data(), MODEL_KEY.address) == BINDING_PADDED_ADDRESS


def test_binding_rejects_other_signer():
    assert bind_signer_to_report_data(_padded_report_data(), ATTACKER.address) is None


def test_binding_tls_hash():
    fp = "cd" * 32
    identity = hashlib.sha256(bytes.fromhex(MODEL_KEY.address[2:]) + bytes.fromhex(fp)).hexdigest()
    rd = identity + NONCE
    assert bind_signer_to_report_data(rd, MODEL_KEY.address, fp) == BINDING_TLS_HASH
    assert bind_signer_to_report_data(rd, MODEL_KEY.address) is None
    assert bind_signer_to_report_data(rd, MODEL_KEY.address, "ee" * 32) is None
    assert bind_signer_to_report_data(rd, ATTACKER.address, fp) is None


def test_binding_rejects_malformed_inputs():
    assert bind_signer_to_report_data("00" * 10, MODEL_KEY.address) is None
    assert bind_signer_to_report_data(_padded_report_data(), "0x1234") is None
    assert bind_signer_to_report_data("", MODEL_KEY.address) is None


# ── signature + binding ──────────────────────────────────────────────────────


def test_bound_signer_verifies():
    result = _verify()
    assert result.status == "VERIFIED", result.error
    assert result.signer_bound_to_report is True
    assert result.binding_scheme == BINDING_PADDED_ADDRESS


def test_attacker_resigned_claim_is_rejected():
    """V22: valid signature over an attacker-chosen claim by the attacker's own declared signer."""
    result = _verify(account=ATTACKER)
    assert result.status == "FAILED"
    assert result.addresses_match is True  # the signature itself is internally consistent
    assert result.signer_bound_to_report is False
    assert "not bound" in result.error


def test_declared_signer_must_match_recovered_signer():
    """Declaring the attested key's address does not help if someone else signed."""
    result = _verify(account=ATTACKER, signer=MODEL_KEY.address)
    assert result.status == "FAILED"
    assert result.signer_bound_to_report is False


def test_signature_over_different_claim_is_rejected():
    result = verify_model_identity(
        report_data=_padded_report_data(),
        ecdsa_signature=_sign(MODEL_KEY, f"{MODEL}:{REQ_HASH}:{'0' * 64}"),
        message_signer=MODEL_KEY.address,
        message_text=MESSAGE,
        signed_model=MODEL,
    )
    assert result.status == "FAILED"


def test_signature_not_covering_the_claim_is_rejected():
    """A signature the model key made over something else (e.g. the nonce) is not a claim signature."""
    result = verify_model_identity(
        report_data=_padded_report_data(),
        ecdsa_signature=_sign(MODEL_KEY, NONCE),
        message_signer=MODEL_KEY.address,
        message_text=MESSAGE,
        signed_model=MODEL,
    )
    assert result.status == "FAILED"


def test_bodies_must_match_receipt_hashes():
    result = _verify(request_body=REQUEST, response_body='{"output":"attacker-chosen"}')
    assert result.status == "FAILED"
    assert "do not match" in result.error


def test_matching_bodies_verify():
    assert _verify(request_body=REQUEST, response_body=RESPONSE).status == "VERIFIED"


def test_no_signature_is_skipped():
    result = verify_model_identity(_padded_report_data(), "", "", message_text=MESSAGE)
    assert result.status == "SKIPPED"


# ── composite wiring ─────────────────────────────────────────────────────────


def _receipt(account=MODEL_KEY) -> OLLMReceipt:
    return OLLMReceipt(
        tdx_quote_hex="00",
        ecdsa_signature=_sign(account),
        message_signer=account.address,
        request_hash=REQ_HASH,
        response_hash=RESP_HASH,
        signed_model=MODEL,
    )


def _stub_tdx(monkeypatch, status="VERIFIED"):
    monkeypatch.setattr(
        verifier, "verify_tdx_quote",
        lambda *_a, **_k: TDXVerificationResult(
            status=status, report_data=_padded_report_data(), nonce=NONCE,
        ),
    )


def test_composite_accepts_bound_signer_on_verified_quote(monkeypatch):
    _stub_tdx(monkeypatch)
    result = verify_from_receipt(_receipt(), offline=True, require_gpu=False)
    assert result.model_identity.status == "VERIFIED"
    assert result.overall_status == "VERIFIED"


def test_receipt_without_gpu_evidence_fails_by_default(monkeypatch):
    """Stripping the GPU evidence from a receipt must not leave a passing result."""
    _stub_tdx(monkeypatch)
    result = verify_from_receipt(_receipt(), offline=True)
    assert result.model_identity.status == "VERIFIED"
    assert result.overall_status == "FAILED"
    assert any("GPU" in e for e in result.errors)


def test_composite_rejects_attacker_signer(monkeypatch):
    _stub_tdx(monkeypatch)
    result = verify_from_receipt(_receipt(ATTACKER), offline=True, require_gpu=False)
    assert result.model_identity.status == "FAILED"
    assert result.overall_status == "FAILED"


def test_composite_does_not_bind_to_unverified_quote(monkeypatch):
    """REPORTDATA from a quote that failed verification is attacker-controlled."""
    _stub_tdx(monkeypatch, status="FAILED")
    result = verify_from_receipt(_receipt(), offline=True, require_gpu=False)
    assert result.model_identity.status == "FAILED"
    assert result.overall_status == "FAILED"


def test_unsigned_claim_fails_composite(monkeypatch):
    """Hashes with no signature are an unauthenticated output claim."""
    _stub_tdx(monkeypatch)
    receipt = _receipt()
    receipt.ecdsa_signature = ""
    receipt.message_signer = ""
    result = verify_from_receipt(receipt, offline=True)
    assert result.overall_status == "FAILED"


def test_genuine_receipt_signer_is_unbound_without_tls_fingerprint():
    """The real receipt's REPORTDATA hides the signer behind a hash that needs the TLS fingerprint."""
    receipt = from_file(FIXTURES_DIR / "real_ollm_request.json")
    result = verify_from_receipt(receipt, offline=True)
    assert result.tdx.status == "VERIFIED"
    assert result.model_identity.addresses_match is True
    assert result.model_identity.signer_bound_to_report is False
    assert result.overall_status == "FAILED"


def test_resigned_genuine_receipt_is_rejected():
    """V22 end to end on the genuine receipt: replace the claim and re-sign with an attacker key."""
    receipt = from_file(FIXTURES_DIR / "real_ollm_request.json")
    receipt.request_hash = REQ_HASH
    receipt.response_hash = hashlib.sha256(b'{"output":"attacker-chosen output"}').hexdigest()
    receipt.signed_model = "protected-model"
    message = f"{receipt.signed_model}:{receipt.request_hash}:{receipt.response_hash}"
    receipt.ecdsa_signature = _sign(ATTACKER, message)
    receipt.message_signer = ATTACKER.address
    # Even handing the verifier a fingerprint cannot make an attacker key bind.
    result = verify_from_receipt(receipt, offline=True, tls_cert_fingerprint="ab" * 32)
    assert result.model_identity.status == "FAILED"
    assert result.overall_status == "FAILED"

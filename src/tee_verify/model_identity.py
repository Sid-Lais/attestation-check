"""Model identity verification (Phase 3).

Verifies that a response was signed by the signing key that the *hardware*
attested to. Two things must both hold:

1. The signature covers the claimed request and response (EIP-191 recovery).
2. The recovered signer address is bound to the authenticated TDX REPORTDATA.

Step 2 is what makes the signature mean anything: the receipt's own
``message_signer`` is untrusted, and anyone can sign any claim with a key of
their own. Only a signer committed to in the verified quote's REPORTDATA is
the attested model identity.
"""

from __future__ import annotations

import hashlib
import logging
import re
from typing import List, Optional, Tuple

from eth_account import Account
from eth_account.messages import encode_defunct

from tee_verify.models import ModelIdentityVerificationResult

logger = logging.getLogger(__name__)

_ADDRESS_RE = re.compile(r"^0x[0-9a-f]{40}$")
_SIGNATURE_RE = re.compile(r"^0x[0-9a-f]{130}$")
_HEX_RE = re.compile(r"^(?:[0-9a-f]{2})+$")

BINDING_PADDED_ADDRESS = "REPORTDATA[0:32] = address zero-padded"
BINDING_TLS_HASH = "REPORTDATA[0:32] = SHA256(address || tls_cert_fingerprint)"


def verify_model_identity(
    report_data: str,
    ecdsa_signature: str,
    message_signer: str,
    request_body: str = "",
    response_body: str = "",
    message_text: str = "",
    signed_model: str = "",
    tls_cert_fingerprint: str = "",
) -> ModelIdentityVerificationResult:
    """Verify the model output signature and its binding to the TDX report.

    Args:
        report_data: 64-byte REPORTDATA (128 hex chars) of a *verified* TDX
            quote. The caller must only pass REPORTDATA from a quote whose
            verification succeeded.
        ecdsa_signature: 0x-prefixed 65-byte signature over the output claim.
        message_signer: Signer address declared by the receipt (untrusted; it
            must equal the recovered signer AND be bound to ``report_data``).
        request_body: Raw request body. If given, hashes are recomputed from it.
        response_body: Raw response body. If given, hashes are recomputed from it.
        message_text: Signed message text reconstructed from receipt hashes
            ("[model:]sha256(request):sha256(response)").
        signed_model: Model name for the 3-part message format.
        tls_cert_fingerprint: Hex SHA-256 of the serving TLS certificate SPKI,
            for report data contracts that include it.

    Returns:
        ModelIdentityVerificationResult. ``VERIFIED`` only when the signature
        covers the claim *and* the signer is bound to ``report_data``.
    """
    if not ecdsa_signature or not message_signer:
        return ModelIdentityVerificationResult(
            status="SKIPPED",
            error="No signature or signer in attestation",
        )

    declared = _normalize_hex(message_signer)
    try:
        return _verify_model_identity(
            report_data, ecdsa_signature, declared, request_body, response_body,
            message_text, signed_model, tls_cert_fingerprint,
        )
    except Exception as e:
        logger.exception("Model identity verification failed: %s", e)
        return ModelIdentityVerificationResult(
            status="FAILED",
            declared_address=declared,
            error=str(e),
        )


def _verify_model_identity(
    report_data: str,
    ecdsa_signature: str,
    declared: str,
    request_body: str,
    response_body: str,
    message_text: str,
    signed_model: str,
    tls_cert_fingerprint: str,
) -> ModelIdentityVerificationResult:
    def fail(error: str, **kw) -> ModelIdentityVerificationResult:
        return ModelIdentityVerificationResult(
            status="FAILED", declared_address=declared, error=error, **kw
        )

    sig = _normalize_hex(ecdsa_signature)
    if not _ADDRESS_RE.match(declared):
        return fail("Declared signer is not a 20-byte Ethereum address")
    if not _SIGNATURE_RE.match(sig):
        return fail("Signature is not a 65-byte hex ECDSA signature")

    texts, error = _claim_messages(request_body, response_body, message_text, signed_model)
    if error:
        return fail(error)
    if not texts:
        return fail("No request/response claim to verify the signature against")

    candidates = _build_candidates(texts)
    recovery = _recover_signer(candidates, sig, declared)
    if recovery is None:
        return fail("Signature could not be recovered", formats_tried=len(candidates))
    label, attempts, recovered = recovery
    if not label:
        return fail(
            f"Tried {attempts} signing formats; none recovers the declared signer",
            signer_address=recovered or "", formats_tried=attempts,
        )

    scheme = bind_signer_to_report_data(report_data, recovered, tls_cert_fingerprint)
    if scheme is None:
        return fail(
            "Signer is not bound to the attested TDX REPORTDATA: the quote does not commit to this "
            "signing key (supply the TLS certificate fingerprint if the provider binds it)",
            signer_address=recovered, addresses_match=True,
            detected_format=label, formats_tried=attempts,
        )

    return ModelIdentityVerificationResult(
        status="VERIFIED",
        signer_address=recovered,
        declared_address=declared,
        addresses_match=True,
        signer_bound_to_report=True,
        binding_scheme=scheme,
        detected_format=label,
        formats_tried=attempts,
    )


def bind_signer_to_report_data(
    report_data: str, signer_address: str, tls_cert_fingerprint: str = ""
) -> Optional[str]:
    """Check that REPORTDATA[0:32] commits to ``signer_address``.

    Recognized contracts (the address is the 20-byte ECDSA signer):
      * address zero-padded on the right to 32 bytes;
      * SHA-256(address || tls_cert_fingerprint), fingerprint being the raw
        32-byte SHA-256 of the TLS certificate SPKI.

    Any other layout is unrecognized and therefore not bound (fail closed).

    Returns the matching contract's label, or None.
    """
    rd = _normalize_hex(report_data)
    if rd.startswith("0x"):
        rd = rd[2:]
    signer = _normalize_hex(signer_address)
    if len(rd) != 128 or not _HEX_RE.match(rd) or not _ADDRESS_RE.match(signer):
        return None

    identity = bytes.fromhex(rd[:64])
    addr = bytes.fromhex(signer[2:])

    if identity == addr + bytes(32 - len(addr)):
        return BINDING_PADDED_ADDRESS

    fp = _normalize_hex(tls_cert_fingerprint)
    if fp.startswith("0x"):
        fp = fp[2:]
    if fp:
        if len(fp) != 64 or not _HEX_RE.match(fp):
            return None
        if identity == hashlib.sha256(addr + bytes.fromhex(fp)).digest():
            return BINDING_TLS_HASH
    return None


def _claim_messages(
    request_body: str, response_body: str, message_text: str, signed_model: str
) -> Tuple[List[str], Optional[str]]:
    """Return the message texts the signature may cover, each naming request AND response.

    Bodies, when supplied, are authoritative: hashes are recomputed from them
    and must agree with any receipt-declared message.
    """
    if request_body and response_body:
        req = hashlib.sha256(request_body.encode()).hexdigest()
        resp = hashlib.sha256(response_body.encode()).hexdigest()
        texts = [f"{req}:{resp}"]
        if signed_model:
            texts.append(f"{signed_model}:{req}:{resp}")
        if message_text and message_text not in texts:
            return [], "Receipt hashes do not match the supplied request/response bodies"
        return texts, None
    if request_body or response_body:
        return [], "Both --request-body and --response-body are required"
    return ([message_text] if message_text else []), None


def _build_candidates(texts: List[str]) -> list:
    """Build (label, strategy, data) candidates. Each commits to a full request+response claim."""
    candidates = []
    for text in texts:
        digest = _keccak256(text.encode())
        candidates += [
            ("EIP-191 text of signed message", "eip191_text", text),
            ("EIP-191 keccak256 of signed message", "eip191_keccak", digest),
            ("raw keccak256 of signed message", "raw_hash", digest),
        ]
    return candidates


def _recover_signer(candidates: list, signature: str, declared: str) -> Optional[tuple]:
    """Return (label, attempts, recovered) for the first format that recovers ``declared``.

    If no format does, returns the first format's recovered address (for the
    error report) with label "" so callers can tell it from a match.
    """
    attempts = 0
    first = None
    for label, strategy, data in candidates:
        attempts += 1
        recovered = _try_recover(strategy, data, signature)
        recovered = recovered.lower() if recovered else None
        if first is None:
            first = recovered
        if recovered == declared:
            return label, attempts, recovered
    return ("", attempts, first) if first else None


def _try_recover(strategy: str, data, signature: str) -> Optional[str]:
    """Attempt signature recovery for a single (strategy, data) pair."""
    try:
        if strategy == "eip191_text":
            return Account.recover_message(encode_defunct(text=data), signature=signature)
        if strategy == "eip191_keccak":
            return Account.recover_message(encode_defunct(primitive=data), signature=signature)
        if strategy == "raw_hash":
            return Account._recover_hash(data, signature=signature)
    except Exception as e:
        logger.debug("Recovery failed [%s]: %s", strategy, type(e).__name__)
    return None


def _normalize_hex(value: str) -> str:
    value = (value or "").strip().lower()
    if value and not value.startswith("0x") and _HEX_RE.match(value):
        return "0x" + value
    return value


def _keccak256(data: bytes) -> bytes:
    from eth_hash.auto import keccak
    return keccak(data)

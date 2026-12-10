"""Main verification orchestrator for composite TEE attestation."""

from __future__ import annotations

import logging
from typing import List, Optional

from tee_verify.binding import verify_nonce_binding
from tee_verify.model_identity import verify_model_identity
from tee_verify.models import (CompositeVerificationResult,
                               ModelIdentityVerificationResult,
                               NvidiaGPUVerificationResult, OLLMReceipt,
                               TDXVerificationResult, VerificationPolicy)
from tee_verify.nvidia.verifier import verify_gpu
from tee_verify.tdx.verifier import verify_tdx_quote

logger = logging.getLogger(__name__)


def verify_composite(
    tdx_quote_hex: Optional[str] = None,
    nvidia_certs: Optional[List[str]] = None,
    nvidia_evidences: Optional[List[str]] = None,
    nvidia_architecture: str = "HOPPER",
    offline: bool = False,
    policy: Optional[VerificationPolicy] = None,
    require_gpu: bool = False,
) -> CompositeVerificationResult:
    """Run full composite TEE attestation verification.

    Args:
        tdx_quote_hex: Hex-encoded TDX DCAP Quote v4.
        nvidia_certs: List of base64-encoded GPU certificate chains.
        nvidia_evidences: List of base64-encoded GPU evidence blobs.
        nvidia_architecture: GPU architecture name.
        offline: If True, skip online checks (PCS collateral, OCSP, RIM).
        policy: Expected nonce / measurements; any mismatch fails the result.
        require_gpu: Fail unless TDX and at least one GPU are present and verified.

    Returns:
        CompositeVerificationResult with all verification results.
    """
    tdx_result = None
    nvidia_results: List[NvidiaGPUVerificationResult] = []
    nonce_binding_valid = False
    errors: List[str] = []
    policy = policy or VerificationPolicy()

    # Step 1: Verify TDX quote
    if tdx_quote_hex:
        logger.info("Verifying Intel TDX quote...")
        tdx_result = verify_tdx_quote(tdx_quote_hex, offline=offline, allow_debug=policy.allow_debug)
        logger.info("TDX verification: %s", tdx_result.status)

    # Step 2: Verify NVIDIA GPUs. Certificates and evidence must pair up exactly;
    # silently dropping an unmatched blob would hide a GPU from the verdict.
    if bool(nvidia_certs) != bool(nvidia_evidences) or (
        nvidia_certs and len(nvidia_certs) != len(nvidia_evidences)
    ):
        errors.append(
            "NVIDIA certificate chains and evidence blobs do not pair up "
            f"({len(nvidia_certs or [])} certificates, {len(nvidia_evidences or [])} evidence)"
        )
    elif nvidia_certs and nvidia_evidences:
        gpu_count = len(nvidia_certs)
        logger.info("Verifying %d NVIDIA GPU attestations...", gpu_count)
        for i in range(gpu_count):
            gpu_result = verify_gpu(
                cert_data=nvidia_certs[i],
                evidence_data=nvidia_evidences[i],
                gpu_index=i,
                architecture=nvidia_architecture,
                offline=offline,
            )
            nvidia_results.append(gpu_result)
            logger.info("GPU %d verification: %s", i, gpu_result.status)

    # Step 3: Session binding check
    if tdx_result and nvidia_results:
        nonce_binding_valid, binding_detail = verify_nonce_binding(
            tdx_result, nvidia_results
        )
        logger.info("Session binding: %s - %s", nonce_binding_valid, binding_detail)

    if require_gpu and not (tdx_result and nvidia_results):
        errors.append("Both TDX and NVIDIA GPU evidence are required")
    errors += _policy_errors(policy, tdx_result, nvidia_results)

    # Determine overall status
    overall = "FAILED" if errors else _compute_overall_status(
        tdx_result, nvidia_results, nonce_binding_valid
    )

    return CompositeVerificationResult(
        overall_status=overall,
        tdx=tdx_result,
        nvidia_gpus=nvidia_results,
        nonce_binding_valid=nonce_binding_valid,
        errors=errors,
    )


def verify_from_receipt(
    receipt: OLLMReceipt,
    offline: bool = False,
    request_body: str = "",
    response_body: str = "",
    tls_cert_fingerprint: str = "",
    policy: Optional[VerificationPolicy] = None,
    require_gpu: bool = True,
) -> CompositeVerificationResult:
    """Run verification from a parsed OLLM receipt.

    Any output claim in the receipt (signature, signer, hashes) or supplied
    bodies must verify, including binding of the signer to the authenticated
    TDX REPORTDATA; otherwise the composite result is FAILED.

    Args:
        receipt: Parsed OLLM attestation receipt.
        offline: If True, skip online checks.
        request_body / response_body: Raw bodies to check the claim against.
        tls_cert_fingerprint: Hex SHA-256 of the serving TLS certificate SPKI
            (overrides the receipt's own value) for providers that bind it
            into REPORTDATA.
        policy: Expected nonce / measurements; any mismatch fails the result.
        require_gpu: Receipts are expected to carry TDX and GPU evidence;
            stripping the GPU evidence must not yield a passing result.

    Returns:
        CompositeVerificationResult.
    """
    result = verify_composite(
        tdx_quote_hex=receipt.tdx_quote_hex or None,
        nvidia_certs=receipt.gpu_certificates or None,
        nvidia_evidences=receipt.gpu_evidences or None,
        nvidia_architecture=receipt.nvidia_architecture or "HOPPER",
        offline=offline,
        policy=policy,
        require_gpu=require_gpu,
    )

    claims_output = bool(
        receipt.ecdsa_signature or receipt.message_signer
        or receipt.request_hash or receipt.response_hash
        or request_body or response_body
    )
    if not claims_output:
        return result

    logger.info("Verifying model identity signature...")
    # Only REPORTDATA from a quote that passed verification is authenticated.
    tdx = result.tdx
    if tdx is None or tdx.status not in ("VERIFIED", "TCB_OUT_OF_DATE"):
        model_identity = ModelIdentityVerificationResult(
            status="FAILED",
            declared_address=receipt.message_signer,
            error="No verified TDX quote: output signer cannot be bound to the hardware identity",
        )
    else:
        # Format: "model:request_hash:response_hash" (3-part) or "request_hash:response_hash".
        message_text = ""
        if receipt.request_hash and receipt.response_hash:
            if receipt.signed_model:
                message_text = f"{receipt.signed_model}:{receipt.request_hash}:{receipt.response_hash}"
            else:
                message_text = f"{receipt.request_hash}:{receipt.response_hash}"
        model_identity = verify_model_identity(
            report_data=tdx.report_data,
            ecdsa_signature=receipt.ecdsa_signature,
            message_signer=receipt.message_signer,
            request_body=request_body,
            response_body=response_body,
            message_text=message_text,
            signed_model=receipt.signed_model,
            tls_cert_fingerprint=tls_cert_fingerprint or receipt.tls_cert_fingerprint,
        )
    result.model_identity = model_identity
    logger.info("Model identity verification: %s", model_identity.status)

    # A claim that is not positively verified (including SKIPPED: a hash or
    # body with no usable signature) fails the whole verdict.
    if model_identity.status != "VERIFIED":
        result.overall_status = "FAILED"

    return result


def _policy_errors(
    policy: VerificationPolicy,
    tdx: Optional[TDXVerificationResult],
    gpus: List[NvidiaGPUVerificationResult],
) -> List[str]:
    """Compare verified evidence against the relying party's expectations."""
    errors: List[str] = []

    def norm(value: str) -> str:
        return value.lower().removeprefix("0x")

    wants_tdx = (
        policy.expected_nonce or policy.expected_mrtd or policy.expected_mrconfigid
        or policy.expected_rtmr
    )
    if wants_tdx and (tdx is None or tdx.status == "FAILED"):
        return ["Policy requires a verified TDX quote"]
    if tdx is not None and wants_tdx:
        if policy.expected_nonce and norm(policy.expected_nonce) != tdx.nonce:
            errors.append("TDX nonce does not match the expected nonce")
        if policy.expected_mrtd and norm(policy.expected_mrtd) != tdx.mrtd:
            errors.append("MRTD does not match the expected value")
        if policy.expected_mrconfigid and norm(policy.expected_mrconfigid) != tdx.mrconfigid:
            errors.append("MRCONFIGID does not match the expected value")
        for index, expected in policy.expected_rtmr.items():
            if not 0 <= index < len(tdx.rtmr) or norm(expected) != tdx.rtmr[index]:
                errors.append(f"RTMR[{index}] does not match the expected value")
    if policy.expected_nonce:
        for gpu in gpus:
            if gpu.nonce != norm(policy.expected_nonce):
                errors.append(f"GPU {gpu.gpu_index} nonce does not match the expected nonce")
    return errors


def _compute_overall_status(
    tdx: Optional[TDXVerificationResult],
    gpus: List[NvidiaGPUVerificationResult],
    nonce_ok: bool,
) -> str:
    """Compute the composite verification status."""
    has_tdx = tdx is not None
    has_gpus = len(gpus) > 0

    if not has_tdx and not has_gpus:
        return "FAILED"

    # Check TDX
    if has_tdx and tdx.status == "FAILED":
        return "FAILED"

    # Check all GPUs
    if has_gpus:
        failed_gpus = [g for g in gpus if g.status == "FAILED"]
        if failed_gpus:
            return "FAILED"

    # Check binding (only if both TDX and GPU present)
    if has_tdx and has_gpus and not nonce_ok:
        return "FAILED"

    # TCB out of date is a warning, not failure
    if has_tdx and tdx.status == "TCB_OUT_OF_DATE":
        return "TCB_OUT_OF_DATE"

    return "VERIFIED"

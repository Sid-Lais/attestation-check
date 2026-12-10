"""NVIDIA GPU attestation verification logic."""

from __future__ import annotations

import logging
from typing import Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from tee_verify.models import NvidiaEvidence, NvidiaGPUVerificationResult
from tee_verify.nvidia.ocsp import check_chain_ocsp
from tee_verify.nvidia.parser import parse_cert_chain, parse_evidence
from tee_verify.nvidia.rim import RIMError, fetch_rim, fetch_vbios_rim, validate_measurements
from tee_verify.pki import ChainError, load_pinned_roots, verify_chain

logger = logging.getLogger(__name__)

_NVIDIA_ROOT_CA_FILE = "nvidia_root_ca.pem"


def verify_gpu(
    cert_data: str | bytes,
    evidence_data: str | bytes,
    gpu_index: int = 0,
    architecture: str = "HOPPER",
    offline: bool = False,
) -> NvidiaGPUVerificationResult:
    """Verify a single NVIDIA GPU's attestation evidence.

    Args:
        cert_data: Base64-encoded certificate chain.
        evidence_data: Base64-encoded SPDM evidence.
        gpu_index: Index of the GPU (0-based).
        architecture: GPU architecture name.
        offline: If True, skip OCSP checks.

    Returns:
        NvidiaGPUVerificationResult with verification status.
    """
    try:
        return _verify_gpu(cert_data, evidence_data, gpu_index, architecture, offline)
    except Exception as e:
        logger.warning("NVIDIA GPU %d verification failed: %s", gpu_index, e)
        return NvidiaGPUVerificationResult(
            status="FAILED",
            gpu_index=gpu_index,
            architecture=architecture,
            error=str(e),
        )


def _verify_gpu(
    cert_data: str | bytes,
    evidence_data: str | bytes,
    gpu_index: int,
    architecture: str,
    offline: bool,
) -> NvidiaGPUVerificationResult:
    """Internal GPU verification implementation."""
    # Step 1: Parse certificate chain
    certs = parse_cert_chain(cert_data)

    # Step 2: Verify certificate chain against the pinned NVIDIA roots
    # (includes validity periods and CA constraints)
    chain_valid, chain_error = _verify_cert_chain(certs)
    if not chain_valid:
        # Do not touch the network (OCSP/RIM) on behalf of an untrusted chain:
        # its AIA URLs are attacker-controlled.
        return _failed(gpu_index, architecture, chain_error)

    # Step 3: Parse evidence (strict: raises on malformed or inconsistent data)
    evidence = parse_evidence(evidence_data)

    # Step 4: Verify evidence signature using the device cert public key. This
    # authenticates the measurements and the nonce (request and response).
    sig_valid, sig_error = _verify_evidence_signature(evidence, certs[0])
    if not sig_valid:
        return _failed(gpu_index, architecture, f"Evidence signature: {sig_error}", cert_chain_valid=True)
    if not evidence.records:
        return _failed(
            gpu_index, architecture, "Evidence contains no firmware measurements",
            cert_chain_valid=True, evidence_signature_valid=True,
        )

    # Step 5: OCSP revocation of the CA chain. Online mode is a request for
    # revocation and RIM assurance, so inability to obtain it is a failure.
    ocsp_status = "skipped (offline)"
    if not offline:
        results = check_chain_ocsp(certs)
        statuses = [r[0] for r in results]
        if "revoked" in statuses:
            ocsp_status = "revoked"
        elif not statuses:
            ocsp_status = "skipped (no intermediates)"
        elif all(st == "good" for st in statuses):
            ocsp_status = "good"
        else:
            ocsp_status = "error: " + "; ".join(r[1] for r in results if r[0] != "good")

    # Steps 6-7: driver and VBIOS RIMs, authenticated by NVIDIA's XML signature.
    rim_valid, rim_status, rim_mismatches = None, "skipped (offline)", 0
    vbios_rim_valid, vbios_rim_status, vbios_rim_mismatches = None, "skipped (offline)", 0
    if not offline:
        rim_valid, rim_status, rim_mismatches = _check_rim(
            lambda: fetch_rim(certs, evidence.opaque_fields), evidence.records, gpu_index, "Driver"
        )
        vbios_rim_valid, vbios_rim_status, vbios_rim_mismatches = _check_rim(
            lambda: fetch_vbios_rim(evidence.opaque_fields), evidence.records, gpu_index, "VBIOS"
        )

    # Determine overall status (chain, signature and measurements already passed)
    status = "VERIFIED"
    error = None
    if ocsp_status == "revoked":
        status, error = "FAILED", "Certificate has been revoked"
    elif ocsp_status.startswith("error"):
        status, error = "FAILED", f"OCSP: {ocsp_status[7:]}"
    elif rim_status.startswith("error"):
        status, error = "FAILED", f"Driver RIM: {rim_status[7:]}"
    elif rim_valid is False:
        status = "FAILED"
        error = f"Driver RIM validation failed: {rim_mismatches} measurement mismatch(es)"
    elif vbios_rim_status.startswith("error"):
        status, error = "FAILED", f"VBIOS RIM: {vbios_rim_status[7:]}"
    elif vbios_rim_valid is False:
        status = "FAILED"
        error = f"VBIOS RIM validation failed: {vbios_rim_mismatches} measurement mismatch(es)"

    return NvidiaGPUVerificationResult(
        status=status,
        gpu_index=gpu_index,
        architecture=architecture,
        cert_chain_valid=True,
        ocsp_status=ocsp_status,
        evidence_signature_valid=True,
        # Authenticated by the device signature under a pinned chain.
        nonce=evidence.nonce,
        measurement_count=len(evidence.records),
        rim_valid=rim_valid,
        rim_status=rim_status,
        rim_mismatches=rim_mismatches,
        vbios_rim_valid=vbios_rim_valid,
        vbios_rim_status=vbios_rim_status,
        vbios_rim_mismatches=vbios_rim_mismatches,
        error=error,
    )


def _check_rim(fetch, records: list, gpu_index: int, label: str):
    """Fetch an authenticated RIM and compare. Returns (valid, status, mismatches)."""
    try:
        rim = fetch()
    except RIMError as e:
        logger.warning("GPU %d %s RIM error: %s", gpu_index, label, e)
        return None, f"error: {e}", 0
    ok, mismatches = validate_measurements(records, rim)
    if ok:
        covered = sum(1 for r in records if r.get("index") in {i + 1 for i in rim})
        return True, f"pass ({covered} measurements matched)", 0
    if not mismatches:
        return None, "error: no evidence measurement is covered by the RIM", 0
    logger.warning("GPU %d %s RIM: %d mismatch(es)", gpu_index, label, len(mismatches))
    return False, f"fail ({len(mismatches)} mismatch(es))", len(mismatches)


def _failed(
    gpu_index: int,
    architecture: str,
    error: Optional[str],
    cert_chain_valid: bool = False,
    evidence_signature_valid: bool = False,
) -> NvidiaGPUVerificationResult:
    """Result for a GPU that failed a mandatory check. Carries no nonce."""
    return NvidiaGPUVerificationResult(
        status="FAILED",
        gpu_index=gpu_index,
        architecture=architecture,
        cert_chain_valid=cert_chain_valid,
        evidence_signature_valid=evidence_signature_valid,
        error=error,
    )


def _verify_cert_chain(
    certs: list[x509.Certificate],
) -> tuple[bool, Optional[str]]:
    """Verify the GPU certificate chain ([device, ICAs..., root]) against pinned roots."""
    try:
        verify_chain(certs, load_pinned_roots(_NVIDIA_ROOT_CA_FILE))
    except ChainError as e:
        return False, f"Certificate chain: {e}"
    return True, None


def _verify_evidence_signature(
    evidence: NvidiaEvidence,
    device_cert: x509.Certificate,
) -> tuple[bool, Optional[str]]:
    """Verify the SPDM evidence signature using the device certificate.

    The signature is ECDSA-P384 over the measurement records + nonce.
    """
    if not evidence.signature or not evidence.raw_signed_data:
        return False, "No signature or signed data in evidence"

    try:
        pub_key = device_cert.public_key()
        if not isinstance(pub_key, ec.EllipticCurvePublicKey):
            return False, "Device certificate does not have an EC public key"

        # The signature is raw r||s (each 48 bytes for P-384)
        sig_bytes = evidence.signature
        if len(sig_bytes) == 96:
            r = int.from_bytes(sig_bytes[:48], "big")
            s = int.from_bytes(sig_bytes[48:], "big")
            der_sig = utils.encode_dss_signature(r, s)
        elif len(sig_bytes) == 64:
            # P-256 fallback
            r = int.from_bytes(sig_bytes[:32], "big")
            s = int.from_bytes(sig_bytes[32:], "big")
            der_sig = utils.encode_dss_signature(r, s)
        else:
            return False, f"Unexpected signature length: {len(sig_bytes)}"

        pub_key.verify(
            der_sig,
            evidence.raw_signed_data,
            ec.ECDSA(hashes.SHA384()),
        )
        return True, None

    except InvalidSignature:
        return False, "Evidence ECDSA signature is invalid"
    except Exception as e:
        return False, f"Evidence signature verification error: {e}"

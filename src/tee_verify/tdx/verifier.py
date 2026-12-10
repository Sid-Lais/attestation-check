"""Intel TDX attestation verification logic."""

from __future__ import annotations

import hashlib
import logging
from datetime import datetime
from typing import Optional

import requests
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from tee_verify.models import TDXVerificationResult
from tee_verify.pki import ChainError, load_pinned_roots, verify_chain
from tee_verify.tdx import collateral, pcs
from tee_verify.tdx.parser import parse_quote

logger = logging.getLogger(__name__)

_INTEL_ROOT_CA_FILE = "intel_root_ca.pem"

_TEE_TYPE_TDX = 0x81
_ATT_KEY_ECDSA_P256 = 2

# SGX report body layout (QE report, 384 bytes)
_QE_REPORT_SIZE = 384
_QE_ATTRIBUTES_OFF = 48
_QE_MRSIGNER_OFF = 128
_QE_ISVPRODID_OFF = 256
_QE_REPORT_DATA_OFF = 320

# Intel's production TDX Quoting Enclave signer and product ID
# (matches the "TD_QE" enclave identity published by Intel PCS).
_INTEL_TDX_QE_MRSIGNER = bytes.fromhex(
    "dc9e2a7c6f948f17474e34a7fc43ed030f7c1563f1babddf6340c82e0e54a8c5"
)
_TDX_QE_ISVPRODID = 2


def verify_tdx_quote(
    quote_data: str | bytes,
    offline: bool = False,
    allow_debug: bool = False,
) -> TDXVerificationResult:
    """Verify an Intel TDX DCAP Quote v4.

    Online verification additionally requires current Intel collateral: PCK
    CRLs, a signed TCB info and a signed QE identity. Any failure to obtain or
    validate it makes the result FAILED rather than silently skipping.

    Args:
        quote_data: Hex string or raw bytes of the TDX quote.
        offline: If True, skip the online collateral checks (TCB status, QE
            identity, revocation). Offline results prove provenance only.
        allow_debug: Accept a TD launched in debug mode (its memory is
            readable by the host, so it is rejected by default).

    Returns:
        TDXVerificationResult with verification status and extracted fields.
    """
    try:
        return _verify(quote_data, offline, allow_debug)
    except Exception as e:
        logger.warning("TDX verification failed: %s", e)
        return TDXVerificationResult(
            status="FAILED",
            error=str(e),
        )


def _verify(quote_data: str | bytes, offline: bool, allow_debug: bool) -> TDXVerificationResult:
    """Internal verification implementation.

    The quote is only trusted once the whole DCAP binding holds:

      Intel SGX Root CA (pinned) -> PCK chain -> PCK signs the QE report ->
      QE report_data commits to the attestation key -> attestation key signs
      the TD report. A self-signed quote body proves nothing on its own.
    """
    quote = parse_quote(quote_data)

    rtmr = [quote.rtmr0, quote.rtmr1, quote.rtmr2, quote.rtmr3]
    # The REPORT_DATA field is 64 bytes (128 hex chars):
    #   - First 32 bytes: application-specific data (e.g., model signing key binding)
    #   - Second 32 bytes: session nonce (used for GPU attestation binding)
    nonce = quote.report_data[64:128]  # second 32 bytes = session nonce

    pck_certs: list[x509.Certificate] = []
    failure = _check_quote_provenance(quote, pck_certs)

    if not failure and not allow_debug and int(quote.td_attributes[:2], 16) & 0x01:
        failure = "TD is running in debug mode"

    tcb_status = "Unknown (offline)"
    status = "FAILED" if failure else "VERIFIED"
    if not failure and not offline:
        try:
            tcb_status = _check_collateral(quote, pck_certs)
        except (collateral.CollateralError, requests.RequestException, ValueError) as e:
            failure = f"Intel collateral: {e}"
            status, tcb_status = "FAILED", "Unknown (error)"
        else:
            if tcb_status == "Revoked":
                status, failure = "FAILED", "TCB status is Revoked"
            elif tcb_status not in ("UpToDate", "SWHardeningNeeded"):
                status = "TCB_OUT_OF_DATE"

    ppid = _ppid(pck_certs[0]) if pck_certs else ""

    return TDXVerificationResult(
        status=status,
        mrtd=quote.mrtd,
        mrseam=quote.mrseam,
        mrconfigid=quote.mrconfigid,
        mrowner=quote.mrowner,
        mrownerconfig=quote.mrownerconfig,
        rtmr=rtmr,
        report_data=quote.report_data,
        nonce=nonce,
        user_data=quote.user_data,
        ppid=ppid,
        tee_tcb_svn=quote.tee_tcb_svn,
        tcb_status=tcb_status,
        error=failure,
    )


def _check_quote_provenance(quote, pck_certs: list) -> Optional[str]:
    """Run every check anchoring the quote to Intel. Returns an error or None.

    Parsed PCK certificates are appended to ``pck_certs`` as a side effect.
    """
    if quote.tee_type != _TEE_TYPE_TDX:
        return f"Not a TDX quote (tee_type=0x{quote.tee_type:x})"
    if quote.attest_key_type != _ATT_KEY_ECDSA_P256:
        return f"Unsupported attestation key type {quote.attest_key_type}"

    if not quote.pck_cert_chain:
        return "No PCK certificate chain in quote"
    pck_certs.extend(_parse_pck_certs(quote.pck_cert_chain))
    if len(pck_certs) != len(quote.pck_cert_chain):
        return "Failed to parse PCK certificates"

    try:
        verify_chain(pck_certs, load_pinned_roots(_INTEL_ROOT_CA_FILE))
    except ChainError as e:
        return f"PCK certificate chain: {e}"

    ok, err = _verify_qe_report(quote, pck_certs[0])
    if not ok:
        return f"QE report: {err}"

    ok, err = _verify_quote_signature(quote)
    if not ok:
        return f"Quote signature: {err}"
    return None


def _verify_qe_report(quote, pck_leaf: x509.Certificate) -> tuple[bool, Optional[str]]:
    """Authenticate the QE report and its binding to the attestation key."""
    report = quote.qe_report
    if len(report) != _QE_REPORT_SIZE or len(quote.qe_report_signature) != 64:
        return False, "Malformed QE report or signature"

    # The PCK (rooted in Intel's CA) must have signed the QE report.
    pck_key = pck_leaf.public_key()
    if not isinstance(pck_key, ec.EllipticCurvePublicKey) or pck_key.curve.name != "secp256r1":
        return False, "PCK certificate does not carry a P-256 key"
    try:
        sig = quote.qe_report_signature
        der = utils.encode_dss_signature(
            int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
        )
        pck_key.verify(der, report, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False, "QE report signature is not valid under the PCK"

    # QE report_data = SHA256(attestation key || QE auth data) || 32 zero bytes
    qe_report_data = report[_QE_REPORT_DATA_OFF:]
    expected = hashlib.sha256(quote.attest_pub_key + quote.qe_auth_data).digest()
    if qe_report_data != expected + bytes(32):
        return False, "Attestation key is not bound to the QE report"

    # The report must come from Intel's TDX Quoting Enclave, not an arbitrary
    # enclave on a genuine platform.
    attributes = report[_QE_ATTRIBUTES_OFF : _QE_ATTRIBUTES_OFF + 16]
    if attributes[0] & 0x02:
        return False, "QE is a debug enclave"
    mrsigner = report[_QE_MRSIGNER_OFF : _QE_MRSIGNER_OFF + 32]
    if mrsigner != _INTEL_TDX_QE_MRSIGNER:
        return False, "QE MRSIGNER is not Intel's Quoting Enclave signer"
    isv_prod_id = int.from_bytes(report[_QE_ISVPRODID_OFF : _QE_ISVPRODID_OFF + 2], "little")
    if isv_prod_id != _TDX_QE_ISVPRODID:
        return False, f"Unexpected QE ISVPRODID {isv_prod_id}"
    return True, None


def _parse_pck_certs(cert_chain: list[bytes]) -> list[x509.Certificate]:
    """Parse PEM-encoded certificate bytes into x509 objects."""
    certs = []
    for cert_pem in cert_chain:
        try:
            cert = x509.load_pem_x509_certificate(cert_pem)
            certs.append(cert)
        except Exception as e:
            logger.warning("Failed to parse certificate: %s", e)
    return certs


def _verify_quote_signature(quote) -> tuple[bool, Optional[str]]:
    """Verify the ECDSA-P256 signature over the quote header + TD body.

    The signature is made with the attestation key, which is only meaningful
    once ``_verify_qe_report`` has bound that key to Intel's PCK chain.
    """
    try:
        # The signed data is header (48 bytes) + TD body (584 bytes)
        signed_data = quote.raw_header + quote.raw_td_body

        # Parse the attestation public key (64 bytes = x || y, each 32 bytes)
        pub_key_bytes = quote.attest_pub_key
        if len(pub_key_bytes) != 64:
            return False, f"Invalid attestation public key length: {len(pub_key_bytes)}"

        pub_key = ec.EllipticCurvePublicNumbers(
            x=int.from_bytes(pub_key_bytes[:32], "big"),
            y=int.from_bytes(pub_key_bytes[32:], "big"),
            curve=ec.SECP256R1(),
        ).public_key()

        # The signature is r || s, each 32 bytes
        sig_bytes = quote.signature
        if len(sig_bytes) != 64:
            return False, f"Invalid signature length: {len(sig_bytes)}"

        der_sig = utils.encode_dss_signature(
            int.from_bytes(sig_bytes[:32], "big"), int.from_bytes(sig_bytes[32:], "big")
        )
        pub_key.verify(der_sig, signed_data, ec.ECDSA(hashes.SHA256()))
        return True, None

    except InvalidSignature:
        return False, "ECDSA signature is invalid"
    except Exception as e:
        return False, str(e)


def _ppid(pck: x509.Certificate) -> str:
    """Platform Provisioning ID from the PCK SGX extension, or "" if unavailable."""
    try:
        return collateral.parse_pck_sgx_extension(pck)["ppid"]
    except collateral.CollateralError:
        return ""


def _check_collateral(
    quote, pck_certs: list[x509.Certificate], at: Optional[datetime] = None
) -> str:
    """Fetch and verify Intel collateral; return the converged TCB status.

    Checks, in order: CRLs for the PCK and its CA, the signed TCB info
    (platform + TDX module levels) and the signed QE identity. Raises on any
    failure.
    """
    roots = load_pinned_roots(_INTEL_ROOT_CA_FILE)
    leaf = pck_certs[0]

    # Each CRL is fetched once; the Intel root CRL covers several certificates.
    crls: dict[str, bytes] = {}

    def assert_not_revoked(cert: x509.Certificate, issuer: x509.Certificate) -> None:
        urls = collateral.crl_urls(cert)
        if not urls:
            raise collateral.CollateralError(
                f"No CRL distribution point in {cert.subject.rfc4514_string()}"
            )
        if urls[0] not in crls:
            crls[urls[0]] = pcs.fetch_crl(urls[0])
        collateral.check_not_revoked(cert, issuer, crls[urls[0]], at)

    # Revocation: each cert in the PCK chain below the root against its issuer's CRL.
    for cert, issuer in zip(pck_certs[:-1], pck_certs[1:]):
        assert_not_revoked(cert, issuer)

    def signer_not_revoked(signer: x509.Certificate) -> None:
        issuer = next((r for r in roots if r.subject == signer.issuer), None)
        if issuer is None:
            raise collateral.CollateralError("Collateral signer has no pinned issuer")
        assert_not_revoked(signer, issuer)

    pck_fields = collateral.parse_pck_sgx_extension(leaf)

    raw, chain = pcs.fetch_tcb_info(pck_fields["fmspc"])
    tcb_info, signer = collateral.verify_signed_collateral(raw, "tcbInfo", chain, roots, at)
    signer_not_revoked(signer)
    status = collateral.evaluate_tcb(
        tcb_info,
        pck_fields,
        bytes.fromhex(quote.tee_tcb_svn),
        bytes.fromhex(quote.mrsignerseam),
        bytes.fromhex(quote.seam_attributes),
        at,
    )

    raw, chain = pcs.fetch_qe_identity()
    identity, signer = collateral.verify_signed_collateral(raw, "enclaveIdentity", chain, roots, at)
    signer_not_revoked(signer)
    qe_status = collateral.evaluate_qe_identity(identity, quote.qe_report, at)
    return collateral._worse(status, qe_status)

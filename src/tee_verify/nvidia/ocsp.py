"""NVIDIA OCSP certificate revocation checking.

NVIDIA's responder (ocsp.ndis.nvidia.com) serves the CA certificates of the
device chain, not the per-device leaf. Genuine NVIDIA certificates carry no
AIA OCSP URL, so the responder URL is a pinned constant and the issuing CA of
each queried certificate is what authenticates the response.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import List, Optional, Tuple

import requests
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID

logger = logging.getLogger(__name__)

NVIDIA_OCSP_URL = "https://ocsp.ndis.nvidia.com/"


def build_request(cert: x509.Certificate, issuer: x509.Certificate) -> bytes:
    builder = ocsp.OCSPRequestBuilder().add_certificate(cert, issuer, hashes.SHA256())
    return builder.build().public_bytes(serialization.Encoding.DER)


def evaluate_response(
    cert: x509.Certificate,
    issuer: x509.Certificate,
    response_der: bytes,
    at: Optional[datetime] = None,
) -> Tuple[str, str]:
    """Authenticate an OCSP response for ``cert`` and return (status, detail).

    The response must be signed by ``issuer`` or by a responder certificate
    issued by it (OCSP signing EKU), must be about this certificate, and must
    be current. Anything else is "unknown", never "good".
    """
    at = at or datetime.now(timezone.utc)
    try:
        resp = ocsp.load_der_ocsp_response(response_der)
    except ValueError as e:
        return "unknown", f"Unparsable OCSP response: {e}"
    if resp.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
        return "unknown", f"OCSP response status: {resp.response_status.name}"

    if resp.serial_number != cert.serial_number:
        return "unknown", "OCSP response is for a different certificate"
    if resp.issuer_key_hash != _key_hash(issuer, resp.hash_algorithm):
        return "unknown", "OCSP response names a different issuer"

    responder = _responder_cert(resp, issuer, at)
    if responder is None:
        return "unknown", "OCSP response is not signed by the issuer or its delegated responder"
    if not _signature_valid(responder, resp):
        return "unknown", "OCSP response signature is invalid"

    if resp.next_update_utc is None or not (resp.this_update_utc <= at <= resp.next_update_utc):
        return "unknown", "OCSP response is not current"

    if resp.certificate_status == ocsp.OCSPCertStatus.GOOD:
        return "good", "Certificate is valid"
    if resp.certificate_status == ocsp.OCSPCertStatus.REVOKED:
        return "revoked", f"Certificate revoked at {resp.revocation_time_utc}"
    return "unknown", "OCSP status unknown"


def check_ocsp(
    cert: x509.Certificate,
    issuer: x509.Certificate,
    timeout: int = 15,
    at: Optional[datetime] = None,
) -> Tuple[str, str]:
    """Query NVIDIA's OCSP responder for ``cert`` and authenticate the answer."""
    try:
        resp = requests.post(
            NVIDIA_OCSP_URL,
            data=build_request(cert, issuer),
            headers={"Content-Type": "application/ocsp-request"},
            timeout=timeout,
        )
        resp.raise_for_status()
    except requests.RequestException as e:
        logger.warning("OCSP request failed: %s", e)
        return "unknown", f"OCSP request failed: {e}"
    return evaluate_response(cert, issuer, resp.content, at)


def check_chain_ocsp(
    certs: list[x509.Certificate],
    timeout: int = 15,
    at: Optional[datetime] = None,
) -> List[Tuple[str, str]]:
    """Check every CA certificate of a chain (``[leaf, ICA..., root]``).

    The leaf (served by no responder) and the pinned root are not queried.
    Returns one (status, detail) per intermediate CA, in chain order.
    """
    return [
        check_ocsp(certs[i], certs[i + 1], timeout=timeout, at=at)
        for i in range(1, len(certs) - 1)
    ]


def _key_hash(issuer: x509.Certificate, algorithm: hashes.HashAlgorithm) -> bytes:
    key = issuer.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey):
        return b""
    h = hashes.Hash(algorithm)
    h.update(
        key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    )
    return h.finalize()


def _responder_cert(
    resp: ocsp.OCSPResponse, issuer: x509.Certificate, at: datetime
) -> Optional[x509.Certificate]:
    """Pick the certificate that may sign this response, or None."""
    for cert in resp.certificates:
        try:
            cert.verify_directly_issued_by(issuer)
            eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        except (InvalidSignature, ValueError, TypeError, x509.ExtensionNotFound):
            continue
        if ExtendedKeyUsageOID.OCSP_SIGNING in eku and (
            cert.not_valid_before_utc <= at <= cert.not_valid_after_utc
        ):
            return cert
    # No delegated responder: the issuer itself must have signed it.
    return issuer if not resp.certificates else None


def _signature_valid(signer: x509.Certificate, resp: ocsp.OCSPResponse) -> bool:
    key = signer.public_key()
    try:
        if isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(resp.signature, resp.tbs_response_bytes, ec.ECDSA(resp.signature_hash_algorithm))
        else:
            key.verify(
                resp.signature, resp.tbs_response_bytes, padding.PKCS1v15(),
                resp.signature_hash_algorithm,
            )
    except (InvalidSignature, TypeError, ValueError):
        return False
    return True

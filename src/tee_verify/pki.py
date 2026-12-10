"""Certificate chain validation anchored to pinned vendor roots."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Sequence

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes

logger = logging.getLogger(__name__)

CERTS_DIR = Path(__file__).parent / "certs"

# Real chains are 3-5 certificates deep; anything longer is malformed input.
_MAX_CHAIN_LENGTH = 8


class ChainError(Exception):
    """A certificate chain failed validation."""


def load_pinned_roots(filename: str) -> List[x509.Certificate]:
    """Load every PEM certificate in a bundled root file.

    A missing or unparsable pin is a packaging error, not something to fall
    back from: raising here makes every chain check fail closed.
    """
    data = (CERTS_DIR / filename).read_bytes()
    roots = x509.load_pem_x509_certificates(data)
    if not roots:
        raise ChainError(f"No pinned roots found in {filename}")
    return roots


def verify_chain(
    certs: Sequence[x509.Certificate],
    roots: Sequence[x509.Certificate],
    at: Optional[datetime] = None,
) -> None:
    """Verify that ``certs`` (leaf first) chain to one of the pinned ``roots``.

    The chain must either end in a certificate that *is* a pinned root (same
    fingerprint) or in one that is directly issued by a pinned root. Subject
    names are never used to decide trust: a certificate is trusted only
    because its signature chain terminates in a pinned key.

    Raises:
        ChainError: On any failure.
    """
    if not certs:
        raise ChainError("Empty certificate chain")
    if len(certs) > _MAX_CHAIN_LENGTH:
        raise ChainError(f"Certificate chain too long ({len(certs)})")

    at = at or datetime.now(timezone.utc)
    path = list(certs)
    top = path[-1]
    top_fp = top.fingerprint(hashes.SHA256())

    if not any(root.fingerprint(hashes.SHA256()) == top_fp for root in roots):
        anchor = _find_issuing_root(top, roots)
        if anchor is None:
            raise ChainError("Chain does not terminate in a pinned root")
        path.append(anchor)

    for i, cert in enumerate(path):
        if not (cert.not_valid_before_utc <= at <= cert.not_valid_after_utc):
            raise ChainError(f"Certificate {i} is outside its validity period")

    for i in range(len(path) - 1):
        child, parent = path[i], path[i + 1]
        try:
            child.verify_directly_issued_by(parent)
        except (InvalidSignature, ValueError, TypeError) as e:
            raise ChainError(f"Certificate {i} is not issued by certificate {i + 1}: {e}") from e

    # Every issuer must be a CA. The leaf itself must not be one.
    for i, cert in enumerate(path[1:], start=1):
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        except x509.ExtensionNotFound:
            raise ChainError(f"Issuer certificate {i} has no BasicConstraints") from None
        if not bc.ca:
            raise ChainError(f"Issuer certificate {i} is not a CA")
    try:
        leaf_bc = path[0].extensions.get_extension_for_class(x509.BasicConstraints).value
        if leaf_bc.ca and len(path) > 1:
            raise ChainError("Leaf certificate is a CA")
    except x509.ExtensionNotFound:
        pass


def _find_issuing_root(
    cert: x509.Certificate, roots: Sequence[x509.Certificate]
) -> Optional[x509.Certificate]:
    for root in roots:
        try:
            cert.verify_directly_issued_by(root)
            return root
        except (InvalidSignature, ValueError, TypeError):
            continue
    return None

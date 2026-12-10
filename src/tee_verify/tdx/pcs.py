"""Intel Provisioning Certification Service (PCS) HTTP client.

Only fetches; nothing returned here is trusted until ``collateral`` has
verified its signature chain against the pinned Intel root.
"""

from __future__ import annotations

import logging
from typing import Tuple
from urllib.parse import unquote

import requests

logger = logging.getLogger(__name__)

PCS_BASE_URL = "https://api.trustedservices.intel.com"
TCB_INFO_URL = f"{PCS_BASE_URL}/tdx/certification/v4/tcb"
QE_IDENTITY_URL = f"{PCS_BASE_URL}/tdx/certification/v4/qe/identity"

_TIMEOUT = 30


def fetch_tcb_info(fmspc: str, timeout: int = _TIMEOUT) -> Tuple[str, str]:
    """Fetch raw TDX TCB info. Returns (response_text, issuer_chain_pem)."""
    logger.info("Fetching TDX TCB info for FMSPC=%s", fmspc)
    resp = requests.get(TCB_INFO_URL, params={"fmspc": fmspc}, timeout=timeout)
    resp.raise_for_status()
    return resp.text, unquote(resp.headers.get("TCB-Info-Issuer-Chain", ""))


def fetch_qe_identity(timeout: int = _TIMEOUT) -> Tuple[str, str]:
    """Fetch raw TDX QE identity. Returns (response_text, issuer_chain_pem)."""
    resp = requests.get(QE_IDENTITY_URL, timeout=timeout)
    resp.raise_for_status()
    return resp.text, unquote(resp.headers.get("SGX-Enclave-Identity-Issuer-Chain", ""))


def fetch_crl(url: str, timeout: int = _TIMEOUT) -> bytes:
    """Fetch a DER CRL from a distribution point listed in an Intel certificate."""
    if not url.lower().startswith("https://"):
        raise ValueError(f"Refusing non-HTTPS CRL URL: {url}")
    resp = requests.get(url, timeout=timeout)
    resp.raise_for_status()
    return resp.content

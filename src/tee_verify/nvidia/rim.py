"""NVIDIA RIM (Reference Integrity Manifest) fetching and validation.

NVIDIA publishes signed RIM files for each GPU firmware version via their
attestation service at rim.attestation.nvidia.com. A RIM contains the
expected SHA-384 hash for each firmware component (indexed by SPDM
measurement block index). Comparing evidence measurements against the RIM
detects tampered or unexpected firmware.

Reference: NVIDIA/nvtrust GitHub, DMTF DSP0274 SPDM 1.1 spec.
"""

from __future__ import annotations

import base64
import copy
import logging
from datetime import datetime
from typing import Optional

import requests
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from lxml import etree

from tee_verify.pki import ChainError, load_pinned_roots, verify_chain

logger = logging.getLogger(__name__)

# NVIDIA RIM service (Source: NVIDIA/nvtrust, config.py)
NVIDIA_RIM_SERVICE_URL = "https://rim.attestation.nvidia.com/v1/rim/"

# XML namespaces used in NVIDIA's SWID RIM files
_NS_SWID = "http://standards.iso.org/iso/19770/-2/2015/schema.xsd"
_NS_HASH = "http://www.w3.org/2001/04/xmlenc#sha384"

_NS_DS = "http://www.w3.org/2000/09/xmldsig#"
_NS_XML = "http://www.w3.org/XML/1998/namespace"
_ALG_C14N = {
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
    "http://www.w3.org/2006/12/xml-c14n11",
}
_ALG_ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
_ALG_ECDSA_SHA384 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"
_ALG_SHA384 = "http://www.w3.org/2001/04/xmldsig-more#sha384"
_RIM_ROOT_FILE = "nvidia_rim_root_ca.pem"


class RIMError(Exception):
    """A RIM could not be fetched, authenticated or parsed."""


# OpaqueData field type IDs
_OPAQUE_DRIVER_VERSION = 3
_OPAQUE_VBIOS_VERSION  = 6
_OPAQUE_CHIP_SKU       = 15
_OPAQUE_PROJECT        = 17
_OPAQUE_PROJECT_SKU    = 18


def fetch_rim(
    certs: list[x509.Certificate],
    opaque_fields: dict,
    timeout: int = 30,
    at: Optional[datetime] = None,
) -> dict:
    """Fetch and authenticate the NVIDIA driver RIM for a GPU.

    Builds the file ID from the driver version in OpaqueData, fetches the SWID
    XML from NVIDIA's RIM service, verifies its XML signature against the
    pinned NVIDIA RIM root, and parses it into a dict mapping measurement
    index → list of valid reference hashes.

    Raises:
        RIMError: If the RIM cannot be fetched, is not authentically signed
            by NVIDIA, or cannot be parsed.
    """
    return _fetch_and_parse(_build_driver_rim_id(certs, opaque_fields), timeout, at)


def _fetch_and_parse(file_id: str, timeout: int, at: Optional[datetime]) -> dict:
    url = NVIDIA_RIM_SERVICE_URL + file_id
    logger.info("Fetching NVIDIA RIM: %s", url)
    try:
        resp = requests.get(url, timeout=timeout)
        resp.raise_for_status()
        xml_bytes = base64.b64decode(resp.json()["rim"])
    except (requests.RequestException, KeyError, ValueError) as e:
        raise RIMError(f"RIM {file_id} unavailable: {e}") from e
    return parse_signed_rim(xml_bytes, at)


def validate_measurements(
    records: list,
    rim: dict,
) -> tuple[bool, list[dict]]:
    """Compare SPDM evidence measurement records against a RIM.

    For each active RIM entry, the evidence hash must match at least one
    of the reference hash alternatives (Hash0..HashN). Index entries with
    all-zero hashes are unmeasured slots and are skipped.

    Args:
        records: Parsed SPDM measurement records from parse_evidence().
        rim: Dict of {index: [hash0, hash1, ...]} from fetch_rim().

    Returns:
        (all_match, mismatches) where mismatches lists any failures.
    """
    # Build a fast lookup from index → evidence hash
    evidence_by_index: dict[int, str] = {}
    for record in records:
        idx = record.get("index")
        h = record.get("hash_value", "")
        if idx is not None and h:
            evidence_by_index[idx] = h.lower()

    mismatches = []
    checked = 0

    for idx, valid_hashes in rim.items():
        # RIM uses 0-based indices; SPDM GET_MEASUREMENTS block indices are 1-based.
        # Map RIM index → evidence index by adding 1.
        spdm_idx = idx + 1
        if spdm_idx not in evidence_by_index:
            continue  # no evidence for this RIM entry — skip

        evidence_hash = evidence_by_index[spdm_idx]

        # Skip unmeasured slots (all zeros in evidence)
        if not evidence_hash or all(c == "0" for c in evidence_hash):
            continue

        checked += 1
        # Accept if evidence matches any valid alternative
        if any(evidence_hash == h.lower() for h in valid_hashes if h):
            pass  # match
        else:
            mismatches.append({
                "index": idx,
                "expected_alternatives": valid_hashes,
                "actual": evidence_hash,
            })

    all_match = checked > 0 and len(mismatches) == 0
    return all_match, mismatches


def fetch_vbios_rim(
    opaque_fields: dict,
    timeout: int = 30,
    at: Optional[datetime] = None,
) -> dict:
    """Fetch and authenticate the NVIDIA VBIOS RIM for a GPU.

    VBIOS RIM ID format: NV_GPU_VBIOS_{PROJECT}_{PROJECT_SKU}_{CHIP_SKU}_{version}
    Example: NV_GPU_VBIOS_G520_0280_895_9600CF0002

    The version string is derived from VBIOS_VERSION bytes (field type 6):
      bytes[3] || "00" || bytes[1] || "00" || bytes[4]
      e.g. 00CF009602000000 → 96 + 00 + CF + 00 + 02 = 9600CF0002

    Raises:
        RIMError: As for ``fetch_rim``.
    """
    return _fetch_and_parse(_build_vbios_rim_id(opaque_fields), timeout, at)


def _build_driver_rim_id(
    certs: list[x509.Certificate],
    opaque_fields: dict,
) -> str:
    """Build the driver RIM file ID string.

    Format: NV_GPU_DRIVER_{CHIP}_{driver_version}
    Example: NV_GPU_DRIVER_GH100_570.172.08
    """
    chip = _detect_chip(certs)
    driver_ver = opaque_fields.get(_OPAQUE_DRIVER_VERSION, "")
    if not driver_ver:
        raise ValueError("Driver version not found in SPDM OpaqueData")
    return f"NV_GPU_DRIVER_{chip}_{driver_ver}"


def _build_vbios_rim_id(opaque_fields: dict) -> str:
    """Build the VBIOS RIM file ID string from OpaqueData fields.

    Format: NV_GPU_VBIOS_{PROJECT}_{PROJECT_SKU}_{CHIP_SKU}_{version}
    The version encodes bytes from VBIOS_VERSION field (type 6):
      bytes[3] || 00 || bytes[1] || 00 || bytes[4]
    e.g. 00CF009602000000 → 9600CF0002
    """
    project     = opaque_fields.get(_OPAQUE_PROJECT, "")
    project_sku = opaque_fields.get(_OPAQUE_PROJECT_SKU, "")
    chip_sku    = opaque_fields.get(_OPAQUE_CHIP_SKU, "")
    vbios_hex   = opaque_fields.get(_OPAQUE_VBIOS_VERSION, "")

    if not all([project, project_sku, chip_sku, vbios_hex]):
        raise ValueError("Missing required OpaqueData fields for VBIOS RIM ID")

    b = bytes.fromhex(vbios_hex)
    if len(b) < 5:
        raise ValueError(f"VBIOS_VERSION too short: {vbios_hex}")

    version = f"{b[3]:02X}00{b[1]:02X}00{b[4]:02X}"
    return f"NV_GPU_VBIOS_{project}_{project_sku}_{chip_sku}_{version}"


def _detect_chip(certs: list[x509.Certificate]) -> str:
    """Extract chip identifier (e.g. GH100) from the cert chain subject."""
    for cert in certs:
        subject = cert.subject.rfc4514_string()
        # Look for patterns like "GH100", "GA100", "GB200" in subject CNs
        for part in subject.split(","):
            for word in part.split():
                if len(word) == 5 and word[:2].isalpha() and word[2:].isdigit():
                    return word.upper()
    return "GH100"  # default to Hopper


def parse_signed_rim(xml_bytes: bytes, at: Optional[datetime] = None) -> dict:
    """Authenticate a SWID RIM's XML signature, then parse its measurements.

    The enveloped XMLDSig signature must verify under a certificate chain that
    ends in the pinned NVIDIA RIM root. Measurements are read from the very
    tree whose digest was verified.
    """
    root = _verify_rim_signature(xml_bytes, at)
    return _parse_rim_root(root)


def _verify_rim_signature(xml_bytes: bytes, at: Optional[datetime]):
    if b"<!DOCTYPE" in xml_bytes or b"<!ENTITY" in xml_bytes:
        raise RIMError("RIM contains a DTD")
    parser = etree.XMLParser(
        resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False,
    )
    try:
        root = etree.fromstring(xml_bytes, parser)
    except etree.XMLSyntaxError as e:
        raise RIMError(f"RIM is not valid XML: {e}") from e

    # xml:base / xml:id would make C14N 1.1 differ from the C14N 1.0 lxml emits.
    if any(k.startswith(f"{{{_NS_XML}}}") for el in root.iter() for k in el.attrib):
        raise RIMError("RIM uses xml:* attributes")

    def ds(tag: str) -> str:
        return f"{{{_NS_DS}}}{tag}"

    sigs = list(root.iter(ds("Signature")))
    if len(sigs) != 1 or sigs[0].getparent() is not root:
        raise RIMError("RIM must carry exactly one enveloped signature")
    sig = sigs[0]

    signed_info = sig.find(ds("SignedInfo"))
    value = sig.find(ds("SignatureValue"))
    if signed_info is None or value is None:
        raise RIMError("RIM signature is incomplete")
    if signed_info.find(ds("CanonicalizationMethod")).get("Algorithm") not in _ALG_C14N:
        raise RIMError("Unsupported canonicalization method")
    if signed_info.find(ds("SignatureMethod")).get("Algorithm") != _ALG_ECDSA_SHA384:
        raise RIMError("Unsupported signature method")
    refs = signed_info.findall(ds("Reference"))
    if len(refs) != 1 or refs[0].get("URI") != "":
        raise RIMError("RIM signature must have a single whole-document reference")
    ref = refs[0]
    if ref.find(ds("DigestMethod")).get("Algorithm") != _ALG_SHA384:
        raise RIMError("Unsupported digest method")
    transforms = [t.get("Algorithm") for t in ref.iter(ds("Transform"))]
    if not transforms or transforms[0] != _ALG_ENVELOPED or any(t not in _ALG_C14N for t in transforms[1:]):
        raise RIMError("Unsupported reference transforms")

    # Reference digest: the document with the Signature element removed.
    doc = copy.deepcopy(root)
    doc_sig = next(doc.iter(ds("Signature")))
    _remove_keeping_tail(doc_sig)
    digest = hashes.Hash(hashes.SHA384())
    digest.update(etree.tostring(doc, method="c14n"))
    expected = base64.b64decode(ref.find(ds("DigestValue")).text or "")
    if digest.finalize() != expected:
        raise RIMError("RIM digest does not match its signature reference")

    # Signature over the canonical SignedInfo, by a certificate chained to NVIDIA.
    try:
        certs = [
            x509.load_der_x509_certificate(base64.b64decode(c.text or ""))
            for c in sig.iter(ds("X509Certificate"))
        ]
        verify_chain(certs, load_pinned_roots(_RIM_ROOT_FILE), at)
    except (ChainError, ValueError) as e:
        raise RIMError(f"RIM signer certificate chain: {e}") from e

    raw = base64.b64decode(value.text or "")
    key = certs[0].public_key()
    if len(raw) != 96 or not isinstance(key, ec.EllipticCurvePublicKey):
        raise RIMError("RIM signature is not ECDSA P-384")
    der = utils.encode_dss_signature(
        int.from_bytes(raw[:48], "big"), int.from_bytes(raw[48:], "big")
    )
    try:
        key.verify(der, etree.tostring(signed_info, method="c14n"), ec.ECDSA(hashes.SHA384()))
    except InvalidSignature as e:
        raise RIMError("RIM signature is invalid") from e
    return root


def _remove_keeping_tail(el) -> None:
    parent, tail = el.getparent(), el.tail
    prev = el.getprevious()
    parent.remove(el)
    if tail:
        if prev is not None:
            prev.tail = (prev.tail or "") + tail
        else:
            parent.text = (parent.text or "") + tail


def _parse_rim_root(root) -> dict:
    """Parse a verified SWID RIM tree into a measurement index → [hashes] map.

    Only active Resource elements (active="True") are included.
    Multiple alternatives are supported (Hash0, Hash1, ..., Hash{N-1}).
    """
    rim: dict[int, list[str]] = {}
    resource_tag = f"{{{_NS_SWID}}}Resource"

    for elem in root.iter(resource_tag):
        if elem.get("type") != "Measurement" or elem.get("active") != "True":
            continue
        try:
            idx = int(elem.get("index"))
            alternatives = int(elem.get("alternatives", "1"))
        except (TypeError, ValueError):
            continue

        hashes_ = []
        for i in range(alternatives):
            h = elem.get(f"{{{_NS_HASH}}}Hash{i}", "")
            if h:
                hashes_.append(h.lower())
        if hashes_:
            rim[idx] = hashes_

    if not rim:
        raise RIMError("RIM contains no active measurements")
    logger.debug("Parsed RIM: %d active measurement entries", len(rim))
    return rim

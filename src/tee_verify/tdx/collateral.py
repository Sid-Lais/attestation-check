"""Intel TDX collateral: signed TCB info, QE identity, CRLs, and TCB evaluation.

Follows the evaluation rules of Intel's DCAP quote verification library:
collateral must be signed by an Intel TCB Signing key chained to the pinned
Intel root, within its validity window, and the platform must be matched to a
TCB level using the PCK certificate SVNs, the TD report's TEE TCB SVN, and the
TDX module identity.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from tee_verify.pki import ChainError, verify_chain

_SGX_EXT_OID = x509.ObjectIdentifier("1.2.840.113741.1.13.1")
_OID_PPID = "1.2.840.113741.1.13.1.1"
_OID_TCB = "1.2.840.113741.1.13.1.2"
_OID_PCEID = "1.2.840.113741.1.13.1.3"
_OID_FMSPC = "1.2.840.113741.1.13.1.4"
_OID_PCESVN = "1.2.840.113741.1.13.1.2.17"
_OID_CPUSVN = "1.2.840.113741.1.13.1.2.18"

# Worst status wins when combining platform, TDX module and QE results.
_SEVERITY = [
    "UpToDate",
    "SWHardeningNeeded",
    "ConfigurationNeeded",
    "ConfigurationAndSWHardeningNeeded",
    "OutOfDate",
    "OutOfDateConfigurationNeeded",
    "Revoked",
]
_KNOWN_STATUSES = frozenset(_SEVERITY)

TCB_SIGNING_CN = "Intel SGX TCB Signing"


class CollateralError(Exception):
    """Collateral is invalid, unsigned, stale, or does not match the quote."""


# ── DER helpers (just enough for the PCK SGX extension) ──────────────────────


def _tlv(data: bytes, pos: int) -> Tuple[int, bytes, int]:
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[pos : pos + n], "big")
        pos += n
    end = pos + length
    if end > len(data):
        raise CollateralError("Malformed SGX extension in PCK certificate")
    return tag, data[pos:end], end


def _children(data: bytes) -> List[Tuple[int, bytes]]:
    out, pos = [], 0
    while pos < len(data):
        tag, value, pos = _tlv(data, pos)
        out.append((tag, value))
    return out


def _decode_oid(raw: bytes) -> str:
    arcs = [raw[0] // 40, raw[0] % 40]
    acc = 0
    for b in raw[1:]:
        acc = (acc << 7) | (b & 0x7F)
        if not b & 0x80:
            arcs.append(acc)
            acc = 0
    return ".".join(map(str, arcs))


def _sgx_pairs(seq_value: bytes) -> Dict[str, Tuple[int, bytes]]:
    pairs = {}
    for tag, item in _children(seq_value):
        if tag != 0x30:
            continue
        kids = _children(item)
        if len(kids) == 2 and kids[0][0] == 0x06:
            pairs[_decode_oid(kids[0][1])] = kids[1]
    return pairs


def parse_pck_sgx_extension(pck: x509.Certificate) -> Dict[str, Any]:
    """Extract PPID, FMSPC, PCEID, CPUSVN components and PCESVN from a PCK certificate."""
    try:
        ext = pck.extensions.get_extension_for_oid(_SGX_EXT_OID)
    except x509.ExtensionNotFound:
        raise CollateralError("PCK certificate has no SGX extension") from None
    outer = _children(ext.value.value)
    if not outer or outer[0][0] != 0x30:
        raise CollateralError("Malformed SGX extension in PCK certificate")
    top = _sgx_pairs(ext.value.value[_header_len(ext.value.value) :])

    try:
        fmspc = top[_OID_FMSPC][1].hex()
        pceid = top[_OID_PCEID][1].hex()
        tcb = _sgx_pairs(top[_OID_TCB][1])
        pce_svn = int.from_bytes(tcb[_OID_PCESVN][1], "big")
        cpu_svn = tcb[_OID_CPUSVN][1]
        comps = [int.from_bytes(tcb[f"{_OID_TCB}.{i}"][1], "big") for i in range(1, 17)]
    except KeyError as e:
        raise CollateralError(f"PCK SGX extension missing field {e}") from None
    if len(cpu_svn) != 16 or list(cpu_svn) != comps:
        raise CollateralError("PCK CPUSVN does not match its component SVNs")
    ppid = top.get(_OID_PPID, (0, b""))[1].hex()
    return {"fmspc": fmspc, "pceid": pceid, "cpu_svn": list(cpu_svn), "pce_svn": pce_svn, "ppid": ppid}


def _header_len(data: bytes) -> int:
    return 2 + (data[1] & 0x7F if data[1] & 0x80 else 0)


# ── signed JSON collateral ───────────────────────────────────────────────────


def _split_signed(raw_text: str, body_key: str) -> Tuple[str, Dict[str, Any], str]:
    """Return (exact_body_text, parsed_body, signature_hex) from a signed envelope.

    The signature covers the body's exact bytes as sent, so the original text
    is sliced out rather than re-serialised.
    """
    dec = json.JSONDecoder()

    def ws(i: int) -> int:
        while i < len(raw_text) and raw_text[i] in " \t\r\n":
            i += 1
        return i

    i = ws(0)
    if raw_text[i : i + 1] != "{":
        raise CollateralError("Collateral is not a JSON object")
    i += 1
    body_raw = body = signature = None
    while True:
        i = ws(i)
        if raw_text[i : i + 1] == "}":
            break
        key, i = dec.raw_decode(raw_text, i)
        i = ws(i)
        if raw_text[i : i + 1] != ":":
            raise CollateralError("Malformed collateral JSON")
        i = ws(i + 1)
        value, j = dec.raw_decode(raw_text, i)
        if key == body_key:
            if body_raw is not None:
                raise CollateralError("Duplicate collateral body")
            body_raw, body = raw_text[i:j], value
        elif key == "signature":
            signature = value
        i = ws(j)
        if raw_text[i : i + 1] == ",":
            i += 1
    if body_raw is None or not isinstance(body, dict) or not isinstance(signature, str):
        raise CollateralError("Collateral is missing its body or signature")
    return body_raw, body, signature


def verify_signed_collateral(
    raw_text: str,
    body_key: str,
    issuer_chain_pem: str,
    roots: Sequence[x509.Certificate],
    at: Optional[datetime] = None,
) -> Tuple[Dict[str, Any], x509.Certificate]:
    """Verify an Intel-signed JSON envelope; return (body, signer certificate).

    Checks the issuer chain (pinned root, validity, CA flags), that the signer
    is Intel's TCB Signing certificate, and the ECDSA-P256/SHA-256 signature
    over the exact body bytes. The caller must still check the signer's CRL.
    """
    body_raw, body, sig_hex = _split_signed(raw_text, body_key)
    try:
        chain = x509.load_pem_x509_certificates(issuer_chain_pem.encode())
    except ValueError as e:
        raise CollateralError(f"Unparsable collateral issuer chain: {e}") from e
    try:
        verify_chain(chain, roots, at)
    except ChainError as e:
        raise CollateralError(f"Collateral issuer chain: {e}") from e

    signer = chain[0]
    cn = signer.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    if not cn or cn[0].value != TCB_SIGNING_CN:
        raise CollateralError("Collateral is not signed by Intel's TCB Signing certificate")

    try:
        sig = bytes.fromhex(sig_hex)
        if len(sig) != 64:
            raise ValueError("bad length")
        der = utils.encode_dss_signature(
            int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
        )
        key = signer.public_key()
        if not isinstance(key, ec.EllipticCurvePublicKey):
            raise ValueError("signer key is not EC")
        key.verify(der, body_raw.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError) as e:
        raise CollateralError(f"Collateral signature is invalid: {e}") from e
    return body, signer


def _parse_time(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _check_window(body: Dict[str, Any], what: str, at: datetime) -> None:
    try:
        issued, expires = _parse_time(body["issueDate"]), _parse_time(body["nextUpdate"])
    except (KeyError, ValueError) as e:
        raise CollateralError(f"{what} has no valid issueDate/nextUpdate") from e
    if not (issued <= at <= expires):
        raise CollateralError(f"{what} is outside its validity window")


def _worse(a: str, b: str) -> str:
    return a if _SEVERITY.index(a) >= _SEVERITY.index(b) else b


def _status(level: Dict[str, Any], what: str) -> str:
    status = level.get("tcbStatus")
    if status not in _KNOWN_STATUSES:
        raise CollateralError(f"Unrecognized TCB status {status!r} in {what}")
    return status


# ── TCB evaluation ───────────────────────────────────────────────────────────


def evaluate_tcb(
    tcb_info: Dict[str, Any],
    pck_fields: Dict[str, Any],
    tee_tcb_svn: bytes,
    mrsignerseam: bytes,
    seam_attributes: bytes,
    at: Optional[datetime] = None,
) -> str:
    """Match the platform to a TCB level; return the converged TCB status."""
    at = at or datetime.now(timezone.utc)
    _check_window(tcb_info, "TCB info", at)
    if tcb_info.get("id") != "TDX" or tcb_info.get("version", 0) < 3:
        raise CollateralError("TCB info is not TDX TCB info (v3+)")
    if tcb_info.get("fmspc", "").lower() != pck_fields["fmspc"]:
        raise CollateralError("TCB info FMSPC does not match the PCK certificate")
    if tcb_info.get("pceId", "").lower() != pck_fields["pceid"]:
        raise CollateralError("TCB info PCEID does not match the PCK certificate")
    if len(tee_tcb_svn) != 16:
        raise CollateralError("Invalid TEE TCB SVN")

    module_version = tee_tcb_svn[1]
    skip = 2 if module_version > 0 else 0
    cpu_svn, pce_svn = pck_fields["cpu_svn"], pck_fields["pce_svn"]

    matched: Optional[Dict[str, Any]] = None
    for level in tcb_info.get("tcbLevels", []):
        tcb = level.get("tcb", {})
        sgx = [c.get("svn", 0) for c in tcb.get("sgxtcbcomponents", [])]
        tdx = [c.get("svn", 0) for c in tcb.get("tdxtcbcomponents", [])]
        if len(sgx) != 16 or len(tdx) != 16:
            raise CollateralError("TCB level has the wrong number of components")
        if any(h < n for h, n in zip(cpu_svn, sgx)) or pce_svn < tcb.get("pcesvn", 0):
            continue
        if any(tee_tcb_svn[i] < tdx[i] for i in range(skip, 16)):
            continue
        matched = level
        break
    if matched is None:
        raise CollateralError("No matching TCB level for this platform")
    status = _status(matched, "TCB info")

    base = tcb_info.get("tdxModule")
    if not isinstance(base, dict):
        raise CollateralError("TCB info has no tdxModule")
    identity = base
    if module_version > 0:
        wanted = f"TDX_{module_version:02X}"
        identity = next(
            (i for i in tcb_info.get("tdxModuleIdentities", []) if i.get("id", "").upper() == wanted),
            None,
        )
        if identity is None:
            raise CollateralError(f"No TDX module identity {wanted} in TCB info")
        module_svn = tee_tcb_svn[0]
        mlevel = next(
            (lvl for lvl in identity.get("tcbLevels", []) if module_svn >= lvl.get("tcb", {}).get("isvsvn", 0)),
            None,
        )
        if mlevel is None:
            raise CollateralError(f"TDX module ISVSVN {module_svn} is below the minimum")
        mstatus = _status(mlevel, "TDX module identity")
        if mstatus not in ("UpToDate", "OutOfDate", "Revoked"):
            raise CollateralError(f"Unrecognized TCB status {mstatus!r} in TDX module identity")
        status = _worse(status, mstatus)

    # SEAM module signer and attributes must match the (possibly versioned) identity.
    if mrsignerseam != bytes.fromhex(identity["mrsigner"]):
        raise CollateralError("TDX module MRSIGNER does not match TCB info")
    exp, mask = bytes.fromhex(identity["attributes"]), bytes.fromhex(identity["attributesMask"])
    for e, m, a in zip(exp, mask, seam_attributes):
        if (e & m) != (a & m) or a & ~m & 0xFF:
            raise CollateralError("TDX module SEAMATTRIBUTES do not match TCB info")
    return status


def evaluate_qe_identity(
    identity: Dict[str, Any], qe_report: bytes, at: Optional[datetime] = None
) -> str:
    """Check the QE report against Intel's TD_QE identity; return its TCB status."""
    at = at or datetime.now(timezone.utc)
    _check_window(identity, "QE identity", at)
    if identity.get("id") != "TD_QE" or identity.get("version", 0) < 2:
        raise CollateralError("QE identity is not a TD_QE identity (v2+)")
    if qe_report[128:160] != bytes.fromhex(identity["mrsigner"]):
        raise CollateralError("QE MRSIGNER does not match the QE identity")
    if int.from_bytes(qe_report[256:258], "little") != identity["isvprodid"]:
        raise CollateralError("QE ISVPRODID does not match the QE identity")

    def masked(actual: bytes, expected_hex: str, mask_hex: str, what: str) -> None:
        exp, mask = bytes.fromhex(expected_hex), bytes.fromhex(mask_hex)
        if any((a & m) != (e & m) for a, e, m in zip(actual, exp, mask)):
            raise CollateralError(f"QE {what} does not match the QE identity")

    masked(qe_report[16:20], identity["miscselect"], identity["miscselectMask"], "MISCSELECT")
    masked(qe_report[48:64], identity["attributes"], identity["attributesMask"], "ATTRIBUTES")

    isvsvn = int.from_bytes(qe_report[258:260], "little")
    level = next(
        (lvl for lvl in identity.get("tcbLevels", []) if isvsvn >= lvl.get("tcb", {}).get("isvsvn", 0)),
        None,
    )
    if level is None:
        raise CollateralError(f"QE ISVSVN {isvsvn} is below the minimum")
    return _status(level, "QE identity")


# ── CRLs ─────────────────────────────────────────────────────────────────────


def crl_urls(cert: x509.Certificate) -> List[str]:
    try:
        dps = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    except x509.ExtensionNotFound:
        return []
    return [
        n.value for dp in dps for n in (dp.full_name or [])
        if isinstance(n, x509.UniformResourceIdentifier)
    ]


def check_not_revoked(
    cert: x509.Certificate,
    issuer: x509.Certificate,
    crl_der: bytes,
    at: Optional[datetime] = None,
) -> None:
    """Verify a CRL signed by ``issuer`` is current and does not list ``cert``."""
    at = at or datetime.now(timezone.utc)
    try:
        crl = x509.load_der_x509_crl(crl_der)
    except ValueError as e:
        raise CollateralError(f"Unparsable CRL: {e}") from e
    if crl.issuer != issuer.subject or not crl.is_signature_valid(issuer.public_key()):
        raise CollateralError("CRL is not signed by the certificate's issuer")
    if crl.next_update_utc is None or not (crl.last_update_utc <= at <= crl.next_update_utc):
        raise CollateralError("CRL is outside its validity window")
    if crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:
        raise CollateralError(f"Certificate {cert.serial_number:x} is revoked")

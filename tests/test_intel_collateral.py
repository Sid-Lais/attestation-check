"""Intel collateral: signed TCB info / QE identity, TCB evaluation, CRLs.

Fixtures are live Intel PCS responses captured on 2026-12-10, evaluated at a
fixed clock so the tests keep passing after the collateral expires.
"""

import copy
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

from tee_verify.formats.ollm import from_file
from tee_verify.pki import load_pinned_roots
from tee_verify.tdx import collateral as C
from tee_verify.tdx.parser import parse_quote

from . import forge

FIX = Path(__file__).parent / "fixtures"
COL = FIX / "collateral"
AT = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)

QUOTE = parse_quote(from_file(FIX / "real_ollm_request.json").tdx_quote_hex)
PCK_CHAIN = [x509.load_pem_x509_certificate(c) for c in QUOTE.pck_cert_chain]
ROOTS = load_pinned_roots("intel_root_ca.pem")

TCB_RAW = (COL / "tcb_info.json").read_text()
TCB_CHAIN = urllib.parse.unquote((COL / "tcb_info.issuer_chain").read_text())
QE_RAW = (COL / "qe_identity.json").read_text()
QE_CHAIN = urllib.parse.unquote((COL / "qe_identity.issuer_chain").read_text())

SVN = bytes.fromhex(QUOTE.tee_tcb_svn)
SEAM_SIGNER = bytes.fromhex(QUOTE.mrsignerseam)
SEAM_ATTRS = bytes.fromhex(QUOTE.seam_attributes)


def _tcb():
    return C.verify_signed_collateral(TCB_RAW, "tcbInfo", TCB_CHAIN, ROOTS, AT)[0]


def _pck():
    return C.parse_pck_sgx_extension(PCK_CHAIN[0])


def _eval(tcb=None, **kw):
    args = dict(pck_fields=_pck(), tee_tcb_svn=SVN, mrsignerseam=SEAM_SIGNER, seam_attributes=SEAM_ATTRS, at=AT)
    args.update(kw)
    return C.evaluate_tcb(tcb or _tcb(), **args)


# ── PCK extension ────────────────────────────────────────────────────────────


def test_pck_sgx_extension_fields():
    f = _pck()
    assert f["fmspc"] == "b0c06f000000"
    assert f["pceid"] == "0000"
    assert len(f["cpu_svn"]) == 16 and f["pce_svn"] == 11
    assert len(f["ppid"]) == 32


# ── signed collateral ────────────────────────────────────────────────────────


def test_genuine_collateral_verifies():
    assert _tcb()["id"] == "TDX"
    body, signer = C.verify_signed_collateral(QE_RAW, "enclaveIdentity", QE_CHAIN, ROOTS, AT)
    assert body["id"] == "TD_QE"
    assert signer.subject.rfc4514_string().endswith("CN=Intel SGX TCB Signing")


def test_modified_collateral_is_rejected():
    """Flipping a TCB status after the fact (e.g. OutOfDate -> UpToDate) breaks the signature."""
    tampered = TCB_RAW.replace('"OutOfDate"', '"UpToDate"', 1)
    assert tampered != TCB_RAW
    with pytest.raises(C.CollateralError, match="signature"):
        C.verify_signed_collateral(tampered, "tcbInfo", TCB_CHAIN, ROOTS, AT)


def test_collateral_signed_under_unpinned_root_is_rejected():
    """A fully self-consistent collateral signed by a look-alike Intel chain must not pass."""
    cn, org = NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME
    root_key, sign_key = forge.p256_key(0x7001), forge.p256_key(0x7002)
    root = forge.make_cert([(org, "Intel Corporation"), (cn, "Intel SGX Root CA")], root_key)
    signer = forge.make_cert(
        [(org, "Intel Corporation"), (cn, "Intel SGX TCB Signing")], sign_key,
        issuer_name=root.subject, issuer_key=root_key, ca=False,
    )
    body = TCB_RAW[TCB_RAW.index('{"id"'): TCB_RAW.rindex(',"signature"')]
    sig = forge.raw_sig(sign_key, body.encode(), hashes.SHA256(), 32).hex()
    raw = '{"tcbInfo":' + body + ',"signature":"' + sig + '"}'
    with pytest.raises(C.CollateralError, match="pinned root"):
        C.verify_signed_collateral(raw, "tcbInfo", forge.pem(signer, root).decode(), ROOTS, AT)


def test_collateral_signed_by_non_tcb_signing_cert_is_rejected():
    """The PCK platform CA is Intel-issued too, but is not allowed to sign collateral."""
    with pytest.raises(C.CollateralError):
        C.verify_signed_collateral(TCB_RAW, "tcbInfo", forge.pem(*PCK_CHAIN[1:]).decode(), ROOTS, AT)


def test_collateral_issuer_chain_must_be_valid_now():
    with pytest.raises(C.CollateralError, match="validity"):
        C.verify_signed_collateral(TCB_RAW, "tcbInfo", TCB_CHAIN, ROOTS, AT.replace(year=2040))


# ── TCB evaluation ───────────────────────────────────────────────────────────


def test_platform_is_matched_to_its_tcb_level():
    """This Xeon's microcode SVNs are below the newest level, so it is OutOfDate, not UpToDate."""
    assert _eval() == "OutOfDate"


def test_stale_tcb_info_is_rejected():
    with pytest.raises(C.CollateralError, match="validity window"):
        _eval(at=AT + timedelta(days=60))


def test_tcb_info_for_other_platform_is_rejected():
    pck = dict(_pck(), fmspc="000000000000")
    with pytest.raises(C.CollateralError, match="FMSPC"):
        _eval(pck_fields=pck)


def test_tdx_module_signer_must_match():
    with pytest.raises(C.CollateralError, match="MRSIGNER"):
        _eval(mrsignerseam=b"\x01" * 48)


def test_tdx_module_downgrade_is_rejected_or_demoted():
    """A TDX module older than every published level is an error; a lower level demotes status."""
    old = bytearray(SVN)
    old[0] = 0
    with pytest.raises(C.CollateralError, match="below the minimum"):
        _eval(tee_tcb_svn=bytes(old))


def test_missing_platform_level_is_rejected():
    info = copy.deepcopy(_tcb())
    info["tcbLevels"] = info["tcbLevels"][-1:]
    info["tcbLevels"][0]["tcb"]["pcesvn"] = 99
    with pytest.raises(C.CollateralError, match="No matching TCB level"):
        _eval(tcb=info)


def test_unknown_tcb_status_is_rejected():
    info = copy.deepcopy(_tcb())
    for level in info["tcbLevels"]:
        level["tcbStatus"] = "Fine"
    with pytest.raises(C.CollateralError, match="Unrecognized"):
        _eval(tcb=info)


# ── QE identity ──────────────────────────────────────────────────────────────


def _qe():
    return C.verify_signed_collateral(QE_RAW, "enclaveIdentity", QE_CHAIN, ROOTS, AT)[0]


def test_genuine_qe_matches_identity():
    assert C.evaluate_qe_identity(_qe(), QUOTE.qe_report, AT) == "UpToDate"


def test_qe_with_wrong_signer_is_rejected():
    report = bytearray(QUOTE.qe_report)
    report[128] ^= 0xFF
    with pytest.raises(C.CollateralError, match="MRSIGNER"):
        C.evaluate_qe_identity(_qe(), bytes(report), AT)


def test_qe_below_minimum_svn_is_rejected():
    report = bytearray(QUOTE.qe_report)
    report[258:260] = (1).to_bytes(2, "little")
    with pytest.raises(C.CollateralError, match="ISVSVN"):
        C.evaluate_qe_identity(_qe(), bytes(report), AT)


def test_qe_debug_attribute_is_rejected():
    report = bytearray(QUOTE.qe_report)
    report[48] |= 0x02
    with pytest.raises(C.CollateralError, match="ATTRIBUTES"):
        C.evaluate_qe_identity(_qe(), bytes(report), AT)


# ── CRLs ─────────────────────────────────────────────────────────────────────


def test_genuine_chain_is_not_revoked():
    C.check_not_revoked(PCK_CHAIN[0], PCK_CHAIN[1], (COL / "pck_platform.crl").read_bytes(), AT)
    C.check_not_revoked(PCK_CHAIN[1], PCK_CHAIN[2], (COL / "intel_root.crl").read_bytes(), AT)


def test_tcb_signing_certificate_is_not_revoked():
    _, signer = C.verify_signed_collateral(TCB_RAW, "tcbInfo", TCB_CHAIN, ROOTS, AT)
    C.check_not_revoked(signer, ROOTS[0], (COL / "intel_root.crl").read_bytes(), AT)


def test_stale_crl_is_rejected():
    with pytest.raises(C.CollateralError, match="validity window"):
        C.check_not_revoked(
            PCK_CHAIN[0], PCK_CHAIN[1], (COL / "pck_platform.crl").read_bytes(), AT + timedelta(days=90)
        )


def test_crl_from_wrong_issuer_is_rejected():
    """A CRL that does not verify under the issuer (e.g. one without the real revocations) is refused."""
    with pytest.raises(C.CollateralError, match="not signed"):
        C.check_not_revoked(PCK_CHAIN[0], PCK_CHAIN[2], (COL / "pck_platform.crl").read_bytes(), AT)


def test_revoked_certificate_is_detected():
    key = forge.p256_key(0x8001)
    ca = forge.make_cert([(NameOID.COMMON_NAME, "CA")], key)
    leaf = forge.make_cert([(NameOID.COMMON_NAME, "leaf")], forge.p256_key(0x8002), issuer_name=ca.subject, issuer_key=key, ca=False)
    revoked = (
        x509.RevokedCertificateBuilder()
        .serial_number(leaf.serial_number).revocation_date(AT - timedelta(days=1)).build()
    )
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca.subject).last_update(AT - timedelta(days=1)).next_update(AT + timedelta(days=1))
        .add_revoked_certificate(revoked).sign(key, hashes.SHA256())
    )
    der = crl.public_bytes(forge.serialization.Encoding.DER)
    with pytest.raises(C.CollateralError, match="revoked"):
        C.check_not_revoked(leaf, ca, der, AT)

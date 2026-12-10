"""Builders for forged attestation material used by the regression tests.

Everything here is generated locally from throwaway keys; none of it is
signed by Intel or NVIDIA, so a correct verifier must reject all of it.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import struct
from typing import List, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.x509.oid import NameOID

from tee_verify.tdx.parser import parse_quote

# Intel's TDX QE signer, so forged QE reports look right apart from the signature chain.
INTEL_QE_MRSIGNER = bytes.fromhex(
    "dc9e2a7c6f948f17474e34a7fc43ed030f7c1563f1babddf6340c82e0e54a8c5"
)

_NOT_BEFORE = datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc)
_NOT_AFTER = datetime.datetime(2090, 1, 1, tzinfo=datetime.timezone.utc)


def p256_key(seed: int) -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(seed, ec.SECP256R1())


def raw_sig(key: ec.EllipticCurvePrivateKey, data: bytes, hash_alg, size: int) -> bytes:
    r, s = utils.decode_dss_signature(key.sign(data, ec.ECDSA(hash_alg)))
    return r.to_bytes(size, "big") + s.to_bytes(size, "big")


def pub_xy(key: ec.EllipticCurvePrivateKey) -> bytes:
    n = key.public_key().public_numbers()
    return n.x.to_bytes(32, "big") + n.y.to_bytes(32, "big")


def make_cert(
    subject: List[Tuple[x509.ObjectIdentifier, str]],
    key: ec.EllipticCurvePrivateKey,
    issuer_name: Optional[x509.Name] = None,
    issuer_key: Optional[ec.EllipticCurvePrivateKey] = None,
    ca: bool = True,
    hash_alg=None,
) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(oid, v) for oid, v in subject])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer_name or name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOT_BEFORE)
        .not_valid_after(_NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    return builder.sign(issuer_key or key, hash_alg or hashes.SHA256())


def pem(*certs: x509.Certificate) -> bytes:
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)


# ── TDX ──────────────────────────────────────────────────────────────────────


def assemble_quote(
    header: bytes,
    body: bytes,
    signature: bytes,
    attest_pub: bytes,
    qe_report: bytes,
    qe_report_sig: bytes,
    qe_auth: bytes,
    pck_chain_pem: bytes,
    trailer: bytes = b"",
) -> bytes:
    inner = struct.pack("<HI", 5, len(pck_chain_pem)) + pck_chain_pem
    qe_cert = qe_report + qe_report_sig + struct.pack("<H", len(qe_auth)) + qe_auth + inner
    sig_data = signature + attest_pub + struct.pack("<HI", 6, len(qe_cert)) + qe_cert
    return header + body + struct.pack("<I", len(sig_data)) + sig_data + trailer


def qe_report_for(attest_pub: bytes, qe_auth: bytes, mrsigner: bytes = INTEL_QE_MRSIGNER) -> bytes:
    report = bytearray(384)
    report[48] = 0x01  # INIT, not DEBUG
    report[128:160] = mrsigner
    struct.pack_into("<H", report, 256, 2)  # TDX QE ISVPRODID
    report[320:352] = hashlib.sha256(attest_pub + qe_auth).digest()
    return bytes(report)


def tdx_header_body(report_data: bytes = b"\x44" * 64, td_attributes: bytes = bytes(8)) -> Tuple[bytes, bytes]:
    header = bytearray(48)
    struct.pack_into("<H", header, 0, 4)
    struct.pack_into("<H", header, 2, 2)
    struct.pack_into("<I", header, 4, 0x81)
    body = bytearray(584)
    body[120:128] = td_attributes
    body[136:184] = b"\xa5" * 48
    body[520:584] = report_data
    return bytes(header), bytes(body)


def self_signed_quote() -> bytes:
    """V21: wholly fabricated quote, signed by an embedded local key, no certs."""
    header, body = tdx_header_body()
    key = p256_key(int.from_bytes(b"\x31" * 32, "big"))
    sig = raw_sig(key, header + body, hashes.SHA256(), 32)
    sig_data = sig + pub_xy(key)  # no certification data at all
    return header + body + struct.pack("<I", len(sig_data)) + sig_data


def fake_intel_chain_quote(report_data: bytes = b"\x44" * 64, td_attributes: bytes = bytes(8)) -> bytes:
    """A quote with a complete, self-consistent DCAP structure under a fake 'Intel' root."""
    org = NameOID.ORGANIZATION_NAME
    cn = NameOID.COMMON_NAME
    root_key, ca_key, pck_key = (p256_key(i) for i in (0x1001, 0x1002, 0x1003))
    root = make_cert([(org, "Intel Corporation"), (cn, "Intel SGX Root CA")], root_key)
    ca = make_cert(
        [(org, "Intel Corporation"), (cn, "Intel SGX PCK Platform CA")], ca_key,
        issuer_name=root.subject, issuer_key=root_key,
    )
    pck = make_cert(
        [(org, "Intel Corporation"), (cn, "Intel SGX PCK Certificate")], pck_key,
        issuer_name=ca.subject, issuer_key=ca_key, ca=False,
    )
    att_key = p256_key(0x2001)
    header, body = tdx_header_body(report_data, td_attributes)
    sig = raw_sig(att_key, header + body, hashes.SHA256(), 32)
    att_pub = pub_xy(att_key)
    auth = b"\x01" * 32
    qe_report = qe_report_for(att_pub, auth)
    qe_sig = raw_sig(pck_key, qe_report, hashes.SHA256(), 32)
    return assemble_quote(header, body, sig, att_pub, qe_report, qe_sig, auth, pem(pck, ca, root))


def resign_genuine_quote(genuine: bytes, report_data: Optional[bytes] = None) -> bytes:
    """Keep a genuine quote's QE report and PCK chain; swap in an attacker attestation key."""
    q = parse_quote(genuine)
    header, body = q.raw_header, bytearray(q.raw_td_body)
    if report_data is not None:
        body[520:584] = report_data
    key = p256_key(0x3001)
    sig = raw_sig(key, header + bytes(body), hashes.SHA256(), 32)
    return assemble_quote(
        header, bytes(body), sig, pub_xy(key), q.qe_report, q.qe_report_signature,
        q.qe_auth_data, b"".join(q.pck_cert_chain),
    )


# ── NVIDIA ───────────────────────────────────────────────────────────────────


def _measurement_record(index: int) -> bytes:
    value = bytes([index]) * 48
    data = bytes([0x01]) + struct.pack("<H", len(value)) + value  # DMTF type + size + value
    return bytes([index, 0x01]) + struct.pack("<H", len(data)) + data


def spdm_evidence(
    key: ec.EllipticCurvePrivateKey, nonce: bytes, n_records: int = 0
) -> Tuple[bytes, bytes]:
    """Return (signed_data, signature) for a GET_MEASUREMENTS exchange signed by ``key``."""
    records = b"".join(_measurement_record(i) for i in range(n_records))
    request = bytes([0x11, 0xE0, 0x01, 0xFF]) + nonce + b"\x00"
    response = (
        bytes([0x11, 0x60, 0, 0, n_records]) + len(records).to_bytes(3, "little")
        + records + b"\x77" * 32 + b"\x00\x00"
    )
    signed = request + response
    der = key.sign(signed, ec.ECDSA(hashes.SHA384()))
    r, s = utils.decode_dss_signature(der)
    return signed, r.to_bytes(48, "big") + s.to_bytes(48, "big")


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def fabricated_gpu(nonce: bytes, n_records: int = 0) -> Tuple[str, str]:
    """V23: single self-signed 'NVIDIA' certificate with attacker-signed evidence."""
    key = ec.derive_private_key(int.from_bytes(b"\x33" * 48, "big"), ec.SECP384R1())
    cert = make_cert(
        [(NameOID.COMMON_NAME, "NVIDIA Fabricated GPU")], key, ca=False, hash_alg=hashes.SHA384()
    )
    signed, sig = spdm_evidence(key, nonce, n_records)
    return b64(pem(cert)), b64(signed + sig)


def fake_root_gpu(nonce: bytes, n_records: int = 3) -> Tuple[str, str]:
    """Attacker chain whose root reuses the real NVIDIA root's subject name."""
    nv = [(NameOID.ORGANIZATION_NAME, "NVIDIA"), (NameOID.COMMON_NAME, "NVIDIA Device Identity CA")]
    root_key = ec.derive_private_key(0x4001, ec.SECP384R1())
    leaf_key = ec.derive_private_key(0x4002, ec.SECP384R1())
    root = make_cert(nv, root_key, hash_alg=hashes.SHA384())
    leaf = make_cert(
        [(NameOID.COMMON_NAME, "GH100 A01 GSP FMC LF")], leaf_key,
        issuer_name=root.subject, issuer_key=root_key, ca=False, hash_alg=hashes.SHA384(),
    )
    signed, sig = spdm_evidence(leaf_key, nonce, n_records)
    return b64(pem(leaf, root)), b64(signed + sig)

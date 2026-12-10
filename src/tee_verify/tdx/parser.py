"""Intel TDX DCAP Quote v4 binary parser."""

from __future__ import annotations

import struct
from typing import List

from tee_verify.models import TDXQuote


# TDX Quote v4 structure offsets
_HEADER_SIZE = 48
_TD_BODY_SIZE = 584
_TD_BODY_START = _HEADER_SIZE
_TD_BODY_END = _TD_BODY_START + _TD_BODY_SIZE

# TD Quote Body field offsets (relative to body start)
_TEE_TCB_SVN_OFF = 0
_TEE_TCB_SVN_LEN = 16
_MRSEAM_OFF = 16
_MRSEAM_LEN = 48
_MRSIGNERSEAM_OFF = 64
_MRSIGNERSEAM_LEN = 48
_SEAM_ATTRIBUTES_OFF = 112
_SEAM_ATTRIBUTES_LEN = 8
_TD_ATTRIBUTES_OFF = 120
_TD_ATTRIBUTES_LEN = 8
_XFAM_OFF = 128
_XFAM_LEN = 8
_MRTD_OFF = 136
_MRTD_LEN = 48
_MRCONFIGID_OFF = 184
_MRCONFIGID_LEN = 48
_MROWNER_OFF = 232
_MROWNER_LEN = 48
_MROWNERCONFIG_OFF = 280
_MROWNERCONFIG_LEN = 48
_RTMR0_OFF = 328
_RTMR1_OFF = 376
_RTMR2_OFF = 424
_RTMR3_OFF = 472
_RTMR_LEN = 48
_REPORT_DATA_OFF = 520
_REPORT_DATA_LEN = 64

# Signature data (follows the body, prefixed by a 4-byte length):
#   ECDSA signature (64) | attestation public key (64) |
#   certification data type (2) | certification data size (4) | certification data
_SIG_LEN_SIZE = 4
_ECDSA_SIG_SIZE = 64
_ATTEST_KEY_SIZE = 64
_CERT_DATA_HEADER_SIZE = 6

# Certification data type 6: QE report certification data
#   QE report (384) | QE report signature (64) | QE auth data size (2) | QE auth data |
#   inner certification data type (2) | inner size (4) | inner data
_CERT_TYPE_QE_REPORT = 6
_CERT_TYPE_PCK_CHAIN = 5
_QE_REPORT_SIZE = 384
_QE_REPORT_SIG_SIZE = 64

_PEM_BEGIN = b"-----BEGIN CERTIFICATE-----"
_PEM_END = b"-----END CERTIFICATE-----"


def parse_quote(data: str | bytes) -> TDXQuote:
    """Parse a TDX DCAP Quote v4 from hex string or raw bytes.

    The signature data section is parsed structurally and must account for
    every byte of the quote (trailing zero padding is tolerated). Certificates
    are only read from the quote's PCK certification data, never scanned out
    of arbitrary positions.

    Args:
        data: Hex-encoded string or raw bytes of the TDX quote.

    Returns:
        Parsed TDXQuote dataclass.

    Raises:
        ValueError: If the quote is malformed, truncated or unsupported.
    """
    if isinstance(data, str):
        data = data.strip()
        try:
            raw = bytes.fromhex(data)
        except ValueError as e:
            raise ValueError(f"Invalid hex string: {e}") from e
    else:
        raw = data

    min_len = _TD_BODY_END + _SIG_LEN_SIZE
    if len(raw) < min_len:
        raise ValueError(f"Quote too short: {len(raw)} bytes, need at least {min_len}")

    # Header layout (48 bytes total):
    #   0: version(2), 2: att_key_type(2), 4: tee_type(4),
    #   8: qe_svn(2), 10: pce_svn(2), 12: vendor_id(16), 28: user_data(20)
    version = struct.unpack_from("<H", raw, 0)[0]
    attest_key_type = struct.unpack_from("<H", raw, 2)[0]
    tee_type = struct.unpack_from("<I", raw, 4)[0]

    if version != 4:
        raise ValueError(f"Expected quote version 4, got {version}")

    qe_vendor_id = raw[12:28].hex()
    user_data = raw[28:48].hex()

    body = raw[_TD_BODY_START:_TD_BODY_END]

    def _hex(offset: int, length: int) -> str:
        return body[offset : offset + length].hex()

    # Signature data section
    sig_data_len = struct.unpack_from("<I", raw, _TD_BODY_END)[0]
    sig_start = _TD_BODY_END + _SIG_LEN_SIZE
    sig_end = sig_start + sig_data_len
    if sig_end > len(raw):
        raise ValueError(
            f"Quote truncated: signature data needs {sig_data_len} bytes, "
            f"only {len(raw) - sig_start} present"
        )
    if any(raw[sig_end:]):
        raise ValueError("Unexpected non-zero data after quote signature data")

    fixed = _ECDSA_SIG_SIZE + _ATTEST_KEY_SIZE + _CERT_DATA_HEADER_SIZE
    if sig_data_len < fixed:
        raise ValueError("Signature data too short")
    sig = raw[sig_start:sig_end]

    signature = sig[:_ECDSA_SIG_SIZE]
    attest_pub_key = sig[_ECDSA_SIG_SIZE : _ECDSA_SIG_SIZE + _ATTEST_KEY_SIZE]
    cert_type, cert_size = struct.unpack_from("<HI", sig, _ECDSA_SIG_SIZE + _ATTEST_KEY_SIZE)
    cert_data = sig[fixed:]
    if cert_size != len(cert_data):
        raise ValueError(
            f"Certification data size {cert_size} does not match remaining {len(cert_data)} bytes"
        )
    if cert_type != _CERT_TYPE_QE_REPORT:
        raise ValueError(
            f"Unsupported certification data type {cert_type}: "
            "a QE report certification (type 6) is required to authenticate the quote"
        )

    qe_report, qe_report_signature, qe_auth_data, pck_chain_pem = _parse_qe_cert_data(cert_data)

    return TDXQuote(
        version=version,
        attest_key_type=attest_key_type,
        tee_type=tee_type,
        qe_vendor_id=qe_vendor_id,
        tee_tcb_svn=_hex(_TEE_TCB_SVN_OFF, _TEE_TCB_SVN_LEN),
        mrseam=_hex(_MRSEAM_OFF, _MRSEAM_LEN),
        mrsignerseam=_hex(_MRSIGNERSEAM_OFF, _MRSIGNERSEAM_LEN),
        seam_attributes=_hex(_SEAM_ATTRIBUTES_OFF, _SEAM_ATTRIBUTES_LEN),
        td_attributes=_hex(_TD_ATTRIBUTES_OFF, _TD_ATTRIBUTES_LEN),
        xfam=_hex(_XFAM_OFF, _XFAM_LEN),
        mrtd=_hex(_MRTD_OFF, _MRTD_LEN),
        mrconfigid=_hex(_MRCONFIGID_OFF, _MRCONFIGID_LEN),
        mrowner=_hex(_MROWNER_OFF, _MROWNER_LEN),
        mrownerconfig=_hex(_MROWNERCONFIG_OFF, _MROWNERCONFIG_LEN),
        rtmr0=_hex(_RTMR0_OFF, _RTMR_LEN),
        rtmr1=_hex(_RTMR1_OFF, _RTMR_LEN),
        rtmr2=_hex(_RTMR2_OFF, _RTMR_LEN),
        rtmr3=_hex(_RTMR3_OFF, _RTMR_LEN),
        report_data=_hex(_REPORT_DATA_OFF, _REPORT_DATA_LEN),
        user_data=user_data,
        signature=signature,
        attest_pub_key=attest_pub_key,
        qe_report=qe_report,
        qe_report_signature=qe_report_signature,
        qe_auth_data=qe_auth_data,
        pck_cert_chain=_extract_pem_certs(pck_chain_pem),
        raw_header=raw[:_HEADER_SIZE],
        raw_td_body=raw[_TD_BODY_START:_TD_BODY_END],
    )


def _parse_qe_cert_data(data: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    """Split QE report certification data into its parts."""
    pos = 0
    if len(data) < _QE_REPORT_SIZE + _QE_REPORT_SIG_SIZE + 2:
        raise ValueError("QE report certification data too short")
    qe_report = data[pos : pos + _QE_REPORT_SIZE]
    pos += _QE_REPORT_SIZE
    qe_report_signature = data[pos : pos + _QE_REPORT_SIG_SIZE]
    pos += _QE_REPORT_SIG_SIZE
    auth_size = struct.unpack_from("<H", data, pos)[0]
    pos += 2
    if pos + auth_size + _CERT_DATA_HEADER_SIZE > len(data):
        raise ValueError("QE authentication data overruns certification data")
    qe_auth_data = data[pos : pos + auth_size]
    pos += auth_size
    inner_type, inner_size = struct.unpack_from("<HI", data, pos)
    pos += _CERT_DATA_HEADER_SIZE
    if inner_size != len(data) - pos:
        raise ValueError("Inner certification data size does not match remaining bytes")
    if inner_type != _CERT_TYPE_PCK_CHAIN:
        raise ValueError(f"Unsupported inner certification data type {inner_type}")
    return qe_report, qe_report_signature, qe_auth_data, data[pos:]


def _extract_pem_certs(data: bytes) -> List[bytes]:
    """Extract PEM certificates from the PCK certificate chain data."""
    certs = []
    search_start = 0
    while True:
        begin_idx = data.find(_PEM_BEGIN, search_start)
        if begin_idx == -1:
            break
        end_idx = data.find(_PEM_END, begin_idx)
        if end_idx == -1:
            break
        end_idx += len(_PEM_END)
        # Include trailing newline if present
        if end_idx < len(data) and data[end_idx : end_idx + 1] == b"\n":
            end_idx += 1
        certs.append(data[begin_idx:end_idx])
        search_start = end_idx
    return certs

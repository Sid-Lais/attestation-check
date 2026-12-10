"""Tests for TDX DCAP Quote v4 parser."""

from pathlib import Path

import pytest

from tee_verify.formats.ollm import from_file
from tee_verify.tdx.parser import parse_quote

from . import forge

FIXTURES_DIR = Path(__file__).parent / "fixtures"
TDX_QUOTE_HEX = from_file(FIXTURES_DIR / "real_ollm_request.json").tdx_quote_hex
TRUNCATED_HEX = (FIXTURES_DIR / "tdx_quote.hex").read_text().strip()
NONCE = "f60da25691ac6ed2b2137c1051e6e922519ba229d4febde4e7794f63e6bd8b9d"


def test_parse_quote_version():
    """Quote version must be 4 (TDX DCAP v4)."""
    assert parse_quote(TDX_QUOTE_HEX).version == 4


def test_parse_attest_key_type():
    """Attestation key type should be 2 (ECDSA-P256)."""
    assert parse_quote(TDX_QUOTE_HEX).attest_key_type == 2


def test_parse_mrtd():
    """MRTD (TD measurement) should be a 48-byte hex string."""
    quote = parse_quote(TDX_QUOTE_HEX)
    assert len(quote.mrtd) == 96
    assert quote.mrtd.startswith("f06dfda6dce1cf90")


def test_parse_report_data():
    """Report data should be 64 bytes: model identity binding + nonce."""
    quote = parse_quote(TDX_QUOTE_HEX)
    assert len(quote.report_data) == 128
    assert quote.report_data[64:128] == NONCE


def test_parse_pck_certs():
    """The full PCK chain (leaf, platform CA, root) is read from the certification data."""
    quote = parse_quote(TDX_QUOTE_HEX)
    assert len(quote.pck_cert_chain) == 3
    for cert in quote.pck_cert_chain:
        assert cert.startswith(b"-----BEGIN CERTIFICATE-----")


def test_parse_qe_certification_data():
    quote = parse_quote(TDX_QUOTE_HEX)
    assert len(quote.qe_report) == 384
    assert len(quote.qe_report_signature) == 64
    assert len(quote.qe_auth_data) == 32


def test_parse_rtmrs():
    """All four RTMR values should be 48-byte hex strings."""
    quote = parse_quote(TDX_QUOTE_HEX)
    for rtmr_name in ["rtmr0", "rtmr1", "rtmr2", "rtmr3"]:
        assert len(getattr(quote, rtmr_name)) == 96


def test_parse_raw_header_and_body():
    quote = parse_quote(TDX_QUOTE_HEX)
    assert len(quote.raw_header) == 48
    assert len(quote.raw_td_body) == 584


def test_parse_signature_and_key():
    """ECDSA signature (r||s) and attestation public key (x||y) are 64 bytes each."""
    quote = parse_quote(TDX_QUOTE_HEX)
    assert len(quote.signature) == 64
    assert len(quote.attest_pub_key) == 64


def test_invalid_quote_raises():
    """Malformed input should raise ValueError."""
    with pytest.raises(ValueError):
        parse_quote("not-valid-hex")

    with pytest.raises(ValueError):
        parse_quote("deadbeef")  # too short

    with pytest.raises(ValueError):
        # Valid hex but wrong version
        parse_quote("0100" + "0" * 2600)


def test_truncated_quote_raises():
    """A quote shorter than its declared signature data is rejected, not half-parsed."""
    with pytest.raises(ValueError, match="truncated"):
        parse_quote(TRUNCATED_HEX)


def test_missing_certification_data_raises():
    with pytest.raises(ValueError):
        parse_quote(forge.self_signed_quote())


def test_certs_are_only_read_from_certification_data():
    """A PEM block smuggled into trailing bytes must not be picked up."""
    pem = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    with pytest.raises(ValueError):
        parse_quote(bytes.fromhex(TDX_QUOTE_HEX) + pem)


def test_parse_from_bytes():
    """Parser should accept raw bytes as well as hex strings."""
    quote = parse_quote(bytes.fromhex(TDX_QUOTE_HEX))
    assert quote.version == 4
    assert quote.mrtd.startswith("f06dfda6")

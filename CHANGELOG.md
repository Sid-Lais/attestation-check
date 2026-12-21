# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.1] - 2026-12-10

### Security

Upgrade from 1.0.0 is strongly recommended: 1.0.0 could report `VERIFIED` for forged evidence. Issues V21 to V24 were reported privately by Lei Peng, National University of Singapore (NUS).

- **TDX quotes are anchored to Intel.** 1.0.0 accepted a quote whose body signature verified under the attestation key embedded in the same untrusted quote, even with no certificate chain, so a wholly fabricated quote could be `VERIFIED`. Verification now requires the PCK chain to end in the pinned Intel SGX Root CA, the PCK to sign the QE report, the QE to be Intel's TDX Quoting Enclave, and the QE report to commit to the attestation key. The quote's signature data is parsed structurally; certificates are no longer scanned from arbitrary offsets.
- **Model output signer is bound to the TDX report.** 1.0.0 accepted a signature by whatever signer the receipt declared, so a genuine receipt's hardware evidence could be paired with an attacker-signed output claim. The recovered signer must now be bound to the verified quote's `REPORTDATA`. Formats that did not cover both request and response (quote, nonce and single-sided probes) are removed. Any receipt output claim that does not verify makes the composite `FAILED`.
- **NVIDIA roots are pinned.** 1.0.0 trusted any self-signed certificate whose subject contained "NVIDIA". Chains must now end in a pinned NVIDIA Device Identity root, with validity periods and CA constraints enforced.
- **Invalid SPDM signatures and empty measurements are fatal.** 1.0.0 logged a failed device signature and still reported `VERIFIED`, and accepted evidence with zero measurements. The cross-device nonce is only taken from signature-covered evidence.
- **Pinned root certificates replaced.** The bundled Intel and NVIDIA root files were not the vendors' published roots (genuine chains only passed through the name-based fallbacks). They are now Intel's SGX Root CA and NVIDIA's two Device Identity CA roots, checked against the vendors' published SHA-256 fingerprints.
- The bundled root certificates were not included in the built wheel, so pip-installed 1.0.0 had no pinned roots at all. They are now packaged.
- GPU certificates and evidence that do not pair up one-to-one now fail instead of silently dropping GPUs. OCSP/RIM requests are no longer made for untrusted chains.
- **Revocation actually runs.** Genuine NVIDIA certificates carry no AIA URL, so 1.0.0 reported OCSP `skipped (no AIA)` for every real GPU. The CA chain is now checked against NVIDIA's responder, and responses are authenticated (issuer or delegated responder signature, certificate match, freshness). Intel PCK and CA CRLs are checked too.
- **RIM files are authenticated.** Reference Integrity Manifests were trusted on TLS alone; their enveloped XMLDSig signature is now verified against NVIDIA's pinned CoRIM root. An unavailable, unsigned or tampered RIM is a failure online.
- **Intel collateral is signed and evaluated properly.** TCB Info and QE Identity signatures are verified against the pinned Intel root and validity windows enforced. The TCB level now uses the PCK certificate's CPUSVN/PCESVN, the TEE TCB SVN and the TDX module identity (previously only the TEE TCB SVN), and the QE report is checked against Intel's QE identity (ISVSVN, masks). Any lookup error is a failure instead of `VERIFIED`.
- **Debug TDs are rejected** by default (`--allow-debug` to opt in). An all-zero REPORTDATA nonce can no longer bind GPU evidence.
- **Receipts must carry both TDX and GPU evidence.** Stripping the GPU evidence no longer yields `VERIFIED` (`--allow-no-gpu` to relax).

- The Intel TCB Signing certificate is checked against the Intel root CRL.
- Unreadable or non-object receipt JSON gives a clean CLI error instead of a traceback.

### Added

- `VerificationPolicy` and CLI flags `--expected-nonce`, `--expected-mrtd`, `--expected-mrconfigid`, `--expected-rtmr`: pin the session nonce (replay protection) and the expected workload measurements.
- Regression fixtures captured from live NEAR AI infrastructure (fresh `UpToDate` quotes, TLS-fingerprint signer binding, live GPU evidence).
- CI and publish workflows pin an explicit ruff rule set, run lint and tests before publishing, and check that the built wheel ships the pinned roots.
- PPID is now populated from the PCK certificate (it was always empty).

### Changed

- Dependencies: `cryptography>=43`, new `lxml>=4.9`. Online verification contacts Intel PCS/CRL endpoints, NVIDIA OCSP and RIM services; failures now fail the result.

- Real receipts from providers that bind the signer through a TLS-fingerprint hash need `--tls-cert-fingerprint` (or `tls_cert_fingerprint` in the receipt), otherwise model identity is `FAILED`.
- `verify_model_identity()` takes the verified quote's `report_data`; `nonce`, `model_signing_address` and `tdx_quote_hex` arguments are removed. Truncated quotes and evidence without the signed `GET_MEASUREMENTS` request are rejected.

## [1.0.0] - 2026-04-07

### Added

- **Intel TDX Verification**: Full DCAP Quote v4 parsing, ECDSA-P256 signature verification, PCK certificate chain validation against Intel Root CA, and TCB status check via Intel PCS
- **NVIDIA GPU Attestation**: Certificate chain validation (device to NVIDIA Root CA), OCSP revocation checks, SPDM evidence signature verification across multi-GPU clusters
- **NVIDIA Driver RIM Validation**: Firmware integrity verification against NVIDIA's Reference Integrity Manifests
  - Fetches signed driver RIM from `rim.attestation.nvidia.com` using driver version extracted from SPDM OpaqueData
  - Parses SWID XML (ISO 19770-2) with SHA-384 reference hashes and multi-alternative support
  - Validates all active firmware measurement blocks (22 entries for GH100/H100)
  - Hard-fails verification if any measurement hash mismatches (tampered firmware detected)
  - Graceful degradation: skips with warning if RIM service is unreachable or in offline mode
- **NVIDIA VBIOS RIM Validation**: GPU BIOS firmware integrity verification
  - Derives VBIOS RIM ID from OpaqueData fields (project, project SKU, chip SKU, VBIOS version bytes)
  - Validates active BIOS firmware measurement blocks per GPU (10-11 entries)
  - Same index mapping and validation logic as driver RIM
- **SPDM OpaqueData Parsing**: Extracts driver version, VBIOS version, chip SKU, project, and project SKU from SPDM evidence using 2-byte LE TLV format
- **Session Binding**: Cross-checks attestation nonce between TDX quote REPORT_DATA and every GPU evidence blob, proving all attestations were generated in the same TEE session
- **Model Identity Verification**: ECDSA signature verification over `EIP-191(model:sha256(request):sha256(response))`
  - Fast path: reads `request_hash` and `response_hash` from receipt, reconstructs signed message text, verifies in one step
  - Fallback: probes all known Ethereum signing formats (EIP-191 raw, text, keccak256, sha256, raw hash) across TDX quote fields and request/response body variants
  - Returns VERIFIED with detected format name when a match is found
  - Returns SKIPPED when no signature data is available in the receipt
  - CLI flags `--request-body` and `--response-body` for manual body-based probing
- **OLLM Receipt Parser**: Supports both the nested attestation format and the explorer API flat format with automatic detection
- **CLI Tool**: `tee-verify` command with text/JSON output, verbose mode, offline mode, and per-component verification flags
- **OCSP Status in CLI Output**: Certificate revocation status displayed in text and JSON formats
- **Comprehensive Test Suite**: Full test coverage for TDX parsing, NVIDIA verification, session binding, OLLM adapter, and integration tests

## [0.1.0] - 2026-03-23

### Added (initial release)

- Initial release with Intel TDX and NVIDIA GPU attestation verification
- OLLM receipt format adapter
- CLI tool with JSON and text output formats
- Offline mode for air-gapped verification

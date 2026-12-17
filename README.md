# tee-verify

[![PyPI version](https://img.shields.io/pypi/v/tee-verify.svg)](https://pypi.org/project/tee-verify/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-green.svg)](https://github.com/Sid-Lais/attestation-check/blob/main/LICENSE)
[![CI](https://github.com/Sid-Lais/attestation-check/actions/workflows/ci.yml/badge.svg)](https://github.com/Sid-Lais/attestation-check/actions/workflows/ci.yml)

**Independent verification of TEE attestation receipts. No trust required.**

## The Problem

Every AI platform asks you to trust that their infrastructure is secure. But trust is not verification. If an AI provider runs models inside a Trusted Execution Environment and gives you a cryptographic attestation receipt, you should be able to verify it yourself, without relying on the provider's own tools.

## Quick Start

```bash
pip install tee-verify
```

```bash
# Verify an OLLM attestation receipt
tee-verify --ollm-json receipt.json

# Verbose output with per-GPU details
tee-verify --ollm-json receipt.json --verbose

# JSON output for programmatic use
tee-verify --ollm-json receipt.json --output json

# Offline mode (skip Intel PCS + NVIDIA OCSP network calls)
tee-verify --ollm-json receipt.json --offline

# Verify individual components
tee-verify --tdx-quote quote.hex
tee-verify --tdx-quote quote.hex --nvidia-cert cert.b64 --nvidia-evidence ev.b64
```

## Try It With a Live Attestation

Want to verify a real confidential AI inference? Sign up at [ollm.com](https://ollm.com), send any chat request, and grab the attestation receipt from [console.ollm.com](https://console.ollm.com). Save the receipt JSON and run:

```bash
tee-verify --ollm-json receipt.json --verbose
```

## What It Verifies

- **Intel TDX:** Parses the TDX DCAP Quote v4 and verifies the full DCAP binding: the PCK certificate chain against the pinned Intel SGX Root CA, the PCK signature over the Quoting Enclave (QE) report, the QE's identity (Intel's TDX QE signer), the QE report's commitment to the attestation key, and the attestation key's signature over the TD report. A quote that is merely self-consistent is rejected, as is a TD launched in debug mode (unless `--allow-debug`). Online, it also checks the PCK/CA CRLs, an Intel-signed TCB Info (platform SVNs, TEE TCB SVN and TDX module identity) and an Intel-signed QE Identity, and reports the converged TCB status.
- **NVIDIA GPU Attestation:** Validates the GPU certificate chain to a pinned NVIDIA Device Identity root (subject names are never trusted), requires a valid SPDM evidence signature (covering the request nonce and measurements) and at least one measurement, and, online, checks authenticated OCSP responses for the CA chain and validates all firmware measurements against NVIDIA's Reference Integrity Manifests (XML signature verified against NVIDIA's pinned CoRIM root), both driver firmware (22 measurements) and GPU BIOS firmware (10-11 measurements).
- **Session Binding:** Cross-checks the attestation nonce between the TDX quote and every GPU evidence blob, proving they belong to the same TEE session.
- **Model Identity:** Verifies the ECDSA signature over `EIP-191(model:sha256(request):sha256(response))` and requires the recovered signer to be bound to the authenticated TDX `REPORTDATA` (`address` zero-padded, or `SHA256(address || tls_cert_fingerprint)`). A signature by a key the quote does not commit to is rejected, however well-formed. Reads `request_hash` and `response_hash` from the receipt; `--request-body` / `--response-body` recompute them from the real bodies. Providers that bind the TLS certificate need `--tls-cert-fingerprint` (or `tls_cert_fingerprint` in the receipt).

Verification fails closed: any output claim in the receipt that does not verify, a receipt missing TDX or GPU evidence (`--allow-no-gpu` to relax), an unpaired GPU certificate/evidence list, or any failed mandatory check makes the composite result `FAILED`. In online mode, inability to obtain or authenticate Intel collateral, OCSP or RIM data is a failure, not a skipped check. `--offline` skips those online checks and so proves provenance only.

### What hardware evidence does *not* prove

Valid evidence only shows that *some* genuine TDX guest and GPU produced it. Anyone with their own TDX host and H100 can produce valid evidence, and valid old evidence stays valid forever. Pin what you expect:

```bash
tee-verify --ollm-json receipt.json \
  --expected-nonce <the nonce you sent> \
  --expected-mrtd <hex> --expected-mrconfigid <hex> --expected-rtmr 3=<hex>
```

Without `--expected-nonce` a replayed receipt verifies, and without measurement pins the workload identity is unchecked. Unsupported inputs fail closed rather than being skipped: quote versions other than 4 (including TDX 1.5 v5 quotes), Ed25519 signers, and NEAR "ephemeral" key-mode report-data layouts.

## How It Works

A TEE attestation receipt contains two independent proofs:

1. The **Intel TDX quote** proves the CPU is running inside a genuine Trust Domain with a specific software measurement (MRTD). The quote is signed by Intel's Quoting Enclave using a Platform Certification Key traceable to Intel's root of trust.

2. The **NVIDIA GPU evidence** proves each GPU in the cluster is a genuine NVIDIA device running verified firmware. Each GPU produces an SPDM measurement report signed by its device-specific attestation key, with a certificate chain that must end in a pinned NVIDIA root. The firmware measurements are cross-checked against NVIDIA's signed Reference Integrity Manifests for both the GPU driver and GPU BIOS, confirming no firmware component has been modified.

3. The **model identity signature** proves the key that the TDX quote attests to signed this specific request and response. The signer is recovered by ECDSA over the request and response hashes in the receipt, and must be bound to the quote's authenticated REPORT_DATA; a valid signature from any other key is rejected.

The receipts are cryptographically bound together by a shared nonce: the GPU attestation nonce must appear in the TDX quote's REPORT_DATA field, proving both attestations were generated in the same session.

`tee-verify` checks all of this independently, with no vendor SDKs. Trust is anchored only in the pinned Intel and NVIDIA root certificates bundled with the package.

## Verification Flow

The following diagram shows the complete verification pipeline, every cryptographic check `tee-verify` performs on an attestation receipt, the external trust anchors it validates against, and how the results combine into a final composite verdict.

```mermaid
flowchart TD
    Receipt["Attestation Receipt (JSON)"] --> Parse["Parse Receipt"]

    Parse --> TDX["Intel TDX Verification"]
    Parse --> NVIDIA["NVIDIA GPU Verification (per GPU)"]
    Parse --> Binding["Session Binding"]
    Parse --> Identity["Model Identity"]

    %% ── Intel TDX ──
    TDX --> TDX_Parse["Parse DCAP Quote v4\n(structured signature data)"]
    TDX_Parse --> TDX_Cert["PCK chain → pinned\nIntel SGX Root CA"]
    TDX_Cert --> TDX_QE["PCK signs QE report;\nQE is Intel's TDX QE;\nQE report commits to attestation key"]
    TDX_QE --> TDX_Sig["Attestation key signs\nTD report; not a debug TD"]
    TDX_Sig --> TDX_TCB["Online: CRLs, signed TCB Info,\nsigned QE Identity → TCB status"]
    TDX_TCB -.->|online| Intel_PCS[("Intel PCS / CRLs")]
    TDX_TCB --> TDX_Result{{"TDX: VERIFIED"}}

    %% ── NVIDIA GPUs ──
    NVIDIA --> GPU_Cert["Device chain → pinned\nNVIDIA Device Identity root"]
    GPU_Cert --> GPU_Sig["SPDM signature over request nonce\n+ measurements (≥1 measurement)"]
    GPU_Sig --> GPU_OCSP["Online: authenticated OCSP\nfor the CA chain"]
    GPU_OCSP -.->|online| NVIDIA_OCSP[("NVIDIA OCSP")]
    GPU_OCSP --> GPU_Driver["Driver RIM (XML signature\nverified): 22 measurements"]
    GPU_Driver -.->|fetch| RIM_Service[("NVIDIA RIM Service")]
    GPU_Driver --> GPU_VBIOS["VBIOS RIM (XML signature\nverified): 10-12 measurements"]
    GPU_VBIOS -.->|fetch| RIM_Service
    GPU_VBIOS --> GPU_Result{{"GPU: VERIFIED"}}

    %% ── Session Binding ──
    Binding --> Nonce_Check["TDX REPORT_DATA nonce ==\nsigned GPU nonce (and\n--expected-nonce, if set)"]
    Nonce_Check --> Binding_Result{{"Binding: VERIFIED"}}

    %% ── Model Identity ──
    Identity --> Sig_Parse["Extract request_hash,\nresponse_hash, signature"]
    Sig_Parse --> Reconstruct["Reconstruct signed message\nmodel:req_hash:resp_hash"]
    Reconstruct --> ECDSA["EIP-191 ECDSA Recovery"]
    ECDSA --> Addr_Match["Recovered signer bound to\nverified TDX REPORT_DATA?"]
    Addr_Match --> Identity_Result{{"Identity: VERIFIED"}}

    %% ── Final Composite ──
    TDX_Result --> Composite{{"COMPOSITE VERIFIED"}}
    GPU_Result --> Composite
    Binding_Result --> Composite
    Identity_Result --> Composite

    %% ── Styling ──
    classDef external fill:#f0f4ff,stroke:#4a6fa5,color:#1a3a5c,stroke-dasharray: 5 5
    classDef result fill:#d4edda,stroke:#28a745,color:#155724,font-weight:bold
    classDef input fill:#fff3cd,stroke:#856404,color:#533f03

    class Intel_PCS,NVIDIA_OCSP,RIM_Service external
    class TDX_Result,GPU_Result,Binding_Result,Identity_Result,Composite result
    class Receipt input
```

> **Dashed lines** represent optional online checks, these are skipped in `--offline` mode. All other checks are performed locally using only the receipt data and the hardware vendors' root certificates.

## Using as a Library

```python
from tee_verify.formats.ollm import from_file
from tee_verify.verifier import verify_from_receipt

# Load and verify an OLLM receipt
receipt = from_file("receipt.json")
result = verify_from_receipt(receipt, offline=False)

print(result.overall_status)        # "VERIFIED"
print(result.tdx.mrtd)              # TD measurement hash
print(result.tdx.nonce)             # Session nonce
print(result.nonce_binding_valid)   # True
print(len(result.nvidia_gpus))      # 8
print(result.model_identity.status) # "VERIFIED" only if the signer is bound to REPORTDATA

# Get structured output
print(result.to_json())

# Or verify individual components
from tee_verify.tdx.verifier import verify_tdx_quote

tdx_result = verify_tdx_quote(quote_hex, offline=True)
print(tdx_result.status)  # "VERIFIED"
```

## CLI Reference

```text
Usage: tee-verify [OPTIONS] [INPUT_PATH]

  Independently verify TEE attestation receipts. No trust required.

Options:
  --tdx-quote PATH             Path to TDX quote hex file
  --nvidia-cert PATH           Path to NVIDIA cert chain (base64)
  --nvidia-evidence PATH       Path to NVIDIA evidence (base64)
  --ollm-json PATH             Path to OLLM attestation receipt JSON file
  --request-body PATH          Path to request body file (model identity verification)
  --response-body PATH         Path to response body file (model identity verification)
  --tls-cert-fingerprint HEX   SHA-256 of the serving TLS certificate SPKI, for
                               providers that bind it into REPORTDATA
  --expected-nonce HEX         Nonce the quote and every GPU must carry (freshness)
  --expected-mrtd HEX          MRTD the TD must have
  --expected-mrconfigid HEX    MRCONFIGID the TD must have
  --expected-rtmr INDEX=HEX    Expected RTMR value (repeatable)
  --allow-debug                Accept a TD launched in debug mode
  --allow-no-gpu               Do not require GPU evidence in a receipt
  --output [text|json]         Output format (default: text)
  --offline                    Skip online checks (Intel PCS/CRL, NVIDIA OCSP/RIM)
  --verbose                    Show detailed output
  --version                    Show version
  --help                       Show this message and exit
```

## Running Tests

```bash
git clone https://github.com/Sid-Lais/attestation-check.git
cd tee-verify
pip install -e ".[dev]"
pytest tests/ -v
```

## Background: What Is TEE Attestation?

A Trusted Execution Environment (TEE) is a hardware-enforced isolated execution context. Intel TDX creates Trust Domains, encrypted virtual machines where not even the hypervisor can read the memory. NVIDIA's Hopper GPUs extend this trust boundary to the GPU, enabling confidential AI inference where the model weights and user prompts are never exposed to the host.

Attestation is the cryptographic proof that a TEE is genuine and running expected software. The hardware generates a signed report (a "quote" in Intel terminology) containing measurements of the loaded software. Anyone can verify this signature against the hardware vendor's root of trust to confirm: this code is really running on that hardware, and no one, not even the cloud provider, can tamper with it.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and guidelines.

## License

Apache License 2.0, see [LICENSE](LICENSE) for details.

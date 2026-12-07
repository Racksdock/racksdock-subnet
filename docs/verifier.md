# verifier (`racksdock_subnet.verifier`)

Collects and verifies NVIDIA GPU attestation evidence (docs/03 §4 Q1, docs/05 §5).

`NvattestCliCollector` shells out to NVIDIA's `nvattest collect-evidence` on the node. `NvattestVerifier` hands that evidence and the expected nonce to NVIDIA's CoRIM verifier, `nvattest attest-v2`, reads its result per GPU, and derives each `gpu_id` from the device leaf certificate in the evidence bundle. The result is a `VerificationResult` from `racksdock_subnet.core.schemas`.

## What a pass means

A node passes when every GPU passes, the number of GPUs is the profile's, and no GPU appears twice. For one GPU:

| Check | Source | Fails the GPU |
|---|---|---|
| The device certificate chain ends at NVIDIA's root, no certificate is expired or revoked (OCSP), and the GPU's key signed this evidence | `signature_verified` in NVIDIA's result | yes |
| The evidence answers the nonce we sent | `nonce_match`, `eat_nonce` | yes |
| The verified key is the leaf certificate's key (the certificate the `gpu_id` comes from) | `akpub` | yes |
| The chip named in the device certificate is an approved one (`attested_hwmodels` in the allowlist, `GB110` for a B300) | `hwmodel` | yes |
| The measured firmware matches NVIDIA's published reference | `ear_nvidia_evidence_rim_cmp`, `ear_status` | only when a reference exists and differs |

NVIDIA publishes no reference for B300 firmware read outside confidential-computing mode today: on a real node (2026-12-07) its RIM service answered "not found" for `NV_GPU_VBIOS_GB110_0793_971064000C`, so `ear_status` was `contraindicated` with every identity check passed. Such a GPU passes here, and `raw_claims["firmware_reference"]` records `not compared: <reason>` for it (`matched` when a reference exists and matches). A pass therefore proves a genuine, unrevoked NVIDIA GPU of the approved chip that answered this challenge now. It does not prove which firmware version the GPU runs.

`RACKSDOCK_TRUST_MODE` accepts only `prod` (the default): GPU evidence is always real NVIDIA device attestation.

## NVIDIA's tools

`nvattest` is the CLI of NVIDIA's Attestation SDK. It is installed from NVIDIA's apt repository (Ubuntu 22.04 / 24.04, the repository that also carries CUDA): packages `nvattest` and `libnvat`, plus `libcorelib1` on nodes. The catalog images install them; the machine that verifies (platform, validators) needs `nvattest` and `libnvat` and https access to NVIDIA's RIM and OCSP services.

| Setting | Default | Meaning |
|---|---|---|
| `RACKSDOCK_NVATTEST_BIN` | `nvattest` | the binary |
| `RACKSDOCK_NVATTEST_EVIDENCE_SOURCE` | `corelib` | how a node reads GPU evidence. `corelib`: in-band through `libcorelib.so.1`, as root, for hosts outside confidential-computing mode, Blackwell only. `nvml`: through the driver, the source for confidential-computing mode |
| `RACKSDOCK_NVATTEST_GPU_ARCH` | `blackwell` | passed with the `corelib` source |

`nvattest attest-v2` reaches NVIDIA's RIM and OCSP services itself; NVIDIA's own variables `NVAT_RIM_SERVICE_BASE_URL` and `NVAT_OCSP_BASE_URL` redirect it.

The command lines and JSON shapes in `collectors.py` and `verifiers.py` follow the SDK 2.1.0 source. `collect-evidence` prints `{"evidences": [...], "result_code", "result_message"}` with the certificate chain base64-encoded. `attest-v2` reads a "CMW collection" (per GPU the SPDM transcript and the chain, base64url, with the nonce), which `evidence_cmw()` builds from those evidences the way `nvattest collect-evidence-v2` does, and prints its result (an "EAR") as JSON, exiting 0 or 1. Both were run on a real 8x B300 node on 2026-12-07, and the verifier against NVIDIA's sample Blackwell evidence. NVIDIA marks `attest-v2` experimental.

The older `nvattest attest` does not work for these nodes: it needs the driver version inside the evidence, and a GPU reports it only in confidential-computing mode (`405 SPDM Field Not Found` otherwise).

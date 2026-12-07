# verifier (`racksdock_subnet.verifier`)

Collects and verifies NVIDIA GPU attestation evidence (docs/03 §4 Q1, docs/05 §5).

`NvattestCliCollector` shells out to NVIDIA's `nvattest collect-evidence`; `NvattestVerifier` runs `nvattest attest` against the local RIM verifier (or NRAS with `--verifier remote`) on the saved evidence and the expected nonce, then derives each `gpu_id` from the device leaf certificate in the evidence bundle. The result is a `VerificationResult` from `racksdock_subnet.core.schemas`.

`RACKSDOCK_TRUST_MODE` accepts only `prod` (the default): GPU evidence is always real NVIDIA device attestation.

## NVIDIA's tools

`nvattest` is the CLI of NVIDIA's Attestation SDK. It is installed from NVIDIA's apt repository (Ubuntu 22.04 / 24.04, the repository that also carries CUDA): packages `nvattest` and `libnvat`, plus `libcorelib1` on nodes. The catalog images install them; the machine that verifies (platform, validators) needs `nvattest` and `libnvat` and https access to NVIDIA's RIM and OCSP services.

| Setting | Default | Meaning |
|---|---|---|
| `RACKSDOCK_NVATTEST_BIN` | `nvattest` | the binary |
| `RACKSDOCK_NVATTEST_EVIDENCE_SOURCE` | `corelib` | how a node reads GPU evidence. `corelib`: in-band through `libcorelib.so.1`, as root, for hosts outside confidential-computing mode, Blackwell only. `nvml`: through the driver, the source for confidential-computing mode |
| `RACKSDOCK_NVATTEST_GPU_ARCH` | `blackwell` | passed with the `corelib` source |
| `RACKSDOCK_RIM_URL`, `RACKSDOCK_OCSP_URL` | NVIDIA's services | override the local verifier's endpoints |
| `RACKSDOCK_NRAS_URL` | unset | set it to verify remotely with NVIDIA's NRAS instead of locally |

The command lines and JSON shapes in `collectors.py` and `verifiers.py` follow the SDK 2.1.0 source: `collect-evidence` prints `{"evidences": [...], "result_code", "result_message"}` with the certificate chain base64-encoded; `attest` reads the bare evidence array from a file and exits with its result code. They have been exercised with stand-ins for the binary, not yet against a live GPU.

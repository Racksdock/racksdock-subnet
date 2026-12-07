# verifier (`racksdock_subnet.verifier`)

Collects and verifies NVIDIA GPU attestation evidence (docs/03 §4 Q1, docs/05 §5).

`NvattestCliCollector` shells out to NVIDIA's `nvattest collect-evidence`; `NvattestVerifier` runs `nvattest attest` against the local RIM verifier (or NRAS with `--verifier remote`) on the saved evidence and the expected nonce, then derives each `gpu_id` from the device leaf certificate in the evidence bundle. The result is a `VerificationResult` from `racksdock_subnet.core.schemas`.

`RACKSDOCK_TRUST_MODE` accepts only `prod` (the default): GPU evidence is always real NVIDIA device attestation.

The claim names parsed from `nvattest` output are listed in `verifiers.py` and marked "to confirm" against the pinned SDK release.

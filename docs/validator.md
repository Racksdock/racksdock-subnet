# validator (`racksdock_subnet.validator`)

The validator neuron (docs/03, docs/04). It never trusts the platform's verdicts: it re-verifies every boot evidence envelope with its own verifier, measures from inside a VM it rented through the public API, and computes weights from public evidence with a pure, deterministic scorer.

- `platform.py`: HTTP client for the validator endpoints.
- `suite/`: the qualification suite. `checks.py` defines Q1–Q16 (commands, parser, pass rule); `parsers.py` parses the real tool outputs; `runner.py` runs commands over SSH with the attested host key pinned.
- `qualify.py`: rents the node with the `verify` image, verifies the attestation independently, runs the suite, publishes a signed `QualificationRecord`.
- `admission.py`: the four admission demonstrations (provision, deliver, recover, clean).
- `canary.py`: Poisson-scheduled idle canaries and post-rental readiness canaries.
- `inrental.py`: 10-minute attestation + allowlisted health challenges and reachability probes for tenant instances.
- `scorer.py`: `score_tempo(snapshot, params)` — the only scoring implementation; `tests/vectors/` holds test vectors every fork must reproduce.
- `neuron.py`: the verifier loop. `validator.py`: the validator. `cli.py`: `racksdock-validator verify | run | audit | all-in-one | enroll | qualify | canary | score`.

Modes: `RACKSDOCK_CHAIN=subtensor|mock` (`mock` is a JSON file, for tests and local runs).

## A node that goes away during a qualification

When the SSH connection to the verify instance ends under a check, that check's output is not a result. The suite asks whether the instance still answers on a new connection:

- it does (only the connection broke): the check runs once more and that result counts;
- it does not (the server is gone, for example a spot server its provider took back): the run ends there as `interrupted`. The check shows as skipped with "connection to the server was lost during this check", the checks after it are not run, **no qualification record is published**, and the node keeps the status it had. It is tried again after `RACKSDOCK_RETRY_QUARANTINED_S` (one hour by default) once its host agent is connected again.

A command that runs out of time, or a server that never accepted the SSH connection, is still a failed check. Closing a session does not wait for a teardown the platform reports as pending because the host is offline.

## Roles (decided 2026-10-22)

- **Verifier** (`racksdock-validator verify`, `RACKSDOCK_ROLE=verifier`, class `Verifier` in `neuron.py`): operated by the
  platform, enrolled with its own key. Runs admission tests, the qualification suite, canaries and in-rental checks and publishes
  the signed records. It never scores, never sets weights and needs no wallet or chain access. Enrolment of further verifier keys
  is closed (`RACKSDOCK_VALIDATOR_ENROLL=0`).
- **Validators** (`racksdock-validator run`, class `Validator` in `validator.py`): every subnet validator; the platform team runs one like everybody else.
  Needs no SSH key, no API key and no node access: every `RACKSDOCK_TEMPO_S` it fetches `GET /v1/scoring/snapshot`, checks the
  signature against the pinned platform key (`<state_dir>/platform.pub`, or `RACKSDOCK_PLATFORM_PUBKEY`), runs the deterministic
  `score_tempo` and sets weights with its own hotkey; `last_scoring.json` in the state dir records what it submitted. Every
  validator sees the same signed inputs, so their weights are identical.
- `racksdock-validator audit`: rebuilds the current snapshot from the public endpoints alone and compares it with the signed
  one, then compares its own weights with the platform's recorded round. Any difference is printed; none means the platform's
  snapshot is exactly what its public records say.
- `racksdock-validator all-in-one` (verify + score in one process) remains for local runs and tests only.

## Calibration of a new hardware class

The first real node of a class has no confirmed reference values and its SKU may still be `to_confirm` in the allowlist. Set
`RACKSDOCK_CALIBRATION_PROFILES=b300x8` on the verifier: for that profile every check still runs and every value is recorded,
but no reference ratio gates the outcome (`reference_set` in the record reads `calibration:<set>`). The SKU check (Q2) still
needs a confirmed allowlist entry; its record lists the PCI id, board part and VBIOS that were found. Build the real reference
set from the record's `spec_measured`, confirm the allowlist entry, remove the profile from the variable.

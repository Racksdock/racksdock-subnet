# validator (`racksdock_subnet.validator`)

The validator neuron (docs/03, docs/04). It never trusts the platform's verdicts: it re-verifies every boot evidence envelope with its own verifier, measures from inside a VM it rented through the public API, and computes weights from public evidence with a pure, deterministic scorer.

- `platform.py`: HTTP client for the validator endpoints.
- `suite/`: the qualification suite. `checks.py` defines Q1–Q15 (commands, parser, pass rule); `parsers.py` parses the real tool outputs; `runner.py` runs commands over SSH with the attested host key pinned.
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
  one, then compares its own weights with the platform's recorded round. It prints everything it compared (below); none of
  it marked `DIFF` means the platform's snapshot is exactly what its public records say. It reads only and sets no weights.
- `racksdock-validator all-in-one` (verify + score in one process) remains for local runs and tests only.

## What an audit prints

An example with three nodes:

```
RacksDock validator audit

Platform
  address      https://api.racksdock.com
  signing key  4e4f45b1dab3a51d...  (snapshot signature valid)
  window       2026-12-08 12:00:00 -> 2026-12-08 13:12:00 UTC  (4320 s = 72 min)
  utilization  1.000

1. Snapshot against the public records
  read from the public endpoints: 3 nodes, 2 leases, 169 evidence records (canary 0, inrental 37, probe 132)

  node          miner     tier       rented  available  failed  maint    perf  strikes  check
  47cb7907be9b  5CypdvKG  container    72.0        0.0     0.0    0.0  0.9989     0.00  same
  4f6460091899  5CypdvKG  vm           72.0        0.0     0.0    0.0  0.9949     0.00  same
  71e4f40c4a88  5Da1fhit  container     0.0        0.0    72.0    0.0  0.9949     0.00  same
  (rented, available, failed, maint: minutes in the window)

  3 nodes compared, 16 values each: no difference

2. Weights
  node          gate                                                    A      P      R  tier     score
  47cb7907be9b  passed                                              1.000  0.989  1.000   0.5  0.498900
  4f6460091899  passed                                              1.000  0.949  1.000   1.0  0.989800
  71e4f40c4a88  not scored: no attested availability in the window
  (A availability, P performance, R rented share; score = weighted sum x tier)

  miner           ours    platform  check
  5CypdvKG  1.00000000  1.00000000  same
  burn      0.00000000  0.00000000  same
  nodes scored: ours 2, platform 2 (the same nodes)

Result: snapshot matches the public records; weights match the platform's round
```

- **Part 1** is the platform's signed snapshot next to the same values built here from the public endpoints (`/v1/nodes`, each
  node's verification page, `/v1/leases`, `/v1/evidence`). A value the public records do not support shows as
  `DIFF: <value names>` on the node's line; a node on one side only shows as `DIFF: only in the snapshot` or
  `DIFF: only in the public records`.
- **Part 2** is the public scorer run on that snapshot: each node's gate, terms and score, then the weights per miner hotkey
  next to the round the platform recorded for the same window. The platform keeps one round per window end; when it has
  none for this window and tempo, the audit says the weights were not compared instead of calling them equal.
- The exit code is 0 when nothing differs and 1 otherwise, so the command can run from a scheduler.

## Calibration of a new hardware class

The first real node of a class has no confirmed reference values and its SKU may still be `to_confirm` in the allowlist. Set
`RACKSDOCK_CALIBRATION_PROFILES=b300x8` on the verifier: for that profile every check still runs and every value is recorded,
but no reference ratio gates the outcome (`reference_set` in the record reads `calibration:<set>`). The SKU check (Q2) still
needs a confirmed allowlist entry; its record lists the PCI id, board part and VBIOS that were found. Build the real reference
set from the record's `spec_measured`, confirm the allowlist entry, remove the profile from the variable.

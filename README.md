# RacksDock Subnet

Bittensor subnet for verified, dedicated 8× NVIDIA B300 servers: the protocol, the verifier, and the miner and validator software.

[![CI](https://github.com/Racksdock/racksdock-subnet/actions/workflows/ci.yml/badge.svg)](https://github.com/Racksdock/racksdock-subnet/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)

[Console](https://racksdock.com) · [API reference](https://api.racksdock.com/docs) · [Miner guide](docs/miner.md) · [Validator guide](docs/validator.md)

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [Repositories](#repositories)
- [Hardware requirements](#hardware-requirements)
- [Verification](#verification)
- [Incentive mechanism](#incentive-mechanism)
- [Quick start for miners](#quick-start-for-miners)
- [Quick start for validators](#quick-start-for-validators)
- [Repository layout](#repository-layout)
- [Development](#development)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [License](#license)

## Overview

RacksDock turns independently operated 8× NVIDIA B300 servers into a rental marketplace on Bittensor. A renter gets a whole server: all eight GPUs, one tenant at a time, reached over SSH.

- **Miners** connect 8× B300 servers and earn subnet emissions for capacity that is verified, available and rented.
- **The verifier** proves that each server is genuine with NVIDIA GPU attestation, measures its full specification from inside a real rental, and keeps checking that it is available and unchanged.
- **Validators** score every node from the signed verification records with one deterministic scorer and set weights on chain.
- **Renters** launch a server from the [console](https://racksdock.com) or the REST API.

**Status:** Bittensor mainnet, netuid 86.

## How it works

```mermaid
flowchart LR
    R["Renter<br/>console, CLI, API"] -->|rents a server| P["Platform<br/>marketplace API"]
    P -->|commands| H["Host agent<br/>on the miner's server"]
    H -->|signed events| P
    H -->|starts and removes| I["Instance<br/>all 8 GPUs + node agent"]
    R -.->|SSH, host key pinned to the attestation| I
    V["Verifier"] -->|rents nodes and runs the checks| P
    V -.->|SSH| I
    P -->|signed scoring snapshot| VA["Validators"]
    VA -->|weights| C[("Bittensor chain")]
    M["Miner"] -->|registration hash| C
    M -->|registration| P
```

1. **Register.** A miner prepares a server with the setup script from [racksdock-node](https://github.com/Racksdock/racksdock-node) and registers it. The eight attested GPU identities form the `node_id`, and the hash of the registration record is committed on chain with the miner hotkey.
2. **Verify.** The verifier rents the node through the public API, exactly as a customer would, using the `verify` image. It runs the admission test and the qualification suite, and publishes signed records.
3. **Keep checking.** A qualified node is listed. Idle nodes receive random canary rentals. Rented nodes receive attestation and health challenges that expose no tenant data.
4. **Score.** Every tempo the platform publishes a signed scoring snapshot built from those records. Each validator checks the signature, runs the same scorer and sets weights. `racksdock-validator audit` rebuilds the snapshot from the public endpoints alone, so anyone can check the platform.
5. **Rent.** A renter launches an instance and connects over SSH with their own key.

## Repositories

| Repository | Contents | License |
|---|---|---|
| **racksdock-subnet** (this one) | Protocol, attestation verifier, validator and miner software | MIT |
| [racksdock-node](https://github.com/Racksdock/racksdock-node) | Host agent, node agent and image tooling that run on the miner's server | MIT |

## Hardware requirements

One node is one physical server. These are the requirements for a miner's server; validators need no GPU.

| Item | Requirement | Checked by |
|---|---|---|
| GPUs | 8× NVIDIA B300 in one server, fully connected over NVLink | Q1, Q5 |
| Approved SKU | PCI ID `10de:3182`, board part `692-2G540-0216-000`, VBIOS `97.10` to `97.99` | Q2 |
| GPU memory | At least 250 GB usable on every GPU | Q3 |
| GPU power limit | 1100 W per GPU, the approved value for the SKU | Q13 |
| CPU, RAM, NVMe | Measured and published on the listing. The reference node has 184 vCPUs, 2,660 GB of RAM and 3.84 TB of NVMe. | Q9, Q10, Q11 |
| Network | A public IP address on which all inbound ports reach the server | A1, Q12 |
| Host OS | Ubuntu 22.04 or 24.04 with root access. The VM tier needs bare metal with IOMMU. | setup script |
| Performance | A performance score of at least 0.90 against the reference set | scoring gate |

The approved SKUs are in [`racksdock-allowlist.json`](src/racksdock_subnet/core/spec/racksdock-allowlist.json), and the reference values are in [`ref_b300_v1.json`](src/racksdock_subnet/core/spec/reference-sets/ref_b300_v1.json). The reference set was measured on one real server and is provisional.

A node registers one of three deployment tiers:

| Tier | The renter gets | Score factor |
|---|---|---|
| `vm` | A KVM virtual machine with all eight GPUs passed through | 1.0 |
| `container` | A root Docker container with all eight GPUs | 0.5 |
| `dual` | Either of the two, chosen at launch | 1.0 |

## Verification

Every check runs inside an instance that the verifier rented through the public API, so a node is measured the way a customer receives it.

**Admission** runs once for a new node and takes a few minutes.

| Step | What the node must show |
|---|---|
| A1 | Provision with the requester's SSH key |
| A2 | Deliver the eight registered GPUs |
| A3 | Recover without tenant cooperation |
| A4 | Give the next tenant a clean environment |
| A5 | Deliver the same GPUs in container mode (`dual` nodes only) |

**Qualification** measures the full server. It takes about two hours on an 8× B300 server.

| Check | Name | Method |
|---|---|---|
| Q1 | GPU authenticity and identity | NVIDIA device attestation (`nvattest`) with a fresh nonce |
| Q2 | SKU allowlist | PCI ID, board part number and VBIOS against the allowlist |
| Q3 | GPU memory capacity | Allocate and verify memory on all GPUs |
| Q4 | DCGM diagnostics | `dcgmi diag`, level 3 |
| Q5 | NVLink/NVSwitch topology | Every GPU pair connected over NVLink |
| Q6 | GPU-to-GPU bandwidth | `nvbandwidth` |
| Q7 | Host-device bandwidth | `nvbandwidth` and the PCIe link |
| Q8 | NCCL collectives | `nccl-tests` |
| Q9 | CPU | vCPU count, STREAM, sysbench |
| Q10 | RAM | Total memory and a memory test |
| Q11 | NVMe | `fio` |
| Q12 | Network | `iperf3` |
| Q13 | Power and clock profile | Power limit and sampled power draw |
| Q14 | Representative training | Training benchmark |
| Q15 | Representative inference | Inference benchmark |

Q14 and Q15 are recorded as skipped until their benchmark images are published.

**Continuous checks** follow qualification:

- **Canaries:** an idle node receives a short verification rental at random times and must be active within ten minutes. By default a canary comes every three hours on average.
- **In-rental checks:** a rented node answers an attestation and health challenge and a reachability probe. By default the challenge comes every ten minutes and the probe every minute. The health challenge is a fixed allowlist: it carries no utilization, process or network data of the tenant.

What a pass proves, and what it does not, is described in [docs/verifier.md](docs/verifier.md).

## Incentive mechanism

Miners are paid through subnet emissions. Every tempo (72 minutes by default) each node is scored, and each miner hotkey receives weight in proportion to the sum of its nodes' scores.

**The gate.** A node is scored only when all of these hold:

- its latest qualification passed, and its latest attestation passed;
- it has no open critical fault and no duplicate-identity dispute;
- it has fewer than 3 active strikes (a strike decays over 30 days);
- its performance score is at least 0.90;
- it has attested availability in the tempo: rented minutes, or idle minutes covered by a passed canary.

**The score.**

```
S = (w_A × A + w_P × P + w_R × R) × tier
```

| Term | Meaning | Weight |
|---|---|---|
| `A` availability | (rented minutes + available minutes) ÷ (tempo minutes − excused [maintenance](#maintenance) minutes), at most 1 | `w_A` = 0.50 |
| `P` performance | (performance score − 0.90) ÷ 0.10, between 0 and 1 | `w_P` = 0.20 |
| `R` rented | rented minutes ÷ tempo minutes | `w_R` = 0.30 |
| `tier` | 1.0 for `vm` and `dual` nodes, 0.5 for `container` nodes | |

- The performance score is the geometric mean of the node's measured values against the reference set, over the core metrics listed in [`thresholds.json`](src/racksdock_subnet/core/spec/thresholds.json).
- When 7-day fleet utilization is above 50%, weight moves from availability to rentals: at 80% utilization `w_A` is 0.35 and `w_R` is 0.45.
- Nothing is capped per hotkey. If no node passes the gate, the miner emission of that tempo is burned.

The scorer is a pure function in [`scorer.py`](src/racksdock_subnet/validator/scorer.py). Every validator gets the same signed inputs, so every validator computes the same weights. `tests/validator/vectors/` holds the test vectors that every implementation must reproduce.

### Maintenance

A provider announces planned downtime with `racksdock-miner maintenance`. From rules version 2 on (4 January 2027), these limits apply:

| Limit | Value |
|---|---|
| Longest maintenance | 4 hours |
| All maintenance in 30 days | 8 hours |
| Announced before it starts | At least 24 hours |
| While a customer rents the server | Not possible |

- Only the minutes in which the server is really offline, inside an allowed maintenance, are taken out of the availability term. Minutes offline before the start or after the end count as downtime.
- The server can be rented until the maintenance starts. A customer who is inside at that time goes first: no minute of the rental is excused.
- A tempo in which the server is offline from start to end has no attested availability, so it is not scored, with or without maintenance.
- The platform refuses an announcement outside the limits, and every validator checks the limits again from the public announcements on the node's verification page.

Under version 1, an announcement excused the whole tempo until its end time, and there was no limit.

### Rule versions

The scoring rules have a version number. The rules in force until 4 January 2027 are version 1.

| Version | In force | Change |
|---|---|---|
| 1 | From the start of the subnet | The gate and the score described above |
| 2 | 4 January 2027, 00:00 UTC | [Maintenance](#maintenance) has limits, and only its offline minutes are excused. Nothing else changes |

- A change of the rules is a new version with a start date. It is published here and in the [changelog](CHANGELOG.md) before that date, and the platform announces it in every signed snapshot.
- All validators switch in the same window: the first one that starts on or after the start date. Time before the start date is never scored with the new rules.
- A validator that does not have the announced version warns in every round. From the start date on it sets no weights until it is updated, because they would differ from everybody else's.

The schedule is in [`rules.py`](src/racksdock_subnet/validator/rules.py).

## Quick start for miners

The full guide is [docs/miner.md](docs/miner.md). The short version:

```bash
# 1. On the machine that holds your wallet: install the tools and register the hotkey
pip install "racksdock-subnet[chain] @ git+https://github.com/Racksdock/racksdock-subnet"
btcli subnets register --netuid 86 --network finney --wallet <coldkey> --wallet-hotkey <hotkey>

# 2. On the GPU server, as root: prepare the host (DEPLOYMENT is vm, container or dual)
mkdir -p /root/racksdock && cd /root/racksdock
git clone https://github.com/Racksdock/racksdock-subnet
git clone https://github.com/Racksdock/racksdock-node
DEPLOYMENT=container PLATFORM_URL=https://api.racksdock.com PROFILE=b300x8 MINER_HOTKEY=<ss58> \
  REPOS=/root/racksdock bash racksdock-node/host-image/scripts/setup-host.sh
# the script ends with "Host key: <key>"

# 3. On the wallet machine: prove the GPUs, commit on chain and register the node
RACKSDOCK_PLATFORM_URL=https://api.racksdock.com RACKSDOCK_HOTKEY=<ss58> \
RACKSDOCK_CHAIN=subtensor RACKSDOCK_CHAIN_NETWORK=finney RACKSDOCK_NETUID=86 \
RACKSDOCK_WALLET_NAME=<coldkey> RACKSDOCK_WALLET_HOTKEY=<hotkey> \
  racksdock-miner bootstrap --host-pubkey <host key>
```

The verifier then takes over: admission first, then qualification. The node's page on the console shows each step as it runs. When qualification passes, the node is listed and starts to earn.

`racksdock-miner run` keeps the node and the hotkey registered, and `racksdock-miner maintenance --starts ... --ends ...` announces planned downtime, at least 24 hours before it starts and for at most 4 hours ([the limits](#maintenance)).

## Quick start for validators

A validator needs a registered hotkey with a validator permit. It needs no GPU, no SSH key and no API key.

```bash
pip install "racksdock-subnet[chain] @ git+https://github.com/Racksdock/racksdock-subnet"

RACKSDOCK_PLATFORM_URL=https://api.racksdock.com RACKSDOCK_HOTKEY=<ss58> \
RACKSDOCK_CHAIN=subtensor RACKSDOCK_CHAIN_NETWORK=finney RACKSDOCK_NETUID=86 \
RACKSDOCK_WALLET_NAME=<coldkey> RACKSDOCK_WALLET_HOTKEY=<hotkey> \
  racksdock-validator run
```

Every tempo it fetches the signed scoring snapshot, checks the signature against the pinned platform key, runs the scorer and sets weights. The platform key is pinned on first contact in `~/.racksdock-validator`; set `RACKSDOCK_PLATFORM_PUBKEY` to pin it yourself.

It logs to the terminal: `validator started` once, then `weights set: {uid: weight}` every tempo. A round that could not set weights is logged as `scoring failed:` with the reason and is tried again at the next tempo. The chain grants a validator permit at the end of an epoch, so a hotkey that was registered and staked a moment ago is refused until then. The last successful round is kept in `~/.racksdock-validator/last_scoring.json`.

To update, install the new code and start the validator again. A plain `pip install --upgrade` keeps the old code while the version number is the same, so use:

```bash
pip install --force-reinstall --no-deps "racksdock-subnet[chain] @ git+https://github.com/Racksdock/racksdock-subnet"
```

To check the platform instead of trusting it, run `racksdock-validator audit` with the same settings. It rebuilds the snapshot from the public records and prints what it compared: the window, the version of the scoring rules, every node with its measured minutes, every score, and its own weights next to the platform's. Anything that differs is marked `DIFF` and the exit code is 1. It only reads; it sets no weights. See [docs/validator.md](docs/validator.md).

## Repository layout

```
src/racksdock_subnet/
  core/        schemas for every record and message, canonical JSON, Ed25519 envelopes, node identity, boot-nonce composition,
               cloud-init rendering, spec data (allowlist, thresholds, reference sets, profiles), chain client
  verifier/    NVIDIA GPU attestation: evidence collection and verification, SKU allowlist
  validator/   admission test, qualification suite, canaries, in-rental checks, scorer, rule versions, weights
  miner/       identity bootstrap, on-chain commitment, registration, maintenance announcements
tests/         one directory per subpackage; tests/validator/vectors/ holds the scorer test vectors
docs/          one guide per subpackage
```

Command-line entry points: `racksdock-miner`, `racksdock-validator`, `racksdock-verify`.

## Development

The development install uses the sibling node repository. Python 3.11 or newer is required.

```bash
git clone https://github.com/Racksdock/racksdock-subnet
git clone https://github.com/Racksdock/racksdock-node
pip install -e racksdock-subnet -e racksdock-node
pip install -e "racksdock-subnet[test,dev]"

cd racksdock-subnet
ruff check src tests
pytest
```

## Documentation

| Guide | Covers |
|---|---|
| [docs/miner.md](docs/miner.md) | Registering a server, step by step |
| [docs/validator.md](docs/validator.md) | Verifier and validator roles, audit, calibration of new hardware |
| [docs/verifier.md](docs/verifier.md) | GPU attestation: what a pass means, NVIDIA's tools, settings |
| [docs/core.md](docs/core.md) | Shared schemas, signatures, identity and nonce composition |
| [CHANGELOG.md](CHANGELOG.md) | What changed, and when new scoring rules start |

## Contributing

Bug reports and pull requests are welcome through GitHub issues and pull requests. Before you open a pull request, make sure `ruff check src tests` and `pytest` pass. A change of the scoring rules is a new version with a start date and its own test vectors: see [docs/validator.md](docs/validator.md#changing-the-rules).

## License

[MIT](LICENSE) © 2026 RacksDock

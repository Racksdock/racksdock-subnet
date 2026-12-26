# miner (`racksdock_subnet.miner`)

The miner neuron (docs/02 §6 steps 1–2, docs/03 §2). Runs on the host image next to `racksdock-host-agent`.

- `racksdock-miner bootstrap`: asks the platform to have this host boot a verify VM and produce its identity draft (eight GPU identities), commits `sha256(registration_record)` on-chain with the miner hotkey, then submits the host-signed registration envelope to the platform. Saves `node_id`.
- `racksdock-miner run`: keeps the node registered (re-registers after a repair changes the GPU set) and the hotkey registered on the subnet.
- `racksdock-miner maintenance --starts ... --ends ...`: announces maintenance (signed with the host's service key so the platform knows it came from this node). At least 24 hours before the start, at most 4 hours long, at most 8 hours in 30 days, and not while a customer rents the server ([the rules](../README.md#maintenance)). Times need a time zone, for example `2027-01-31T18:00:00Z`.

Miners do not serve an axon: validators reach nodes through the platform and the host-agent, never directly. Emissions are credited to the hotkey by the chain.

`RACKSDOCK_CHAIN=subtensor` uses the bittensor SDK with the wallet in `RACKSDOCK_WALLET_NAME`/`RACKSDOCK_WALLET_HOTKEY`; `mock` uses a JSON file as the chain (tests and local runs).

## Registering a new server (current workflow)

`<platform>` is the platform's public address. On mainnet (netuid 86) that is `api.racksdock.com`; it is served over https only, the host-agent's socket included (`wss://`). A platform you run yourself for development listens on `http://127.0.0.1:8000`.

1. On the machine that holds the wallet, install the miner tools (`pip install "racksdock-subnet[chain] @ git+https://github.com/Racksdock/racksdock-subnet"`, Python 3.11 or newer; this also installs btcli) and register the miner hotkey on the subnet: `btcli subnets register --netuid <netuid> --network <net> --wallet <coldkey> --wallet-hotkey <hotkey>`. The GPU server does not need the wallet.
2. On the server (root): clone `racksdock-subnet` and `racksdock-node` from https://github.com/Racksdock into `/root/racksdock` and run `DEPLOYMENT=vm|container|dual PLATFORM_URL=https://<platform> PUBLIC_IP=<ip> PROFILE=b300x8 MINER_HOTKEY=<ss58> [REGION=<label>] REPOS=/root/racksdock bash racksdock-node/host-image/scripts/setup-host.sh`. The node's location (country, continent, approximate city) is detected by the platform from the address the host agent connects from, so nothing has to be typed; `REGION` is an optional label (datacenter or city, e.g. `de-fra-1`) shown alongside, never overriding the detected country; reboot once for vm/dual (IOMMU + hugepages). The host-agent starts, connects, and syncs the platform's image catalog by itself (no image builds).
3. Note the host's service key: the setup script prints it at the end (`Host key: ...`). To print it again on the server: `set -a; . /etc/racksdock/host-agent.env; set +a; racksdock-host-agent --show-key`.
4. Bootstrap, on the machine that holds the miner hotkey. Either the GPU server itself (the setup script installs `racksdock-miner` there, in `/opt/racksdock/venv/bin` with a link in `/usr/local/bin`; the wallet must then be on that server: under `~/.bittensor/wallets`, or set `RACKSDOCK_WALLET_PATH`) or a separate wallet machine (the tools from step 1): `RACKSDOCK_PLATFORM_URL=https://<platform> RACKSDOCK_HOTKEY=<ss58> RACKSDOCK_CHAIN=subtensor RACKSDOCK_CHAIN_NETWORK=<net> RACKSDOCK_NETUID=<netuid> RACKSDOCK_WALLET_NAME=<coldkey> RACKSDOCK_WALLET_HOTKEY=<hotkey> racksdock-miner bootstrap --host-pubkey <key from step 3>` (boots a verify instance, derives the GPU identities, commits the registration hash on chain, registers with the platform). `--reuse-identity` later re-signs the same identity after a change of tier, profile or hotkey.
5. Wait for the verifier: admission + full qualification (about two hours on an 8× B300 server), then the node is listed; the console shows "waiting for verification" / "verifying" meanwhile.

Host requirements the setup script enforces: `net.ipv4.ip_forward=1` (persisted in `/etc/sysctl.d/99-racksdock-forward.conf`); without it the rental's forwarded ports never answer although Docker's NAT rules are present. Inbound traffic on all ports must reach the host: verify instances and Docker-tier rentals use TCP 20022 for SSH, and tenants get every other port forwarded.

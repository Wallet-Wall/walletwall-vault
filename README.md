# WalletWall Vault — hybrid (classical + post-quantum) authorization prototype

> ⚠️ **Prototype only. Not audited. Do not use real funds. The repository includes
> a test/demo-only mock verifier and a trusted-attestation verifier that does not
> verify ML-DSA on-chain.**
> Local / testnet demo only. See [SECURITY.md](SECURITY.md),
> [docs/Security_Assumptions.md](docs/Security_Assumptions.md), and
> [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Official WalletWall links

- Home: https://walletwall.org/
- Docs: https://docs.walletwall.org/
- Vault Readiness: https://vault.walletwall.org/

This repository is a **public research/prototype evidence lane** — it does not
custody funds, accept deposits, or offer yield, and nothing here is a mainnet
write path. The production Stablecoin Vault readiness surface lives at
[vault.walletwall.org](https://vault.walletwall.org/) and is read-only intelligence,
not production custody.

WalletWall Vault is a **research / hybrid-authorization prototype** that explores
combining a classical Ethereum **ECDSA** signature with a **post-quantum (PQ)** signature
to authorize vault withdrawals, and a migration path toward stronger future verifier
designs. **Phase 3 security hardening is complete on `main`**; see
[docs/Phase_3_Status.md](docs/Phase_3_Status.md).

It is intended to demonstrate **contract security and trust boundaries** — replay
protection, EIP-712 typed authorization, a swappable verifier interface, and honest
documentation — **not** to custody real assets.

Public WalletWall production app surfaces remain read-only intelligence, readiness,
status, and rehearsal visibility. Any local, Hardhat, Docker, or Sepolia flow in this
repository is an isolated developer/testnet rehearsal path, not production WalletWall
behavior and not a mainnet write path.

## What this is / is not

|                                                |                                        |
| ---------------------------------------------- | -------------------------------------- |
| ✅ Hybrid authorization prototype (ECDSA + PQ) | ❌ Production custody                  |
| ✅ Post-quantum migration research             | ❌ Production-grade quantum resistance |
| ✅ Testnet / local demo                        | ❌ Real-fund protection                |
| ✅ EIP-712 replay-protected withdrawals        | ❌ Audited                             |
| ✅ Swappable `IPQCVerifier` trust boundary     | ❌ Reviewed deployment system          |

`MockMLDSAVerifier` performs no real ML-DSA verification and remains test/demo-only.
`AttestationPQCVerifier` is non-mock but trusted: it verifies an authorized attestor's
EIP-712 signature, not ML-DSA on-chain. Its security depends on the attestor correctly
verifying ML-DSA off-chain with a real FIPS 204-compatible implementation. This
repository is still not production custody.

Generation 2 of the vault kernel must use post-quantum authorization on every path that can move assets or change
authority. That requirement is specified in
[docs/GEN2_POST_QUANTUM_REQUIREMENT.md](docs/GEN2_POST_QUANTUM_REQUIREMENT.md) (14 December 2026). Nothing in this
repository meets it yet.

## Architecture

Withdrawals are authorized by an **EIP-712** typed `Withdrawal` message. Depending on the
vault's `VaultMode`, the vault requires:

- **`Hybrid` (intended default):** a valid ECDSA signature **and** a valid PQ signature.
- **`EcdsaOnly`:** classical signature only.
- **`PqOnly`:** PQ signature only (research/migration; relies entirely on the verifier).
  **Disabled while the configured verifier is the mock** (`MockMLDSAVerifier`):
  `createVault` reverts with `PqOnlyDisabledForMockVerifier`, since the mock provides no
  real cryptographic security and PqOnly would be its sole authorization layer.

```
EIP-712 Withdrawal(vaultOwner, recipient, amount, nonce, deadline, vaultMode)
        │
        ├── ECDSA signature  ──►  recover() == vault.ecdsaSigner
        └── PQ signature     ──►  IPQCVerifier.verify(digest, pqPublicKey, pqSignature)
                                          │
                                          ├── MockMLDSAVerifier: structural checks only
                                          └── AttestationPQCVerifier: trusted EIP-712 attestor
```

### Components

- [`contracts/WalletWallVault.sol`](contracts/WalletWallVault.sol) — vault: deposits,
  EIP-712 withdrawals, per-owner nonces, `VaultMode`, `ReentrancyGuard`, `Pausable`,
  `Ownable2Step`, delayed large withdrawals, guardian recovery and treasury quorum,
  timelocked verifier/policy/parameter governance, and custom errors.
- [`contracts/IPolicyEngine.sol`](contracts/IPolicyEngine.sol) and
  [`contracts/policies/`](contracts/policies/) — optional withdrawal-policy boundary,
  including `CompositePolicyEngine`, daily spend limits, recipient allowlists, and an
  admin-managed sanctions deny list.
- [`contracts/IPQCVerifier.sol`](contracts/IPQCVerifier.sol) — PQ verifier trust-boundary
  interface (`algorithmId()`, `verify()`).
- [`contracts/MockMLDSAVerifier.sol`](contracts/MockMLDSAVerifier.sol) — **mock**
  ML-DSA-65 verifier, **test/demo only**, no real verification.
- [`contracts/verifiers/AttestationPQCVerifier.sol`](contracts/verifiers/AttestationPQCVerifier.sol)
  — non-mock trusted-attestation path; verifies an authorized EIP-712 attestor
  signature and does not execute ML-DSA on-chain. Uses `Ownable2Step` for safer
  ownership transfer (consistent with `WalletWallVault`).
- [`contracts/mocks/`](contracts/mocks/) — test-only helpers (`AlwaysFalsePQCVerifier`,
  `ForceSend`).
- [`pqc/ml-dsa.ts`](pqc/ml-dsa.ts) — off-chain ML-DSA-65 signer using
  `@noble/post-quantum`.
- [`scripts/attestor-cli.ts`](scripts/attestor-cli.ts) — verifies ML-DSA-65 off-chain
  before signing an EIP-712 attestation for `AttestationPQCVerifier`.

## Getting started

### Prerequisites

- Node.js 22 and npm (the Node line CI and the Docker image use)

### Install

```bash
npm install
```

### Compile

```bash
npm run compile
```

### Test

```bash
npm test
```

### Coverage

```bash
npm run coverage
```

### Local demo (Hardhat in-memory network)

Runs a full deposit → EIP-712 sign → hybrid withdrawal flow against a mock PQ verifier:

```bash
npm run demo
```

### Docker Support

You can build, test, and run the development environment using Docker. The Compose
file defines three separate profiles for different use cases:

| Profile | Service | Purpose |
|---|---|---|
| *(default)* | `walletwall-vault` | Local dev: keep-alive container for `docker compose exec` + source mounts; publishes no port |
| `deploy` | `vault-deploy` | One-shot Sepolia deployer (exits after deploy); the only service that receives deployment credentials |
| `dodev` | `walletwall-node` | DigitalOcean: persistent Hardhat node, no source mounts; JSON-RPC on `127.0.0.1:8545` only |

#### Prerequisites
- [Docker](https://docs.docker.com/get-docker/)
- [Docker Compose](https://docs.docker.com/compose/install/)

#### Build the image
```bash
docker compose build
```

#### Run tests in Docker
```bash
docker compose up -d
docker compose exec walletwall-vault npm test
```

#### Run the demo in Docker
```bash
# Start the keep-alive container in the background (no node, no published port)
docker compose up -d

# Run the demo script inside the running container (Hardhat's in-process network)
docker compose exec walletwall-vault npm run demo
```

#### Deploy to Sepolia via Docker
```bash
# Set your test wallet key in .env first (see .env.example)
docker compose --profile deploy run --rm vault-deploy
```

#### Credentials and ports
- Only `vault-deploy` receives deployment credentials (`DEPLOYER_PRIVATE_KEY`, the RPC URLs,
  `PQC_VERIFIER_ADDRESS`). The dev container and the persistent node read none of them and get
  none. The dev container also sets `DOTENV_CONFIG_PATH=/dev/null`, so a local `.env` that its
  source mount exposes is not loaded by Hardhat.
- `walletwall-node` publishes Hardhat JSON-RPC on the host's loopback interface
  (`127.0.0.1:8545`) only; inside the container Hardhat listens on `0.0.0.0` so that Docker can
  forward that port. Exposing it publicly is an explicit opt-in (`docker-compose.public-rpc.yml`)
  and unsafe unless access is restricted — see
  [docs/DIGITALOCEAN_DEPLOYMENT.md](docs/DIGITALOCEAN_DEPLOYMENT.md).

#### Stop the environment
```bash
docker compose down
```

#### Troubleshooting
- **Permission denied**: Ensure your user has permissions to run Docker or use `sudo`.
- **Port 8545 already in use**: `walletwall-node` binds `127.0.0.1:8545`. Stop the other local Hardhat node, or change the host port in its `127.0.0.1:8545:8545` mapping while keeping the `127.0.0.1` prefix.

### Cloud Deployment (DigitalOcean)

For a full step-by-step guide to deploying this container to a **DigitalOcean Droplet**
and running the Sepolia deployer in the cloud, see
[docs/DIGITALOCEAN_DEPLOYMENT.md](docs/DIGITALOCEAN_DEPLOYMENT.md).

In summary:

```bash
# 1. Build and save the image locally
docker build -t walletwall-vault:latest .

# 2. Copy to your Droplet
docker save walletwall-vault:latest | gzip > walletwall-vault.tar.gz
scp walletwall-vault.tar.gz root@<DROPLET_IP>:/root/

# 3. On the Droplet: load the image and run the Sepolia deployer
ssh root@<DROPLET_IP>
docker load < /root/walletwall-vault.tar.gz
# Populate /opt/walletwall-vault/.env with DEPLOYER_PRIVATE_KEY etc.
cd /opt/walletwall-vault
# -f is required on the Droplet: without it Compose reads docker-compose.yml,
# which builds from a source tree the server does not have.
docker compose -f docker-compose.droplet.yml --profile deploy run --rm vault-deploy
```

### Verify ML-DSA and build an attestation

Demo mode verifies deterministic library-generated ML-DSA-65 material before signing,
but that material is only for local demonstration:

```bash
npm run attestor:demo
```

Real verify mode requires explicit withdrawal, ML-DSA, verifier, chain, deadline, and
attestor inputs. It refuses to sign if ML-DSA verification fails or if the known demo
material is supplied:

```bash
npm run attestor:verify -- \
  --withdrawal-digest 0x... \
  --message-file test/fixtures/mldsa/library-generated/message.hex \
  --public-key-file test/fixtures/mldsa/library-generated/public-key.hex \
  --pq-signature-file test/fixtures/mldsa/library-generated/signature.hex \
  --verifier 0x... \
  --chain-id 31337 \
  --deadline 4102444800
```

Set `ATTESTOR_PRIVATE_KEY` or pass `--attestor-private-key` for isolated local
development. The contract still verifies only the trusted EVM attestor signature; it
does not execute ML-DSA.

### Open PQ verifier (pure ML-DSA-65 check, no signing)

The open verifier ([`src/verifier/`](src/verifier/)) is a reproducible verification
boundary that answers only: _did this ML-DSA-65 signature verify for this message and
public key?_ It is independently hostable, deterministic for the same inputs, and
requires **no** `ATTESTOR_PRIVATE_KEY`. It never signs anything, never custodies funds,
and never builds an EIP-712 attestation. A failed verification is still a successful
process (`"verified": false`); only malformed CLI input exits non-zero.

```bash
# Inline hex
npm run verifier:verify -- \
  --message 0x... \
  --public-key 0x... \
  --pq-signature 0x... \
  --json

# File inputs (hex files may contain 0x...; other files are treated as raw bytes)
npm run verifier:verify -- \
  --message-file ./message.bin \
  --public-key-file ./public-key.bin \
  --pq-signature-file ./signature.bin \
  --json
```

The optional attestation layer (above) consumes the verified result before signing a
trusted EIP-712 attestation. Trusted attestation is **not** a ZK proof and **not**
on-chain ML-DSA verification. See [docs/Open_PQ_Verifier.md](docs/Open_PQ_Verifier.md)
and [docs/Verifier_Result_Schema.md](docs/Verifier_Result_Schema.md).

### Deploy (local / testnet ONLY)

```bash
npx hardhat node          # in one terminal
npm run deploy -- --network localhost
```

Public testnet deployments read credentials and RPC URLs from environment variables.
Copy `.env.example` as a reference, but do not commit populated values and do not paste
private keys into issues, pull requests, or chat.

**Use Sepolia test ETH only. Never send real funds. Frontend write operations must stay
restricted to supported testnet chain IDs and must not silently fall back to mainnet.**

These deployment and demo commands do not create a production service. They do not
accept real deposits, process production withdrawals, custody user funds, or produce
real yield.

PowerShell example:

```powershell
$env:DEPLOYER_PRIVATE_KEY = "0x..."
$env:SEPOLIA_RPC_URL = "https://ethereum-sepolia-rpc.publicnode.com"
npm run deploy:sepolia
```

Shell example:

```bash
DEPLOYER_PRIVATE_KEY=0x... \
SEPOLIA_RPC_URL=https://ethereum-sepolia-rpc.publicnode.com \
npm run deploy:sepolia
```

If the verifier deployed but the vault deployment failed, set the public verifier
address before retrying so the script reuses the existing contract:

```powershell
$env:PQC_VERIFIER_ADDRESS = "0x..."
npm run deploy:sepolia
```

Supported deployment targets are `hardhat`, `localhost`, `sepolia`, and
`base-sepolia`. The deployer pays testnet gas once; the resulting contracts remain
available on that testnet without an ongoing hosting fee.

The active Ethereum Sepolia test deployment and deprecated historical deployment are
recorded in [docs/Deployments.md](docs/Deployments.md). The active deployment is wired
to `MockMLDSAVerifier`; it is for testnet integration only and provides no real PQ
verification. Its observed runtime is `20,508` bytes, while current public HEAD
recompiles to `24,136` bytes; exact deployment reproducibility is pending public
source/artifact alignment.

## How a withdrawal works (off-chain signing)

```typescript
import { MLDSASigner } from "./pqc/ml-dsa";

const VaultMode = { EcdsaOnly: 0, PqOnly: 1, Hybrid: 2 };

const domain = {
  name: "WalletWallVault",
  version: "1",
  chainId,
  verifyingContract: vaultAddress,
};

const types = {
  Withdrawal: [
    { name: "vaultOwner", type: "address" },
    { name: "recipient", type: "address" },
    { name: "amount", type: "uint256" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint256" },
    { name: "vaultMode", type: "uint8" },
  ],
};

const request = {
  vaultOwner: owner.address,
  recipient,
  amount,
  nonce: await vault.nonces(owner.address),
  deadline: Math.floor(Date.now() / 1000) + 3600,
  vaultMode: VaultMode.Hybrid,
};

const ecdsaSignature = await owner.signTypedData(domain, types, request);
const digest = ethers.TypedDataEncoder.hash(domain, types, request);
const pqSignature = MLDSASigner.toHex(MLDSASigner.sign(digest, pqPrivateKey));

await vault.withdraw(request, ecdsaSignature, pqSignature);
```

## Security model (summary)

- **Replay protection:** strictly increasing per-owner `nonce` + signed `deadline`.
- **Tamper protection:** owner/recipient/amount/nonce/deadline/mode are all part of the
  EIP-712 message; changing any field invalidates the signature.
- **Domain separation:** binds signatures to contract address, chainId, and name/version.
- **Large-withdrawal timelock:** above-threshold withdrawals are authorized and reserved
  at queue time, then finalized only after the configured delay. Parameter changes use
  a separate two-day proposal/apply flow.
- **Policy boundary:** an optional `IPolicyEngine` can reject withdrawals before state
  changes. `CompositePolicyEngine` composes the daily spend, recipient allowlist, and
  sanctions modules so all enabled checks must pass.
- **Finalization policy revalidation:** a queued withdrawal is always revalidated at
  finalization via the read-only `IPolicyEngine.revalidate()` (a STATICCALL that cannot
  book accounting), against both the engine that admitted it at queue time (a sticky
  floor that survives engine replacement or disablement) and the current engine.
  Same-address policy mutations are observed; daily spend is booked once at queue and
  never re-booked, which is what prevents double-counting.
- **Treasury quorum:** vault owners can require guardian approvals before a queued large
  withdrawal finalizes. Approvals are scoped to the queued operation and cleared on
  cancellation, recovery, rotation, or guardian-set replacement.
- **Trusted-attestation verifier:** binds the withdrawal digest, public-key hash, PQ
  signature hash, algorithm identifier, verifier, chain ID, and deadline to an
  authorized EIP-712 attestor signature. The CLI verifies ML-DSA-65 before signing, but
  the attestor key and service remain central trust boundaries.
- **Reentrancy:** `ReentrancyGuard` + checks-effects-interactions.
- **Verifier governance:** the `Ownable2Step` owner proposes a verifier, waits the fixed
  two-day `PQ_VERIFIER_UPDATE_DELAY`, then applies it. The owner can cancel a pending
  proposal before application. The active verifier remains unchanged during the delay.
  Ownership can be assigned to a multisig such as Safe without adding multisig logic to
  this prototype.
- **Ownership safety:** both `WalletWallVault` and `AttestationPQCVerifier` use
  `Ownable2Step`. Ownership transfer requires the new owner to explicitly accept,
  preventing accidental transfer to an unusable address. Attestor rotation itself remains
  immediate once called by the owner — see
  [docs/Attestation_Verifier.md](docs/Attestation_Verifier.md).
- **Admin:** the owner can still choose the verifier and pause the vault. The delay
  improves visibility and reaction time but does not remove the central trust boundary.
- **Accounting:** ETH force-sent via `selfdestruct` is not credited and cannot be
  withdrawn; internal per-vault balances are unaffected.

Full details: [docs/Security_Assumptions.md](docs/Security_Assumptions.md).

## Documentation map

- [Threat model](docs/THREAT_MODEL.md) - trust assumptions, verifier assumptions,
  replay protection, governance assumptions, and known gaps.
- [WalletWall app boundary](docs/WALLETWALL_APP_BOUNDARY.md) - safe ways for the
  private WalletWall app to reference this public research prototype.
- [Testing](docs/TESTING.md) - validation commands and what the tests do and do not
  prove.
- [Roadmap](docs/ROADMAP.md) - research directions without production-readiness or
  exact Q-day claims.
- [Open PQ verifier](docs/Open_PQ_Verifier.md) - the independently hostable, pure
  ML-DSA-65 verification boundary (no signing, no custody, no EVM private key).
- [PQ verifier operator guide](docs/PQ_Verifier_Operator_Guide.md) - how an independent
  operator, auditor, or protocol runs the open verifier themselves.
- [PQ verifier reproducibility](docs/PQ_Verifier_Reproducibility.md) - what deterministic
  means here, how operators compare results, and how pure verification differs from an
  optional EIP-712 attestation.
- [Verifier result schema](docs/Verifier_Result_Schema.md) - the deterministic
  structured result and reason codes returned by the open verifier.
- [PQ verifier evidence artifact](docs/PQ_Verifier_Evidence_Artifact.md) - the stable,
  app-consumable JSON evidence envelope (hashes only) the app may display read-only.
- [ML-DSA evidence manifest](docs/ML_DSA_Evidence_Manifest.md) - the deterministic,
  machine-checkable index over the committed ML-DSA evidence artifacts (hashes only)
  recording the off-chain evidence boundary and limitations
  ([`evidence/ml-dsa/manifest.json`](evidence/ml-dsa/manifest.json)).
- [SP1 smoke lane](docs/SP1_Smoke_Lane.md) - the cheap, deterministic execute-only SP1
  check and how the normal CI / smoke / gated-e2e lanes relate.
- [SP1 proof-input scaffold](docs/SP1_Proof_Input.md) - the committed, deterministic SP1
  guest input ([`zkvm/fixtures/mldsa65-withdrawal.inputs.json`](zkvm/fixtures/mldsa65-withdrawal.inputs.json))
  kept aligned with the ML-DSA evidence manifest; an input contract, not a proof.
- [ZK verifier adapter boundary](docs/ZK_Verifier_Adapter_Boundary.md) - the read-only
  descriptor ([`evidence/zk/zk-verifier-adapter.json`](evidence/zk/zk-verifier-adapter.json))
  tying the proof input, guest journal, gated proof, and evidence manifest together
  with the on-chain verifier role; cross-checked, not production ZK verification.
- [ZK adapter evidence endpoint](docs/ZK_Adapter_Evidence_Endpoint.md) - a read-only
  spike (no server) serving the adapter boundary as evidence with a `servedAt` + ETag
  caching contract ([example response](evidence/zk/zk-adapter-evidence-response.example.json)).
- [Hosted evidence endpoint deployment plan](docs/Hosted_Evidence_Endpoint_Deployment_Plan.md) -
  a deployment plan / spec (deploys nothing) for a future hosted, read-only evidence
  endpoint: contract, artifact generation, validation, cache/ETag, app consumption,
  acceptable deployment options, security boundaries, rollout phases, and contributor
  tasks. See target decision below.
- [Hosted evidence endpoint target decision: Option A](docs/Hosted_Evidence_Endpoint_Target_Decision.md) -
  selects Option A (static JSON / GitHub Pages or equivalent) as the initial deployment
  target; documents rationale, deferred options, required controls, rollout gate,
  security-review gate, and app-consumption boundary. Implementation requires a separate
  reviewed PR.
- [Static hosted evidence artifact (Option A)](docs/Static_Hosted_Evidence_Artifact.md) -
  the first committed static evidence artifact for Option A: the canonical example copied
  byte-for-byte to a versioned static path
  (`evidence/zk/hosted/v1/zk-adapter-evidence-response.json`), validated offline by
  `npm run validate:static-artifact` and independently re-checked by the Rust
  `zkvm/evidence-validator`. Publishes nothing - no server, no GitHub Pages deploy, no
  network, no proving; live publish stays gated behind the target decision's security review.
- [Static hosted evidence publishing controls (Option A)](docs/Static_Hosted_Evidence_Publishing_Controls.md) -
  the reviewed host gate / control plan for a future static publish of the committed Option A
  artifact: source-of-truth, publish-boundary, hosting (versioned path, HTTPS, cache/ETag,
  CORS), release (reviewed PR, TS + Rust validation, rollback, incident/offline fallback),
  and app-consumption controls. Publishes nothing - no GitHub Pages workflow, no CI publish
  step, no server; app consumption and connector/plugin integration remain future work, and a
  live publish stays gated behind the target decision's security review.
- [Static hosted evidence publish workflow (Option A)](docs/Static_Hosted_Evidence_Publish_Workflow.md) -
  the reviewed, manual-dispatch-only, validation-gated GitHub Actions workflow
  ([`.github/workflows/publish-static-evidence.yml`](.github/workflows/publish-static-evidence.yml))
  plus an offline staging script
  ([`scripts/prepare-static-evidence-publish.ts`](scripts/prepare-static-evidence-publish.ts),
  `npm run static:publish:prepare`) that stages only the committed artifact
  (`evidence/zk/hosted/v1/zk-adapter-evidence-response.json`) into a controlled
  `dist/hosted-evidence/` directory after the TypeScript and Rust validators pass.
  Merging publishes nothing - there is no push trigger; a deploy runs only on explicit
  manual dispatch with `publish: true` and protected `github-pages` environment approval.
  App consumption and connector/plugin integration remain future work.
- [Rust implementation path](docs/Rust_Implementation_Path.md) - defines the bounded,
  offline-safe role Rust may play in the `walletwall-vault` toolchain: approved uses
  (deterministic evidence tooling, artifact normalization, proof-input validation,
  fixture parity, offline CLI, SP1 adapter boundary support), non-goals, TypeScript/Rust
  split, phased rollout (Phase 0–5), and acceptance criteria for the first real Rust
  scaffold PR. This document is the Rust implementation-path gate named in the target
  decision. No Rust code is added here.
- [Rust evidence tooling scaffold](docs/Rust_Evidence_Tooling_Scaffold.md) - the first
  Phase 1 Rust scaffold ([`zkvm/evidence-validator/`](zkvm/evidence-validator/)): an
  offline-only CLI + library that reads a committed evidence JSON artifact from disk and
  checks its deterministic shape against `walletwall.zk-adapter-evidence-response.v1`. No
  network, no prover, no chain, no keys; not a cryptographic verification and not part of
  the default CI lane.
- [Rust evidence validator contract expansion](docs/Rust_Evidence_Validator_Contract_Expansion.md) -
  a conservative, deterministic expansion of the Phase 1 validator: `status`/`ok`
  consistency, `adapter` identity/version fields, `servedAt` range, and `etag`/`limitations`/
  `regeneration` presence. Offline-only and contract-shape only — the keccak256 `etag`
  parity recompute is the separate ETag-parity step below; no prover, no network/RPC, no
  endpoint deployment, no contract/ABI changes.
- [Rust evidence validator ETag parity](docs/Rust_Evidence_Validator_Etag_Parity.md) -
  the offline, deterministic canonical ETag / keccak256 parity cross-check: the validator
  recomputes `keccak256(JSON.stringify(adapter))` in document key order and fails if it
  does not equal the committed `etag`. Not proof verification and not cryptographic truth
  about chain state — no proof generated, no prover, no network/RPC, no endpoint
  deployment, no hosted artifact publishing, no contract/ABI/deployment changes.
- [ZK / PQ status matrix](docs/ZK_PQ_Status_Matrix.md) - what exists vs does not across
  the verifier, evidence, attestation, SP1, on-chain, simulator, and custody capabilities.
- [Verifier roadmap](docs/Verifier_Roadmap.md) - detailed candidate verifier paths.
- [Testnet stablecoin vault simulator spec](docs/specs/testnet-stablecoin-vault-simulator.md) -
  the original design spec for a mock USDC-style ERC-20 deposit/withdraw rehearsal over the
  existing authorization model. **Status: implemented and deployed, not merely proposed.**
  [`contracts/StablecoinVaultSimulator.sol`](contracts/StablecoinVaultSimulator.sol) (with
  [`contracts/mocks/MockUSDC.sol`](contracts/mocks/MockUSDC.sol)) is a prototype
  implementation, and a Sepolia testnet research deployment exists — see
  [docs/Deployments.md](docs/Deployments.md) for addresses, deployment timestamp, and
  package version (not restated here to avoid drift). This remains non-production: no
  custody or production asset protection; not audited; no claim of quantum-proof security
  (the deployed PQ gate is the mock verifier, not on-chain ML-DSA); and a testnet
  deployment does not establish production readiness. None of this implies anything about
  production WalletWall's actual security posture, which is separate and unrelated. See
  [docs/Sepolia_Rehearsal_Operator_Path.md](docs/Sepolia_Rehearsal_Operator_Path.md) for the
  current operator-facing status and constraints.

## ML-DSA test vectors

`test/fixtures/mldsa/library-generated/` — deterministic library-generated ML-DSA-65
fixtures used by the existing attestor CLI tests. Not official NIST vectors.

`test/fixtures/mldsa/nist-cavp/` — a 6-vector subset (3 valid + 3 invalid) from the
official [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-DSA-sigVer-FIPS204)
(FIPS 204, ML-DSA-65, sigVer, external interface, pure mode, vsId 42 group 3).
6 committed NIST ACVP group-3 vectors (3 valid + 3 invalid) are exercised via
`@noble/post-quantum` `ml_dsa65.verify` — not the full 15-vector group.
`@noble/post-quantum` is independently ACVP-tested upstream.
See `test/MLDSAConformance.test.ts` and `test/fixtures/mldsa/nist-cavp/README.md`.

## Post-quantum verifier roadmap

The mock is **Path 0**. The implemented trusted-attestation verifier is the current
non-mock prototype path (**Path 1**) and depends on correct off-chain ML-DSA verification
by its authorized attestor. The SP1 path is an unaudited scaffold/roadmap path, not the
active deployment path. Native Solidity ML-DSA remains impractical, and no chain-native
PQ precompile is live or assumed. See
[docs/Verifier_Roadmap.md](docs/Verifier_Roadmap.md).

## Cryptography naming (NIST)

- **ML-DSA / FIPS 204** — formerly **CRYSTALS-Dilithium** (this prototype targets
  ML-DSA-65: 1952-byte public key, 3309-byte signature).
- **SLH-DSA / FIPS 205** — formerly **SPHINCS+** (candidate for future PQ paths).

## License

MIT. Provided **as-is** for research and educational purposes. No warranty. Not audited.
**Do not use with real funds.**

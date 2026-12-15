# Threat Model

> Research prototype. Not audited. Not production custody. Do not use real funds.

This document describes the trust assumptions and threat boundaries for the
WalletWall Vault research prototype. It is written to prevent overclaiming: the
repository demonstrates a migration path and contract-level controls, but it does not
claim production readiness or real-fund safety.

## System Scope

In scope:

- `WalletWallVault` and its siblings `StablecoinVaultSimulator` and `WalletWallMultiSigVault`: deposits,
  withdrawals, accounting, replay protection, guardian recovery, pause controls, and verifier governance.
- `IPQCVerifier` implementations included in this repository.
- The off-chain ML-DSA attestor CLI and fixture tooling included in this repository.
- Local and testnet evaluation of hybrid authorization flows, and the prototypes under `prototype/`.

Out of scope:

- The private WalletWall application repository.
- Production WalletWall app behavior; production app surfaces remain read-only
  intelligence/status/readiness surfaces unless a future reviewed integration says otherwise.
- Production custody operations, deployment monitoring, key management, incident
  response, and user support.
- Claims about an exact quantum-computer timeline, including any exact "Q-day" date.
- Production-grade post-quantum security.

## Assets and Security Properties

The prototype is intended to explore these properties:

- Withdrawal authorization through signed EIP-712 messages.
- Per-owner replay protection through nonces and deadlines.
- Tamper resistance for withdrawal fields included in the signed message.
- A verifier trust boundary that can be swapped through owner-controlled governance.
- Clear separation between mock verification, trusted attestation, and future verifier
  paths.

It does not claim:

- Safe custody of real assets.
- An audited implementation.
- Production-grade quantum resistance.
- Complete operational controls.
- Independence from trusted administrators or trusted attestors.

## Primary Trust Assumptions

### Vault Owner Credentials

Each vault owner is responsible for their configured ECDSA signer and PQ public key.
The contract cannot undo a withdrawal signed with stolen keys or signed by mistake. Guardian
recovery can replace both credentials after a delay, and is itself a classical authority.

### Configured PQ Verifier

`WalletWallVault` delegates PQ signature validity to the configured `IPQCVerifier`.
The vault does not execute ML-DSA verification itself. The active verifier is therefore
the main PQ trust boundary. Every merged verifier is listed under Merged Surface below.

`MockMLDSAVerifier` is test/demo-only. It checks shape, not cryptographic validity. It
must not be treated as a real PQ authorization layer.

`AttestationPQCVerifier` verifies an authorized EVM attestor signature over a statement
about the withdrawal digest and PQ input hashes. It does not verify ML-DSA on-chain.
Its security depends on the attestor correctly verifying ML-DSA off-chain before
signing.

### Attestor

For the trusted-attestation path, the attestor key and service are trusted components.
A compromised attestor key, modified service, bypassed verifier, or malicious operator
can approve invalid PQ inputs. The prototype CLI reduces accidental mis-signing in the
demonstrated flow, but it is not a hardened attestation service.

### Owner Governance

The contract owner can pause the vault and can change the PQ verifier through a delayed
proposal/apply flow. The delay gives observers time to review a pending verifier change,
but it does not remove owner trust. A compromised owner can propose a weak verifier and
apply it after the delay.

The owner can be a multisig through `Ownable2Step`, but this repository does not deploy,
audit, or operate that multisig.

## Replay and Domain Separation

Withdrawals use an EIP-712 typed message that includes:

- `vaultOwner`
- `recipient`
- `amount`
- `nonce`
- `deadline`
- `vaultMode`

The EIP-712 domain binds signatures to the vault contract address, chain ID, and
domain name/version. A valid signature for one contract, chain, nonce, amount,
recipient, deadline, or mode should not authorize a different withdrawal.

Replay protection is provided by a strictly increasing per-owner nonce plus a signed
deadline. The contract does not maintain a global signature registry.

The trusted-attestation verifier also binds its attestation to the withdrawal digest,
public-key hash, PQ-signature hash, algorithm identifier, verifier address, chain ID,
and deadline. It has no independent nonce; it relies on the vault withdrawal digest for
replay protection.

## Threats Considered

| Threat | Current posture |
| --- | --- |
| Reusing a withdrawal signature | Mitigated by per-owner nonce and deadline. |
| Altering withdrawal amount, recipient, owner, mode, nonce, or deadline | Mitigated because those fields are signed. |
| Cross-chain or cross-contract replay | Mitigated by EIP-712 domain separation. |
| Reentrancy during ETH withdrawal | Mitigated with `ReentrancyGuard` and checks-effects-interactions. |
| Mock verifier accepted as real PQ security | Documented limitation; `PqOnly` is blocked while the mock verifier is active. |
| Malicious or compromised attestor | Not solved. This is a core trust assumption of the attestation path. |
| Malicious or compromised contract owner | Not solved. Timelocked verifier governance creates review time, not trustlessness. |
| Immediate attestor rotation inside a configured verifier | Documented; `updateAttestor` is instant and not covered by the vault's two-day verifier timelock. Near-term hardening: immutable-attestor verifier (see [Attestation_Governance_Hardening.md](Attestation_Governance_Hardening.md)). |
| Force-sent ETH | Accounted balances are unaffected; force-sent ETH is not credited to a vault. |
| Production deployment mistakes | Out of scope; this repository is not a deployment system. |
| An adversary who can forge elliptic-curve signatures | Not solved. Each merged verifier, and each authorization path documented below, rests on classical assumptions. See [Quantum-Capable Adversary](#quantum-capable-adversary). |

## Merged Surface and Maturity

Code in this repository sits at different levels of maturity. None of it has been
independently reviewed or audited, and merging a file is not a statement that it is safe.

| Level | What | State |
| --- | --- | --- |
| Merged research implementation | `contracts/`: `WalletWallVault` (ETH), `StablecoinVaultSimulator` (one mock ERC-20 test token), `WalletWallMultiSigVault`, the policy engine with its modules, and `PolicyControlBridge` | Compiled and tested in CI. Testnet and local only. The Sepolia `WalletWallVault` deployment uses the mock verifier ([Deployments.md](Deployments.md)). |
| Merged verifiers | `MockMLDSAVerifier` is structural only: it requires a non-zero digest, a 1952-byte public key, a 3309-byte signature, and at least one non-zero byte among the signature's first 32 bytes. It binds the signature to neither the key nor the digest. `AttestationPQCVerifier` and `ImmutableAttestationPQCVerifier` check an attestor's ECDSA signature and do not run ML-DSA on chain. `ZKMLDSAVerifier` wraps an external SP1 proof verifier. | The attestation path is trusted, not trustless. No SP1 wrapper is deployed or registered, and its production binding is not established ([ZK_PQ_Status_Matrix.md](ZK_PQ_Status_Matrix.md)). |
| Experimental candidates | `prototype/vnext-kernel/`: the kernel prototypes, including the Generation-2 candidate | Outside the production compilation unit. Never deployed. The Generation-2 candidate's admission record reads `GEN2_NOT_ADMITTED` since 14 December 2026, and `GEN2_ADMISSION_BLOCKED` before then ([GEN2_ADMISSION.md](../prototype/vnext-kernel/GEN2_ADMISSION.md)). |
| Research spike | `prototype/vnext-kernel/pq-verifier-spike/`: a pinned third-party on-chain ML-DSA-65 verifier with its test vectors | Connected to no vault and no kernel. Unaudited. Its open items are listed in [UNRESOLVED.md](../prototype/vnext-kernel/pq-verifier-spike/UNRESOLVED.md). |
| Specified requirement | Generation-2 post-quantum authorization ([GEN2_POST_QUANTUM_REQUIREMENT.md](GEN2_POST_QUANTUM_REQUIREMENT.md)) | Specified on 14 December 2026. It is a requirement only: no contract, prototype or verifier here meets it. |
| Independently reviewed design | None | No contract, prototype, verifier or design in this repository has had an independent security or cryptographic review. |

## Quantum-Capable Adversary

This section states what the merged code does and does not withstand if elliptic-curve
signatures can be forged. It makes no claim about when, or whether, such an adversary will
exist.

### Adversary model

The adversary is assumed able to:

- Recover the private key for any secp256k1 public key that has been revealed, and forge
  ECDSA signatures with it. An externally owned account's address is derived from a hash of
  its public key, so the key stays hidden until the key itself, or a signature made with it,
  is published. An ECDSA signature over secp256k1, as Ethereum uses it, lets anyone recover
  the signer's public key from the signature and the signed message, whether the signature
  sits in a transaction or in an off-chain message. That exposes every account that has sent
  a transaction (a vault owner's account, a guardian, the contract owner), every ECDSA
  signer whose signature has been submitted to a vault or published anywhere else, and an
  attestor once one of its attestations has been published. This is a property of ECDSA
  public-key recovery, not of digital signatures in general. ML-DSA public keys are
  published on chain in the clear, and the scheme does not depend on hiding them.
- Forge a proof for a proof system whose soundness rests on elliptic-curve or pairing
  assumptions.

The adversary is assumed unable to:

- Forge an ML-DSA-65 signature without the secret key. This assumes that ML-DSA-65
  (FIPS 204) is secure and that the code verifying it is correct. This repository
  establishes neither.
- Break Keccak-256 or SHA-256 at the output sizes used here.

Not modelled: side channels, compromised client software or signing devices, and social
engineering. The classical threats listed above still apply unchanged.

### Classical dependencies by path

The rows below are documented classical dependency paths, found by reading the merged
code. They are not an exhaustive census of authority, and a path that is missing from the
table is not thereby shown to be safe. A path is classical when an adversary holding no
ML-DSA secret key can satisfy its authorization. Each row names what such an adversary
needs for that. Rows 1 to 4 cover the signature checks of a withdrawal only; the conditions
that follow the table also apply to them.

| # | Path | Where | What the adversary needs | Delay |
| --- | --- | --- | --- | --- |
| 1 | Withdrawal in `EcdsaOnly` mode | `WalletWallVault`, `StablecoinVaultSimulator` | The vault's ECDSA signer key. | See the withdrawal conditions below. |
| 2 | Withdrawal with the mock verifier | Same contracts; the Sepolia deployment | The ECDSA signer key in `Hybrid` mode. For any non-zero digest and any 1952-byte public key, the mock accepts every 3309-byte signature that has a non-zero byte among its first 32. | See the withdrawal conditions below. |
| 3 | Withdrawal with an attestation verifier | Same contracts | The ECDSA signer key in `Hybrid` mode, and the attestor's key. | See the withdrawal conditions below. |
| 4 | Withdrawal with the SP1 wrapper | Same contracts | The ECDSA signer key in `Hybrid` mode, and a forged proof: the wrapper's on-chain check is a pairing-based proof verification. Separately, nothing on chain ties the wrapper's pinned program key to an ML-DSA-65 circuit. | See the withdrawal conditions below. |
| 5 | Multi-signature withdrawal | `WalletWallMultiSigVault` | The required number of ECDSA signer keys, and whatever the configured verifier accepts (rows 2 to 4). | None. This contract has no large-withdrawal queue, treasury quorum or policy engine. |
| 6 | Guardian recovery | `WalletWallVault`, `StablecoinVaultSimulator` | A majority of the guardian account keys. Execution replaces both the ECDSA signer and the PQ public key. | 7 days. The vault owner can cancel, by a classical transaction. |
| 7 | Guardian replacement (`setGuardians`), then row 6 | Same contracts | The vault owner's account key. | 7 days |
| 8 | Verifier governance (`proposePQVerifier`, `applyPQVerifierUpdate`) | All three vault contracts | The contract owner's key. `VerifierRotationGuard` refuses some targets, but not a permissive verifier. A replaced verifier removes only the second signature check. See verifier replacement below. | 2 days |
| 9 | Attestor rotation (`updateAttestor`) | `AttestationPQCVerifier` only | The verifier owner's key. | None |
| 10 | Kernel prototype: spend, rotation, verifier or policy change with `requirePq` false | Generation-2 candidate | The credential's ECDSA key. No second signature is evaluated. A spend also requires the vault's normal state, and a configured policy plane can refuse it. | None |
| 11 | The same with `requirePq` true | Generation-2 candidate | The credential's ECDSA key, and acceptance by the admitted verifier. The only admissible verifier class is the immutable attestation verifier (row 3), and anyone can create one for any attestor. | None |
| 12 | Kernel prototype: recovery | Generation-2 candidate | A guardian quorum, signing with ECDSA or approving through contract accounts. Execution replaces the credential. On a vault with `requirePq` true, the new key's possession proof is checked by a verifier that the recovery request itself names. | 7 days |
| 13 | Kernel prototype: `bindMigration`, then `egress` | Generation-2 candidate | A guardian quorum and the credential's ECDSA signature. The second signature is not evaluated on this path, whatever `requirePq` is. Once the delay has passed, anyone can move each asset's full balance to the bound destination. | 7 days |

**Withdrawal conditions (rows 1 to 4).** On `WalletWallVault` and `StablecoinVaultSimulator`
a withdrawal is subject to more than its signature checks:

- An ordinary withdrawal (`withdraw`) settles in the same transaction once the signatures,
  nonce, deadline, mode and balance checks pass. Anyone may submit it.
- Large-withdrawal timelock. When the contract owner has configured a non-zero threshold,
  a withdrawal above it is refused by `withdraw` and must be queued. Zero, the initial
  value, disables the feature. The same signature checks run when it is queued. It can be
  finalized only after the configured delay and only by a transaction from the vault
  owner's account, which can also cancel it.
- Treasury quorum. When the vault owner has set a treasury threshold, finalizing a queued
  withdrawal also needs that many approvals from guardian accounts.
- Policy engine. When one is configured, it can refuse a withdrawal when it is admitted,
  and again when a queued withdrawal is finalized. The merged modules are a daily spend
  limit, a recipient allowlist and a sanctions list.

These controls add time, further classical keys (the vault owner's account, guardian
accounts) and limits on amount or recipient. None of them is a post-quantum authorization.

**Verifier replacement (row 8).** A rotation target must have code, and
`VerifierRotationGuard` restricts it further: the target cannot be a halted wrapper, cannot
carry the identity of a halted wrapper the vault verified through, and cannot be one the
proposing owner could halt. An account that can halt the current or pending verifier
cannot become the owner. The guard does not check
what a target verifier accepts, so a malicious owner can still install a permissive
verifier after the delay. That removes only the second signature check. It satisfies no
other predicate: in `Hybrid` mode a withdrawal still needs the vault's ECDSA signer
signature, and every withdrawal still needs the current nonce, an unexpired deadline, the
vault's mode, a sufficient balance and the withdrawal conditions above. Only in `PqOnly`
mode is the verifier the sole signature check.

### Primitive availability is not end-to-end protection

This repository contains post-quantum building blocks: off-chain ML-DSA-65 signing and
verification (`pqc/`, `src/verifier/`), a zkVM program that verifies ML-DSA-65
(`zkvm/guest/`), and a pinned on-chain ML-DSA-65 verifier
(`prototype/vnext-kernel/pq-verifier-spike/`). The presence of a primitive does not protect
an asset. For a vault to protect what it holds against the adversary above, all of the
following must hold together:

- Every path that can move assets, or replace a credential or a verifier, requires a
  post-quantum authorization: withdrawal, rotation, recovery, migration, egress, and
  verifier and policy governance.
- The check of that authorization is itself sound against the adversary. An attestation
  signed with a classical key is not, and neither is a proof system that rests on classical
  assumptions.
- The authorization is bound to the vault, the chain and the operation, and the registered
  public key is well-formed.
- No role that acts on a classical signature can move assets or replace a credential or a
  verifier.
- The design and its implementation have been independently reviewed.

No merged contract and no prototype in this repository meets these conditions.

Since 14 December 2026 these conditions are also a requirement. The owner directed that Generation-2 readiness
requires mandatory post-quantum authorization across every independently sufficient path capable of moving
protected assets or changing effective authority ([GEN2_POST_QUANTUM_REQUIREMENT.md](GEN2_POST_QUANTUM_REQUIREMENT.md)).
Rows 10 to 13 above are why the Generation-2 candidate does not meet it. The requirement is stated, not met.
Its binding condition is also sharper than the third condition above: the signature covers each act's complete,
canonical, domain-separated authorization message, which names the chain, the vault, the generation, the acting
authority, the signature mode and the security profile and carries a one-time nonce. A construction that hashes the
message first keeps the bound profile's strength, and a generic 256-bit digest is never the sole binding (requirement
section 5b, corrected 14 December 2026). The deployment identity it binds is complete and at full native width: the
chain, root, factory, implementation, vault, generation, authority and security-profile identities. The vault's
160-bit address alone is not enough, and replay across chains, deployments, generations, roles or implementations is
refused (interpreted 14 December 2026). A classical-only refusal is bounded in its cumulative effect: no renewal,
rolling window or guardian-quorum cancellation on classical approvals alone can delay a valid post-quantum-authorized
recovery, or keep the vault contained, beyond the admitted cumulative bound. The emergency escape's failure model
includes failure of the primary cryptographic assumption family, and its destination is at least as strong as the
vault over its whole custody and authorization boundary when the relocation executes (requirement sections 2 and 6a,
decided 15 December 2026).

### What a vault cannot protect

A vault's authorization can at most protect the assets held in that vault. It does not
change the security of the chain it runs on. Transaction signatures, validator and sequencer
keys, bridge and upgrade keys, and a token issuer's own controls remain classical. Any of
them can censor or reorder transactions, and the issuer of a freezable or upgradeable token
can freeze or rewrite a balance whatever the vault requires. Nothing in this repository
makes Ethereum, Base or any token post-quantum secure.

### Denial and emergency paths

The contract owner can pause a vault, which stops withdrawals and recovery; cancelling a
queued withdrawal stays available. A forged or lost owner key can therefore freeze funds.
Neither pausing nor contract ownership moves assets. Verifier governance (row 8) can remove
the second signature check after its delay, and that alone does not move assets either: the
other predicates described under verifier replacement still apply. The halt principal of
the SP1 wrapper can make it reject every proof, permanently. A relayer can decline to
submit a transaction; it cannot forge one.

## Known Gaps

- No vault path verifies ML-DSA on chain. A pinned on-chain ML-DSA-65 verifier exists only
  as an unaudited research spike, connected to no vault and no kernel.
- The Generation-2 post-quantum requirement (14 December 2026) is specified and not implemented:
  - no candidate meets it;
  - the only verifier class a Generation-2 kernel can admit checks a classical attestation;
  - no emergency recovery mechanism of the required kind exists;
  - production gate PG-16 is open.

  See [GEN2_POST_QUANTUM_REQUIREMENT.md](GEN2_POST_QUANTUM_REQUIREMENT.md).
- The SP1 proof path is an unaudited scaffold. No wrapper is deployed or registered, its
  production binding is not established, and its on-chain check does not withstand the
  adversary described above.
- No documented path is post-quantum end to end: each merged verifier either checks nothing
  cryptographic or rests on classical assumptions. See
  [Quantum-Capable Adversary](#quantum-capable-adversary).
- No threshold attestor committee.
- Attestor rotation inside `AttestationPQCVerifier` is immediate and is not covered by the
  vault's verifier timelock. `ImmutableAttestationPQCVerifier` removes that rotation
  authority; it does not remove trust in the attestor. See
  [Attestation_Governance_Hardening.md](Attestation_Governance_Hardening.md).
- No hardened attestor service, key isolation, monitoring, transparency log, or
  incident process.
- No audited multisig or timelock-controller deployment.
- No formal verification, no third-party audit, and no independent cryptographic review of
  any contract, prototype or verifier in this repository.
- Custody is limited to test assets: ETH on testnets and local chains, and mock ERC-20 test
  tokens in the simulator and the kernel prototypes. There is no custody model for a real
  stablecoin, a fee-on-transfer or rebasing token, or an NFT.
- Every production gate in [BASE_MAINNET_PRODUCTION_GATES.md](BASE_MAINNET_PRODUCTION_GATES.md)
  is open, and the deployment scripts refuse mainnet chain ids.
- No claim about when quantum-capable key recovery may become practical.

## Safe Interpretation

WalletWall Vault may be described as a research prototype that demonstrates how a
classical ECDSA authorization path could be combined with a PQ verifier interface and a
trusted attestation migration step.

It should not be described as production-ready, audited, quantum-proof, quantum-resistant,
post-quantum secure, safe for real funds, a custody product, a production deposit or
withdrawal service, a real-yield product, or a mainnet production write path. Local and
Sepolia simulator paths are developer/testnet rehearsal exceptions only.

It may be described as containing post-quantum research components. It should not be
described as protecting assets against a quantum-capable adversary: as merged, each
documented path that moves assets or replaces credentials rests on classical keys or on a
verifier that does, and none has been independently reviewed.

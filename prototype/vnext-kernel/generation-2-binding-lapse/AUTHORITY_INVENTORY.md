# Authority inventory: the Generation-2 kernel, function by function

> # EXPERIMENTAL · NOT AUDITED · NOT PRODUCTION · NO DEPLOYMENT · NOT ADMITTED
>
> This inventory describes prototype code compiled in-test against a local mock asset. It is not a security
> assessment by any third party, and nothing here is a claim that any path is safe. The repository's real-funds
> warnings are unchanged.

**Subject.** The binding-lapse successor
([`contracts/VaultKernelGen2LapsePrototype.sol`](contracts/VaultKernelGen2LapsePrototype.sol)), behind the Generation-2
candidate's factory and verifier provenance root. Section 4 lists every row that differs from the Generation-2 admission
candidate, whose own machine-checked statement of its authority is
[`../generation-2/authority/gen2-authority-manifest.json`](../generation-2/authority/gen2-authority-manifest.json).

**Method.** Each row was read from the source. The repository's authority checker confirms the mechanism and the state
effects of every function (`test/Gen2BindingLapseAuthority.test.ts`), and that test requires every state-changing
function in the successor's ABI to have a row in section 2. **Nothing checks the prose of a row.**

## 1. The four ways this kernel accepts an authorization

| Mechanism | What the kernel checks | What it rests on |
| --- | --- | --- |
| **Floor** | `ecrecover` of the EIP-712 digest equals `ecdsaSigner` | One secp256k1 key |
| **Hybrid** | The floor, **and**, only when `securityFloor.requirePq` is set, that `keccak256(pqKey)` is the committed hash and the installed verifier answers `true` for `(digest, pqKey, pqSig)` | The secp256k1 key, and whatever the installed verifier checks |
| **Quorum** | At least `guardianThreshold` distinct members of the committed roster attest the digest: an ECDSA signature, or an ERC-1271 answer obtained by `staticcall` under a 30,000-gas cap | `k` guardian keys, or `k` guardian contracts' own logic |
| **Possession** | The incoming credential signs for itself: its ECDSA key, and on an armed floor its PQ key, through the installed verifier for a rotation and the proposed one for a recovery | The incoming keys |

Two facts about the Hybrid mechanism decide most of section 3:

- **`requirePq` is the kernel's decision, not the caller's, and it is monotone.** It can be armed once, by `setVerifier`,
  and no principal can disarm it. A vault born with it unset, which the custody adjudication recommends for a first
  version, authorizes every Hybrid-gated function on the floor alone until it is armed.
- **The only verifier a Generation-2 vault admits is created by the provenance root named in the clone's own code**, and
  that root creates one class: an attestation verifier. It checks an **ECDSA** signature by a fixed attestor over a
  statement that an ML-DSA-65 signature was verified off-chain. It does not verify ML-DSA on-chain.

## 2. Every state-changing function

`k` is the guardian threshold. "Permissionless" means the caller needs no key. "NORMAL only" means the effective state:
a vault whose containment has expired, or whose binding has lapsed, is NORMAL.

### Deposits and withdrawals

| Function | Gate | Bound |
| --- | --- | --- |
| `receive` | Permissionless | Native value arrives and is not spendable. It leaves only by `egress` |
| *(no function)* | A plain ERC-20 `transfer` to the clone is a deposit. The kernel is not called and cannot refuse it | The admitted asset is then spendable by `execute`. Any other token leaves only by `egress` |
| `execute` | Hybrid, NORMAL only. A policy plane, if one is set, is then called and may refuse | Moves the one asset named in the clone's code, to the signed recipient, for the signed amount, on a spend nonce. Settles only on an observed balance decrease equal to the amount. The plane cannot authorize a spend. It is a state-changing call into its own code in the middle of one, and it can also deny by reverting |

### Credential registration and rotation

| Function | Gate | Bound |
| --- | --- | --- |
| `initialize` | One-shot, in the transaction that creates the clone | The whole genesis authority is bound into the clone's address, so a caller can create only the vault that configuration names |
| `rotateCredential` | Hybrid by the outgoing credential, **and** Possession by the incoming one, NORMAL only | Advances the credential generation, which every signature commits to |

### Guardians and recovery

| Function | Gate | Bound |
| --- | --- | --- |
| `setGuardians` | Quorum of the **current** roster, NORMAL only. The credential is not asked | Replaces roster and threshold at once, and advances the guardian generation |
| `initiateRecovery` | Quorum. Refused while a binding is live, while another request is live, and when RETIRED | Proposes a new credential and a replacement verifier. Executable from 7 days after initiation, expired at 21 |
| `cancelRecovery` | **Floor only**: the ECDSA key alone, also on an armed floor | At most 2 per challenge epoch |
| `cancelRecoveryByQuorum` | Quorum | The guardians withdraw a live request |
| `executeRecovery` | Permissionless once matured, with Possession by the proposed credential | Installs exactly the stored proposal. Makes no asset call |

### Verifier governance and security-floor changes

| Function | Gate | Bound |
| --- | --- | --- |
| `setVerifier` | Hybrid, NORMAL only. The verifier must have code and must have been created by the provenance root | The only writer of the security floor outside genesis. `requirePq` may go from unset to set, never back. The other three floor fields are signed metadata that no authorization path reads |
| `setPolicy` | Hybrid, NORMAL only | Only `execute` calls the plane. `bindMigration` signs over the plane's address, so changing it voids binding signatures not yet used |

### Migration and egress

| Function | Gate | Bound |
| --- | --- | --- |
| `bindMigration` | Quorum **and Floor only**: the credential's ECDSA key alone, also on an armed floor. Refused while a recovery or another binding is live, and when RETIRED | Fixes the destination, which must be a contract with the signed code hash and not the vault itself. Binds no amount and no asset set. The binding lapses 21 days later unless retired |
| `egress` | Permissionless. Refused before day 7 of a binding, once the binding has lapsed, and whenever the destination's code is not what was bound. Never refused for time once RETIRED | Moves the whole balance of the one holding the caller names to the bound destination, and nowhere else. Writes no state |
| `retire` | Quorum **and Floor only**, as `bindMigration`, from day 7 of a live binding. Refused when the destination's code is not what was bound | Signed over this binding's destination, code hash and `boundAt`. The only writer of RETIRED, which is permanent |

### Emergency containment

| Function | Gate | Bound |
| --- | --- | --- |
| `enterContainment` | Quorum, NORMAL only | Withdraws spending and authority changes for 3 days, at most 6 days in any rolling 30. Ends by the clock alone. Recovery and binding stay available |

### Administrative and factory authority

| Function | Gate | Bound |
| --- | --- | --- |
| *(the kernel)* | **There is no owner, admin, pauser, upgrader or fee role**, and no generic call | The implementation initializes itself at deployment and can never be a vault. A clone's code never changes |
| *(factory)* `constructor` | Its deployer, once | Fixes the implementation, the generation, the verifier provenance root and the admitted asset. No setter of any of the four exists |
| *(factory)* `deployVault` | Permissionless | Creates only the vault whose address the supplied genesis names |
| *(provenance root)* `deployVerifier` | Permissionless, ownerless | Creates an attestation verifier for a non-zero attestor the caller names, at most one per attestor. Admissibility is a fact about how a verifier was created, not a judgement of its attestor |

## 3. Paths that need no post-quantum key

[`docs/THREAT_MODEL.md`](../../../docs/THREAT_MODEL.md) defines the adversary: one who can recover the private key of any
secp256k1 public key that has been revealed, a published signature being enough to reveal it, and who cannot forge an
ML-DSA-65 signature without the secret key. It also sets the bar: every path that moves assets or replaces a credential
or a verifier must require a post-quantum authorization whose check is itself sound against that adversary, and no role
acting on a classical signature may do either. Measured against that bar, on a vault with `requirePq` **armed**:

| # | Path | Keys the adversary must recover | Outcome | Bound in its way |
| --- | --- | --- | --- | --- |
| C-1 | `bindMigration`, then `egress`, and `retire` | The credential's ECDSA key and `k` guardian keys | The whole balance, to a contract of the adversary's choosing, and the vault retired toward it | 7 days. **No principal of the vault can stop a bound egress inside its window**: a live binding refuses spending, rotation, recovery and containment |
| C-2 | `initiateRecovery`, then `executeRecovery` | `k` guardian keys | The credential, its PQ key and the verifier are replaced by the adversary's | 7 days at least. Each of up to two cancellations by the credential holder makes the quorum start its 7 days again |
| C-3 | `setGuardians` | `k` guardian keys | The roster is replaced, at once | NORMAL only |
| C-4 | `cancelRecovery` | The credential's ECDSA key | An approved recovery is cancelled | Twice per epoch |
| C-5 | `enterContainment` | `k` guardian keys | Spending is denied | 6 days in 30 |
| C-6 | `execute`, `rotateCredential`, `setVerifier`, `setPolicy` | The credential's ECDSA key and the attestor's ECDSA key, whose public key any published attestation reveals | Everything the credential can do | None beyond the policy plane, which the same keys replace |
| C-7 | `cancelRecoveryByQuorum` | `k` guardian keys | A live recovery request is withdrawn | None |

A guardian seat held by a contract answers through ERC-1271, so C-1, C-2, C-3, C-5 and C-7 rest on whatever that contract
checks. The kernel asks it by `staticcall` with 30,000 gas, so such a seat can report a decision but cannot make an
expensive one inside the call.

On a vault with `requirePq` **unset**, every Hybrid row is the floor alone, and the edge that arms it is itself taken
with the ECDSA key.

Outside any vault's reach, and unchanged: transaction inclusion and ordering rest on the chain's own keys, and the
admitted asset's issuer can freeze or rewrite a balance whatever the kernel requires.

**No path in this kernel is post-quantum end to end.** That is the repository's standing statement about every
contract and prototype it holds, applied here function by function, and the binding lapse does not change it.

## 4. What the binding lapse changes in this inventory, and what it does not

| | Candidate | Successor |
| --- | --- | --- |
| A binding's veto over spending, rotation, recovery and containment | Unbounded: nothing lifts it. A successful egress empties the vault, and the state stays MIGRATION_ONLY, or RETIRED after `retire()` | Ends 21 days after the binding with no principal acting, unless the binding's makers retired the vault |
| `retire` | Permissionless after the delay, with nothing moved | Quorum **and** floor, from day 7 of a live binding, over that binding |
| `egress` | Open from day 7 of a binding, forever | Open from day 7 until the lapse, and forever only from RETIRED |
| `bindMigration` | Refuses any earlier binding | Refuses a **live** earlier binding |
| Every "NORMAL only" row | Refused forever once a binding exists | Open again when a binding lapses |
| An issuer block on the bound destination | The asset can neither leave nor be spent, and the vault cannot recover or rebind | The binding lapses and the vault is a live vault again |

One authorization mechanism changes: `retire` goes from permissionless to the binding's own conjunction. Every other
function is gated as on the candidate. What changes for them is **when** a binding stops gating.

**C-1 is not narrowed.** The lapse bounds a binding that cannot execute, and does nothing about one that can.

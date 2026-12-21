# Generation 2: the post-quantum spend closure

> # EXPERIMENTAL · NOT AUDITED · NOT PRODUCTION · NO DEPLOYMENT · NOT A KERNEL CANDIDATE · NOT ADMITTED
>
> A research prototype on a local simulated EVM, against a local mock asset. Nothing was deployed. It changes no
> contract, no candidate, no admission row and no production gate, and it changes no verdict: Generation 2 stays
> `GEN2_NOT_ADMITTED`, its development program stays BLOCKED, and the requirement stays **Specified**. The
> repository's real-funds warnings are unchanged.
>
> **It meets no requirement.** It shows one mechanism working on one path, under a trust model that section "What
> this rests on" states and that nothing here establishes.

The coverage matrix ([`../generation-2-pq-coverage/`](../generation-2-pq-coverage/)) found a post-quantum signature
verified on 0 of 59 authority paths, for reasons it names. This folder takes the smallest asset-moving path, the
spend, and removes the reasons that are code: it is the first path in this repository on which a post-quantum
signature is actually verified, on chain, in the same call, before an asset moves.

## What it is

[`contracts/VaultPqSpendClosurePrototype.sol`](contracts/VaultPqSpendClosurePrototype.sol): one asset, one
credential, and exactly one state-changing function, `spend`.

- **It is a closure of one path, not a vault.** Nothing else can move the asset, and nothing can change who
  authorizes, because no other function exists. Every authority is an immutable. That is how the path set is closed
  here: by having one path. It has no rotation, recovery, migration or emergency escape, so it could not be a custody
  design, and is not offered as one.
- **`spend` is hybrid.** It takes effect only when the contract's own `ecrecover` matches the credential's secp256k1
  address **and** the pinned verifier accepts an ML-DSA-65 signature over the same message.
- **The post-quantum signature covers the message, not a digest.** The construction is pure ML-DSA (FIPS 204) with a
  context string, which section 5b of the requirement prefers. The verifier is handed the 436-byte message itself.
- **The message is fixed-width and fixed-order**, seventeen fields: the operation (a message type), the
  authorization role, the chain id, this contract and its own code hash, the verifier and its code hash, the key
  handle and the code hashes of the key blobs, the credential, the asset, the recipient, the amount, the nonce and the
  deadline. This contract is not a clone and has no factory or root, so its implementation identity is its own code.
- **It fails closed.** If the verifier's code or a key blob is no longer what the message names, or the verifier
  reverts, runs out of gas or returns anything but `true`, the call reverts and the nonce is not consumed.

The verifier is the pinned third-party ML-DSA-65 verifier of [`../pq-verifier-spike/`](../pq-verifier-spike/),
compiled by that spike's own compiler path. This folder changes nothing there. The closure contract itself is built
under the kernel build constraints: solc 0.8.24, optimizer 200 runs, the legacy pipeline, no `DELEGATECALL`.

## What the suite shows

[`test/Gen2PqSpendClosure.test.ts`](test/Gen2PqSpendClosure.test.ts), 29 tests. After every one of them, accepted or
refused, the suite reads the authority back and requires it to be what it was at birth.

| Claim | How it is shown |
| --- | --- |
| Valid post-quantum authorization succeeds | ECDSA by the credential and an ML-DSA-65 signature over the whole message: the asset moves, once. An independent implementation agrees the signature is valid |
| Classical-only authorization fails | With the ECDSA leg valid and every unsigned input valid: no second signature, the ECDSA signature reused, a classical attestation, zero bytes of the right length, a hash of the message, and a valid ML-DSA signature by another key are each refused by the post-quantum check. Nothing moves and no nonce is consumed |
| The refusal is the ML-DSA check's | An ablation: the same contract built over a verifier that answers `true` to everything spends on ECDSA alone |
| The path is hybrid | A valid ML-DSA signature with no ECDSA signature, or one by another key, is refused by the floor |
| Missing, malformed and invalid signatures fail closed | Empty, one byte short, one byte long, a bit flipped in the challenge, the response, the hint and the last byte, all `0xff`: each refused, and an independent ML-DSA-65 implementation gives the same verdict on every one |
| The message binds what it must | Each of the seventeen fields is read back at its own offset: operation, role, chain, deployment, implementation, verifier, key, credential, asset, recipient, amount, nonce, deadline |
| Each field is bound by the post-quantum signature | With the ECDSA leg re-signed for the changed act, the post-quantum signature for the original act is refused: recipient, amount, deadline, nonce, and another instance with the same keys |
| Cross-operation, cross-role, cross-chain | A real signature by the right key over a message that differs only in the operation, the role or the chain id is refused |
| Rejected operations change nothing | After every refusal: the balance, the nonce and the whole authority are unchanged |
| One construction | The right key over the right message under another context, the empty context, or as a signature over a digest of the message, is refused |
| It fails closed | A verifier made to revert, answer false, answer 2, answer 31 bytes, answer true to everything, or have no code is refused before it is asked, even with a real signature. A replaced key blob is refused. A verification starved of gas refuses and consumes no nonce |
| A revert and a false refuse alike | The pinned verifier answers false to a signature of the right length that does not verify, and reverts on any other length. Both are shown on the verifier itself, and both end in `PqRejected` with nothing changed. A closure built over a verifier that itself reverts, answers false, answers 2, answers true in 31 or 64 bytes, or answers nothing refuses a fully signed spend the same way |
| The message is canonical | An independent encoder produces the same 436 bytes |

## Gas and limits, measured

[`MEASUREMENTS.json`](MEASUREMENTS.json) is written by the suite and compared with a fresh measurement on every run.
**Local simulated EVM (Hardhat EDR, Osaka rules). Not a cost claim for any network. Base costs are not measured.**

| Quantity | Value |
| --- | --- |
| Gas used by a spend, over 6 spends | 1,828,391 to 1,855,413 |
| Least gas limit under which one fixed spend completes | 1,841,649. One less, sent for real, is refused and consumes no nonce |
| Calldata of a spend | 3,684 bytes, of which the ML-DSA-65 signature is 3,309 |
| Authorization message | 436 bytes |
| EIP-7825 per-transaction gas cap | 16,777,216. Headroom at the least limit: 14,935,567 |
| Closure runtime code | 4,609 bytes, against the 24,576-byte limit |

Almost all of the gas is the verifier's. The spike records that verifier at about 1.54 million gas for a 32-byte
message. Repricing risk is the spike's finding, not re-measured here: a spend whose verification no longer fits the
gas it is sent with fails closed, as the starvation test shows, and does not fall back to anything.

## What this rests on

The trust model, stated. **None of these is established here.** Each is a requirement still open.

| Assumption | Why it is only an assumption | Requirement left open |
| --- | --- | --- |
| The pinned verifier is a correct ML-DSA-65 verifier | It is a third-party implementation, unreviewed. The spike's record is partial conformance evidence, and vectors passing is not soundness | PQR-3, PQR-10 |
| The key published under the handle is the honest expansion of the holder's public key | The expansion is done off chain and nothing on chain checks it. The spike records hostile and degenerate keys this verifier accepts | PQR-9, `G2-PQ-KEY` |
| Whoever deployed the instance named the right authority | Genesis is unsigned: the constructor takes what it is given | `G2-PQ-GENESIS` |
| The code identities in the message are strong enough | They are 256-bit Keccak code hashes, which give 128 bits of collision strength. Section 5b requires 384 bits at category 3 | `G2-PQ-DEPLOYMENT-IDENTITY` |
| The chain, its sequencer and the asset behave | Classical dependencies, as everywhere in this repository | PQR-12 |

The ablation test executes the first line: the closure is worth exactly what its named verifier is.

## Independent conformance evidence for the verifier, and what it is not

The WalletWall Quantum Lab tested the verifier this closure calls, as bytes, in its increment "Gen-2 verifier
conformance 01". It is pinned here by content, not by a moving reference:

| | |
| --- | --- |
| Repository | `Wallet-Wall/walletwall-quantum-lab`, draft pull request 24 (not merged when this was written) |
| Commit read | `f1fd6a7bd578b60c781a48d40281fce425ff2d20`; the evidence was produced from `076f7a9aa5f5dbed412d1a5ace5546c2b0e20db2` |
| Evidence package | `evidence/gen2-verifier-conformance-01`, identity (SHA-512) `34feefe6a5571b7cd3a03503211ff29dc78221226a92eea8c512b02e976669756f609d4ad6518f6ea63be627bce63f2585ea6ab74cc670577d96c4fc2bdb22e5` |
| Record and handoff | `research/GEN2-VERIFIER-CONFORMANCE-01.md`, `research/gen2-verifier-conformance-01-handoff.md` |
| Vault revisions it read | `477da34101af4e5b7ffe570359df9966053a1ba7` (the verifier spike and the spend closure) and `29d88794658906430fcc6ada92dd0da71976b982` (the credential closure), each file pinned by SHA-512 |

What that evidence reports, in its own terms: the lab rebuilt the verifier from this repository's vendored sources
and got the digests `../pq-verifier-spike/results/build.json` records; all 225 NIST ACVP and Wycheproof ML-DSA-65
cases gave the same answer on it as in the lab's earlier sealed study; 24 valid signatures over the messages these
closures compute were byte-identical from six implementations and a seventh library, and accepted by all; none of
195 invalid cases was accepted by anyone; and a signature of the wrong length makes the verifier revert where a
signature that merely fails makes it answer false.

**It is verifier conformance, on finite inputs. It is not end-to-end authorization assurance, and it is not a
review.** The lab executed no spend and no rotation and says so; it called only the view functions that return a
message. Whether the closure handles the verifier's answers correctly is shown by this folder's own suite, and
only for the cases that suite runs. Neither is the independent review PQR-3 and PQR-10 name. The first line of the
trust model in "What this rests on" stays an assumption: the evidence above is partial conformance evidence toward
it, and the matrix still reports this path as `EXPERIMENTAL_PQ_CHECK_UNREVIEWED`. No admission row, verdict or
maturity state changes.

The credential closure's source was changed after the lab read it, in comments only (the message lengths, corrected
to what the encoder produces). A comment changes the compiler's metadata and so the closure's code hash, which every
message names; the lab's pin of that one file therefore no longer matches, and its figures for the closure's
messages are of the revision it names.

## Where it stands on the matrix

The coverage matrix now carries this closure, in a section of its own, counted apart from every kernel. A path
counts as verifying a post-quantum signature when four conditions hold. On this path three now do: the verifier is
reached, in `spend`'s own body; the second factor cannot be absent; and the verifier is handed the message. The
fourth does not: the verifier class is not registered as a sound post-quantum class, because registration needs the
review PQR-3 and PQR-10 name. The matrix therefore reports the path as `EXPERIMENTAL_PQ_CHECK_UNREVIEWED`:
implemented and executed, with an ML-DSA-65 verification answering, unreviewed. **It does not count the path as
verified, and should not.** The kernels' count stays 0 of 59. What is left on this path is assurance, not code.

| Thing | State |
| --- | --- |
| The requirement | Specified |
| This closure | **Experimental**: code outside any admitted candidate |
| Post-quantum authorization in any kernel | not Implemented, not Enforced, not Assured, not Production-ready |

## What comes after

In the order the matrix gives, asset-moving first:

1. The other asset-moving path, the exit (`bindMigration` then `egress`), needs the same check on the binding and a
   destination comparison. It needs a decision this folder does not make: what a destination must be.
2. Then the authority-changing paths: rotation, which needs key registration that refuses malformed keys (PQR-9);
   recovery and the roster, which need post-quantum guardian approvals; and the emergency escape, which the
   requirement keeps the generation blocked without.
3. None of it fits in an existing kernel as built: the verifier interface there hands over 32 bytes.

## Reproducing

```bash
npx hardhat --config prototype/vnext-kernel/generation-2-pq-spend-closure/hardhat.config.ts test
```

This suite has its own isolated build. The "Experimental PQ Closures" job of the vNext Kernel workflow runs it,
with the verifier spike it depends on, through `generation-2-pq-coverage/run-closure-suites.ts`. That is regression
coverage of an experimental prototype: not review, not assurance, and no admission row reads it. It needs solc
0.8.30 for the vendored verifier and solc 0.8.24 for the closure.

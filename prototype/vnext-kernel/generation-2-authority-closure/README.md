# Generation-2 authority-closure successor: the map

> # EXPERIMENTAL · NOT AUDITED · NOT PRODUCTION · NO DEPLOYMENT · NOT ADMITTED
>
> A research prototype. A successor **candidate** to the committed-authority checkpoint, compiled in-test against a
> **local mock** asset. Nothing was deployed, no network configuration exists, and no real token or address appears
> anywhere in this tree. It changes no verdict: Generation 2 stays `GEN2_ADMISSION_BLOCKED`,
> `PRODUCTION_BASE_USDC = NOT_ADMITTED` and `MAINNET_REAL_FUNDS = NOT_APPROVED`. The repository's real-funds warnings
> are unchanged.
>
> **Structure, not post-quantum enforcement.** No post-quantum signature is verified anywhere in this kernel.

What this tree establishes, and what it does not, is in
[`AUTHORITY_CLOSURE_CANDIDATE.md`](AUTHORITY_CLOSURE_CANDIDATE.md). This file is only the map.

## The idea in one paragraph

One kernel for one profile, with an order of authority in it. **W**, the credential's whole profile, chooses every
outcome and can withdraw any pending trigger. **B**, the committed backup, recovers the vault to itself with nobody's
help. **Q**, the guardian quorum, pulls the exit trigger toward a destination W committed, and chooses nothing. The
credential's ECDSA key alone does nothing. A trigger with nothing committed behind it is shut, so nothing can be
triggered before it was chosen.

Three things that paragraph does not say, and the record does. Whoever holds W holds the vault, and no counter bounds
its veto: this profile has `I-VETO-ORDER` where the D1 profile has `I-VETO-BOUND`. Where every committed outcome has
gone bad and W has failed, nothing moves, and no rule that forbids a classical choice can change that. And the
verifier behind "whole profile" is classical today.

## Where the other profile lives

The D1 profile, in which the guardian quorum is an accepted recovery trust root and the credential's veto is bounded,
is the lapse successor in [`../generation-2-binding-lapse/`](../generation-2-binding-lapse/). This change does not
touch it. [`../generation-2-committed-authority/`](../generation-2-committed-authority/) is the experimental checkpoint
this kernel is derived from, and does not move either.

Only the kernel is new. It imports the candidate's plane interface by path, and the suites deploy it behind the
candidate's own factory, unmodified.

## Layout

```text
generation-2-authority-closure/
  contracts/VaultKernelGen2ClosurePrototype.sol   the successor: the checkpoint with declared additions and removals
  compile.ts                                      the candidate's pinned compiler path, in memory; exact-once mutants
  harness.ts                                      calldata for the acts this kernel changes or adds
  model.ts                                        the checkpoint's two questions, on this kernel
  AUTHORITY_CLOSURE_CANDIDATE.md                  the record
  test/                                           the two heavier suites, run by explicit path (below)
```

The deterministic suites are in `prototype/vnext-kernel/test/` and run with the prototype suite:

- `Gen2AuthorityClosureDerivation.test.ts`: the successor is the checkpoint with the declared additions and removals.
- `Gen2AuthorityClosure.test.ts`: the profile, pre-emption, authority closure, denial, liveness, and `I-VETO-ORDER`.
- `Gen2AuthorityClosureAuthority.test.ts`: the repository's own authority checker, on the successor.
- `Gen2AuthorityClosureTrapModel.test.ts`: asset liveness as a counted set of states, beside the two kernels before it.

## Running the heavier suites

```bash
npx hardhat --config prototype/vnext-kernel/hardhat.config.ts test prototype/vnext-kernel/generation-2-authority-closure/test/Gen2AuthorityClosureModel.test.ts
```

```bash
npx hardhat --config prototype/vnext-kernel/hardhat.config.ts test prototype/vnext-kernel/generation-2-authority-closure/test/Gen2AuthorityClosureMutants.test.ts
```

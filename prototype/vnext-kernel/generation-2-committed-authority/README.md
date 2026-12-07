# Generation-2 committed-authority successor: the map

> # EXPERIMENTAL · NOT AUDITED · NOT PRODUCTION · NO DEPLOYMENT · NOT ADMITTED
>
> A research prototype. A successor **candidate** to the binding-lapse successor, compiled in-test against a **local
> mock** asset. Nothing was deployed, no network configuration exists, and no real token or address appears anywhere in
> this tree. It changes no verdict: Generation 2 stays `GEN2_ADMISSION_BLOCKED`, `PRODUCTION_BASE_USDC = NOT_ADMITTED`
> and `MAINNET_REAL_FUNDS = NOT_APPROVED`. The repository's real-funds warnings are unchanged.
>
> **Structure, not post-quantum enforcement.** No post-quantum signature is verified anywhere in this kernel.

What this tree establishes, and what it does not, is in
[`COMMITTED_AUTHORITY_CANDIDATE.md`](COMMITTED_AUTHORITY_CANDIDATE.md). This file is only the map.

## The idea in one paragraph

Where the balance goes and who holds the vault next are chosen in advance, under the vault's whole active profile, as
**commitments**. The paths that need no verifier, the guardian quorum and the ECDSA floor, can then only **trigger** a
committed outcome: on an armed vault, while a commitment stands, they can pick between the two committed exits and
cannot name, replace or remove one. The trigger still consults no plane, so it still works when the verifier is dead.

Three things that paragraph does not say, and the record does. A commitment does not undo a trigger pulled before it.
Commitments restrict the honest side too, so there are states with no exit that the lapse successor does not have. And
the verifier behind "whole active profile" is classical today.

## Why this tree exists

[`../generation-2/`](../generation-2/) is the measured input of the Generation-2 admission receipts, and
[`../generation-2-binding-lapse/`](../generation-2-binding-lapse/) is the merged record of the kernel this one extends.
Neither moves, and neither does anything under `contracts/`, `stateful/` or `erc20-spend-plane/`. The previous
candidates and their verdicts stand as they were recorded.

Only the kernel is new. It imports the candidate's plane interface by path, and the suites deploy it behind the
candidate's own factory, unmodified.

## Layout

```text
generation-2-committed-authority/
  contracts/VaultKernelGen2CommittedPrototype.sol   the successor: the lapse kernel plus one declared delta
  compile.ts                                        the candidate's pinned compiler path, in memory; exact-once mutants
  harness.ts                                        calldata builders the suites share
  model.ts                                          when the assets can leave, and when a classical adversary takes them
  COMMITTED_AUTHORITY_CANDIDATE.md                  the record
  test/                                             the two heavier suites, run by explicit path (below)
```

The deterministic suites are in `prototype/vnext-kernel/test/` and run with the prototype suite:

- `Gen2CommittedAuthorityDerivation.test.ts`: the successor is the lapse kernel plus the declared statements.
- `Gen2CommittedAuthority.test.ts`: commitment, restriction, forced triggers, pre-emption, the trap and its mitigations.
- `Gen2CommittedAuthorityAuthority.test.ts`: the repository's own authority checker, on the successor.
- `Gen2CommittedAuthorityTrapModel.test.ts`: the asset trap commitments create, as a counted set of states.

## Running the heavier suites

```bash
npx hardhat --config prototype/vnext-kernel/hardhat.config.ts test prototype/vnext-kernel/generation-2-committed-authority/test/Gen2CommittedAuthorityModel.test.ts
```

```bash
npx hardhat --config prototype/vnext-kernel/hardhat.config.ts test prototype/vnext-kernel/generation-2-committed-authority/test/Gen2CommittedAuthorityMutants.test.ts
```

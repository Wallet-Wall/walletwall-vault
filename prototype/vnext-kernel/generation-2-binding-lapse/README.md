# Generation-2 binding-lapse successor: the map

> # EXPERIMENTAL · NOT AUDITED · NOT PRODUCTION · NO DEPLOYMENT · NOT ADMITTED
>
> A successor **candidate** to the Generation-2 admission candidate, compiled in-test against a **local mock**
> asset. Nothing was deployed, no network configuration exists, and no real token or address appears anywhere in
> this tree. It changes no verdict: Generation 2 stays `GEN2_ADMISSION_BLOCKED`, `PRODUCTION_BASE_USDC = NOT_ADMITTED`
> and `MAINNET_REAL_FUNDS = NOT_APPROVED`. The repository's real-funds warnings are unchanged.
>
> *Since 14 December 2026 the Generation-2 candidate's verdict is `GEN2_NOT_ADMITTED`, under the post-quantum
> requirement ([`../GEN2_ADMISSION.md`](../GEN2_ADMISSION.md)). The sentence above records this tree's own effect, which
> is still none.*

What this tree establishes, and what it does not, is in [`BINDING_LAPSE_CANDIDATE.md`](BINDING_LAPSE_CANDIDATE.md).
Who can do what on this kernel, function by function, is in [`AUTHORITY_INVENTORY.md`](AUTHORITY_INVENTORY.md).
This file is only the map.

## Why this tree exists

[`../generation-2/`](../generation-2/) is the measured input of the Generation-2 admission receipts, and
[`../GEN2_ADMISSION.md`](../GEN2_ADMISSION.md) is the merged record of that candidate. A file added there moves the
evidence subject of a record this change does not re-run. The successor therefore has its own tree, as the candidate had
its own beside what PR #237 measured, and nothing under `generation-2/`, `contracts/`, `stateful/` or
`erc20-spend-plane/` moves.

Only the kernel is new. It imports the candidate's plane interface by path, and the suites deploy it behind the
candidate's own factory, unmodified.

## Layout

```text
generation-2-binding-lapse/
  contracts/VaultKernelGen2LapsePrototype.sol   the successor: the candidate plus one declared delta
  compile.ts                                    the candidate's pinned compiler path, in memory; exact-once mutants
  BINDING_LAPSE_CANDIDATE.md                    the record
  AUTHORITY_INVENTORY.md                        every state-changing function, its gate, and its classical dependencies
  test/                                         the two heavier suites, run by explicit path (below)
```

The deterministic suites are in `prototype/vnext-kernel/test/` and run with the prototype suite:

- `Gen2BindingLapseDerivation.test.ts`: the successor is the candidate plus the declared statements, and nothing else.
- `Gen2BindingLapse.test.ts`: the lapse, to the second, beside the candidate as a control.
- `Gen2BindingLapseAuthority.test.ts`: the repository's own authority checker, on the successor.

## Running the heavier suites

```bash
npx hardhat --config prototype/vnext-kernel/hardhat.config.ts test prototype/vnext-kernel/generation-2-binding-lapse/test/Gen2BindingLapseCampaign.test.ts
```

```bash
npx hardhat --config prototype/vnext-kernel/hardhat.config.ts test prototype/vnext-kernel/generation-2-binding-lapse/test/Gen2BindingLapseMutants.test.ts
```

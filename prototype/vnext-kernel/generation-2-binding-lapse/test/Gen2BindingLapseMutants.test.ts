/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION.
 *
 * MUTATION ADEQUACY FOR THE BINDING LAPSE. Each mutant is one exact-once textual edit of the successor, compiled in
 * memory, that breaks ONE property of the lapse or of the signed retirement. A mutant is killed only when a named
 * history OBSERVES, on the mutant, the specific wrong outcome the mutant is about, and that history's outcome on the
 * unmutated successor is first required to be the stated one: a history that never reaches the state it is about
 * would "kill" nothing and prove nothing.
 *
 * The histories return what happened. They assert nothing on the way, so a mutant cannot be counted as killed
 * because a set-up step failed: a step that is not the observation throws, and a throw fails the test as an error.
 *
 * These are mutants of the DELTA only. They say nothing about the rest of the kernel, whose own catalogue is the
 * Generation-2 candidate's and was not re-run on these bytes.
 *
 * Run by explicit path; it compiles the kernel once per mutant and is kept out of the prototype suite's time budget:
 *
 *   npx hardhat --config prototype/vnext-kernel/hardhat.config.ts test \
 *     prototype/vnext-kernel/generation-2-binding-lapse/test/Gen2BindingLapseMutants.test.ts
 */
import { expect } from "chai";
import { ethers } from "../../test/connection.js";
import type { CompiledUnit } from "../../erc20-spend-plane/compile.js";
import { gen2Unit } from "../../generation-2/compile.js";
import {
  DEFAULT_MINT,
  DOMAIN,
  FAR_DEADLINE,
  UNIT,
  ZERO,
  addrOf,
  advanceTime,
  bindCalldata,
  bindDestination,
  containmentCalldata,
  currentNonce,
  deployGen2World,
  deployUnit,
  guardianDigest,
  keyOf,
  quorum,
  recoveryCalldata,
  refusal,
  send,
  sendSpend,
  sign,
  zoo,
  type Gen2World,
} from "../../generation-2/world.js";
import { BIND_DELAY_SECONDS, BIND_LIFETIME_SECONDS, compileMutatedLapse, lapseUnit } from "../compile.js";

const PROBE_GAS = 1_500_000n;
const RETIRE_MIGRATION = ethers.id("RETIRE_MIGRATION");
const abi = ethers.AbiCoder.defaultAbiCoder();

const world = (unit: CompiledUnit, label: string, more: Partial<Parameters<typeof deployGen2World>[0]> = {}) =>
  deployGen2World({ label, ecdsaOnlyFloor: true, implOverride: unit, ...more });

const egress = (w: Gen2World, asset: string) =>
  (w.vault.connect(w.outsider) as ethers.Contract).getFunction("egress").send(asset, { gasLimit: PROBE_GAS });

const spend = (w: Gen2World) => sendSpend(w, { to: w.recipient, amount: UNIT, gasLimit: PROBE_GAS });

async function boundAtOf(tx: ethers.TransactionResponse): Promise<number> {
  const receipt = await tx.wait();
  return (await ethers.provider.getBlock(receipt!.blockNumber))!.timestamp;
}

const nextBlockAt = (ts: number): Promise<unknown> => ethers.provider.send("evm_setNextBlockTimestamp", [ts]);

interface RetireOptions {
  readonly indices?: number[];
  readonly credential?: ethers.SigningKey;
  /** Sign over the destination and the credential generation only: the shape a digest with no `boundAt` would have. */
  readonly omitBoundAt?: boolean;
  /** Likewise for each other field a retirement's signatures are meant to commit to. */
  readonly omit?: "destination" | "codeHash" | "credentialGeneration";
}

async function retireCalldata(w: Gen2World, o: RetireOptions = {}): Promise<string> {
  const binding = await w.vault.migration();
  const generation = await w.vault.credentialGeneration();
  // The four committed fields, in the kernel's order. A history may leave one out to sign the shape a weaker digest
  // would have: the unmutated kernel then finds no quorum, and only a kernel that also leaves it out accepts.
  const fields: [string, string, unknown][] = [
    ["destination", "address", binding[0]],
    ["codeHash", "bytes32", binding[1]],
    ["boundAt", "uint64", binding[3]],
    ["credentialGeneration", "uint64", generation],
  ];
  const kept = fields.filter(([name]) => name !== (o.omitBoundAt ? "boundAt" : o.omit));
  const params = ethers.keccak256(
    abi.encode(
      kept.map(([, type]) => type),
      kept.map(([, , value]) => value),
    ),
  );
  const nonce = await currentNonce(w, DOMAIN.MIGRATION);
  const digest = await guardianDigest(w, RETIRE_MIGRATION, params, DOMAIN.MIGRATION, nonce);
  return w.vault.interface.encodeFunctionData("retire", [
    quorum(w, digest, o.indices ?? [0, 1]),
    nonce,
    FAR_DEADLINE,
    sign(o.credential ?? w.credKey, digest),
  ]);
}

type Observation = string | null | (string | null)[];
type History = (unit: CompiledUnit, label: string) => Promise<Observation>;

/** A binding on a destination the issuer blocks, left until it has lapsed. */
async function lapsed(unit: CompiledUnit, label: string): Promise<Gen2World> {
  const w = await world(unit, label);
  await (await bindDestination(w)).wait();
  await (await zoo(w).setBlocklisted(w.destination, true)).wait();
  await advanceTime(BIND_LIFETIME_SECONDS);
  return w;
}

/** A live binding at its delay, ready for a retirement or an egress. */
async function atTheDelay(unit: CompiledUnit, label: string): Promise<Gen2World> {
  const w = await world(unit, label);
  await (await bindDestination(w)).wait();
  await advanceTime(BIND_DELAY_SECONDS);
  return w;
}

/** Named histories. Each returns the one outcome it is about. */
const HISTORIES: Record<string, { expected: Observation; run: History }> = {
  "a spend after a binding on a blocked destination has lapsed": {
    expected: null,
    run: async (unit, label) => {
      const w = await lapsed(unit, label);
      return refusal(w, () => spend(w));
    },
  },
  "a recovery initiated after a binding has lapsed": {
    expected: null,
    run: async (unit, label) => {
      const w = await lapsed(unit, label);
      const proposed = addrOf(keyOf(label + "-new"));
      return refusal(w, async () =>
        send(w, await recoveryCalldata(w, proposed, ethers.ZeroHash, w.verifiers.honest), undefined, PROBE_GAS),
      );
    },
  },
  "containment entered after a binding has lapsed": {
    expected: null,
    run: async (unit, label) => {
      const w = await lapsed(unit, label);
      return refusal(w, async () => send(w, await containmentCalldata(w), undefined, PROBE_GAS));
    },
  },
  "a stranger's egress mined at exactly the lapse second": {
    expected: "NotBound",
    run: async (unit, label) => {
      const w = await world(unit, label);
      const boundAt = await boundAtOf(await bindDestination(w));
      await nextBlockAt(boundAt + BIND_LIFETIME_SECONDS);
      return refusal(w, () => egress(w, w.token));
    },
  },
  "a fresh binding after a lapse": {
    expected: null,
    run: async (unit, label) => {
      const w = await world(unit, label);
      await (await bindDestination(w)).wait();
      await advanceTime(BIND_LIFETIME_SECONDS);
      return refusal(w, () => bindDestination(w, { gasLimit: PROBE_GAS }));
    },
  },
  "the lapsed binding's own signed calldata, presented again": {
    expected: "BadNonce",
    run: async (unit, label) => {
      const w = await world(unit, label);
      const first = await bindCalldata(w);
      await (await send(w, first)).wait();
      await advanceTime(BIND_LIFETIME_SECONDS);
      return refusal(w, () => send(w, first, undefined, PROBE_GAS));
    },
  },
  "the migration nonce after a lapse and a fresh binding": {
    expected: "2",
    run: async (unit, label) => {
      const w = await world(unit, label);
      await (await bindDestination(w)).wait();
      await advanceTime(BIND_LIFETIME_SECONDS);
      await (await bindDestination(w)).wait();
      return String(await currentNonce(w, DOMAIN.MIGRATION));
    },
  },
  "a stranger's native egress inside the window, then a spend at the original lapse": {
    expected: [null, null],
    run: async (unit, label) => {
      const w = await world(unit, label, { fundEth: 1_000n });
      const boundAt = await boundAtOf(await bindDestination(w));
      await nextBlockAt(boundAt + BIND_DELAY_SECONDS + 3 * 86_400);
      const moved = await refusal(w, () => egress(w, ZERO));
      await nextBlockAt(boundAt + BIND_LIFETIME_SECONDS);
      return [moved, await refusal(w, () => spend(w))];
    },
  },
  "one unit of the admitted asset sent to an empty vault and moved by a stranger, then a spend at the lapse": {
    expected: [null, null],
    run: async (unit, label) => {
      const w = await world(unit, label, { mintToVault: 0n });
      const boundAt = await boundAtOf(await bindDestination(w));
      await nextBlockAt(boundAt + BIND_DELAY_SECONDS);
      await (await zoo(w).mint(w.vaultAddress, 1n)).wait();
      const moved = await refusal(w, () => egress(w, w.token));
      await (await zoo(w).mint(w.vaultAddress, DEFAULT_MINT)).wait();
      await nextBlockAt(boundAt + BIND_LIFETIME_SECONDS);
      return [moved, await refusal(w, () => spend(w))];
    },
  },
  "the bound destination itself calling egress after the lapse": {
    expected: "NotBound",
    run: async (unit, label) => {
      const w = await world(unit, label);
      const caller = await deployUnit(gen2Unit("Gen2AtomicMigrator"), w.deployer);
      const codeHash = ethers.keccak256(await ethers.provider.getCode(caller.address));
      await (await bindDestination(w, { destination: caller.address, codeHash })).wait();
      await advanceTime(BIND_LIFETIME_SECONDS);
      // The fixture makes two calls to the vault. The first is a harmless view; the second is the destination's egress.
      const view = w.vault.interface.encodeFunctionData("BIND_DELAY");
      const call = w.vault.interface.encodeFunctionData("egress", [w.token]);
      return refusal(w, () => caller.contract.run(w.vaultAddress, view, call, { gasLimit: PROBE_GAS }));
    },
  },
  "a retirement carrying the credential and one guardian": {
    expected: "QuorumNotMet",
    run: async (unit, label) => {
      const w = await atTheDelay(unit, label);
      return refusal(w, async () => send(w, await retireCalldata(w, { indices: [0] }), w.outsider, PROBE_GAS));
    },
  },
  "a retirement carrying the quorum and a key that is not the credential": {
    expected: "BadSignature",
    run: async (unit, label) => {
      const w = await atTheDelay(unit, label);
      const data = await retireCalldata(w, { credential: keyOf(label + "-not-credential") });
      return refusal(w, () => send(w, data, w.outsider, PROBE_GAS));
    },
  },
  "the conjunction's retirement mined one second before the delay": {
    expected: "TooEarly",
    run: async (unit, label) => {
      const w = await world(unit, label);
      const boundAt = await boundAtOf(await bindDestination(w));
      const data = await retireCalldata(w);
      await nextBlockAt(boundAt + BIND_DELAY_SECONDS - 1);
      return refusal(w, () => send(w, data, undefined, PROBE_GAS));
    },
  },
  "the conjunction's retirement mined at exactly the lapse second": {
    expected: "NotBound",
    run: async (unit, label) => {
      const w = await world(unit, label);
      const boundAt = await boundAtOf(await bindDestination(w));
      const data = await retireCalldata(w);
      await nextBlockAt(boundAt + BIND_LIFETIME_SECONDS);
      return refusal(w, () => send(w, data, undefined, PROBE_GAS));
    },
  },
  "a retirement signed over the destination alone, naming no boundAt": {
    expected: "QuorumNotMet",
    run: async (unit, label) => {
      const w = await atTheDelay(unit, label);
      return refusal(w, async () => send(w, await retireCalldata(w, { omitBoundAt: true }), undefined, PROBE_GAS));
    },
  },
  "the conjunction's retirement of a binding whose destination's code changed": {
    expected: "DestinationMismatch",
    run: async (unit, label) => {
      const w = await atTheDelay(unit, label);
      const data = await retireCalldata(w);
      await ethers.provider.send("hardhat_setCode", [w.destination, "0x6000"]);
      return refusal(w, () => send(w, data, undefined, PROBE_GAS));
    },
  },
  "a stranger's egress long after the conjunction retired the vault": {
    expected: null,
    run: async (unit, label) => {
      const w = await atTheDelay(unit, label);
      await (await send(w, await retireCalldata(w))).wait();
      await advanceTime(2 * BIND_LIFETIME_SECONDS);
      await (await zoo(w).mint(w.vaultAddress, 7n)).wait();
      return refusal(w, () => egress(w, w.token));
    },
  },
  "a retirement signed over everything but the destination's address": {
    expected: "QuorumNotMet",
    run: async (unit, label) => {
      const w = await atTheDelay(unit, label);
      return refusal(w, async () => send(w, await retireCalldata(w, { omit: "destination" }), undefined, PROBE_GAS));
    },
  },
  "a retirement signed over everything but the destination's code hash": {
    expected: "QuorumNotMet",
    run: async (unit, label) => {
      const w = await atTheDelay(unit, label);
      return refusal(w, async () => send(w, await retireCalldata(w, { omit: "codeHash" }), undefined, PROBE_GAS));
    },
  },
  "a retirement signed over everything but the credential generation": {
    expected: "QuorumNotMet",
    run: async (unit, label) => {
      const w = await atTheDelay(unit, label);
      return refusal(w, async () =>
        send(w, await retireCalldata(w, { omit: "credentialGeneration" }), undefined, PROBE_GAS),
      );
    },
  },
  "a second retirement, freshly signed over the next nonce, after the vault is retired": {
    expected: "BadState",
    run: async (unit, label) => {
      const w = await atTheDelay(unit, label);
      await (await send(w, await retireCalldata(w))).wait();
      return refusal(w, async () => send(w, await retireCalldata(w), undefined, PROBE_GAS));
    },
  },
  "the migration nonce after a binding and its retirement": {
    expected: "2",
    run: async (unit, label) => {
      const w = await atTheDelay(unit, label);
      await (await send(w, await retireCalldata(w))).wait();
      return String(await currentNonce(w, DOMAIN.MIGRATION));
    },
  },
};

interface Mutant {
  readonly id: string;
  readonly breaks: string;
  readonly from: string;
  readonly to: string;
  readonly history: keyof typeof HISTORIES;
  /** What the history observes ON THE MUTANT. A kill is this outcome exactly, not merely "something else". */
  readonly shows: Observation;
}

const LIVE =
  "return migration.bound && (safeState == SafeState.RETIRED || block.timestamp < migration.boundAt + BIND_DELAY + BIND_EXPIRY);";
const EMIT_EGRESSED = "        emit Egressed(asset, b.destinationVault, moved);";
const RETIRE_PARAMS =
  "keccak256(abi.encode(b.destinationVault, b.destinationVaultCodeHash, b.boundAt, credentialGeneration)),";
const RETIRE_GATES =
  "            // BOTH principals, as at binding.\n" +
  "            _requireQuorum(digest, proof);\n" +
  "            if (!_floorAuthorises(digest, ecdsaSig)) revert BadSignature();\n";

const MUTANTS: readonly Mutant[] = [
  {
    id: "M-LAPSE-1",
    shows: "BadState",
    breaks: "the expiry is ignored by the state interpretation",
    from: "        if (safeState == SafeState.MIGRATION_ONLY && !_bindingLive()) return SafeState.NORMAL;\n",
    to: "",
    history: "a spend after a binding on a blocked destination has lapsed",
  },
  {
    id: "M-LAPSE-2",
    shows: null,
    breaks: "a stale egress is accepted",
    from: "        if (!_bindingLive()) revert NotBound();\n        // `I-MIGRATION-SUBORDINATE-TO-RECOVERY`",
    to: "        if (!b.bound) revert NotBound();\n        // `I-MIGRATION-SUBORDINATE-TO-RECOVERY`",
    history: "a stranger's egress mined at exactly the lapse second",
  },
  {
    id: "M-LAPSE-3",
    shows: "BadState",
    breaks: "spending stays blocked after the expiry",
    from: "if (_effectiveState() != SafeState.NORMAL) revert BadState();",
    to: "if (safeState != SafeState.NORMAL) revert BadState();",
    history: "a spend after a binding on a blocked destination has lapsed",
  },
  {
    id: "M-LAPSE-3R",
    shows: "BadState",
    breaks: "recovery stays blocked after the expiry",
    from: "SafeState s = _effectiveState();",
    to: "SafeState s = safeState;",
    history: "a recovery initiated after a binding has lapsed",
  },
  {
    id: "M-LAPSE-3C",
    shows: "BadState",
    breaks: "containment stays blocked after the expiry",
    from: "SafeState current = _effectiveState();",
    to: "SafeState current = safeState;",
    history: "containment entered after a binding has lapsed",
  },
  {
    id: "M-LAPSE-4",
    shows: null,
    breaks: "a fresh binding reuses the lapsed binding's authorization",
    from: "        _consume(DOMAIN_MIGRATION, nonce, deadline);\n\n        // Published BEFORE the binding is written",
    to: "\n        // Published BEFORE the binding is written",
    history: "the lapsed binding's own signed calldata, presented again",
  },
  {
    id: "M-LAPSE-5",
    shows: [null, "BadState"],
    breaks: "a stranger can extend the expiry",
    from: EMIT_EGRESSED,
    to: "        migration.boundAt = uint64(block.timestamp) - BIND_DELAY;\n" + EMIT_EGRESSED,
    history: "a stranger's native egress inside the window, then a spend at the original lapse",
  },
  {
    id: "M-LAPSE-6",
    shows: "AlreadyBound",
    breaks: "a cleanup of the stale flag is required before the vault can bind again",
    from: "if (_bindingLive()) revert AlreadyBound();",
    to: "if (migration.bound) revert AlreadyBound();",
    history: "a fresh binding after a lapse",
  },
  {
    id: "M-LAPSE-6D",
    shows: "QuorumNotMet",
    breaks: "a fresh binding's digest commits to the stale stored state instead of the effective one",
    from: "credentialGeneration, policyEngine, _effectiveState())),",
    to: "credentialGeneration, policyEngine, safeState)),",
    history: "a fresh binding after a lapse",
  },
  {
    id: "M-LAPSE-7",
    shows: "0",
    breaks: "binding over a lapsed binding resets the migration nonce",
    from: "        emit SafeStateChanged(_effectiveState(), SafeState.MIGRATION_ONLY);",
    to:
      "        if (migration.bound) nonces[DOMAIN_MIGRATION] = 0;\n" +
      "        emit SafeStateChanged(_effectiveState(), SafeState.MIGRATION_ONLY);",
    history: "the migration nonce after a lapse and a fresh binding",
  },
  {
    id: "M-LAPSE-8",
    shows: null,
    breaks: "the destination can reactivate a lapsed binding",
    from: LIVE,
    to: "return migration.bound && (safeState == SafeState.RETIRED || msg.sender == migration.destinationVault || block.timestamp < migration.boundAt + BIND_DELAY + BIND_EXPIRY);",
    history: "the bound destination itself calling egress after the lapse",
  },
  {
    id: "M-LAPSE-EDGE",
    shows: null,
    breaks: "the lapse second is still inside the window",
    from: LIVE,
    to: "return migration.bound && (safeState == SafeState.RETIRED || block.timestamp <= migration.boundAt + BIND_DELAY + BIND_EXPIRY);",
    history: "a stranger's egress mined at exactly the lapse second",
  },
  {
    id: "M-DUST",
    shows: [null, "BadState"],
    breaks: "a movement of the admitted asset retires the vault, so one unit of dust makes a binding permanent",
    from: EMIT_EGRESSED,
    to: "        if (moved != 0 && asset == _admittedAsset()) safeState = SafeState.RETIRED;\n" + EMIT_EGRESSED,
    history: "one unit of the admitted asset sent to an empty vault and moved by a stranger, then a spend at the lapse",
  },
  {
    id: "M-RETIRE-1",
    shows: null,
    breaks: "retirement does not need the guardian quorum",
    from: RETIRE_GATES,
    to:
      "            // BOTH principals, as at binding.\n" +
      "            if (!_floorAuthorises(digest, ecdsaSig)) revert BadSignature();\n",
    history: "a retirement carrying the credential and one guardian",
  },
  {
    id: "M-RETIRE-2",
    shows: null,
    breaks: "retirement does not need the credential",
    from: RETIRE_GATES,
    to: "            // BOTH principals, as at binding.\n            _requireQuorum(digest, proof);\n",
    history: "a retirement carrying the quorum and a key that is not the credential",
  },
  {
    id: "M-RETIRE-3",
    shows: null,
    breaks: "retirement does not wait for the delay",
    from:
      "        if (safeState == SafeState.RETIRED) revert BadState();\n" +
      "        if (block.timestamp < b.boundAt + BIND_DELAY) revert TooEarly();\n",
    to: "        if (safeState == SafeState.RETIRED) revert BadState();\n",
    history: "the conjunction's retirement mined one second before the delay",
  },
  {
    id: "M-RETIRE-4",
    shows: null,
    breaks: "a lapsed binding can still be retired",
    from:
      "        if (!_bindingLive()) revert NotBound();\n" +
      "        if (safeState == SafeState.RETIRED) revert BadState();\n",
    to: "        if (safeState == SafeState.RETIRED) revert BadState();\n",
    history: "the conjunction's retirement mined at exactly the lapse second",
  },
  {
    id: "M-RETIRE-5",
    shows: null,
    breaks: "a retirement is not signed over the binding it retires",
    from: "keccak256(abi.encode(b.destinationVault, b.destinationVaultCodeHash, b.boundAt, credentialGeneration)),",
    to: "keccak256(abi.encode(b.destinationVault, b.destinationVaultCodeHash, credentialGeneration)),",
    history: "a retirement signed over the destination alone, naming no boundAt",
  },
  {
    id: "M-RETIRE-6",
    shows: null,
    breaks: "a binding whose destination's code changed can be made permanent",
    from:
      "        if (b.destinationVault.codehash != b.destinationVaultCodeHash) revert DestinationMismatch();\n" +
      "\n" +
      "        {\n" +
      "            bytes32 digest = _digest(\n" +
      "                ACTION_RETIRE_MIGRATION,",
    to: "\n        {\n            bytes32 digest = _digest(\n                ACTION_RETIRE_MIGRATION,",
    history: "the conjunction's retirement of a binding whose destination's code changed",
  },
  {
    id: "M-RETIRE-7",
    shows: "NotBound",
    breaks: "a retired vault's egress closes when the window would have",
    from: LIVE,
    to: "return migration.bound && (block.timestamp < migration.boundAt + BIND_DELAY + BIND_EXPIRY);",
    history: "a stranger's egress long after the conjunction retired the vault",
  },
  {
    id: "M-RETIRE-5D",
    shows: null,
    breaks: "a retirement is not signed over the destination's address",
    from: RETIRE_PARAMS,
    to: "keccak256(abi.encode(b.destinationVaultCodeHash, b.boundAt, credentialGeneration)),",
    history: "a retirement signed over everything but the destination's address",
  },
  {
    id: "M-RETIRE-5H",
    shows: null,
    breaks: "a retirement is not signed over the destination's code hash",
    from: RETIRE_PARAMS,
    to: "keccak256(abi.encode(b.destinationVault, b.boundAt, credentialGeneration)),",
    history: "a retirement signed over everything but the destination's code hash",
  },
  {
    id: "M-RETIRE-5G",
    shows: null,
    breaks: "a retirement is not signed over the credential generation",
    from: RETIRE_PARAMS,
    to: "keccak256(abi.encode(b.destinationVault, b.destinationVaultCodeHash, b.boundAt)),",
    history: "a retirement signed over everything but the credential generation",
  },
  {
    id: "M-RETIRE-8",
    shows: null,
    breaks: "a retired vault can be retired again",
    from:
      "        if (safeState == SafeState.RETIRED) revert BadState();\n" +
      "        if (block.timestamp < b.boundAt + BIND_DELAY) revert TooEarly();\n",
    to: "        if (block.timestamp < b.boundAt + BIND_DELAY) revert TooEarly();\n",
    history: "a second retirement, freshly signed over the next nonce, after the vault is retired",
  },
  {
    id: "M-RETIRE-9",
    shows: "1",
    breaks: "a retirement consumes no migration nonce, so its signatures stay presentable",
    from: "        _consume(DOMAIN_MIGRATION, nonce, deadline);\n\n        safeState = SafeState.RETIRED;",
    to: "\n        safeState = SafeState.RETIRED;",
    history: "the migration nonce after a binding and its retirement",
  },
];

describe("Generation-2 binding lapse — mutation adequacy", function () {
  this.timeout(1_800_000);

  const baseline = new Map<string, Observation>();

  it("POSITIVE CONTROLS: every history reaches its state on the unmutated successor and observes the stated outcome", async function () {
    for (const [name, history] of Object.entries(HISTORIES)) {
      const seen = await history.run(lapseUnit(), "base:" + name);
      expect(seen, name).to.deep.equal(history.expected);
      baseline.set(name, seen);
    }
    expect(baseline.size).to.equal(Object.keys(HISTORIES).length);
  });

  it("the catalogue names every mutant once, and every history is used", function () {
    expect(new Set(MUTANTS.map((m) => m.id)).size).to.equal(MUTANTS.length);
    expect(new Set(MUTANTS.map((m) => m.history)).size).to.equal(Object.keys(HISTORIES).length);
  });

  for (const mutant of MUTANTS) {
    it(`${mutant.id} is killed: ${mutant.breaks}`, async function () {
      expect(baseline.has(mutant.history), "the positive control ran first").to.equal(true);
      const unit = compileMutatedLapse(mutant.from, mutant.to);
      expect(unit.deployedBytecode, "the edit reached the bytecode").to.not.equal(lapseUnit().deployedBytecode);
      const seen = await HISTORIES[mutant.history]!.run(unit, mutant.id);
      expect(seen, `${mutant.id} survived "${mutant.history}"`).to.not.deep.equal(baseline.get(mutant.history));
      expect(seen, `${mutant.id} was killed, but not by the outcome it is about`).to.deep.equal(mutant.shows);
    });
  }
});

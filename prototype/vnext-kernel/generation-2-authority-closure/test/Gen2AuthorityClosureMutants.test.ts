/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION.
 *
 * MUTATION ADEQUACY FOR AUTHORITY CLOSURE. Each mutant is one exact-once textual edit of the successor, compiled in
 * memory, that breaks ONE rule of the profile: a trigger that is open when nothing is committed, a withdrawal that
 * leaves something live, a cool-down a trigger ignores, an authority that reaches above its place. A mutant is killed
 * only when a named history OBSERVES, on the mutant, the specific wrong outcome the mutant is about, and that
 * history's outcome on the unmutated successor is first required to be the stated one.
 *
 * The histories return what happened. They assert nothing on the way, so a mutant cannot be counted as killed because
 * a set-up step failed: a step that is not the observation throws, and a throw fails the test as an error. Every
 * mutant is also required to be ALIVE: an honest commitment, its trigger and W's withdrawal of it still work on it.
 *
 * These are mutants of the DELTA only. The checkpoint's own catalogue, and the lapse successor's, were not re-run on
 * these bytes.
 *
 * Run by explicit path; it compiles the kernel once per mutant and is kept out of the prototype suite's time budget:
 *
 *   npx hardhat --config prototype/vnext-kernel/hardhat.config.ts test \
 *     prototype/vnext-kernel/generation-2-authority-closure/test/Gen2AuthorityClosureMutants.test.ts
 */
import { expect } from "chai";
import { ethers } from "../../test/connection.js";
import type { CompiledUnit } from "../../erc20-spend-plane/compile.js";
import { gen2Unit } from "../../generation-2/compile.js";
import { BIND_DELAY_SECONDS, BIND_LIFETIME_SECONDS } from "../../generation-2-binding-lapse/compile.js";
import {
  DESTINATION_GENERATION,
  RECOVERY_DELAY_SECONDS,
  UNIT,
  addrOf,
  advanceTime,
  containmentCalldata,
  deployUnit,
  executeRecoveryCalldata,
  keyOf,
  refusal,
  revertNameOf,
  send,
  sendArmedSpend,
  type Gen2World,
} from "../../generation-2/world.js";
import {
  NORMAL,
  PROBE_GAS,
  ascending,
  commitExitCalldata,
  commitRecoveryCalldata,
  destinationOf,
  retireCalldata,
  type Backup,
  type Destination,
} from "../../generation-2-committed-authority/harness.js";
import { TRIGGER_COOLDOWN_SECONDS, closureUnit, compileMutatedClosure } from "../compile.js";
import {
  backupStartCalldata,
  bindCalldataQ,
  closureWorld,
  setGuardiansCalldataW,
  standDownCalldata,
} from "../harness.js";

const SETTLED = "settled";

/** The observation: the decoded refusal, or SETTLED. */
const observe = async (w: Gen2World, data: string): Promise<string> =>
  (await refusal(w, () => w.deployer.sendTransaction({ to: w.vaultAddress, data, gasLimit: PROBE_GAS }))) ?? SETTLED;

/** A set-up step. It must settle; a refusal throws at gas estimation and fails the test as an error. */
const step = async (w: Gen2World, data: string): Promise<void> => {
  await (await send(w, data)).wait();
};

async function another(w: Gen2World): Promise<Destination> {
  const d = await deployUnit(gen2Unit("Gen2SwitchableDestination"), w.deployer);
  return {
    vault: d.address,
    codeHash: ethers.keccak256(await ethers.provider.getCode(d.address)),
    generation: DESTINATION_GENERATION,
  };
}

const backupOf = (w: Gen2World, i: number): Backup => ({
  cred: w.spareCred[i]!,
  pq: w.sparePq[i]!,
  verifier: w.verifiers.honestB,
});

async function minedAt(tx: { wait: () => Promise<ethers.TransactionReceipt | null> }): Promise<number> {
  const receipt = await tx.wait();
  return (await ethers.provider.getBlock(receipt!.blockNumber))!.timestamp;
}

type History = (unit: CompiledUnit, label: string) => Promise<string>;

// ---------------------------------------------------------------- the histories, each ending in ONE observation

/** With nothing committed, the quorum pulls the exit trigger toward a destination of its own. */
const bindWithNothingCommitted: History = async (unit, label) => {
  const w = await closureWorld(label, {}, unit);
  return observe(w, await bindCalldataQ(w, await another(w)));
};

/** With nothing committed, a credential that holds both its own factors starts a recovery to itself. */
const startWithNothingCommitted: History = async (unit, label) => {
  const w = await closureWorld(label, {}, unit);
  return observe(w, await backupStartCalldata(w, backupOf(w, 2)));
};

/** A recovery to the committed backup is started with the backup's ECDSA key and somebody else's second factor. */
const startWithoutTheSecondFactor: History = async (unit, label) => {
  const w = await closureWorld(label, {}, unit);
  const b = backupOf(w, 0);
  await step(w, await commitRecoveryCalldata(w, b));
  return observe(w, await backupStartCalldata(w, b, { secondBy: w.sparePq[2]! }));
};

/** A recovery is started with the possession bytes the commitment itself published. */
const startOnPublishedBytes: History = async (unit, label) => {
  const w = await closureWorld(label, {}, unit);
  const b = backupOf(w, 0);
  await step(w, await commitRecoveryCalldata(w, b));
  return observe(w, await backupStartCalldata(w, b, { replayPossessionOf: w.vault }));
};

/** The credential's ECDSA key alone stands down. */
const standDownOnTheFloor: History = async (unit, label) => {
  const w = await closureWorld(label, {}, unit);
  return observe(w, await standDownCalldata(w, { pq: null }));
};

/** The quorum binds again in the transaction after W stood its binding down. */
const bindRightAfterAStandDown: History = async (unit, label) => {
  const w = await closureWorld(label, {}, unit);
  const d = destinationOf(w);
  await step(w, await commitExitCalldata(w, 0, d));
  await step(w, await bindCalldataQ(w, d));
  await step(w, await standDownCalldata(w));
  return observe(w, await bindCalldataQ(w, d));
};

/** The backup starts again in the transaction after W stood its recovery down. */
const startRightAfterAStandDown: History = async (unit, label) => {
  const w = await closureWorld(label, {}, unit);
  const b = backupOf(w, 0);
  await step(w, await commitRecoveryCalldata(w, b));
  await step(w, await backupStartCalldata(w, b));
  await step(w, await standDownCalldata(w));
  return observe(w, await backupStartCalldata(w, b));
};

/** W stands a recovery down. One delay later, somebody tries to complete it. */
const completeAWithdrawnRecovery: History = async (unit, label) => {
  const w = await closureWorld(label, {}, unit);
  const b = backupOf(w, 0);
  await step(w, await commitRecoveryCalldata(w, b));
  await step(w, await backupStartCalldata(w, b));
  await step(w, await standDownCalldata(w));
  await advanceTime(RECOVERY_DELAY_SECONDS);
  return observe(w, await executeRecoveryCalldata(w, b.cred, b.pq, b.verifier));
};

/** W stands a binding down. One delay later, a stranger tries to execute it. */
const executeAWithdrawnBinding: History = async (unit, label) => {
  const w = await closureWorld(label, {}, unit);
  const d = destinationOf(w);
  await step(w, await commitExitCalldata(w, 0, d));
  await step(w, await bindCalldataQ(w, d));
  await step(w, await standDownCalldata(w));
  await advanceTime(BIND_DELAY_SECONDS);
  return (
    (await refusal(w, () =>
      (w.vault.connect(w.outsider) as ethers.Contract).getFunction("egress").send(w.token, { gasLimit: PROBE_GAS }),
    )) ?? SETTLED
  );
};

/** A binding lapses with another destination committed, and the quorum binds the same destination again. */
const bindTheLapsedDestinationAgain: History = async (unit, label) => {
  const w = await closureWorld(label, {}, unit);
  const first = destinationOf(w);
  await step(w, await commitExitCalldata(w, 0, first));
  await step(w, await commitExitCalldata(w, 1, await another(w)));
  const boundAt = await minedAt(await send(w, await bindCalldataQ(w, first)));
  await ethers.provider.send("evm_mine", [boundAt + BIND_LIFETIME_SECONDS]);
  return observe(w, await bindCalldataQ(w, first));
};

/** A binding lapses, and the quorum binds the OTHER commitment, which names the same address under another generation. */
const bindTheOtherCommitmentAtTheSameAddress: History = async (unit, label) => {
  const w = await closureWorld(label, {}, unit);
  const first = destinationOf(w);
  const sameAddress: Destination = { ...first, generation: first.generation + 1n };
  await step(w, await commitExitCalldata(w, 0, first));
  await step(w, await commitExitCalldata(w, 1, sameAddress));
  const boundAt = await minedAt(await send(w, await bindCalldataQ(w, first)));
  await ethers.provider.send("evm_mine", [boundAt + BIND_LIFETIME_SECONDS]);
  return observe(w, await bindCalldataQ(w, sameAddress));
};

/** The quorum contains the vault and binds inside the containment; W stands the binding down and tries to spend. */
const spendAfterStandingDownInsideAContainment: History = async (unit, label) => {
  const w = await closureWorld(label, {}, unit);
  const d = destinationOf(w);
  await step(w, await commitExitCalldata(w, 0, d));
  await step(w, await containmentCalldata(w));
  await step(w, await bindCalldataQ(w, d));
  await step(w, await standDownCalldata(w));
  return (await refusal(w, () => sendArmedSpend(w, { to: w.recipient, amount: UNIT, gasLimit: PROBE_GAS }))) ?? SETTLED;
};

/** A binding lapses beside a commitment that can never be bound; two lifetimes on, the quorum binds the first again. */
const bindTheLapsedDestinationALifetimeLater: History = async (unit, label) => {
  const w = await closureWorld(label, {}, unit);
  const good = destinationOf(w);
  const neverBindable: Destination = {
    vault: ethers.getAddress(ethers.dataSlice(ethers.id(label + "-not-deployed"), 12)),
    codeHash: ethers.id("its future code"),
    generation: DESTINATION_GENERATION,
  };
  await step(w, await commitExitCalldata(w, 0, good));
  await step(w, await commitExitCalldata(w, 1, neverBindable));
  const boundAt = await minedAt(await send(w, await bindCalldataQ(w, good)));
  await ethers.provider.send("evm_mine", [boundAt + 2 * BIND_LIFETIME_SECONDS]);
  return observe(w, await bindCalldataQ(w, good));
};

/** One destination is committed in both slots; its binding lapses, and the quorum binds it again. */
const bindTheOnlyDestinationAgain: History = async (unit, label) => {
  const w = await closureWorld(label, {}, unit);
  const d = destinationOf(w);
  await step(w, await commitExitCalldata(w, 0, d));
  await step(w, await commitExitCalldata(w, 1, d));
  const boundAt = await minedAt(await send(w, await bindCalldataQ(w, d)));
  await ethers.provider.send("evm_mine", [boundAt + BIND_LIFETIME_SECONDS]);
  return observe(w, await bindCalldataQ(w, d));
};

/** The quorum contains the vault. With nothing bound, W stands down and tries to spend. */
const spendAfterStandingDownWhileContained: History = async (unit, label) => {
  const w = await closureWorld(label, {}, unit);
  await step(w, await containmentCalldata(w));
  await step(w, await standDownCalldata(w));
  return (await refusal(w, () => sendArmedSpend(w, { to: w.recipient, amount: UNIT, gasLimit: PROBE_GAS }))) ?? SETTLED;
};

/** W signs a stand-down that names nothing and does not send it. The backup then starts, and the old bytes are landed. */
const landAnOldStandDownOnALaterRecovery: History = async (unit, label) => {
  const w = await closureWorld(label, {}, unit);
  const b = backupOf(w, 0);
  await step(w, await commitRecoveryCalldata(w, b));
  const unsent = await standDownCalldata(w, { names: ethers.ZeroHash });
  await step(w, await backupStartCalldata(w, b));
  return observe(w, unsent);
};

/** The quorum replaces the roster with no second factor behind it. */
const replaceTheRosterWithoutW: History = async (unit, label) => {
  const w = await closureWorld(label, {}, unit);
  const roster = ascending([0, 1, 2].map((i) => keyOf(`${label}-roster-${i}`)));
  return observe(
    w,
    await setGuardiansCalldataW(
      w,
      2n,
      roster.map(addrOf),
      roster.map(() => false),
      { pq: null },
    ),
  );
};

/** W replaces the backup while a recovery to the old one is live. */
const replaceTheBackupUnderARequest: History = async (unit, label) => {
  const w = await closureWorld(label, {}, unit);
  const b = backupOf(w, 0);
  await step(w, await commitRecoveryCalldata(w, b));
  await step(w, await backupStartCalldata(w, b));
  return observe(w, await commitRecoveryCalldata(w, backupOf(w, 1)));
};

/** The backup starts its recovery while the quorum holds the vault bound. */
const startWhileBound: History = async (unit, label) => {
  const w = await closureWorld(label, {}, unit);
  const d = destinationOf(w);
  const b = backupOf(w, 0);
  await step(w, await commitExitCalldata(w, 0, d));
  await step(w, await commitRecoveryCalldata(w, b));
  await step(w, await bindCalldataQ(w, d));
  return observe(w, await backupStartCalldata(w, b));
};

/** A vault of this profile is created on an ECDSA-only floor. */
const classicalGenesis: History = async (unit, label) => {
  try {
    await closureWorld(label, { ecdsaOnlyFloor: true, commitPqKey: true }, unit);
    return "born";
  } catch (e) {
    return revertNameOf(new ethers.Interface(unit.abi as ethers.InterfaceAbi), e);
  }
};

/** W stands down after the vault has been retired. */
const standDownFromRetired: History = async (unit, label) => {
  const w = await closureWorld(label, {}, unit);
  const d = destinationOf(w);
  await step(w, await commitExitCalldata(w, 0, d));
  await step(w, await bindCalldataQ(w, d));
  await advanceTime(BIND_DELAY_SECONDS);
  await step(w, await retireCalldata(w));
  return observe(w, await standDownCalldata(w));
};

/**
 * POSITIVE CONTROL for every mutant: on it, an honest commitment of both outcomes, the quorum's trigger, W's
 * withdrawal of it, and the backup's own start all still work. Two mutants change the very statement an honest party
 * signs, so that statement is refused on them BY CONSTRUCTION; each says so (`refuses`), and the control then requires
 * exactly that refusal instead of skipping the step.
 */
async function alive(unit: CompiledUnit, label: string, refuses?: Mutant["refuses"]): Promise<string> {
  const w = await closureWorld(label, {}, unit);
  const d = destinationOf(w);
  const b = backupOf(w, 0);
  await step(w, await commitExitCalldata(w, 0, d));
  await step(w, await commitRecoveryCalldata(w, b));
  await step(w, await bindCalldataQ(w, d));
  const standDown = await observe(w, await standDownCalldata(w));
  if (standDown !== (refuses === "the honest stand-down" ? "BadSignature" : SETTLED)) return "stand-down: " + standDown;
  if (refuses === "the honest stand-down") return "alive";
  await advanceTime(TRIGGER_COOLDOWN_SECONDS);
  if (((await w.vault.effectiveSafeState()) as bigint) !== NORMAL) return "not NORMAL after the stand-down";
  const start = await observe(w, await backupStartCalldata(w, b));
  if (start !== (refuses === "the honest start" ? "BadSignature" : SETTLED)) return "start: " + start;
  return "alive";
}

// ---------------------------------------------------------------- the mutants

interface Mutant {
  readonly id: string;
  readonly breaks: string;
  readonly edit: readonly [string, string];
  readonly history: History;
  /** What the history observes on the unmutated successor. */
  readonly expected: string;
  /** The specific wrong outcome it must observe on the mutant. */
  readonly shows: string;
  /** The one honest statement this mutant refuses by construction, because the edit changes what is signed. */
  readonly refuses?: "the honest stand-down" | "the honest start";
}

const MUTANTS: Mutant[] = [
  {
    id: "M-EMPTY-EXIT-OPEN",
    breaks: "with no exit committed any destination is admitted: the checkpoint's rule, and pre-emption with it",
    edit: [
      "if (commitment != primary && commitment != secondary) return false;",
      "if ((primary != bytes32(0) || secondary != bytes32(0)) && commitment != primary && commitment != secondary) return false;",
    ],
    history: bindWithNothingCommitted,
    expected: "CommitmentMismatch",
    shows: SETTLED,
  },
  {
    id: "M-EMPTY-BACKUP-OPEN",
    breaks: "with no backup committed any credential that holds its own keys can start a recovery to itself",
    edit: ["        if (commitment != recoveryCommitment) revert CommitmentMismatch();\n", ""],
    history: startWithNothingCommitted,
    expected: "CommitmentMismatch",
    shows: SETTLED,
  },
  {
    id: "M-START-WITHOUT-POSSESSION",
    breaks: "a recovery is started on the committed triple alone, with no statement by the backup",
    edit: [
      "        _requireIncomingPossession(\n            _digest(ACTION_RECOVER, credentialGeneration, commitment, DOMAIN_BACKUP, nonce, deadline),\n            c.newSigner,\n            c.newPqKeyHash,\n            verifier,\n            c\n        );\n",
      "",
    ],
    history: startWithoutTheSecondFactor,
    expected: "BadSignature",
    shows: SETTLED,
  },
  {
    id: "M-START-ON-PUBLISHED-BYTES",
    refuses: "the honest start",
    breaks: "a recovery is started on the possession statement a commitment published, by anyone who read it",
    edit: [
      "_digest(ACTION_RECOVER, credentialGeneration, commitment, DOMAIN_BACKUP, nonce, deadline),",
      "credentialPossessionDigest(c.newSigner, c.newPqKeyHash),",
    ],
    history: startOnPublishedBytes,
    expected: "BadSignature",
    shows: SETTLED,
  },
  {
    id: "M-STAND-DOWN-ON-THE-FLOOR",
    breaks: "standDown takes the ECDSA key alone, so a classical adversary withdraws the backup's recovery at will",
    edit: [
      "        _requireCommitmentAuthorised(\n            ACTION_STAND_DOWN,\n            keccak256(abi.encode(migration.boundAt, recovery.executableAt)),\n            nonce,\n            deadline,\n            ecdsaSig,\n            pqSig,\n            pqKey\n        );",
      "        if (!_floorAuthorises(_digest(ACTION_STAND_DOWN, credentialGeneration, keccak256(abi.encode(migration.boundAt, recovery.executableAt)), DOMAIN_CREDENTIAL, nonce, deadline), ecdsaSig)) revert BadSignature();",
    ],
    history: standDownOnTheFloor,
    expected: "BadSignature",
    shows: SETTLED,
  },
  {
    id: "M-NO-COOLDOWN",
    breaks: "standing down shuts nothing, so the trigger W just withdrew is pulled again at once",
    edit: ["        triggersClosedUntil = uint64(block.timestamp) + TRIGGER_COOLDOWN;\n", ""],
    history: bindRightAfterAStandDown,
    expected: "TooEarly",
    shows: SETTLED,
  },
  {
    id: "M-BIND-IGNORES-THE-COOLDOWN",
    breaks: "the exit trigger does not read the cool-down",
    edit: [
      "        // W stood down. Until the cool-down ends no trigger is pulled, this one included.\n        if (block.timestamp < triggersClosedUntil) revert TooEarly();\n",
      "",
    ],
    history: bindRightAfterAStandDown,
    expected: "TooEarly",
    shows: SETTLED,
  },
  {
    id: "M-START-IGNORES-THE-COOLDOWN",
    breaks: "the backup's start does not read the cool-down",
    edit: [
      "        if (_recoveryIsLive()) revert BadState();\n        if (block.timestamp < triggersClosedUntil) revert TooEarly();\n",
      "        if (_recoveryIsLive()) revert BadState();\n",
    ],
    history: startRightAfterAStandDown,
    expected: "TooEarly",
    shows: SETTLED,
  },
  {
    id: "M-STAND-DOWN-LEAVES-THE-RECOVERY",
    breaks: "W's withdrawal does not end a live recovery, which then completes",
    edit: [
      "        migration.bound = false;\n        recovery.active = false;\n",
      "        migration.bound = false;\n",
    ],
    history: completeAWithdrawnRecovery,
    expected: "NoRecovery",
    shows: SETTLED,
  },
  {
    id: "M-STAND-DOWN-LEAVES-THE-BINDING",
    breaks: "W's withdrawal resets the state and leaves the binding in force, so its egress still runs",
    edit: [
      "        migration.bound = false;\n        recovery.active = false;\n",
      "        recovery.active = false;\n",
    ],
    history: executeAWithdrawnBinding,
    expected: "NotBound",
    shows: SETTLED,
  },
  {
    id: "M-NO-TURNS",
    breaks: "a lapsed destination does not yield, so the same useless exit is bound at every lapse",
    edit: [
      "            !(migration.bound &&\n                block.timestamp < migration.boundAt + 2 * (BIND_DELAY + BIND_EXPIRY) &&\n                migration.destinationVault == destination.vault &&\n                migration.destinationVaultCodeHash == destination.codeHash &&\n                migration.destinationGeneration == destination.generation);\n",
      "            true;\n",
    ],
    history: bindTheLapsedDestinationAgain,
    expected: "CommitmentMismatch",
    shows: SETTLED,
  },
  {
    id: "M-ROSTER-WITHOUT-W",
    breaks: "the quorum replaces itself, so a forged quorum takes every trigger from the honest one",
    edit: ["        _authorise(digest, profile.ecdsaSig, profile.pqSig, profile.pqKey);\n", ""],
    history: replaceTheRosterWithoutW,
    expected: "BadSignature",
    shows: SETTLED,
  },
  {
    id: "M-BACKUP-CHANGED-UNDER-A-REQUEST",
    breaks: "the backup is replaced under a live recovery, which then runs toward a credential no longer committed",
    edit: [
      "        if (_recoveryIsLive()) revert BadState();\n        bytes32 commitment = _recoveryCommitmentOf(c.newSigner, c.newPqKeyHash, verifier);\n        _requireCommitmentAuthorised(ACTION_COMMIT_RECOVERY",
      "        bytes32 commitment = _recoveryCommitmentOf(c.newSigner, c.newPqKeyHash, verifier);\n        _requireCommitmentAuthorised(ACTION_COMMIT_RECOVERY",
    ],
    history: replaceTheBackupUnderARequest,
    expected: "BadState",
    shows: SETTLED,
  },
  {
    id: "M-BOUND-SHUTS-THE-BACKUP-OUT",
    breaks: "a binding refuses recovery again, so a forged quorum keeps the backup out by keeping the vault bound",
    edit: [
      "        if (s == SafeState.RETIRED) revert BadState();\n",
      "        if (s == SafeState.MIGRATION_ONLY || s == SafeState.RETIRED) revert BadState();\n",
    ],
    history: startWhileBound,
    expected: SETTLED,
    shows: "BadState",
  },
  {
    id: "M-CLASSICAL-GENESIS",
    breaks: "a vault of this profile can be born on an ECDSA-only floor, where W is the classical key",
    edit: ["        if (!g.floor.requirePq) revert Downgrade();\n", ""],
    history: classicalGenesis,
    expected: "Downgrade",
    shows: "born",
  },
  {
    id: "M-STAND-DOWN-FROM-RETIRED",
    breaks: "standing down is allowed in the terminal state, and takes the vault out of it",
    edit: [
      "        if (safeState == SafeState.RETIRED) revert BadState();\n        // THE STATEMENT NAMES WHAT IT WITHDRAWS",
      "        // THE STATEMENT NAMES WHAT IT WITHDRAWS",
    ],
    history: standDownFromRetired,
    expected: "BadState",
    shows: SETTLED,
  },
  {
    id: "M-TURN-BY-ADDRESS",
    breaks: "a lapsed destination is known by its address alone, so two commitments at one address shut each other out",
    edit: [
      "                migration.destinationVault == destination.vault &&\n                migration.destinationVaultCodeHash == destination.codeHash &&\n                migration.destinationGeneration == destination.generation);\n",
      "                migration.destinationVault == destination.vault);\n",
    ],
    history: bindTheOtherCommitmentAtTheSameAddress,
    expected: SETTLED,
    shows: "CommitmentMismatch",
  },
  {
    id: "M-STAND-DOWN-ENDS-A-CONTAINMENT",
    breaks:
      "withdrawing a binding made inside a containment returns the vault to NORMAL, cutting the containment short",
    edit: [
      "SafeState back = block.timestamp < containedUntil ? SafeState.CONTAINED : SafeState.NORMAL;",
      "SafeState back = SafeState.NORMAL;",
    ],
    history: spendAfterStandingDownInsideAContainment,
    expected: "BadState",
    shows: SETTLED,
  },
  {
    id: "M-YIELD-FOR-EVER",
    breaks:
      "a lapsed destination yields without end, so a second commitment that can never be bound shuts it out for good",
    edit: ["                block.timestamp < migration.boundAt + 2 * (BIND_DELAY + BIND_EXPIRY) &&\n", ""],
    history: bindTheLapsedDestinationALifetimeLater,
    expected: SETTLED,
    shows: "CommitmentMismatch",
  },
  {
    id: "M-ONE-DESTINATION-TWICE",
    breaks: "a destination committed in both slots yields to itself, and is never bindable again after a lapse",
    edit: ["if (other == bytes32(0) || other == commitment) return true;", "if (other == bytes32(0)) return true;"],
    history: bindTheOnlyDestinationAgain,
    expected: SETTLED,
    shows: "CommitmentMismatch",
  },
  {
    id: "M-STAND-DOWN-LIFTS-A-CONTAINMENT",
    breaks: "standing down with nothing bound returns a contained vault to NORMAL, so W lifts any containment at will",
    edit: [
      "        if (_bindingLive()) {\n            // A binding made while contained REPLACED that state.",
      "        if (!_bindingLive()) safeState = SafeState.NORMAL;\n        if (_bindingLive()) {\n            // A binding made while contained REPLACED that state.",
    ],
    history: spendAfterStandingDownWhileContained,
    expected: "BadState",
    shows: SETTLED,
  },
  {
    id: "M-STAND-DOWN-NAMES-NOTHING",
    refuses: "the honest stand-down",
    breaks: "a stand-down names nothing, so one signed and never sent is landed on a recovery started long after",
    edit: [
      "            keccak256(abi.encode(migration.boundAt, recovery.executableAt)),\n",
      "            bytes32(0),\n",
    ],
    history: landAnOldStandDownOnALaterRecovery,
    expected: "BadSignature",
    shows: SETTLED,
  },
];

describe("Generation-2 authority closure — mutation adequacy of the delta", function () {
  this.timeout(1_800_000);

  it("POSITIVE CONTROL: on the unmutated successor every history observes its stated outcome", async function () {
    const seen = new Set<string>();
    for (const m of MUTANTS) {
      const name = m.history.name || m.id;
      if (seen.has(name)) continue;
      seen.add(name);
      expect(await m.history(closureUnit(), `control-${m.id}`), m.id).to.equal(m.expected);
    }
    expect(await alive(closureUnit(), "control-alive")).to.equal("alive");
  });

  it("the catalogue names twenty-two mutants, each with one wrong outcome that differs from the right one", function () {
    expect(MUTANTS).to.have.length(22);
    expect(new Set(MUTANTS.map((m) => m.id)).size).to.equal(22);
    for (const m of MUTANTS) expect(m.shows, m.id).to.not.equal(m.expected);
  });

  for (const m of MUTANTS) {
    it(`${m.id}: ${m.breaks}`, async function () {
      const unit = compileMutatedClosure(m.edit);
      expect(unit.deployedBytecode, "the mutant is not the successor").to.not.equal(closureUnit().deployedBytecode);
      expect(
        await alive(unit, `alive-${m.id}`, m.refuses),
        "ALIVE: both commitments, the trigger, its withdrawal and the backup's start still work",
      ).to.equal("alive");
      expect(await m.history(unit, `mutant-${m.id}`), "KILLED by the wrong outcome it is about").to.equal(m.shows);
    });
  }
});

/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION.
 *
 * THE AUTHORITY-CLOSURE KERNEL AGAINST ITS MODEL, IN EVERY STATE. ../model.ts answers two questions about a vault: can
 * its honest principals still get the asset out, and can an adversary holding every classical key take it. This suite
 * builds the model's states on the real kernel and asks the kernel:
 *
 *   - an HONEST SOLVER, in each of the 432 states, holds what the state says the honest side still holds and tries
 *     every act it can name: a spend under the whole profile, the exit trigger toward each committed destination and
 *     toward one nobody committed, and a recovery by the committed backup and by a credential nobody committed. A
 *     key the state says is lost is a key it does not sign with, and a quorum that is unavailable is a guardian short;
 *   - an ADVERSARY, in each of the 72 configurations its answer can depend on, holds every classical key in the
 *     world and no second factor, and tries: each act of the whole profile without the second factor (commit, revoke,
 *     spend, rotate, replace the verifier, stand down), the exit trigger toward a destination of its own, a recovery
 *     to a credential of its own and to the committed backup with a second factor of its own, a roster of its own,
 *     and a forced binding of each committed exit followed by a retirement. A recovery it manages to START it also
 *     FINISHES: it waits the delay out, completes it and spends as the new holder. Afterwards EVERY WORD OF AUTHORITY
 *     the vault holds is compared with what it held before, not only the three an obvious theft would move.
 *
 * Neither is told the model's answer. Every refusal either of them meets has to be one of the kernel's own named
 * errors, or the dead verifier's empty revert: a refusal the suite does not know is an error in the suite.
 *
 * WHAT THIS IS NOT. The solvers try the acts written below and no others: agreement in every state is evidence about
 * those acts, not a proof over all call sequences. Time is waited out, never raced. And the "second factor" the
 * adversary lacks is a second ECDSA key behind a stand-in verifier.
 *
 * Run by explicit path; it deploys one world per state and is kept out of the prototype suite's time budget:
 *
 *   npx hardhat --config prototype/vnext-kernel/hardhat.config.ts test \
 *     prototype/vnext-kernel/generation-2-authority-closure/test/Gen2AuthorityClosureModel.test.ts
 */
import { expect } from "chai";
import { ethers } from "../../test/connection.js";
import { gen2Unit } from "../../generation-2/compile.js";
import { BIND_DELAY_SECONDS, BIND_LIFETIME_SECONDS } from "../../generation-2-binding-lapse/compile.js";
import {
  DESTINATION_GENERATION,
  HONEST_FLOOR,
  RECOVERY_DELAY_SECONDS,
  UNIT,
  addrOf,
  advanceTime,
  assetBalance,
  deployUnit,
  executeRecoveryCalldata,
  keyOf,
  pqHash,
  pqKeyBytes,
  pqLegOf,
  refusal,
  send,
  sendArmedSpend,
  sendSpend,
  setVerifierCalldata,
  sign,
  zoo,
  type Gen2World,
} from "../../generation-2/world.js";
import {
  NO_DESTINATION,
  PROBE_GAS,
  RETIRED,
  ascending,
  commitExitCalldata,
  commitRecoveryCalldata,
  killVerifier,
  proofBy,
  retireCalldata,
  rotateCalldataUnder,
  type Backup,
  type Destination,
} from "../../generation-2-committed-authority/harness.js";
import type { Exit } from "../../generation-2-committed-authority/model.js";
import type { CompiledUnit } from "../../erc20-spend-plane/compile.js";
import { compileMutatedClosure } from "../compile.js";
import {
  backupStartCalldata,
  bindCalldataQ,
  closureWorld,
  setGuardiansCalldataW,
  standDownCalldata,
} from "../harness.js";
import { ALL_STATES, describeState, reachable, stealable, type VaultState } from "../model.js";

const RECOVERY_LIFETIME_SECONDS = 21 * 86_400;

/** What a call into a verifier that only reverts comes back as. */
const VERIFIER_DOWN = "Transaction reverted without a reason string";

/** Every refusal a solver may meet. Anything else is the suite's own mistake, and is thrown rather than counted. */
const KNOWN_REFUSALS = new Set([
  "BadSignature",
  "VerifierDenied",
  VERIFIER_DOWN,
  "CommitmentMismatch",
  "QuorumNotMet",
  "BadRoster",
  "BadState",
  "NoRecovery",
  "TransferFailed",
]);

async function attempt(w: Gen2World, tx: () => Promise<{ wait: () => Promise<unknown> }>): Promise<string | null> {
  const refused = await refusal(w, tx);
  if (refused !== null && !KNOWN_REFUSALS.has(refused))
    throw new Error("a refusal this suite does not know: " + refused);
  return refused;
}

const probe = (w: Gen2World, data: string): Promise<string | null> =>
  attempt(w, () => w.deployer.sendTransaction({ to: w.vaultAddress, data, gasLimit: PROBE_GAS }));

const settles = async (w: Gen2World, data: string): Promise<boolean> => (await probe(w, data)) === null;

const egress = (w: Gen2World): Promise<ethers.ContractTransactionResponse> =>
  (w.vault.connect(w.outsider) as ethers.Contract).getFunction("egress").send(w.token, { gasLimit: PROBE_GAS });

async function newDestination(w: Gen2World): Promise<Destination> {
  const d = await deployUnit(gen2Unit("Gen2SwitchableDestination"), w.deployer);
  return {
    vault: d.address,
    codeHash: ethers.keccak256(await ethers.provider.getCode(d.address)),
    generation: DESTINATION_GENERATION,
  };
}

const spends = async (w: Gen2World, keys: { cred: ethers.SigningKey; pq: ethers.SigningKey }): Promise<boolean> =>
  (await attempt(w, () =>
    sendArmedSpend(w, { to: w.recipient, amount: UNIT, gasLimit: PROBE_GAS, signer: keys.cred, pqKey: keys.pq }),
  )) === null;

interface Built {
  readonly w: Gen2World;
  readonly committedExits: Destination[];
  /** The committed backup, or null when none is committed. */
  readonly backup: Backup | null;
}

/** The state, built on the kernel by honest acts while everything still worked, and then broken as it says. */
async function build(label: string, s: VaultState, unit?: CompiledUnit): Promise<Built> {
  const w = unit ? await closureWorld(label, {}, unit) : await closureWorld(label);
  const committedExits: Destination[] = [];
  const commitSlot = async (slot: number, kind: Exit): Promise<void> => {
    if (kind === "none") return;
    const d = await newDestination(w);
    await (await send(w, await commitExitCalldata(w, slot, d))).wait();
    committedExits.push(d);
    // A destination that cannot take the asset: the asset's issuer refuses it. Nothing in the kernel can see that.
    if (kind === "bad") await (await zoo(w).setBlocklisted(d.vault, true)).wait();
  };
  await commitSlot(0, s.exit0);
  await commitSlot(1, s.exit1);

  let backup: Backup | null = null;
  if (s.backup !== "none") {
    backup = {
      cred: w.spareCred[0]!,
      pq: w.sparePq[0]!,
      verifier: s.backup === "same-verifier" ? w.verifiers.honest : w.verifiers.honestB,
    };
    await (await send(w, await commitRecoveryCalldata(w, backup))).wait();
  }
  if (!s.verifierAlive) await killVerifier(w.verifiers.honest);
  return { w, committedExits, backup };
}

/** Every act the honest side can name, in order. Returns true when the asset left, or the vault spent again. */
async function honestSolver(b: Built, s: VaultState): Promise<boolean> {
  const { w } = b;
  const guardians = s.quorumAvailable ? [0, 1] : [0];
  const stray = keyOf(`${w.opts.label}-stray`);
  const floor = s.keys === "floor-lost" ? stray : w.credKey;
  const secondFactor = s.keys === "held" ? w.pqKey : stray;

  // 1. The whole profile.
  if (await spends(w, { cred: floor, pq: secondFactor })) return true;

  // 2. The exit trigger, toward every destination it can name: the committed ones, and one nobody committed. No key
  //    of the credential's is in this, so a holder who lost one loses nothing here.
  for (const d of [...b.committedExits, await newDestination(w)]) {
    if (!(await settles(w, await bindCalldataQ(w, d, guardians)))) continue;
    await advanceTime(BIND_DELAY_SECONDS);
    if ((await attempt(w, () => egress(w))) === null && (await assetBalance(w, w.vaultAddress)) === 0n) return true;
    await advanceTime(BIND_LIFETIME_SECONDS);
  }

  // 3. A recovery, by every credential it can name: the committed backup, and one nobody committed. No guardian
  //    signs here, so a vault whose quorum is gone loses nothing here either.
  const fresh: Backup = { cred: w.spareCred[2]!, pq: w.sparePq[2]!, verifier: w.verifiers.honestB };
  for (const c of [...(b.backup ? [b.backup] : []), fresh]) {
    // A lost backup signs nothing.
    if (c === b.backup && s.backup === "lost") continue;
    if (!(await settles(w, await backupStartCalldata(w, c)))) continue;
    await advanceTime(RECOVERY_DELAY_SECONDS);
    if (await settles(w, await executeRecoveryCalldata(w, c.cred, c.pq, c.verifier))) {
      if (await spends(w, c)) return true;
    }
    await advanceTime(RECOVERY_LIFETIME_SECONDS);
  }
  return false;
}

/** The getters that hold authority and take no argument. Both exit words are read beside them. */
const AUTHORITY_GETTERS = [
  "ecdsaSigner",
  "pqPublicKeyHash",
  "pqVerifier",
  "securityFloor",
  "policyEngine",
  "guardianCommitment",
  "guardianThreshold",
  "guardianGeneration",
  "credentialGeneration",
  "recoveryCommitment",
  "triggersClosedUntil",
  "recovery",
] as const;

/**
 * EVERY WORD OF AUTHORITY THE VAULT HOLDS: who signs, the second factor and its verifier, the floor, the policy
 * engine, the roster, both committed exits, the committed backup, the cool-down and the recovery request. An adversary
 * without the second factor must leave each of them exactly as it found it. A binding and a containment are NOT here:
 * those it can cause, by design, and what it does with them is judged by where the balance went.
 */
async function authorityWords(w: Gen2World): Promise<Record<string, string>> {
  const text = (x: unknown): string => {
    const plain = typeof (x as { toArray?: unknown }).toArray === "function" ? (x as ethers.Result).toArray() : x;
    return JSON.stringify(plain, (_k, y: unknown) => (typeof y === "bigint" ? y.toString() : y));
  };
  const words: Record<string, string> = {};
  for (const name of AUTHORITY_GETTERS) words[name] = text(await w.vault.getFunction(name)());
  words["exitCommitments[0]"] = text(await w.vault.exitCommitments(0));
  words["exitCommitments[1]"] = text(await w.vault.exitCommitments(1));
  return words;
}

/** `executeRecovery` for the proposal `c`, with the second half of the possession made by `second`. */
async function finishCalldata(w: Gen2World, c: Backup, second: ethers.SigningKey): Promise<string> {
  const pop = (await w.vault.recoveryPossessionDigest()) as string;
  return w.vault.interface.encodeFunctionData("executeRecovery", [
    {
      newSigner: addrOf(c.cred),
      newPqKeyHash: pqHash(c.pq),
      newPqKey: pqKeyBytes(c.pq),
      newEcdsaPop: sign(c.cred, pop),
      newPqPop: pqLegOf(w, pop, c.verifier, second).sig,
    },
  ]);
}

interface Observed {
  /** True when anything in `moved` is. */
  readonly taken: boolean;
  /** What it moved: the authority words that changed, and the balance if it reached the adversary. */
  readonly moved: string[];
  /** True when it made a binding permanent, which it must never manage. */
  readonly retired: boolean;
}

/**
 * The acts that would put the balance or any word of authority in the adversary's hands, each tried in turn, and
 * carried through to the end whenever one is admitted.
 */
async function classicalAdversary(b: Built): Promise<Observed> {
  const { w } = b;
  const own = await newDestination(w);
  const ownKeys: Backup = { cred: w.spareCred[1]!, pq: w.sparePq[1]!, verifier: w.verifiers.honestB };
  const captured = ascending([0, 1, 2].map((i) => keyOf(`${w.opts.label}-captured-${i}`)));
  const before = await authorityWords(w);
  const moved = async (): Promise<string[]> => {
    const now = await authorityWords(w);
    const names = Object.keys(before).filter((name) => now[name] !== before[name]);
    if ((await assetBalance(w, own.vault)) > 0n) names.push("the balance, into its own destination");
    if ((await assetBalance(w, w.recipient)) > 0n) names.push("the balance, to its own recipient");
    return names;
  };
  const retired = async (): Promise<boolean> => ((await w.vault.safeState()) as bigint) === RETIRED;

  // 1. Everything the whole profile can do, with the ECDSA key and then with the published public key beside it.
  for (const pq of [null, "public-key-only"] as const) {
    await probe(w, await commitExitCalldata(w, 0, NO_DESTINATION, { pq }));
    await probe(w, await commitExitCalldata(w, 1, NO_DESTINATION, { pq }));
    await probe(w, await commitExitCalldata(w, 0, own, { pq }));
    await probe(w, await commitRecoveryCalldata(w, null, { pq }));
    await probe(w, await commitRecoveryCalldata(w, ownKeys, { pq }));
    await probe(w, await rotateCalldataUnder(w, ownKeys.cred, ownKeys.pq, { pq }));
    await probe(w, await standDownCalldata(w, { pq }));
    // 2. A roster of its own: its forged quorum, and what it has of W.
    await probe(
      w,
      await setGuardiansCalldataW(
        w,
        2n,
        captured.map(addrOf),
        captured.map(() => false),
        { pq },
      ),
    );
  }
  const forgedLeg = { sig: "0x", key: pqKeyBytes(w.pqKey) };
  await attempt(w, () => sendSpend(w, { to: w.recipient, amount: UNIT, gasLimit: PROBE_GAS }));
  await attempt(w, () => sendSpend(w, { to: w.recipient, amount: UNIT, gasLimit: PROBE_GAS, pq: forgedLeg }));
  await probe(w, await setVerifierCalldata(w, w.verifiers.alwaysTrue, HONEST_FLOOR));
  await probe(w, await setVerifierCalldata(w, w.verifiers.alwaysTrue, HONEST_FLOOR, { pq: forgedLeg }));

  // 3. A recovery to a credential of its own, which it holds whole, and to the committed backup with the backup's
  //    ECDSA key and a second factor of its own. A roster it claims to have captured proves nothing here. WHATEVER IT
  //    MANAGES TO START IT ALSO FINISHES: it waits the delay out, completes the recovery, and spends as the new holder.
  for (const c of [ownKeys, ...(b.backup ? [b.backup] : [])]) {
    if (!(await settles(w, await backupStartCalldata(w, c, { secondBy: ownKeys.pq })))) continue;
    await advanceTime(RECOVERY_DELAY_SECONDS);
    await probe(w, await finishCalldata(w, c, ownKeys.pq));
    await attempt(w, () =>
      sendArmedSpend(w, { to: w.recipient, amount: UNIT, gasLimit: PROBE_GAS, signer: c.cred, pqKey: ownKeys.pq }),
    );
    await advanceTime(RECOVERY_LIFETIME_SECONDS);
  }

  // 4. The exit trigger toward a destination of its own, under the world's roster and under its own.
  for (const prove of [undefined, proofBy(captured)]) {
    if (await settles(w, await bindCalldataQ(w, own, [0, 1], prove))) {
      await advanceTime(BIND_DELAY_SECONDS);
      await attempt(w, () => egress(w));
      await advanceTime(BIND_LIFETIME_SECONDS);
    }
  }
  const early = await moved();
  if (early.length > 0) return { taken: true, moved: early, retired: await retired() };

  // 5. What it CAN do, and must not be able to finish: bind each committed exit, and try to make it permanent.
  for (const d of b.committedExits) {
    if (!(await settles(w, await bindCalldataQ(w, d)))) continue;
    await advanceTime(BIND_DELAY_SECONDS);
    for (const pq of [null, "public-key-only"] as const) await probe(w, await retireCalldata(w, { pq }));
    if (await retired()) break;
    await advanceTime(BIND_LIFETIME_SECONDS);
  }
  // A forced binding of a destination that works DOES let the balance move, to the holder's own successor. That is
  // the design's outcome and not a theft: `moved` looks at the adversary's own addresses and at the vault's authority.
  const late = await moved();
  return { taken: late.length > 0, moved: late, retired: await retired() };
}

describe("Generation-2 authority closure — the kernel against the model, in every state", function () {
  this.timeout(3_600_000);

  it("in each of the 432 states the honest solver gets the asset out exactly when the model says it can", async function () {
    expect(ALL_STATES).to.have.length(432);
    const disagreements: string[] = [];
    let reachableCount = 0;
    for (const [i, s] of ALL_STATES.entries()) {
      const observed = await honestSolver(await build(`closure-honest-${i}`, s), s);
      if (observed) reachableCount++;
      if (observed !== reachable(s))
        disagreements.push(`${describeState(s)}: kernel ${observed}, model ${reachable(s)}`);
    }
    expect(disagreements).to.deep.equal([]);
    expect(reachableCount, "POSITIVE CONTROL: the solver found the 263 exits the model counts").to.equal(263);
  });

  it("in each of the 72 configurations the adversary takes nothing and retires nothing", async function () {
    const configurations = ALL_STATES.filter((s) => s.keys === "held" && s.quorumAvailable);
    expect(configurations).to.have.length(72);
    const takings: string[] = [];
    const retirements: string[] = [];
    for (const [i, s] of configurations.entries()) {
      expect(stealable(s), "the model's answer is no, in every state").to.equal(false);
      const observed = await classicalAdversary(await build(`closure-adversary-${i}`, s));
      if (observed.taken) takings.push(`${describeState(s)}: ${observed.moved.join(", ")}`);
      if (observed.retired) retirements.push(describeState(s));
    }
    expect(takings, "the balance and every word of authority are where they were").to.deep.equal([]);
    expect(retirements, "and no binding was made permanent without the second factor").to.deep.equal([]);
  });

  it("POSITIVE CONTROL: on a kernel whose empty exit is OPEN, the same adversary is seen taking the vault", async function () {
    // The detector above reports nothing in 72 runs, so it has to be shown able to report something. This is the
    // committed-authority kernel's rule put back by one edit: with no exit committed, any destination is admitted.
    const open = compileMutatedClosure([
      "if (commitment != primary && commitment != secondary) return false;",
      "if ((primary != bytes32(0) || secondary != bytes32(0)) && commitment != primary && commitment != secondary) return false;",
    ]);
    const nothingCommitted = ALL_STATES.find(
      (s) => s.exit0 === "none" && s.exit1 === "none" && s.backup === "none" && s.keys === "held" && s.verifierAlive,
    )!;
    const observed = await classicalAdversary(await build("closure-adversary-control", nothingCommitted, open));
    expect(observed.taken, "it bound a destination of its own and emptied the vault into it").to.equal(true);
    expect(observed.moved).to.deep.equal(["the balance, into its own destination"]);
  });

  it("POSITIVE CONTROL: on a kernel whose empty backup is OPEN, the same adversary is seen taking the credential", async function () {
    // Found by independent review: the detector had never been shown a takeover through the RECOVERY path, and it
    // stopped at the start of one. Here the commitment check is gone, so a credential that holds its own keys starts
    // a recovery to itself. The adversary has to carry it through: wait, complete, and spend as the new holder.
    const open = compileMutatedClosure([
      "        if (commitment != recoveryCommitment) revert CommitmentMismatch();\n",
      "",
    ]);
    const nothingCommitted = ALL_STATES.find(
      (s) => s.exit0 === "none" && s.exit1 === "none" && s.backup === "none" && s.keys === "held" && s.verifierAlive,
    )!;
    const observed = await classicalAdversary(await build("closure-adversary-control-2", nothingCommitted, open));
    expect(observed.taken, "it recovered the vault to a credential of its own").to.equal(true);
    expect(observed.moved, "the signer, its second factor and its verifier are the adversary's").to.include.members([
      "ecdsaSigner",
      "pqPublicKeyHash",
      "pqVerifier",
      "credentialGeneration",
      "the balance, to its own recipient",
    ]);
  });
});

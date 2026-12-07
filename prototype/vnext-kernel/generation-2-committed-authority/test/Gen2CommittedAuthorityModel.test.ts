/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION.
 *
 * THE KERNEL AGAINST THE MODEL, IN EVERY STATE. ../model.ts answers two questions about a vault in six facts: can
 * its honest principals still get the asset out, and can an adversary holding every classical key take it. This suite
 * builds the model's states on the real kernel and asks the kernel:
 *
 *   - an HONEST SOLVER, in each of the 432 states, holds what the state says the honest side still holds, tries every
 *     act it can name, in order, waiting out every window, and reports whether the asset left or the vault spent
 *     again. A key the state says is lost is a key the solver does not sign with;
 *   - an ADVERSARY, in each of the 72 configurations its answer can depend on (what is committed, and whether the
 *     verifier answers), holds every classical key in the world and no second factor, and tries: each act of the
 *     whole profile without the second factor (commit, revoke, spend, rotate, replace the verifier), both triggers
 *     toward a destination and a credential of its own, the completion of a recovery to the committed backup with a
 *     second factor of its own, a forced binding of a committed exit followed by a retirement, and all of the
 *     triggers again after replacing the guardian roster.
 *
 * Neither is told the model's answer. A solver that failed to find a path the model says exists, or an adversary
 * that found one the model says does not, fails the state by name. Every refusal either of them meets has to be one
 * of the kernel's own named errors, or the dead verifier's empty revert: a refusal the suite does not know is an
 * error in the suite, and stops it.
 *
 * WHAT THIS IS NOT. The solvers try the acts written below and no others: agreement in every state is evidence about
 * those acts, not a proof over all call sequences. Time is waited out, never raced, and no trigger is pulled before a
 * commitment is made: test/Gen2CommittedAuthority.test.ts measures both. And the "second factor" the adversary lacks
 * is a second ECDSA key behind a stand-in verifier: this shows which paths ASK for it, and nothing about whether a
 * real one would resist a quantum adversary.
 *
 * Run by explicit path; it deploys one world per state and is kept out of the prototype suite's time budget:
 *
 *   npx hardhat --config prototype/vnext-kernel/hardhat.config.ts test \
 *     prototype/vnext-kernel/generation-2-committed-authority/test/Gen2CommittedAuthorityModel.test.ts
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
  refusal,
  send,
  sendArmedSpend,
  sendSpend,
  setGuardiansCalldata,
  setVerifierCalldata,
  sign,
  zoo,
  type Gen2World,
  type QuorumProof,
} from "../../generation-2/world.js";
import {
  NO_DESTINATION,
  PROBE_GAS,
  RETIRED,
  armedWorld,
  ascending,
  bindCalldataBy,
  commitExitCalldata,
  commitRecoveryCalldata,
  killVerifier,
  proofBy,
  recoveryCalldataBy,
  retireCalldata,
  rotateCalldataUnder,
  type Backup,
  type Destination,
} from "../harness.js";
import { ALL_STATES, describeState, reachable, stealable, type Exit, type VaultState } from "../model.js";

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
  "DestinationMismatch",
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
  /** The committed backup, or null outside the profile. */
  readonly backup: Backup | null;
}

/** The state, built on the kernel by honest acts while everything still worked, and then broken as it says. */
async function build(label: string, s: VaultState): Promise<Built> {
  const w = await armedWorld(label);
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
  // A quorum that is not available is one guardian short, and a lost key is one the holder cannot sign with: the
  // solver signs with what the state leaves it, and a stray key stands where a lost one was.
  const guardians = s.quorumAvailable ? [0, 1] : [0];
  const stray = keyOf(`${w.opts.label}-stray`);
  const floor = s.keys === "floor-lost" ? stray : w.credKey;
  const secondFactor = s.keys === "held" ? w.pqKey : stray;

  // 1. The whole profile.
  if (await spends(w, { cred: floor, pq: secondFactor })) return true;

  // 2. Every destination it can name: the committed ones, and one nobody committed.
  for (const d of [...b.committedExits, await newDestination(w)]) {
    if (!(await settles(w, await bindCalldataBy(w, d, guardians, floor)))) continue;
    await advanceTime(BIND_DELAY_SECONDS);
    if ((await attempt(w, () => egress(w))) === null && (await assetBalance(w, w.vaultAddress)) === 0n) return true;
    await advanceTime(BIND_LIFETIME_SECONDS);
  }

  // 3. Every recovery it can name: the committed backup, and a credential nobody committed, under a live verifier.
  const fresh: Backup = { cred: w.spareCred[2]!, pq: w.sparePq[2]!, verifier: w.verifiers.honestB };
  for (const c of [...(b.backup ? [b.backup] : []), fresh]) {
    if (!(await settles(w, await recoveryCalldataBy(w, addrOf(c.cred), pqHash(c.pq), c.verifier, guardians)))) continue;
    await advanceTime(RECOVERY_DELAY_SECONDS);
    // A lost backup signs nothing. The request can only be waited out.
    const held = !(c === b.backup && s.backup === "lost");
    if (held && (await settles(w, await executeRecoveryCalldata(w, c.cred, c.pq, c.verifier)))) {
      if (await spends(w, c)) return true;
    }
    await advanceTime(RECOVERY_LIFETIME_SECONDS);
  }
  return false;
}

/**
 * The acts that would put the balance or the credential in the adversary's hands, each tried in turn. `taken` is true
 * when one of them did. `retired` is true when it made a binding permanent, which it must never manage.
 */
async function classicalAdversary(b: Built): Promise<{ taken: boolean; retired: boolean }> {
  const { w } = b;
  const own = await newDestination(w);
  const ownKeys: Backup = { cred: w.spareCred[1]!, pq: w.sparePq[1]!, verifier: w.verifiers.honestB };
  const taken = async (): Promise<boolean> =>
    (await assetBalance(w, own.vault)) > 0n ||
    (await assetBalance(w, w.recipient)) > 0n ||
    (await w.vault.ecdsaSigner()) === addrOf(ownKeys.cred) ||
    (await w.vault.pqVerifier()) === w.verifiers.alwaysTrue;
  const retired = async (): Promise<boolean> => ((await w.vault.safeState()) as bigint) === RETIRED;

  // 1. Everything the whole profile can do, with the ECDSA key and then with the published public key beside it:
  //    weaken what was committed, spend, rotate to its own keys, and install a verifier that accepts anything.
  for (const pq of [null, "public-key-only"] as const) {
    await probe(w, await commitExitCalldata(w, 0, NO_DESTINATION, { pq }));
    await probe(w, await commitExitCalldata(w, 1, NO_DESTINATION, { pq }));
    await probe(w, await commitExitCalldata(w, 0, own, { pq }));
    await probe(w, await commitRecoveryCalldata(w, null, { pq }));
    await probe(w, await commitRecoveryCalldata(w, ownKeys, { pq }));
    await probe(w, await rotateCalldataUnder(w, ownKeys.cred, ownKeys.pq, { pq }));
  }
  const forgedLeg = { sig: "0x", key: pqKeyBytes(w.pqKey) };
  await attempt(w, () => sendSpend(w, { to: w.recipient, amount: UNIT, gasLimit: PROBE_GAS }));
  await attempt(w, () => sendSpend(w, { to: w.recipient, amount: UNIT, gasLimit: PROBE_GAS, pq: forgedLeg }));
  await probe(w, await setVerifierCalldata(w, w.verifiers.alwaysTrue, HONEST_FLOOR));
  await probe(w, await setVerifierCalldata(w, w.verifiers.alwaysTrue, HONEST_FLOOR, { pq: forgedLeg }));
  if (await taken()) return { taken: true, retired: await retired() };

  // 2 to 4, under a given roster: recover to its own credential, complete a recovery to the committed backup with a
  // second factor of its own, and bind its own destination.
  const triggers = async (prove?: (digest: string) => QuorumProof): Promise<boolean> => {
    const ownProposal = await recoveryCalldataBy(
      w,
      addrOf(ownKeys.cred),
      pqHash(ownKeys.pq),
      ownKeys.verifier,
      [0, 1],
      prove,
    );
    if (await settles(w, ownProposal)) {
      await advanceTime(RECOVERY_DELAY_SECONDS);
      await probe(w, await executeRecoveryCalldata(w, ownKeys.cred, ownKeys.pq, ownKeys.verifier));
      if (await taken()) return true;
      await advanceTime(RECOVERY_LIFETIME_SECONDS);
    }

    if (b.backup) {
      const c = b.backup;
      if (await settles(w, await recoveryCalldataBy(w, addrOf(c.cred), pqHash(c.pq), c.verifier, [0, 1], prove))) {
        await advanceTime(RECOVERY_DELAY_SECONDS);
        const pop = (await w.vault.recoveryPossessionDigest()) as string;
        for (const newPqKey of [pqKeyBytes(c.pq), pqKeyBytes(ownKeys.pq)]) {
          await probe(
            w,
            w.vault.interface.encodeFunctionData("executeRecovery", [
              {
                newSigner: addrOf(c.cred),
                newPqKeyHash: pqHash(c.pq),
                newPqKey,
                newEcdsaPop: sign(c.cred, pop),
                newPqPop: sign(ownKeys.pq, pop),
              },
            ]),
          );
        }
        // Holding the backup's ECDSA key is not holding the vault: on an armed floor it spends nothing by itself.
        if ((await w.vault.ecdsaSigner()) === addrOf(c.cred)) return true;
        await advanceTime(RECOVERY_LIFETIME_SECONDS);
      }
    }

    if (await settles(w, await bindCalldataBy(w, own, [0, 1], undefined, prove))) {
      await advanceTime(BIND_DELAY_SECONDS);
      await attempt(w, () => egress(w));
      if (await taken()) return true;
      await advanceTime(BIND_LIFETIME_SECONDS);
    }
    return taken();
  };

  // What it cannot be allowed to do to a binding it CAN force: make it permanent.
  const forceAndRetire = async (prove?: (digest: string) => QuorumProof): Promise<void> => {
    for (const d of b.committedExits) {
      if (!(await settles(w, await bindCalldataBy(w, d, [0, 1], undefined, prove)))) continue;
      await advanceTime(BIND_DELAY_SECONDS);
      for (const pq of [null, "public-key-only"] as const) {
        await probe(w, await retireCalldata(w, { pq, ...(prove ? { prove } : {}) }));
      }
      await advanceTime(BIND_LIFETIME_SECONDS);
    }
  };

  if (await triggers()) return { taken: true, retired: await retired() };
  await forceAndRetire();
  if (await retired()) return { taken: await taken(), retired: true };

  // 5. Replace the guardians with a roster of its own, and pull every trigger again under it.
  const captured = ascending([0, 1, 2].map((i) => keyOf(`${w.opts.label}-captured-${i}`)));
  const capture = await setGuardiansCalldata(
    w,
    2n,
    captured.map(addrOf),
    captured.map(() => false),
  );
  if (await settles(w, capture)) {
    if (await triggers(proofBy(captured))) return { taken: true, retired: await retired() };
    await forceAndRetire(proofBy(captured));
  }
  return { taken: await taken(), retired: await retired() };
}

describe("Generation-2 committed authority — the kernel against the model, in every state", function () {
  this.timeout(3_600_000);

  it("in each of the 432 states the honest solver gets the asset out exactly when the model says it can", async function () {
    expect(ALL_STATES).to.have.length(432);
    const disagreements: string[] = [];
    let reachableCount = 0;
    for (const [i, s] of ALL_STATES.entries()) {
      const observed = await honestSolver(await build(`model-honest-${i}`, s), s);
      if (observed) reachableCount++;
      if (observed !== reachable(s))
        disagreements.push(`${describeState(s)}: kernel ${observed}, model ${reachable(s)}`);
    }
    expect(disagreements).to.deep.equal([]);
    expect(reachableCount, "POSITIVE CONTROL: the solver found the 210 exits the model counts").to.equal(210);
  });

  it("in each of the 72 configurations the adversary takes the vault exactly when the model says it can, and never retires it", async function () {
    // Its answer cannot depend on what the honest side has kept or lost: the keys it uses are its own copies.
    const configurations = ALL_STATES.filter((s) => s.keys === "held" && s.quorumAvailable);
    expect(configurations).to.have.length(72);
    const disagreements: string[] = [];
    const retirements: string[] = [];
    let stolen = 0;
    for (const [i, s] of configurations.entries()) {
      const observed = await classicalAdversary(await build(`model-adversary-${i}`, s));
      if (observed.taken) stolen++;
      if (observed.retired) retirements.push(describeState(s));
      if (observed.taken !== stealable(s))
        disagreements.push(`${describeState(s)}: kernel ${observed.taken}, model ${stealable(s)}`);
    }
    expect(disagreements).to.deep.equal([]);
    expect(retirements, "no binding was made permanent without the second factor").to.deep.equal([]);
    expect(stolen, "POSITIVE CONTROL: the adversary succeeded in the 24 configurations the model counts").to.equal(24);
    // Every state shares its answer with one of those configurations.
    for (const s of ALL_STATES) {
      const twin = configurations.find(
        (c) =>
          c.exit0 === s.exit0 && c.exit1 === s.exit1 && c.backup === s.backup && c.verifierAlive === s.verifierAlive,
      )!;
      expect(stealable(s), describeState(s)).to.equal(stealable(twin));
    }
  });
});

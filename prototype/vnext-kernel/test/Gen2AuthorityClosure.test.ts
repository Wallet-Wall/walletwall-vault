/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION.
 *
 * AUTHORITY CLOSURE, on the successor in prototype/vnext-kernel/generation-2-authority-closure/. That kernel implements
 * ONE profile, the committed-authority profile, with an order of authority: W, the credential's whole profile, then B,
 * the committed backup, then Q, the guardian quorum, then F, the credential's ECDSA key alone. This file measures what
 * that order closes and what it costs, beside the committed-authority kernel and the lapse kernel as controls wherever
 * the history is the finding.
 *
 * THE ADVERSARY THESE HISTORIES GIVE EVERYTHING CLASSICAL. Wherever a test says "the adversary", the signer holds the
 * credential's ECDSA key and every guardian's key, as if each had been forged, and holds no second factor.
 *
 * WHAT "SECOND FACTOR" DOES NOT MEAN. Here it is a second ECDSA key behind a stand-in verifier. These tests establish
 * which authority each act takes. THEY ESTABLISH NOTHING ABOUT WHETHER A SECOND FACTOR RESISTS A QUANTUM ADVERSARY: no
 * post-quantum signature is verified anywhere in this repository's kernel.
 *
 * NOT AN ADMISSION. Nothing here re-runs the Generation-2 matrix, its campaign or its receipts on these bytes.
 */
import { expect } from "chai";
import { ethers } from "./connection.js";
import { gen2Unit } from "../generation-2/compile.js";
import { BIND_DELAY_SECONDS, BIND_LIFETIME_SECONDS, lapseUnit } from "../generation-2-binding-lapse/compile.js";
import {
  DEFAULT_MINT,
  DESTINATION_GENERATION,
  DOMAIN,
  RECOVERY_DELAY_SECONDS,
  UNIT,
  addrOf,
  advanceTime,
  assetBalance,
  bindCalldata,
  cancelCalldata,
  containmentCalldata,
  currentNonce,
  deployGen2World,
  deployUnit,
  executeRecoveryCalldata,
  keyOf,
  pqHash,
  recoveryCalldata,
  refusal,
  revertNameOf,
  send,
  sendArmedSpend,
  zoo,
  type Gen2World,
} from "../generation-2/world.js";
import {
  CONTAINED,
  MIGRATION_ONLY,
  NORMAL,
  PROBE_GAS,
  RETIRED,
  armedWorld,
  ascending,
  commitExitCalldata,
  commitRecoveryCalldata,
  destinationOf,
  exits,
  killVerifier,
  proofBy,
  retireCalldata,
  rotateCalldataUnder,
  type Backup,
  type Destination,
} from "../generation-2-committed-authority/harness.js";
import { TRIGGER_COOLDOWN_SECONDS, closureUnit } from "../generation-2-authority-closure/compile.js";
import {
  DOMAIN_BACKUP,
  backupStartCalldata,
  bindCalldataQ,
  closureWorld,
  setGuardiansCalldataW,
  standDownCalldata,
} from "../generation-2-authority-closure/harness.js";

const NONE = ethers.ZeroHash;
/** What a call into a verifier that only reverts comes back as: the kernel forwards the empty revert. */
const VERIFIER_DOWN = "Transaction reverted without a reason string";

const probe = (w: Gen2World, data: string, to?: string): Promise<string | null> =>
  refusal(w, () => w.deployer.sendTransaction({ to: to ?? w.vaultAddress, data, gasLimit: PROBE_GAS }));

/** A step that must settle. Without a gas limit a refusal throws at estimation, which fails the test as an error. */
async function act(w: Gen2World, data: string): Promise<ethers.TransactionReceipt> {
  return (await (await send(w, data)).wait())!;
}

const egress = (w: Gen2World, asset: string): Promise<ethers.ContractTransactionResponse> =>
  (w.vault.connect(w.outsider) as ethers.Contract).getFunction("egress").send(asset, { gasLimit: PROBE_GAS });

async function another(w: Gen2World): Promise<Destination> {
  const d = await deployUnit(gen2Unit("Gen2SwitchableDestination"), w.deployer);
  return {
    vault: d.address,
    codeHash: ethers.keccak256(await ethers.provider.getCode(d.address)),
    generation: DESTINATION_GENERATION,
  };
}

const backupOf = (w: Gen2World, i: number, verifier: string): Backup => ({
  cred: w.spareCred[i]!,
  pq: w.sparePq[i]!,
  verifier,
});

const armedSpend = (
  w: Gen2World,
  keys?: { cred: ethers.SigningKey; pq: ethers.SigningKey },
): Promise<ethers.TransactionResponse> =>
  sendArmedSpend(w, {
    to: w.recipient,
    amount: UNIT,
    gasLimit: PROBE_GAS,
    ...(keys ? { signer: keys.cred, pqKey: keys.pq } : {}),
  });

const state = async (w: Gen2World): Promise<bigint> => (await w.vault.effectiveSafeState()) as bigint;
const closedUntil = async (w: Gen2World): Promise<number> => Number(await w.vault.triggersClosedUntil());

async function minedAt(tx: { wait: () => Promise<ethers.TransactionReceipt | null> }): Promise<number> {
  const receipt = await tx.wait();
  return (await ethers.provider.getBlock(receipt!.blockNumber))!.timestamp;
}

/** Mines an empty block at exactly this second, so that the next transaction is signed for the state after it. */
async function mineAt(ts: number): Promise<void> {
  await ethers.provider.send("evm_mine", [ts]);
}

/** Roster keys of the adversary's own, in the ascending order the kernel demands. */
const capturedRoster = (label: string): ethers.SigningKey[] =>
  ascending([0, 1, 2].map((i) => keyOf(`${label}-captured-${i}`)));

describe("Generation-2 authority closure — one profile, and an order of authority in it", function () {
  this.timeout(300_000);

  describe("AC-1: the profile is the kernel", function () {
    it("a vault of this profile is born with the second factor mandatory, or it is not born", async function () {
      let refused: string | null = null;
      try {
        await closureWorld("ac1-classical-genesis", { ecdsaOnlyFloor: true, commitPqKey: true });
      } catch (e) {
        refused = revertNameOf(new ethers.Interface(closureUnit().abi as ethers.InterfaceAbi), e);
      }
      expect(refused, "an ECDSA-only genesis").to.equal("Downgrade");
      const w = await closureWorld("ac1-armed-genesis");
      expect(((await w.vault.securityFloor()) as { requirePq: boolean }).requirePq).to.equal(true);
      expect(await exits(w), "and it is born with nothing committed").to.deep.equal([NONE, NONE]);
      expect(await w.vault.recoveryCommitment()).to.equal(NONE);
    });

    it("the guardian's recovery and both cancellations are not in this kernel, and the cool-down is the compiled one", async function () {
      const names = (closureUnit().abi as { type: string; name?: string; inputs?: { type: string }[] }[])
        .filter((e) => e.type === "function")
        .map((e) => `${e.name}(${(e.inputs ?? []).map((i) => i.type).join(",")})`);
      expect(names.filter((n) => /^cancelRecovery/.test(n))).to.deep.equal([]);
      expect(names).to.include("standDown(uint256,uint64,bytes,bytes,bytes)");
      expect(
        names.filter((n) => n.startsWith("initiateRecovery(")),
        "started by the backup's own statement: no quorum proof in it",
      ).to.deep.equal(["initiateRecovery(tuple,address,uint256,uint64)"]);
      expect(
        names.filter((n) => n.startsWith("bindMigration(")),
        "no credential signature in it",
      ).to.deep.equal(["bindMigration(tuple,tuple,uint256,uint64)"]);
      const w = await closureWorld("ac1-constants");
      expect(await w.vault.TRIGGER_COOLDOWN()).to.equal(BigInt(TRIGGER_COOLDOWN_SECONDS));
    });
  });

  describe("AC-2: pre-emption. No trigger can be pulled before the outcome it leads to was chosen", function () {
    it("with nothing committed every trigger is shut: the adversary cannot act before the holder does", async function () {
      const w = await closureWorld("ac2-shut");
      const own = await another(w);
      const ownKeys = backupOf(w, 2, w.verifiers.honestB);
      const before = await Promise.all(
        [DOMAIN.GUARDIAN, DOMAIN.MIGRATION, DOMAIN_BACKUP].map((d) => currentNonce(w, d)),
      );

      expect(await probe(w, await bindCalldataQ(w, own)), "bind its own destination").to.equal("CommitmentMismatch");
      expect(await probe(w, await bindCalldataQ(w, destinationOf(w))), "bind any destination").to.equal(
        "CommitmentMismatch",
      );
      expect(await probe(w, await backupStartCalldata(w, ownKeys)), "recover to its own credential").to.equal(
        "CommitmentMismatch",
      );
      const captured = capturedRoster("ac2-shut");
      const capture = (pq: null | "public-key-only"): Promise<string> =>
        setGuardiansCalldataW(
          w,
          2n,
          captured.map(addrOf),
          captured.map(() => false),
          { pq },
        );
      expect(await probe(w, await capture(null)), "replace the roster").to.equal("BadSignature");
      expect(await probe(w, await capture("public-key-only"))).to.equal("VerifierDenied");
      expect(await state(w)).to.equal(NORMAL);
      expect(
        await Promise.all([DOMAIN.GUARDIAN, DOMAIN.MIGRATION, DOMAIN_BACKUP].map((d) => currentNonce(w, d))),
        "and none of it moved a nonce",
      ).to.deep.equal(before);

      // The holder commits when it is ready. Nothing was pending, because nothing could be.
      const d = destinationOf(w);
      const b = backupOf(w, 0, w.verifiers.honestB);
      await act(w, await commitExitCalldata(w, 0, d));
      await act(w, await commitRecoveryCalldata(w, b));
      expect(await probe(w, await bindCalldataQ(w, own))).to.equal("CommitmentMismatch");
      expect(await probe(w, await backupStartCalldata(w, ownKeys))).to.equal("CommitmentMismatch");
      expect(
        await probe(w, await backupStartCalldata(w, b, { secondBy: ownKeys.pq })),
        "the committed backup, with its ECDSA key and a second factor of the adversary's own",
      ).to.equal("BadSignature");
    });

    it("CONTROL AND CLOSURE: the pre-emption that takes a committed-authority vault has no first step here", async function () {
      // CONTROL, the committed-authority kernel: a recovery started before the backup is committed completes.
      const base = await armedWorld("ac2-preempt-control");
      const taken = backupOf(base, 2, base.verifiers.honestB);
      await act(base, await recoveryCalldata(base, addrOf(taken.cred), pqHash(taken.pq), taken.verifier));
      await act(base, await commitRecoveryCalldata(base, backupOf(base, 0, base.verifiers.honestB)));
      await advanceTime(RECOVERY_DELAY_SECONDS);
      await act(base, await executeRecoveryCalldata(base, taken.cred, taken.pq, taken.verifier));
      expect(await base.vault.ecdsaSigner(), "CONTROL: there the vault is the adversary's").to.equal(
        addrOf(taken.cred),
      );

      // Here: the roster cannot be captured, a recovery cannot be started, and there is no cancellation to spend.
      const w = await closureWorld("ac2-preempt");
      const own = backupOf(w, 2, w.verifiers.honestB);
      const captured = capturedRoster("ac2-preempt");
      expect(
        await probe(
          w,
          await setGuardiansCalldataW(
            w,
            2n,
            captured.map(addrOf),
            captured.map(() => false),
            { pq: null },
          ),
        ),
      ).to.equal("BadSignature");
      expect(await probe(w, await backupStartCalldata(w, own))).to.equal("CommitmentMismatch");
      expect(w.vault.interface.getFunction("cancelRecovery"), "no cancellation exists to be spent").to.equal(null);
      await act(w, await commitRecoveryCalldata(w, backupOf(w, 0, w.verifiers.honestB)));
      expect((await w.vault.recovery())[7], "and nothing was pending when the holder committed").to.equal(false);
      expect(await w.vault.ecdsaSigner()).to.equal(addrOf(w.credKey));
    });

    it("a replacement cannot be raced: W stands down, every trigger is shut for the cool-down, and the old outcome is gone before any reopens", async function () {
      const w = await closureWorld("ac2-replace");
      const old = destinationOf(w);
      const next = await another(w);
      await act(w, await commitExitCalldata(w, 0, old));

      // The adversary binds the destination the holder is about to drop.
      await act(w, await bindCalldataQ(w, old));
      expect(await state(w)).to.equal(MIGRATION_ONLY);
      expect(await probe(w, await commitExitCalldata(w, 0, next)), "it cannot be replaced while bound").to.equal(
        "BadState",
      );

      const stoodDownAt = await minedAt(await send(w, await standDownCalldata(w)));
      expect(await state(w)).to.equal(NORMAL);
      expect(await closedUntil(w)).to.equal(stoodDownAt + TRIGGER_COOLDOWN_SECONDS);
      expect(await refusal(w, () => egress(w, w.token)), "the binding W withdrew moves nothing").to.equal("NotBound");
      expect(await probe(w, await bindCalldataQ(w, old)), "and cannot be pulled again yet").to.equal("TooEarly");

      await act(w, await commitExitCalldata(w, 0, next));
      // THE COOL-DOWN IS HALF-OPEN: shut one second before its end, open at its end.
      await mineAt(stoodDownAt + TRIGGER_COOLDOWN_SECONDS - 2);
      expect(await probe(w, await bindCalldataQ(w, next)), "one second before the end").to.equal("TooEarly");
      await mineAt(stoodDownAt + TRIGGER_COOLDOWN_SECONDS);
      expect(await probe(w, await bindCalldataQ(w, old)), "the destination W dropped").to.equal("CommitmentMismatch");
      await act(w, await bindCalldataQ(w, next));
      expect((await w.vault.migration())[0]).to.equal(next.vault);
    });

    it("a backup that has fallen into other hands is stopped the same way, and replaced inside the cool-down", async function () {
      const w = await closureWorld("ac2-stolen-backup");
      const b = backupOf(w, 0, w.verifiers.honestB);
      const replacement = backupOf(w, 1, w.verifiers.honestB);
      await act(w, await commitRecoveryCalldata(w, b));
      await act(w, await backupStartCalldata(w, b));
      expect(await probe(w, await commitRecoveryCalldata(w, replacement)), "not under a live request").to.equal(
        "BadState",
      );
      await act(w, await standDownCalldata(w));
      expect((await w.vault.recovery())[7]).to.equal(false);
      expect(await probe(w, await backupStartCalldata(w, b)), "the same hands, again").to.equal("TooEarly");
      await act(w, await commitRecoveryCalldata(w, replacement));
      await advanceTime(TRIGGER_COOLDOWN_SECONDS);
      expect(await probe(w, await backupStartCalldata(w, b))).to.equal("CommitmentMismatch");
      await advanceTime(RECOVERY_DELAY_SECONDS);
      expect(
        await probe(w, await executeRecoveryCalldata(w, b.cred, b.pq, b.verifier)),
        "nothing to complete",
      ).to.equal("NoRecovery");
      expect(await w.vault.ecdsaSigner()).to.equal(addrOf(w.credKey));
    });
  });

  describe("AC-3: authority closure. What each authority can do, and nothing more", function () {
    it("Q, the quorum alone: one trigger, toward what W chose", async function () {
      const w = await closureWorld("ac3-quorum");
      const d = destinationOf(w);
      const b = backupOf(w, 0, w.verifiers.honestB);
      await act(w, await commitExitCalldata(w, 0, d));
      await act(w, await commitRecoveryCalldata(w, b));

      expect(
        await probe(w, await backupStartCalldata(w, b, { signedBy: w.gKeys[0]!, secondBy: w.gKeys[1]! })),
        "it cannot start a recovery",
      ).to.equal("BadSignature");
      expect(await probe(w, await bindCalldataQ(w, d, [0])), "and one guardian is not the quorum").to.equal(
        "QuorumNotMet",
      );
      // The trigger itself: no signature of the credential's is in it.
      await act(w, await bindCalldataQ(w, d));
      await advanceTime(BIND_DELAY_SECONDS);
      expect(await probe(w, await retireCalldata(w, { pq: null })), "it cannot make the binding permanent").to.equal(
        "BadSignature",
      );
      await (await egress(w, w.token)).wait();
      expect(await assetBalance(w, d.vault)).to.equal(DEFAULT_MINT);
    });

    it("F, the credential's ECDSA key alone: nothing", async function () {
      const w = await closureWorld("ac3-floor");
      const d = destinationOf(w);
      await act(w, await commitExitCalldata(w, 0, d));
      expect(await probe(w, await standDownCalldata(w, { pq: null }))).to.equal("BadSignature");
      expect(await probe(w, await standDownCalldata(w, { pq: "public-key-only" }))).to.equal("VerifierDenied");
      expect(await probe(w, await commitExitCalldata(w, 0, await another(w), { pq: null }))).to.equal("BadSignature");
      expect(await refusal(w, () => armedSpend(w, { cred: w.credKey, pq: w.spareCred[2]! }))).to.equal("BadSignature");
    });

    it("who the guardians are is a choice, so a roster change takes the quorum AND the whole profile", async function () {
      const w = await closureWorld("ac3-roster");
      const d = destinationOf(w);
      await act(w, await commitExitCalldata(w, 0, d));
      const next = capturedRoster("ac3-roster");
      const change = (o: Parameters<typeof setGuardiansCalldataW>[4]): Promise<string> =>
        setGuardiansCalldataW(
          w,
          2n,
          next.map(addrOf),
          next.map(() => false),
          o,
        );
      expect(await probe(w, await change({ pq: null })), "the quorum without W").to.equal("BadSignature");
      expect(await probe(w, await change({ indices: [0] })), "W without the quorum").to.equal("QuorumNotMet");
      await act(w, await change({}));
      expect(await w.vault.guardianGeneration()).to.equal(2n);
      expect(await probe(w, await bindCalldataQ(w, d)), "the old roster pulls nothing").to.equal("BadRoster");
      await act(w, await bindCalldataQ(w, d, [0, 1], proofBy(next)));
      expect(await state(w)).to.equal(MIGRATION_ONLY);
    });

    it("a roster change is in W's own sequence: one W signed and never sent is void once W has acted, and a containment does not void a fresh one", async function () {
      // Found by independent review. In the guardians' nonce domain W could never void a roster change it had signed
      // and not sent, and the quorum alone could void a fresh one by spending the nonce on a containment.
      const w = await closureWorld("ac3-roster-sequence");
      const next = capturedRoster("ac3-roster-sequence");
      const change = (): Promise<string> =>
        setGuardiansCalldataW(
          w,
          2n,
          next.map(addrOf),
          next.map(() => false),
        );
      const unsent = await change();
      await act(w, await commitExitCalldata(w, 0, destinationOf(w)));
      expect(await probe(w, unsent), "W acted, so what it left unsent is dead").to.equal("BadNonce");
      expect(await w.vault.guardianGeneration()).to.equal(1n);

      const fresh = await change();
      await act(w, await containmentCalldata(w));
      expect(await probe(w, fresh), "refused while contained").to.equal("BadState");
      await advanceTime(3 * 86_400);
      await act(w, fresh);
      expect(await w.vault.guardianGeneration(), "and the same bytes settle once the containment has ended").to.equal(
        2n,
      );
    });

    it("standing down does not end a containment: with nothing bound the vault stays contained", async function () {
      const w = await closureWorld("ac3-stand-down-contained");
      await act(w, await containmentCalldata(w));
      await act(w, await standDownCalldata(w));
      expect(await w.vault.safeState()).to.equal(CONTAINED);
      expect(await refusal(w, () => armedSpend(w)), "W still does not spend").to.equal("BadState");
      expect(await closedUntil(w), "and the triggers are shut as usual").to.be.greaterThan(0);
    });

    it("a stand-down names what it withdraws: one signed and never sent cannot be landed on a later recovery or a later binding", async function () {
      // Found by independent review. A spend does not move the credential's nonce, so a stand-down that named nothing
      // stayed presentable, by anyone holding its bytes, until its deadline.
      const w = await closureWorld("ac3-stand-down-names");
      const d = destinationOf(w);
      const b = backupOf(w, 0, w.verifiers.honestB);
      await act(w, await commitExitCalldata(w, 0, d));
      await act(w, await commitRecoveryCalldata(w, b));

      const beforeTheRecovery = await standDownCalldata(w);
      await (await armedSpend(w)).wait();
      await act(w, await backupStartCalldata(w, b));
      expect(await probe(w, beforeTheRecovery), "signed before this request existed").to.equal("BadSignature");
      expect((await w.vault.recovery())[7], "the backup's recovery is still live").to.equal(true);
      await act(w, await standDownCalldata(w));

      await advanceTime(TRIGGER_COOLDOWN_SECONDS);
      const beforeTheBinding = await standDownCalldata(w);
      await act(w, await bindCalldataQ(w, d));
      expect(await probe(w, beforeTheBinding), "signed before this binding existed").to.equal("BadSignature");
      expect(await state(w)).to.equal(MIGRATION_ONLY);
      await act(w, await standDownCalldata(w));
      expect(await state(w)).to.equal(NORMAL);
    });

    it("standDown is W's alone, cannot be replayed or moved, and is refused only in the terminal state", async function () {
      const w = await closureWorld("ac3-stand-down", { sibling: true });
      const d = destinationOf(w);
      await act(w, await commitExitCalldata(w, 0, d));
      expect(await probe(w, await standDownCalldata(w, { credential: w.spareCred[0]! }))).to.equal("BadSignature");
      expect(await probe(w, await standDownCalldata(w, { deadline: 1n }))).to.equal("Expired");
      const first = await standDownCalldata(w);
      expect(await probe(w, first, w.sibling!.vaultAddress), "a sibling vault held by the same keys").to.equal(
        "BadSignature",
      );
      await act(w, first);
      expect(await probe(w, first), "the same bytes, again").to.equal("BadNonce");

      // Allowed while contained: a trigger pulled under cover of a containment must still be answerable.
      await advanceTime(TRIGGER_COOLDOWN_SECONDS);
      await act(w, await containmentCalldata(w));
      expect(await refusal(w, () => armedSpend(w)), "contained: W does not spend").to.equal("BadState");
      await act(w, await bindCalldataQ(w, d));
      await act(w, await standDownCalldata(w));
      // The binding had REPLACED the containment. Withdrawing it puts the vault back in the containment, which has
      // not ended: a binding followed by a withdrawal is not a way to cut one short.
      expect(await w.vault.safeState(), "back in the containment the binding replaced").to.equal(CONTAINED);
      expect(await refusal(w, () => armedSpend(w)), "and still contained").to.equal("BadState");

      // Refused once retired: the terminal state is nobody's to leave.
      await advanceTime(TRIGGER_COOLDOWN_SECONDS);
      await act(w, await bindCalldataQ(w, d));
      await advanceTime(BIND_DELAY_SECONDS);
      await act(w, await retireCalldata(w));
      expect(await w.vault.safeState()).to.equal(RETIRED);
      expect(await probe(w, await standDownCalldata(w))).to.equal("BadState");
    });

    it("B, the backup: its start is a fresh statement of its own. Bytes a commitment published start nothing, and neither does a replay", async function () {
      const w = await closureWorld("ac3-backup-start", { sibling: true });
      const b = backupOf(w, 0, w.verifiers.honestB);
      await act(w, await commitRecoveryCalldata(w, b));

      expect(
        await probe(w, await backupStartCalldata(w, b, { replayPossessionOf: w.vault })),
        "the possession statement the commitment published",
      ).to.equal("BadSignature");
      expect(await probe(w, await backupStartCalldata(w, b, { deadline: 1n }))).to.equal("Expired");
      expect(
        await probe(w, await backupStartCalldata(w, b, { forVault: w.sibling!.vaultAddress })),
        "a statement made for a sibling vault",
      ).to.equal("BadSignature");

      // ITS NONCE DOMAIN IS ITS OWN. The credential and the quorum both act between the signing and the sending,
      // and neither voids what the backup signed.
      const start = await backupStartCalldata(w, b);
      await act(w, await commitExitCalldata(w, 0, destinationOf(w)));
      await act(w, await setGuardiansCalldataW(w, 2n, w.guardians, w.guardianIsContract));
      await act(w, start);
      expect((await w.vault.recovery())[0]).to.equal(addrOf(b.cred));

      await act(w, await standDownCalldata(w));
      await advanceTime(TRIGGER_COOLDOWN_SECONDS);
      expect(await probe(w, start), "the same start, again").to.equal("BadNonce");

      // A statement made under one credential generation is void under the next.
      const stale = await backupStartCalldata(w, b);
      const next = { cred: w.spareCred[1]!, pq: w.sparePq[1]! };
      await act(w, await rotateCalldataUnder(w, next.cred, next.pq));
      expect(await probe(w, stale)).to.equal("BadSignature");
    });
  });

  describe("AC-4: denial resistance. What a forged quorum can hold shut, and for how long", function () {
    it("FORCED MIGRATION, REPEATED: one binding per cool-down, each ended by one act of W", async function () {
      const w = await closureWorld("ac4-forced");
      const d = destinationOf(w);
      await act(w, await commitExitCalldata(w, 0, d));
      for (const round of [1, 2, 3]) {
        await act(w, await bindCalldataQ(w, d));
        expect(await refusal(w, () => armedSpend(w)), `round ${round}: bound`).to.equal("BadState");
        await act(w, await standDownCalldata(w));
        await (await armedSpend(w)).wait();
        expect(await probe(w, await bindCalldataQ(w, d)), `round ${round}: shut`).to.equal("TooEarly");
        await advanceTime(TRIGGER_COOLDOWN_SECONDS);
      }
      expect(await assetBalance(w, w.recipient), "W spent in every round").to.equal(3n * UNIT);
      expect(await assetBalance(w, d.vault), "and nothing was moved for it").to.equal(0n);
    });

    it("THE SAME BAD EXIT CANNOT BE BOUND TWICE RUNNING: after a lapse the other committed destination is next", async function () {
      // CONTROL, the committed-authority kernel: with the verifier dead, the adversary binds the bad exit again.
      const base = await armedWorld("ac4-turn-control");
      const baseBad = destinationOf(base);
      await act(base, await commitExitCalldata(base, 0, baseBad));
      await act(base, await commitExitCalldata(base, 1, await another(base)));
      await (await zoo(base).setBlocklisted(baseBad.vault, true)).wait();
      await killVerifier(base.verifiers.honest);
      const bind = (): Promise<string> =>
        bindCalldata(base, { destination: baseBad.vault, codeHash: baseBad.codeHash });
      const baseBoundAt = await minedAt(await send(base, await bind()));
      await mineAt(baseBoundAt + BIND_LIFETIME_SECONDS);
      await act(base, await bind());
      expect((await base.vault.migration())[0], "CONTROL: there the same destination, again and again").to.equal(
        baseBad.vault,
      );

      const w = await closureWorld("ac4-turn");
      const bad = destinationOf(w);
      const good = await another(w);
      await act(w, await commitExitCalldata(w, 0, bad));
      await act(w, await commitExitCalldata(w, 1, good));
      await (await zoo(w).setBlocklisted(bad.vault, true)).wait();
      await killVerifier(w.verifiers.honest);

      const boundAt = await minedAt(await send(w, await bindCalldataQ(w, bad)));
      await advanceTime(BIND_DELAY_SECONDS);
      expect(await refusal(w, () => egress(w, w.token))).to.equal("TransferFailed");
      await mineAt(boundAt + BIND_LIFETIME_SECONDS);
      expect(await probe(w, await bindCalldataQ(w, bad)), "the lapsed destination has had its turn").to.equal(
        "CommitmentMismatch",
      );
      // Whoever binds next binds the other one, the adversary included, and what it leads to is the way out.
      await act(w, await bindCalldataQ(w, good));
      await advanceTime(BIND_DELAY_SECONDS);
      await (await egress(w, w.token)).wait();
      expect(await assetBalance(w, good.vault)).to.equal(DEFAULT_MINT);
    });

    it("a lapsed destination is known by its whole identity: two commitments at one address do not shut each other out", async function () {
      const w = await closureWorld("ac4-turn-identity");
      const first = destinationOf(w);
      const sameAddress: Destination = { ...first, generation: first.generation + 1n };
      await act(w, await commitExitCalldata(w, 0, first));
      await act(w, await commitExitCalldata(w, 1, sameAddress));
      const boundAt = await minedAt(await send(w, await bindCalldataQ(w, first)));
      await mineAt(boundAt + BIND_LIFETIME_SECONDS);
      expect(await probe(w, await bindCalldataQ(w, first)), "the one that lapsed").to.equal("CommitmentMismatch");
      await act(w, await bindCalldataQ(w, sameAddress));
      expect((await w.vault.migration())[2], "the other, at the same address, takes its turn").to.equal(
        sameAddress.generation,
      );
    });

    it("a lapsed destination yields for ONE window and no longer: with the other one unbindable, it is bindable again a lifetime later", async function () {
      // Found by independent review: a second commitment that can never be bound must not shut the first out for good.
      const w = await closureWorld("ac4-yield-ends");
      const good = destinationOf(w);
      const notYetDeployed: Destination = {
        vault: ethers.getAddress(ethers.dataSlice(ethers.id("a successor not yet deployed"), 12)),
        codeHash: ethers.id("its future code"),
        generation: DESTINATION_GENERATION,
      };
      await act(w, await commitExitCalldata(w, 0, good));
      await act(w, await commitExitCalldata(w, 1, notYetDeployed));
      await killVerifier(w.verifiers.honest);
      const boundAt = await minedAt(await send(w, await bindCalldataQ(w, good)));
      await mineAt(boundAt + BIND_LIFETIME_SECONDS);
      expect(await probe(w, await bindCalldataQ(w, good)), "it yields").to.equal("CommitmentMismatch");
      expect(await probe(w, await bindCalldataQ(w, notYetDeployed)), "to one that cannot be bound").to.equal(
        "DestinationMismatch",
      );
      await mineAt(boundAt + 2 * BIND_LIFETIME_SECONDS - 2);
      expect(await probe(w, await bindCalldataQ(w, good)), "one second before the yield ends").to.equal(
        "CommitmentMismatch",
      );
      await mineAt(boundAt + 2 * BIND_LIFETIME_SECONDS);
      await act(w, await bindCalldataQ(w, good));
      await advanceTime(BIND_DELAY_SECONDS);
      await (await egress(w, w.token)).wait();
      expect(await assetBalance(w, good.vault)).to.equal(DEFAULT_MINT);
    });

    it("one destination committed in both slots has nothing to yield to, and is bindable again at once", async function () {
      const w = await closureWorld("ac4-turn-same");
      const d = destinationOf(w);
      await act(w, await commitExitCalldata(w, 0, d));
      await act(w, await commitExitCalldata(w, 1, d));
      const boundAt = await minedAt(await send(w, await bindCalldataQ(w, d)));
      await mineAt(boundAt + BIND_LIFETIME_SECONDS);
      await act(w, await bindCalldataQ(w, d));
      expect(await state(w)).to.equal(MIGRATION_ONLY);
    });

    it("a lapsed destination yields only to another one: alone it can be bound again, and W standing down resets the turn", async function () {
      const w = await closureWorld("ac4-turn-alone");
      const only = destinationOf(w);
      await act(w, await commitExitCalldata(w, 0, only));
      const first = await minedAt(await send(w, await bindCalldataQ(w, only)));
      await mineAt(first + BIND_LIFETIME_SECONDS);
      const second = await minedAt(await send(w, await bindCalldataQ(w, only)));
      expect((await w.vault.migration())[0], "nothing else is committed, so it is bound again").to.equal(only.vault);

      // With a second destination committed the lapsed one waits, until W says otherwise.
      await mineAt(second + BIND_LIFETIME_SECONDS);
      await act(w, await commitExitCalldata(w, 1, await another(w)));
      expect(await probe(w, await bindCalldataQ(w, only))).to.equal("CommitmentMismatch");
      await act(w, await standDownCalldata(w));
      await advanceTime(TRIGGER_COOLDOWN_SECONDS);
      await act(w, await bindCalldataQ(w, only));
      expect(await state(w)).to.equal(MIGRATION_ONLY);
    });

    it("A RECOVERY CANNOT BE STARTED, RENEWED OR CANCELLED BY A CLASSICAL AUTHORITY, so it cannot be used to hold the exit shut or to keep the backup out", async function () {
      // With W dead, the adversary has no recovery to keep alive in front of the exit.
      const w = await closureWorld("ac4-recovery-exit");
      const d = destinationOf(w);
      const b = backupOf(w, 0, w.verifiers.honestB);
      await act(w, await commitExitCalldata(w, 0, d));
      await act(w, await commitRecoveryCalldata(w, b));
      await killVerifier(w.verifiers.honest);
      expect(await probe(w, await backupStartCalldata(w, b, { secondBy: w.spareCred[2]! }))).to.equal("BadSignature");
      await act(w, await bindCalldataQ(w, d));
      await advanceTime(BIND_DELAY_SECONDS);
      await (await egress(w, w.token)).wait();
      expect(await assetBalance(w, d.vault)).to.equal(DEFAULT_MINT);

      // And with the backup's recovery live, the adversary can neither end it nor get in front of it.
      const v = await closureWorld("ac4-recovery-backup");
      const vd = destinationOf(v);
      const vb = backupOf(v, 0, v.verifiers.honestB);
      await act(v, await commitExitCalldata(v, 0, vd));
      await act(v, await commitRecoveryCalldata(v, vb));
      await killVerifier(v.verifiers.honest);
      await act(v, await backupStartCalldata(v, vb));
      expect(await probe(v, await bindCalldataQ(v, vd)), "the exit waits for the recovery").to.equal("NoRecovery");
      await act(v, await containmentCalldata(v));
      expect(
        await probe(v, await standDownCalldata(v, { pq: "public-key-only" })),
        "nobody stands it down: W's verifier is dead",
      ).to.equal(VERIFIER_DOWN);
      await advanceTime(RECOVERY_DELAY_SECONDS);
      await act(v, await executeRecoveryCalldata(v, vb.cred, vb.pq, vb.verifier));
      expect(await v.vault.ecdsaSigner()).to.equal(addrOf(vb.cred));
    });
  });

  describe("AC-5: asset liveness. Who can still get the asset out", function () {
    it("the backup recovers a vault whose guardians are gone and whose verifier is dead: no quorum is asked", async function () {
      // CONTROL, the lapse kernel: with no quorum and no working profile there is no path at all.
      const base = await deployGen2World({ label: "ac5-no-quorum-control", implOverride: lapseUnit() });
      await killVerifier(base.verifiers.honest);
      expect(await refusal(base, () => armedSpend(base)), "CONTROL: no profile").to.equal(VERIFIER_DOWN);
      expect(base.vault.interface.getFunction("standDown"), "CONTROL: and nothing a backup could do").to.equal(null);

      const w = await closureWorld("ac5-no-quorum");
      const b = backupOf(w, 0, w.verifiers.honestB);
      await act(w, await commitRecoveryCalldata(w, b));
      await killVerifier(w.verifiers.honest);
      // No guardian signs anything from here on.
      await act(w, await backupStartCalldata(w, b));
      await advanceTime(RECOVERY_DELAY_SECONDS);
      await act(w, await executeRecoveryCalldata(w, b.cred, b.pq, b.verifier));
      await (await armedSpend(w, b)).wait();
      expect(await assetBalance(w, w.recipient)).to.equal(UNIT);
    });

    it("the backup recovers a vault that a forged quorum is holding bound, and then stands the binding down", async function () {
      const w = await closureWorld("ac5-bound");
      const bad = destinationOf(w);
      const b = backupOf(w, 0, w.verifiers.honestB);
      await act(w, await commitExitCalldata(w, 0, bad));
      await act(w, await commitRecoveryCalldata(w, b));
      await (await zoo(w).setBlocklisted(bad.vault, true)).wait();
      await killVerifier(w.verifiers.honest);
      await act(w, await bindCalldataQ(w, bad));
      expect(await state(w)).to.equal(MIGRATION_ONLY);

      await act(w, await backupStartCalldata(w, b));
      await advanceTime(RECOVERY_DELAY_SECONDS);
      await act(w, await executeRecoveryCalldata(w, b.cred, b.pq, b.verifier));
      expect(await state(w), "still bound: the recovery did not need the binding gone").to.equal(MIGRATION_ONLY);
      await act(w, await standDownCalldata(w, { credential: b.cred, pq: b.pq }));
      await (await armedSpend(w, b)).wait();
      expect(await assetBalance(w, w.recipient)).to.equal(UNIT);
    });

    it("a holder who lost the credential's ECDSA key is still migrated: the trigger asks the quorum and nobody else", async function () {
      // CONTROL, the committed-authority kernel: the trigger takes that key, so without it there is no exit.
      const base = await armedWorld("ac5-lost-key-control");
      const baseD = destinationOf(base);
      await act(base, await commitExitCalldata(base, 0, baseD));
      expect(
        await probe(
          base,
          await bindCalldata(base, {
            destination: baseD.vault,
            codeHash: baseD.codeHash,
            credential: base.spareCred[2]!,
          }),
        ),
        "CONTROL: there the lost key is the lost exit",
      ).to.equal("BadSignature");

      const w = await closureWorld("ac5-lost-key");
      const d = destinationOf(w);
      await act(w, await commitExitCalldata(w, 0, d));
      // From here on nobody signs with the credential's key.
      await act(w, await bindCalldataQ(w, d));
      await advanceTime(BIND_DELAY_SECONDS);
      await (await egress(w, w.token)).wait();
      expect(await assetBalance(w, d.vault)).to.equal(DEFAULT_MINT);
    });

    it("THE FLOOR OF THE DESIGN, reproduced: every committed outcome dead and W gone, and nothing moves", async function () {
      const w = await closureWorld("ac5-floor");
      const a = destinationOf(w);
      const other = await another(w);
      const b = backupOf(w, 0, w.verifiers.honest);
      await act(w, await commitExitCalldata(w, 0, a));
      await act(w, await commitExitCalldata(w, 1, other));
      await act(w, await commitRecoveryCalldata(w, b));
      await (await zoo(w).setBlocklisted(a.vault, true)).wait();
      await (await zoo(w).setBlocklisted(other.vault, true)).wait();
      await killVerifier(w.verifiers.honest);

      expect(await refusal(w, () => armedSpend(w)), "W").to.equal(VERIFIER_DOWN);
      expect(await probe(w, await backupStartCalldata(w, b)), "the backup, behind the same dead verifier").to.equal(
        VERIFIER_DOWN,
      );
      for (const d of [a, other]) {
        const boundAt = await minedAt(await send(w, await bindCalldataQ(w, d)));
        await advanceTime(BIND_DELAY_SECONDS);
        expect(await refusal(w, () => egress(w, w.token))).to.equal("TransferFailed");
        await mineAt(boundAt + BIND_LIFETIME_SECONDS);
      }
      expect(await probe(w, await bindCalldataQ(w, await another(w))), "and no third can be named").to.equal(
        "CommitmentMismatch",
      );
      expect(await assetBalance(w, w.vaultAddress), "DISCLOSED LIMITATION: the balance has no way out").to.equal(
        DEFAULT_MINT,
      );
    });

    it("a vault that commits nothing has only W: with W gone there is no trigger to pull, by anyone", async function () {
      const w = await closureWorld("ac5-nothing");
      await killVerifier(w.verifiers.honest);
      expect(await probe(w, await bindCalldataQ(w, destinationOf(w)))).to.equal("CommitmentMismatch");
      expect(await probe(w, await backupStartCalldata(w, backupOf(w, 0, w.verifiers.honestB)))).to.equal(
        "CommitmentMismatch",
      );
      expect(await assetBalance(w, w.vaultAddress)).to.equal(DEFAULT_MINT);
    });
  });

  describe("AC-6: I-VETO-ORDER, the rule this profile has in place of I-VETO-BOUND", function () {
    it("CONTROL: on the lapse kernel, the D1 profile, the credential's third cancellation is still refused", async function () {
      const base = await deployGen2World({ label: "ac6-d1-control", implOverride: lapseUnit() });
      const proposed = backupOf(base, 2, base.verifiers.honestB);
      const propose = (): Promise<string> =>
        recoveryCalldata(base, addrOf(proposed.cred), pqHash(proposed.pq), proposed.verifier);
      for (let cancelled = 0; cancelled < 2; cancelled++) {
        await act(base, await propose());
        await act(base, await cancelCalldata(base));
      }
      await act(base, await propose());
      expect(await probe(base, await cancelCalldata(base)), "CONTROL: I-VETO-BOUND, where it was").to.equal(
        "ChallengeExhausted",
      );
    });

    it("W withdraws the backup's recovery as often as it is started: no counter bounds it, and that is the stated cost", async function () {
      const w = await closureWorld("ac6-unbounded");
      const b = backupOf(w, 0, w.verifiers.honestB);
      await act(w, await commitRecoveryCalldata(w, b));
      for (const round of [1, 2, 3, 4]) {
        await act(w, await backupStartCalldata(w, b));
        await act(w, await standDownCalldata(w));
        expect((await w.vault.recovery())[7], `round ${round}: withdrawn`).to.equal(false);
        await advanceTime(TRIGGER_COOLDOWN_SECONDS);
      }
      // What bounds it is its rate: each withdrawal shuts the trigger, and the backup may try again after.
      await act(w, await backupStartCalldata(w, b));
      await advanceTime(RECOVERY_DELAY_SECONDS);
      await act(w, await executeRecoveryCalldata(w, b.cred, b.pq, b.verifier));
      expect(await w.vault.ecdsaSigner(), "left alone for one delay, the backup completes").to.equal(addrOf(b.cred));
    });

    it("nothing at or below a trigger's own authority withdraws it: not the quorum, not the floor, and not the backup a binding", async function () {
      const w = await closureWorld("ac6-order");
      const d = destinationOf(w);
      const b = backupOf(w, 0, w.verifiers.honestB);
      await act(w, await commitExitCalldata(w, 0, d));
      await act(w, await commitRecoveryCalldata(w, b));

      // The backup's recovery: the floor and the published public key withdraw nothing, and the quorum has no act.
      await act(w, await backupStartCalldata(w, b));
      expect(await probe(w, await standDownCalldata(w, { pq: null }))).to.equal("BadSignature");
      expect(await probe(w, await standDownCalldata(w, { pq: "public-key-only" }))).to.equal("VerifierDenied");
      expect((await w.vault.recovery())[7], "still live").to.equal(true);
      await act(w, await standDownCalldata(w));
      await advanceTime(TRIGGER_COOLDOWN_SECONDS);

      // The quorum's binding: the backup's keys are not W, and stand nothing down.
      await act(w, await bindCalldataQ(w, d));
      expect(await probe(w, await standDownCalldata(w, { credential: b.cred, pq: b.pq })), "the backup").to.equal(
        "BadSignature",
      );
      expect(await state(w)).to.equal(MIGRATION_ONLY);
    });
  });
});

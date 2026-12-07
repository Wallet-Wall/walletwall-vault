/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION.
 *
 * THE BINDING LAPSE, on the successor in prototype/vnext-kernel/generation-2-binding-lapse/. The Generation-2 admission
 * record leaves three rows failing on one decision (GEN2_ADMISSION.md section 14, OD-BINDING-LIFETIME): K-12-VETO and
 * K-13 at T0, K-RETIRE at T1. test/Gen2AdmissionFindings.test.ts measures them on the candidate as F-VETO and F-FREEZE.
 * This file drives the same histories on the successor, beside the candidate as a control wherever the history is the
 * finding, so that what changed is observed and not asserted.
 *
 * EVERY BOUNDARY IS CROSSED BY A TRANSACTION MINED AT A NAMED SECOND. A view call sees the node's pending clock, which
 * is not a second this file chose, so no boundary claim below rests on one.
 *
 * NOT AN ADMISSION. Nothing here re-runs the Generation-2 matrix, its campaign or its receipts on these bytes.
 */
import { expect } from "chai";
import { ethers } from "./connection.js";
import { GENERATION_2, gen2Unit } from "../generation-2/compile.js";
import {
  BIND_DELAY_SECONDS,
  BIND_EXPIRY_SECONDS,
  BIND_LIFETIME_SECONDS,
  lapseUnit,
} from "../generation-2-binding-lapse/compile.js";
import {
  ACTION,
  DEFAULT_MINT,
  DESTINATION_GENERATION,
  DOMAIN,
  ECDSA_ONLY_FLOOR,
  FAR_DEADLINE,
  RECOVERY_DELAY_SECONDS,
  UNIT,
  ZERO,
  addrOf,
  advanceTime,
  assetBalance,
  bindCalldata,
  bindDestination,
  cancelByQuorumCalldata,
  cancelCalldata,
  containmentCalldata,
  currentNonce,
  deployGen2World,
  deployUnit,
  digestOf,
  executeRecoveryCalldata,
  guardianDigest,
  keyOf,
  pqHash,
  proposeRecovery,
  quorum,
  recoveryCalldata,
  refusal,
  rotateCalldata,
  send,
  sendSpend,
  setGuardiansCalldata,
  setMode,
  setPolicyCalldata,
  setVerifierCalldata,
  settles,
  sign,
  zoo,
  type Gen2World,
} from "../generation-2/world.js";

const PROBE_GAS = 1_500_000n;
const TEN_YEARS = 10 * 365 * 86_400;
const NORMAL = 0n;
const CONTAINED = 1n;
const MIGRATION_ONLY = 3n;
const RETIRED = 4n;
const RETIRE_MIGRATION = ethers.id("RETIRE_MIGRATION");
const abi = ethers.AbiCoder.defaultAbiCoder();

type Options = Partial<Parameters<typeof deployGen2World>[0]>;

/** The successor behind the candidate's own factory, on the ECDSA-only floor the custody adjudication recommends. */
const world = (label: string, more: Options = {}): Promise<Gen2World> =>
  deployGen2World({ label, ecdsaOnlyFloor: true, implOverride: lapseUnit(), ...more });

/** The same history on the admission candidate: the control. */
const candidateWorld = (label: string, more: Options = {}): Promise<Gen2World> =>
  deployGen2World({ label, ecdsaOnlyFloor: true, ...more });

const stranger = (w: Gen2World): ethers.Contract => w.vault.connect(w.outsider) as ethers.Contract;

const egress = (w: Gen2World, asset: string): Promise<ethers.ContractTransactionResponse> =>
  stranger(w).getFunction("egress").send(asset, { gasLimit: PROBE_GAS });

async function minedAt(tx: { wait: () => Promise<ethers.TransactionReceipt | null> }): Promise<number> {
  const receipt = await tx.wait();
  return (await ethers.provider.getBlock(receipt!.blockNumber))!.timestamp;
}

/** The next transaction is mined at exactly this second. */
async function nextBlockAt(ts: number): Promise<void> {
  await ethers.provider.send("evm_setNextBlockTimestamp", [ts]);
}

/**
 * Mines an empty block at exactly this second. The world's binding helper signs for the state a VIEW reports, and a
 * view runs on the node's pending clock: to sign a fresh binding for a lapsed vault, the chain has to be at the lapse.
 */
async function mineAt(ts: number): Promise<void> {
  await ethers.provider.send("evm_mine", [ts]);
}

/** Binds, and returns the second the binding was written at: `boundAt`. */
async function bind(w: Gen2World, opts: Parameters<typeof bindDestination>[1] = {}): Promise<number> {
  const at = await minedAt(await bindDestination(w, opts));
  expect((await w.vault.migration())[3], "boundAt is the block the binding was mined in").to.equal(BigInt(at));
  return at;
}

const spend = (w: Gen2World, signer?: ethers.SigningKey): Promise<ethers.ContractTransactionResponse> =>
  sendSpend(w, { to: w.recipient, amount: UNIT, gasLimit: PROBE_GAS, ...(signer ? { signer } : {}) });

async function secondDestination(w: Gen2World): Promise<{ address: string; codeHash: string }> {
  const d = await deployUnit(gen2Unit("Gen2SwitchableDestination"), w.deployer);
  return { address: d.address, codeHash: ethers.keccak256(await ethers.provider.getCode(d.address)) };
}

const nonces = async (w: Gen2World): Promise<bigint[]> =>
  Promise.all([DOMAIN.SPEND, DOMAIN.CREDENTIAL, DOMAIN.GUARDIAN, DOMAIN.MIGRATION].map((d) => currentNonce(w, d)));

interface RetireOptions {
  /** Which guardians attest. Two of them is this world's quorum. */
  readonly indices?: number[];
  readonly credential?: ethers.SigningKey;
  /** Sign for another binding's `boundAt`, another migration nonce, or a deadline other than the far one. */
  readonly boundAt?: bigint;
  readonly nonce?: bigint;
  readonly deadline?: bigint;
}

/** A retirement of the STANDING binding: the quorum and the credential, over its destination, code hash and boundAt. */
async function retireCalldata(w: Gen2World, o: RetireOptions = {}): Promise<string> {
  const binding = await w.vault.migration();
  const params = ethers.keccak256(
    abi.encode(
      ["address", "bytes32", "uint64", "uint64"],
      [binding[0], binding[1], o.boundAt ?? binding[3], await w.vault.credentialGeneration()],
    ),
  );
  const nonce = o.nonce ?? (await currentNonce(w, DOMAIN.MIGRATION));
  const deadline = o.deadline ?? FAR_DEADLINE;
  const digest = digestOf({
    chainId: w.chainId,
    vault: w.vaultAddress,
    kernelGeneration: GENERATION_2,
    actionType: RETIRE_MIGRATION,
    authorityGeneration: (await w.vault.guardianGeneration()) as bigint,
    params,
    domain: DOMAIN.MIGRATION,
    nonce,
    deadline,
  });
  return w.vault.interface.encodeFunctionData("retire", [
    quorum(w, digest, o.indices ?? [0, 1]),
    nonce,
    deadline,
    sign(o.credential ?? w.credKey, digest),
  ]);
}

/** A binding whose destination the asset's issuer blocks, left alone until it has lapsed. Nobody acts in between. */
async function lapsedOnABlockedDestination(label: string, more: Options = {}): Promise<Gen2World> {
  const w = await world(label, more);
  await bind(w);
  await (await zoo(w).setBlocklisted(w.destination, true)).wait();
  await advanceTime(BIND_LIFETIME_SECONDS);
  return w;
}

describe("Generation-2 binding lapse — a migration binding has a bounded lifetime", function () {
  this.timeout(300_000);

  describe("the compiled constants", function () {
    it("BIND_EXPIRY is a 14-day window after the 7-day delay, the window of a recovery request, and the suites mirror it", async function () {
      const w = await world("constants");
      const [delay, expiry, recoveryDelay, recoveryExpiry, containmentMax] = (await Promise.all([
        w.vault.BIND_DELAY(),
        w.vault.BIND_EXPIRY(),
        w.vault.RECOVERY_DELAY(),
        w.vault.RECOVERY_EXPIRY(),
        w.vault.CONTAINMENT_MAX(),
      ])) as bigint[];
      expect(delay).to.equal(BigInt(BIND_DELAY_SECONDS));
      expect(expiry).to.equal(BigInt(BIND_EXPIRY_SECONDS));
      expect(delay! + expiry!, "the lapse, measured from boundAt").to.equal(BigInt(BIND_LIFETIME_SECONDS));
      expect(expiry! > 0n, "the lapse comes after the earliest legal egress").to.equal(true);
      expect(expiry, "the same executable window as an approved recovery").to.equal(recoveryExpiry);
      expect(
        delay! + expiry! >= containmentMax!,
        "a containment replaced by a binding has ended before the lapse",
      ).to.equal(true);
      expect(delay! >= recoveryDelay!, "I-MIGRATION-SUBORDINATE-TO-RECOVERY is the candidate's, untouched").to.equal(
        true,
      );
    });

    it("a recovery request is built the same way: executable at the delay, expired one RECOVERY_EXPIRY later", async function () {
      const w = await world("recovery-shape");
      const tx = await proposeRecovery(w, addrOf(keyOf("recovery-shape-new")), ethers.ZeroHash, w.verifiers.honest);
      const initiated = BigInt(await minedAt(tx));
      const request = await w.vault.recovery();
      const [recoveryDelay, recoveryExpiry] = (await Promise.all([
        w.vault.RECOVERY_DELAY(),
        w.vault.RECOVERY_EXPIRY(),
      ])) as bigint[];
      expect(request.executableAt, "the precedent the binding's window copies").to.equal(initiated + recoveryDelay!);
      expect(request.expiresAt).to.equal(initiated + recoveryDelay! + recoveryExpiry!);
    });
  });

  describe("BL-4: the window is half-open, [boundAt + BIND_DELAY, boundAt + BIND_DELAY + BIND_EXPIRY), to the second", function () {
    it("one second before the delay egress is TooEarly, and at the delay it moves the asset", async function () {
      const w = await world("delay-edge");
      const boundAt = await bind(w);
      await nextBlockAt(boundAt + BIND_DELAY_SECONDS - 1);
      expect(await refusal(w, () => egress(w, w.token))).to.equal("TooEarly");
      await nextBlockAt(boundAt + BIND_DELAY_SECONDS);
      const tx = await egress(w, w.token);
      expect(await minedAt(tx), "mined at the delay itself").to.equal(boundAt + BIND_DELAY_SECONDS);
      expect(await assetBalance(w, w.destination)).to.equal(DEFAULT_MINT);
    });

    it("one second before the lapse a stranger's egress still moves the asset", async function () {
      const w = await world("lapse-minus-1");
      const boundAt = await bind(w);
      await nextBlockAt(boundAt + BIND_LIFETIME_SECONDS - 1);
      const tx = await egress(w, w.token);
      expect(await minedAt(tx)).to.equal(boundAt + BIND_LIFETIME_SECONDS - 1);
      expect(await assetBalance(w, w.destination)).to.equal(DEFAULT_MINT);
    });

    it("at the lapse itself egress is refused as for a vault never bound, and nothing has moved", async function () {
      const w = await world("lapse-exact-egress");
      const boundAt = await bind(w);
      await nextBlockAt(boundAt + BIND_LIFETIME_SECONDS);
      expect(await refusal(w, () => egress(w, w.token))).to.equal("NotBound");
      expect(await assetBalance(w, w.vaultAddress)).to.equal(DEFAULT_MINT);
      expect(await assetBalance(w, w.destination)).to.equal(0n);
    });

    it("at the lapse itself the credential spends again: the lapse is in force at that second, with no call before it", async function () {
      const w = await world("lapse-exact-spend");
      const boundAt = await bind(w);
      await nextBlockAt(boundAt + BIND_LIFETIME_SECONDS - 1);
      expect(await refusal(w, () => spend(w)), "one second earlier the binding still vetoes").to.equal("BadState");
      await nextBlockAt(boundAt + BIND_LIFETIME_SECONDS);
      const tx = await spend(w);
      expect(await minedAt(tx)).to.equal(boundAt + BIND_LIFETIME_SECONDS);
      expect(await assetBalance(w, w.recipient)).to.equal(UNIT);
    });

    it("one second after the lapse egress is still refused, and stays refused ten years on", async function () {
      const w = await world("lapse-plus-1");
      const boundAt = await bind(w);
      await nextBlockAt(boundAt + BIND_LIFETIME_SECONDS + 1);
      expect(await refusal(w, () => egress(w, w.token))).to.equal("NotBound");
      await advanceTime(TEN_YEARS);
      expect(await refusal(w, () => egress(w, w.token))).to.equal("NotBound");
      expect(await refusal(w, () => egress(w, ZERO))).to.equal("NotBound");
    });
  });

  describe("F-VETO and F-FREEZE, closed: the issuer blocks the bound destination and nobody acts", function () {
    it("CONTROL, the admission candidate: the same history leaves it MIGRATION_ONLY and refusing everything", async function () {
      const w = await candidateWorld("veto-control");
      await (await bindDestination(w)).wait();
      await (await zoo(w).setBlocklisted(w.destination, true)).wait();
      await advanceTime(BIND_LIFETIME_SECONDS);
      expect(await w.vault.effectiveSafeState()).to.equal(MIGRATION_ONLY);
      expect(await refusal(w, () => egress(w, w.token))).to.equal("TransferFailed");
      expect(await refusal(w, () => spend(w))).to.equal("BadState");
      expect(await refusal(w, () => bindDestination(w, { gasLimit: PROBE_GAS }))).to.equal("AlreadyBound");
    });

    it("while the binding is live it vetoes exactly what the candidate's does, and the block refuses egress", async function () {
      const w = await world("veto-live");
      await bind(w);
      await (await zoo(w).setBlocklisted(w.destination, true)).wait();
      await advanceTime(BIND_DELAY_SECONDS);
      expect(await w.vault.effectiveSafeState()).to.equal(MIGRATION_ONLY);
      expect(await refusal(w, () => egress(w, w.token))).to.equal("TransferFailed");
      expect(await refusal(w, () => spend(w))).to.equal("BadState");
      expect(
        await refusal(w, async () =>
          send(w, await rotateCalldata(w, keyOf("veto-live-new"), null), undefined, PROBE_GAS),
        ),
      ).to.equal("BadState");
      expect(
        await refusal(w, async () =>
          send(
            w,
            await recoveryCalldata(w, addrOf(keyOf("veto-live-new")), ethers.ZeroHash, w.verifiers.honest),
            undefined,
            PROBE_GAS,
          ),
        ),
      ).to.equal("BadState");
      expect(await refusal(w, async () => send(w, await containmentCalldata(w), undefined, PROBE_GAS))).to.equal(
        "BadState",
      );
      expect(await refusal(w, () => bindDestination(w, { gasLimit: PROBE_GAS }))).to.equal("AlreadyBound");
    });

    it("BL-2: once lapsed the state reads NORMAL over stale storage: the stored bytes still say bound and MIGRATION_ONLY", async function () {
      const w = await lapsedOnABlockedDestination("stale-bytes");
      expect(await w.vault.effectiveSafeState(), "what the kernel enforces").to.equal(NORMAL);
      expect(await w.vault.safeState(), "what the slot still holds").to.equal(MIGRATION_ONLY);
      expect((await w.vault.migration())[4], "and the flag nothing cleared").to.equal(true);
      expect(await assetBalance(w, w.vaultAddress), "a denial held by the issuer, never a loss").to.equal(DEFAULT_MINT);
    });

    it("BL-3: spending returns with no cleanup call", async function () {
      const w = await lapsedOnABlockedDestination("lapsed-spend");
      await (await spend(w)).wait();
      expect(await assetBalance(w, w.recipient)).to.equal(UNIT);
    });

    it("BL-3: credential rotation returns with no cleanup call", async function () {
      const w = await lapsedOnABlockedDestination("lapsed-rotate");
      const next = keyOf("lapsed-rotate-new");
      await (await send(w, await rotateCalldata(w, next, null))).wait();
      expect(await w.vault.ecdsaSigner()).to.equal(addrOf(next));
    });

    it("BL-3: verifier governance returns with no cleanup call", async function () {
      const w = await lapsedOnABlockedDestination("lapsed-verifier");
      expect(await w.vault.pqVerifier()).to.not.equal(w.verifiers.honestB);
      await (await send(w, await setVerifierCalldata(w, w.verifiers.honestB, ECDSA_ONLY_FLOOR))).wait();
      expect(await w.vault.pqVerifier()).to.equal(w.verifiers.honestB);
    });

    it("BL-3: policy governance returns with no cleanup call", async function () {
      const w = await lapsedOnABlockedDestination("lapsed-policy");
      await (await send(w, await setPolicyCalldata(w, w.policies.allow))).wait();
      expect(await w.vault.policyEngine()).to.equal(w.policies.allow);
    });

    it("BL-3: the guardians replace their roster again with no cleanup call", async function () {
      const w = await lapsedOnABlockedDestination("lapsed-guardians");
      const generation = (await w.vault.guardianGeneration()) as bigint;
      const all = BigInt(w.guardians.length);
      expect(all, "a different threshold from the genesis one").to.not.equal(w.threshold);
      await (await send(w, await setGuardiansCalldata(w, all, w.guardians, w.guardianIsContract))).wait();
      expect(await w.vault.guardianThreshold()).to.equal(all);
      expect(await w.vault.guardianGeneration()).to.equal(generation + 1n);
    });

    it("BL-3: recovery returns with no cleanup call, which is the remedy a blocked binding used to remove", async function () {
      const w = await lapsedOnABlockedDestination("lapsed-recover");
      await (await proposeRecovery(w, addrOf(keyOf("lapsed-recover-new")), ethers.ZeroHash, w.verifiers.honest)).wait();
      expect((await w.vault.recovery()).active).to.equal(true);
    });

    it("BL-3: the credential's challenge and the quorum's withdrawal of a recovery both return", async function () {
      const w = await lapsedOnABlockedDestination("lapsed-cancel");
      const proposed = addrOf(keyOf("lapsed-cancel-new"));
      await (await proposeRecovery(w, proposed, ethers.ZeroHash, w.verifiers.honest)).wait();
      await (await send(w, await cancelCalldata(w))).wait();
      expect((await w.vault.recovery()).active, "the credential's challenge").to.equal(false);
      expect((await w.vault.recovery()).challengesUsed).to.equal(1n);
      await (await proposeRecovery(w, proposed, ethers.ZeroHash, w.verifiers.honest)).wait();
      expect((await w.vault.recovery()).active).to.equal(true);
      await (await send(w, await cancelByQuorumCalldata(w))).wait();
      expect((await w.vault.recovery()).active, "the quorum's withdrawal").to.equal(false);
    });

    it("BL-3: a recovery initiated after the lapse runs to execution and installs the new credential", async function () {
      const w = await lapsedOnABlockedDestination("lapsed-recover-exec");
      const newCred = keyOf("lapsed-recover-exec-cred");
      const newPq = keyOf("lapsed-recover-exec-pq");
      await (await proposeRecovery(w, addrOf(newCred), pqHash(newPq), w.verifiers.honest)).wait();
      await advanceTime(RECOVERY_DELAY_SECONDS);
      await (await send(w, await executeRecoveryCalldata(w, newCred, newPq, w.verifiers.honest))).wait();
      expect(await w.vault.ecdsaSigner()).to.equal(addrOf(newCred));
      await (await spend(w, newCred)).wait();
      expect(await assetBalance(w, w.recipient), "and the recovered credential spends").to.equal(UNIT);
    });

    it("BL-3: containment returns with no cleanup call", async function () {
      const w = await lapsedOnABlockedDestination("lapsed-contain");
      await (await send(w, await containmentCalldata(w))).wait();
      expect(await w.vault.safeState()).to.equal(CONTAINED);
    });

    it("BL-7: lifting the block afterwards revives nothing: the issuer and the destination cannot bring a lapsed binding back", async function () {
      const w = await lapsedOnABlockedDestination("no-revival");
      await (await zoo(w).setBlocklisted(w.destination, false)).wait();
      expect(await refusal(w, () => egress(w, w.token))).to.equal("NotBound");
      expect(await assetBalance(w, w.destination)).to.equal(0n);
    });
  });

  describe("BL-5 and BL-6: a fresh binding is a whole new authorization, and no nonce moves backwards", function () {
    it("the lapsed binding's own signed calldata is refused, a fresh one binds a new destination, and only that one is paid", async function () {
      const w = await world("rebind");
      const before = await nonces(w);
      const firstBind = await bindCalldata(w);
      await (await send(w, firstBind)).wait();
      await (await zoo(w).setBlocklisted(w.destination, true)).wait();
      await advanceTime(BIND_LIFETIME_SECONDS);

      const lapsed = await nonces(w);
      expect(
        lapsed.slice(0, 3),
        "spend, credential and guardian nonces untouched by binding and by the lapse",
      ).to.deep.equal(before.slice(0, 3));
      expect(lapsed[3], "the migration nonce the lapsed binding consumed stays consumed").to.equal(before[3]! + 1n);
      expect(
        await refusal(w, () => send(w, firstBind, undefined, PROBE_GAS)),
        "the same signatures, presented again",
      ).to.equal("BadNonce");

      const second = await secondDestination(w);
      const rebound = await bindDestination(w, { destination: second.address, codeHash: second.codeHash });
      const receipt = await rebound.wait();
      const published = receipt!.logs
        .filter((l) => l.address === w.vaultAddress)
        .map((l) => w.vault.interface.parseLog(l))
        .filter((l) => l?.name === "SafeStateChanged")
        .map((l) => [l!.args[0], l!.args[1]]);
      expect(published, "the state it leaves is the effective one, not the stale stored one").to.deep.equal([
        [NORMAL, MIGRATION_ONLY],
      ]);
      const rebindNonces = await nonces(w);
      expect(rebindNonces.slice(0, 3), "and a fresh binding touches no other domain").to.deep.equal(before.slice(0, 3));
      expect(rebindNonces[3]).to.equal(before[3]! + 2n);
      expect((await w.vault.migration())[0]).to.equal(second.address);

      await (await zoo(w).setBlocklisted(w.destination, false)).wait();
      await advanceTime(BIND_DELAY_SECONDS);
      await (await egress(w, w.token)).wait();
      expect(await assetBalance(w, second.address)).to.equal(DEFAULT_MINT);
      expect(await assetBalance(w, w.destination), "the lapsed destination receives nothing").to.equal(0n);
    });

    it("a live binding still cannot be replaced, by a stranger or by the principals who made it", async function () {
      const w = await world("no-rebind-live");
      const boundAt = await bind(w);
      const second = await secondDestination(w);
      await nextBlockAt(boundAt + BIND_LIFETIME_SECONDS - 1);
      expect(
        await refusal(w, () =>
          bindDestination(w, { destination: second.address, codeHash: second.codeHash, gasLimit: PROBE_GAS }),
        ),
      ).to.equal("AlreadyBound");
    });

    it("DISCLOSED: a binding its makers signed in advance for the NEXT migration nonce is refused while the first is live and usable at the lapse", async function () {
      // Not a lapsed binding's signatures coming back: a second authorization, signed for the next nonce, which the
      // lapse makes reachable. It is bounded by its own signed deadline, and it is what the signers signed.
      const w = await world("presigned");
      const second = await secondDestination(w);
      const nonce = (await currentNonce(w, DOMAIN.MIGRATION)) + 1n;
      const params = ethers.keccak256(
        abi.encode(
          ["address", "bytes32", "uint64", "uint64", "address", "uint8"],
          [
            second.address,
            second.codeHash,
            DESTINATION_GENERATION,
            await w.vault.credentialGeneration(),
            await w.vault.policyEngine(),
            NORMAL,
          ],
        ),
      );
      const digest = await guardianDigest(w, ACTION.BIND_MIGRATION, params, DOMAIN.MIGRATION, nonce);
      const presigned = w.vault.interface.encodeFunctionData("bindMigration", [
        [second.address, second.codeHash, DESTINATION_GENERATION],
        quorum(w, digest),
        nonce,
        FAR_DEADLINE,
        sign(w.credKey, digest),
      ]);
      const boundAt = await bind(w);
      await nextBlockAt(boundAt + BIND_LIFETIME_SECONDS - 1);
      expect(await refusal(w, () => send(w, presigned, w.outsider, PROBE_GAS))).to.equal("AlreadyBound");
      await nextBlockAt(boundAt + BIND_LIFETIME_SECONDS);
      await (await send(w, presigned, w.outsider)).wait();
      expect((await w.vault.migration())[0]).to.equal(second.address);
    });
  });

  describe("BL-7 and BL-8: nothing a stranger or the destination does makes a binding permanent, or moves its window", function () {
    it("a stranger moving native value and an unsolicited token moves no clock, and the binding still lapses", async function () {
      const w = await world("stranger-noise", { fundEth: ethers.parseEther("1") });
      const boundAt = await bind(w);
      await (await w.other.mint(w.vaultAddress, 5n)).wait();
      await nextBlockAt(boundAt + BIND_DELAY_SECONDS);
      await (await egress(w, ZERO)).wait();
      await (await egress(w, w.otherToken)).wait();
      expect(
        await ethers.provider.getBalance(w.destination),
        "the native value left, to the bound destination",
      ).to.equal(ethers.parseEther("1"));
      expect(await w.other.realBalanceOf(w.destination), "and so did the unsolicited token").to.equal(5n);
      expect(await w.vault.safeState()).to.equal(MIGRATION_ONLY);
      expect((await w.vault.migration())[3], "and boundAt is where the binding put it").to.equal(BigInt(boundAt));

      await nextBlockAt(boundAt + BIND_LIFETIME_SECONDS);
      await (await spend(w)).wait();
      expect(await assetBalance(w, w.recipient), "so the binding lapsed on schedule").to.equal(UNIT);
    });

    it("a stranger executing the whole migration makes nothing permanent: the emptied vault is a live vault again at the lapse", async function () {
      const w = await world("executed-not-retired");
      const boundAt = await bind(w);
      await nextBlockAt(boundAt + BIND_DELAY_SECONDS);
      const receipt = await (await egress(w, w.token)).wait();
      expect(
        receipt!.logs.filter((l) => l.address === w.vaultAddress).map((l) => w.vault.interface.parseLog(l)?.name),
        "egress publishes a movement and no state change",
      ).to.deep.equal(["Egressed"]);
      expect(await assetBalance(w, w.destination)).to.equal(DEFAULT_MINT);
      expect(await w.vault.safeState()).to.equal(MIGRATION_ONLY);
      expect((await w.vault.migration())[3]).to.equal(BigInt(boundAt));

      const second = await secondDestination(w);
      await mineAt(boundAt + BIND_LIFETIME_SECONDS);
      await (await bindDestination(w, { destination: second.address, codeHash: second.codeHash })).wait();
      expect((await w.vault.migration())[0], "a fresh binding, so the first one lapsed").to.equal(second.address);
    });

    it("admitted-asset dust buys nothing: the destination funds an empty vault with one unit, takes it back by egress, and the binding still lapses", async function () {
      // The route an earlier draft of this successor left open, when the first observed movement of the admitted asset
      // retired the vault. One unit is enough to cause such a movement, and anyone can send one.
      const w = await world("dust", { mintToVault: 0n });
      const boundAt = await bind(w);
      await nextBlockAt(boundAt + BIND_DELAY_SECONDS);
      await (await zoo(w).mint(w.vaultAddress, 1n)).wait();
      await (await egress(w, w.token)).wait();
      expect(await assetBalance(w, w.destination), "the unit went round").to.equal(1n);
      expect(await w.vault.safeState(), "and retired nothing").to.equal(MIGRATION_ONLY);

      await (await zoo(w).mint(w.vaultAddress, DEFAULT_MINT)).wait();
      await nextBlockAt(boundAt + BIND_LIFETIME_SECONDS);
      await (await spend(w)).wait();
      expect(await assetBalance(w, w.recipient), "the vault is its holder's again").to.equal(UNIT);
    });

    it("a transfer that returns true and moves nothing moves nothing, and that binding lapses too", async function () {
      const w = await world("true-no-move");
      const boundAt = await bind(w);
      await setMode(w, "RETURN_TRUE_NO_MOVE");
      await nextBlockAt(boundAt + BIND_DELAY_SECONDS);
      expect(await refusal(w, () => egress(w, w.token))).to.equal("TransferFailed");
      await setMode(w, "VANILLA");
      await nextBlockAt(boundAt + BIND_LIFETIME_SECONDS);
      await (await spend(w)).wait();
      expect(await assetBalance(w, w.recipient)).to.equal(UNIT);
    });
  });

  describe("K-RETIRE: the terminal state takes the binding's own conjunction, after the delay, over this binding", function () {
    it("CONTROL, the admission candidate: a stranger retires a vault under which nothing moved", async function () {
      const w = await candidateWorld("retire-control");
      await (await bindDestination(w)).wait();
      await advanceTime(BIND_DELAY_SECONDS);
      await (await w.outsider.sendTransaction({ to: w.vaultAddress, data: ethers.id("retire()").slice(0, 10) })).wait();
      expect(await w.vault.safeState()).to.equal(RETIRED);
    });

    it("a stranger cannot: the permissionless selector is gone, and the signed one refuses either principal alone", async function () {
      const w = await world("retire-strangers");
      await bind(w);
      await advanceTime(BIND_DELAY_SECONDS);
      expect(
        await settles(() =>
          w.outsider.sendTransaction({
            to: w.vaultAddress,
            data: ethers.id("retire()").slice(0, 10),
            gasLimit: PROBE_GAS,
          }),
        ),
        "the candidate's retire()",
      ).to.equal(false);
      expect(
        await refusal(w, async () => send(w, await retireCalldata(w, { indices: [0] }), w.outsider, PROBE_GAS)),
        "the credential and one guardian",
      ).to.equal("QuorumNotMet");
      expect(
        await refusal(w, async () =>
          send(w, await retireCalldata(w, { credential: keyOf("retire-not-credential") }), w.outsider, PROBE_GAS),
        ),
        "the quorum without the credential",
      ).to.equal("BadSignature");
      expect(await w.vault.safeState()).to.equal(MIGRATION_ONLY);
      expect(await currentNonce(w, DOMAIN.MIGRATION), "a refusal consumes nothing").to.equal(1n);
    });

    it("one second before the delay it is TooEarly; at the delay it retires, publishes once and consumes one migration nonce", async function () {
      const w = await world("retire-edge");
      const boundAt = await bind(w);
      const before = await nonces(w);
      const data = await retireCalldata(w);
      await nextBlockAt(boundAt + BIND_DELAY_SECONDS - 1);
      expect(await refusal(w, () => send(w, data, undefined, PROBE_GAS))).to.equal("TooEarly");
      await nextBlockAt(boundAt + BIND_DELAY_SECONDS);
      // Relayed by a stranger: the caller is nobody, and the two signatures are everything.
      const receipt = await (await send(w, data, w.outsider)).wait();
      const logs = receipt!.logs.map((l) => w.vault.interface.parseLog(l));
      expect(logs.map((l) => l?.name)).to.deep.equal(["SafeStateChanged", "Retired"]);
      expect([logs[0]!.args[0], logs[0]!.args[1]]).to.deep.equal([MIGRATION_ONLY, RETIRED]);
      const after = await nonces(w);
      expect(after.slice(0, 3)).to.deep.equal(before.slice(0, 3));
      expect(after[3]).to.equal(before[3]! + 1n);
      expect(
        await refusal(w, async () => send(w, await retireCalldata(w), undefined, PROBE_GAS)),
        "and it cannot be retired twice",
      ).to.equal("BadState");
    });

    it("its signed deadline is its only revocation: one second past it the retirement is Expired, and nothing was consumed", async function () {
      const w = await world("retire-deadline");
      const boundAt = await bind(w);
      const deadline = BigInt(boundAt + BIND_DELAY_SECONDS + 3_600);
      const data = await retireCalldata(w, { deadline });
      await nextBlockAt(Number(deadline) + 1);
      expect(await refusal(w, () => send(w, data, w.outsider, PROBE_GAS))).to.equal("Expired");
      expect(await w.vault.safeState()).to.equal(MIGRATION_ONLY);
      expect(await currentNonce(w, DOMAIN.MIGRATION)).to.equal(1n);

      // POSITIVE CONTROL: the same signers, the same binding, a deadline still ahead.
      const fresh = await retireCalldata(w, { deadline: deadline + 86_400n });
      await (await send(w, fresh, w.outsider)).wait();
      expect(await w.vault.safeState()).to.equal(RETIRED);
    });

    it("at the lapse it is NotBound: a retirement cannot revive or outlive a lapsed binding", async function () {
      const w = await world("retire-lapsed");
      const boundAt = await bind(w);
      const data = await retireCalldata(w);
      await nextBlockAt(boundAt + BIND_LIFETIME_SECONDS);
      expect(await refusal(w, () => send(w, data, undefined, PROBE_GAS))).to.equal("NotBound");
      await (await spend(w)).wait();
      expect(await assetBalance(w, w.recipient)).to.equal(UNIT);
    });

    it("a retirement signed for one binding does not retire the next, even to the same destination", async function () {
      const w = await world("retire-other-binding");
      const firstBoundAt = BigInt(await bind(w));
      // Signed for the first binding, with the nonce the SECOND binding's retirement will need.
      const stale = await retireCalldata(w, { nonce: 2n });
      await advanceTime(BIND_LIFETIME_SECONDS);
      const secondBoundAt = BigInt(await bind(w));
      expect(secondBoundAt).to.not.equal(firstBoundAt);
      expect(await currentNonce(w, DOMAIN.MIGRATION)).to.equal(2n);
      await advanceTime(BIND_DELAY_SECONDS);
      expect(
        await refusal(w, () => send(w, stale, w.outsider, PROBE_GAS)),
        "the right nonce, the right destination, the wrong boundAt",
      ).to.equal("QuorumNotMet");
      expect(await w.vault.safeState()).to.equal(MIGRATION_ONLY);
      await (await send(w, await retireCalldata(w))).wait();
      expect(await w.vault.safeState(), "POSITIVE CONTROL: signed for this binding, it retires").to.equal(RETIRED);
    });

    it("a destination whose code is no longer what was bound cannot be made permanent", async function () {
      const w = await world("retire-code-changed");
      await bind(w);
      await advanceTime(BIND_DELAY_SECONDS);
      const data = await retireCalldata(w);
      await ethers.provider.send("hardhat_setCode", [w.destination, "0x6000"]);
      expect(await refusal(w, () => send(w, data, undefined, PROBE_GAS))).to.equal("DestinationMismatch");
      expect(await w.vault.safeState()).to.equal(MIGRATION_ONLY);
    });

    it("once retired the vault outlives the window, every authority is frozen, and egress never closes", async function () {
      const w = await world("retired", { fundEth: ethers.parseEther("1") });
      await bind(w);
      await advanceTime(BIND_DELAY_SECONDS);
      await (await egress(w, w.token)).wait();
      await (await send(w, await retireCalldata(w))).wait();

      await advanceTime(TEN_YEARS);
      expect(await w.vault.effectiveSafeState(), "a retired vault does not lapse").to.equal(RETIRED);
      expect(await refusal(w, () => spend(w))).to.equal("BadState");
      expect(await refusal(w, () => bindDestination(w, { gasLimit: PROBE_GAS }))).to.equal("BadState");
      expect(await refusal(w, async () => send(w, await containmentCalldata(w), undefined, PROBE_GAS))).to.equal(
        "BadState",
      );
      expect(
        await refusal(w, async () =>
          send(
            w,
            await recoveryCalldata(w, addrOf(keyOf("retired-new")), ethers.ZeroHash, w.verifiers.honest),
            undefined,
            PROBE_GAS,
          ),
        ),
      ).to.equal("BadState");

      // I-EGRESS-RETRY-PERPETUAL: what arrives later still leaves, to the same destination, on anyone's call.
      await (await zoo(w).mint(w.vaultAddress, 7n)).wait();
      await (await egress(w, w.token)).wait();
      await (await egress(w, ZERO)).wait();
      expect(await assetBalance(w, w.destination)).to.equal(DEFAULT_MINT + 7n);
      expect(await ethers.provider.getBalance(w.destination)).to.equal(ethers.parseEther("1"));
    });
  });

  describe("BL-9: destinations that go bad after a valid binding", function () {
    it("a destination whose code changed is refused at execution, and the lapse returns the vault", async function () {
      const w = await world("code-changed");
      const boundAt = await bind(w);
      await ethers.provider.send("hardhat_setCode", [w.destination, "0x6000"]);
      await nextBlockAt(boundAt + BIND_DELAY_SECONDS);
      expect(await refusal(w, () => egress(w, w.token))).to.equal("DestinationMismatch");
      await nextBlockAt(boundAt + BIND_LIFETIME_SECONDS);
      await (await spend(w)).wait();
      expect(await assetBalance(w, w.recipient)).to.equal(UNIT);
      expect(await assetBalance(w, w.destination)).to.equal(0n);
    });

    it("a destination that refuses native value holds that holding only until the lapse: a fresh binding then takes it elsewhere", async function () {
      const w = await world("refuses-native", { fundEth: ethers.parseEther("1") });
      const boundAt = await bind(w);
      await (await w.destinationFixture.setMode(3)).wait();
      await nextBlockAt(boundAt + BIND_DELAY_SECONDS);
      expect(await refusal(w, () => egress(w, ZERO))).to.equal("TransferFailed");
      // The admitted asset is independent of it (I-EGRESS-INDEPENDENCE), and a stranger moves it. That retires nothing.
      await (await egress(w, w.token)).wait();
      expect(await assetBalance(w, w.destination)).to.equal(DEFAULT_MINT);
      expect(await ethers.provider.getBalance(w.vaultAddress)).to.equal(ethers.parseEther("1"));

      // The destination still refuses. Nobody retired, so the binding lapses and the native value is not stranded.
      const second = await secondDestination(w);
      await mineAt(boundAt + BIND_LIFETIME_SECONDS);
      const reboundAt = await bind(w, { destination: second.address, codeHash: second.codeHash });
      await nextBlockAt(reboundAt + BIND_DELAY_SECONDS);
      await (await egress(w, ZERO)).wait();
      expect(await ethers.provider.getBalance(second.address)).to.equal(ethers.parseEther("1"));
      expect(await ethers.provider.getBalance(w.destination), "the refusing destination got none of it").to.equal(0n);
    });
  });

  describe("composition with containment and recovery", function () {
    it("I-MIGRATION-CLOCK-NEUTRAL: a binding made while CONTAINED moves no containment clock, and the lapse lands after that episode ended", async function () {
      const w = await world("bind-contained");
      await (await send(w, await containmentCalldata(w))).wait();
      const until = (await w.vault.containedUntil()) as bigint;
      const boundAt = await bind(w);
      expect(BigInt(boundAt) < until, "the binding was made inside the episode").to.equal(true);
      expect(await w.vault.containedUntil()).to.equal(until);
      expect(BigInt(boundAt + BIND_LIFETIME_SECONDS) >= until, "the episode ends before the lapse").to.equal(true);
      await nextBlockAt(boundAt + BIND_LIFETIME_SECONDS);
      await (await spend(w)).wait();
      expect(await w.vault.containedUntil(), "and the lapse wrote nothing").to.equal(until);
    });

    it("I-MIGRATION-SUBORDINATE-TO-RECOVERY is untouched: a live recovery still blocks a binding, lapsed or first", async function () {
      const w = await lapsedOnABlockedDestination("recovery-blocks");
      await (
        await proposeRecovery(w, addrOf(keyOf("recovery-blocks-new")), ethers.ZeroHash, w.verifiers.honest)
      ).wait();
      const second = await secondDestination(w);
      expect(
        await refusal(w, () =>
          bindDestination(w, { destination: second.address, codeHash: second.codeHash, gasLimit: PROBE_GAS }),
        ),
      ).to.equal("NoRecovery");
    });
  });
});

/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION.
 *
 * COMMITTED AUTHORITY, on the successor in prototype/vnext-kernel/generation-2-committed-authority/. The principle under
 * test: WHERE value or authority goes is chosen in advance under the vault's whole active profile, and the paths that
 * consult no verifier, the guardian quorum and the ECDSA floor, may only TRIGGER what was chosen.
 *
 * THE ADVERSARY THESE HISTORIES GIVE EVERYTHING CLASSICAL. Wherever a test says "classical", the signer holds the
 * credential's ECDSA key and every guardian's key, as if each had been forged, and holds no second factor. The
 * world's own binding and recovery helpers sign with exactly those keys, so they are that adversary's calls.
 *
 * WHAT "ARMED" DOES NOT MEAN. The second factor here is a second ECDSA key behind a stand-in verifier. These tests
 * establish which paths ask for the second factor and which do not. THEY ESTABLISH NOTHING ABOUT WHETHER A SECOND
 * FACTOR RESISTS A QUANTUM ADVERSARY: no post-quantum signature is verified anywhere in this repository's kernel.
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
  ECDSA_ONLY_FLOOR,
  HONEST_FLOOR,
  RECOVERY_DELAY_SECONDS,
  UNIT,
  addrOf,
  advanceTime,
  assetBalance,
  bindCalldata,
  cancelByQuorumCalldata,
  cancelCalldata,
  containmentCalldata,
  currentNonce,
  deployGen2World,
  deployUnit,
  executeRecoveryCalldata,
  keyOf,
  pqHash,
  pqKeyBytes,
  pqLegOf,
  quorum,
  recoveryCalldata,
  refusal,
  send,
  sendArmedSpend,
  setGuardiansCalldata,
  setVerifierCalldata,
  sign,
  zoo,
  type Gen2World,
} from "../generation-2/world.js";
import {
  MIGRATION_ONLY,
  NORMAL,
  NO_DESTINATION,
  PROBE_GAS,
  RETIRED,
  armedWorld,
  ascending,
  bindCalldataBy,
  classicalWorld,
  commitExitCalldata,
  commitRecoveryCalldata,
  destinationOf,
  exitCommitmentOf,
  exits,
  killVerifier,
  proofBy,
  recoveryCalldataBy,
  recoveryCommitmentOf,
  retireCalldata,
  rotateCalldataUnder,
  type Backup,
  type Destination,
} from "../generation-2-committed-authority/harness.js";

const NONE = ethers.ZeroHash;
/** What a call into a verifier that only reverts comes back as: the kernel forwards the empty revert. */
const VERIFIER_DOWN = "Transaction reverted without a reason string";
const RECOVERY_LIFETIME_SECONDS = 21 * 86_400;

/** Sends with a gas limit, and returns the decoded refusal or null. `to` defaults to the world's vault. */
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

/** The classical conjunction's binding of `d`: the guardian quorum and the credential's ECDSA key, nothing else. */
const classicalBind = (w: Gen2World, d: Destination, credential?: ethers.SigningKey): Promise<string> =>
  bindCalldata(w, { destination: d.vault, codeHash: d.codeHash, ...(credential ? { credential } : {}) });

const backupOf = (w: Gen2World, i: number, verifier: string): Backup => ({
  cred: w.spareCred[i]!,
  pq: w.sparePq[i]!,
  verifier,
});

const proposal = (w: Gen2World, b: Backup): Promise<string> =>
  recoveryCalldata(w, addrOf(b.cred), pqHash(b.pq), b.verifier);

/** A spend under both factors. `keys` names a credential other than the world's first one. */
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

const eventsOf = (w: Gen2World, receipt: ethers.TransactionReceipt): ethers.LogDescription[] =>
  receipt.logs.filter((l) => l.address === w.vaultAddress).map((l) => w.vault.interface.parseLog(l)!);

const state = async (w: Gen2World): Promise<bigint> => (await w.vault.effectiveSafeState()) as bigint;

/** The second a transaction was mined at. */
async function minedAt(tx: { wait: () => Promise<ethers.TransactionReceipt | null> }): Promise<number> {
  const receipt = await tx.wait();
  return (await ethers.provider.getBlock(receipt!.blockNumber))!.timestamp;
}

/**
 * Mines an empty block at exactly this second. The world's binding helper signs for the state a VIEW reports, and a
 * view runs on the node's pending clock: to sign a fresh binding for a lapsed vault, the chain has to be at the lapse.
 */
async function mineAt(ts: number): Promise<void> {
  await ethers.provider.send("evm_mine", [ts]);
}

describe("Generation-2 committed authority — chosen under the whole profile, only triggered below it", function () {
  this.timeout(300_000);

  describe("CA-1: a commitment is an act of the vault's whole active profile", function () {
    it("commitExit on an armed floor takes both factors: the ECDSA key alone is refused, with or without the published public key", async function () {
      const w = await armedWorld("ca1-exit");
      const d = destinationOf(w);
      const before = await currentNonce(w, DOMAIN.CREDENTIAL);
      expect(await probe(w, await commitExitCalldata(w, 0, d, { pq: null }))).to.equal("BadSignature");
      expect(await probe(w, await commitExitCalldata(w, 0, d, { pq: "public-key-only" }))).to.equal("VerifierDenied");
      expect(await probe(w, await commitExitCalldata(w, 0, d, { pq: w.sparePq[0]! }))).to.equal("BadSignature");
      expect(await probe(w, await commitExitCalldata(w, 0, d, { credential: w.spareCred[0]! }))).to.equal(
        "BadSignature",
      );
      expect(await exits(w)).to.deep.equal([NONE, NONE]);
      expect(await currentNonce(w, DOMAIN.CREDENTIAL), "a refused commitment burns no nonce").to.equal(before);

      const receipt = await act(w, await commitExitCalldata(w, 0, d));
      expect(await exits(w)).to.deep.equal([exitCommitmentOf(d), NONE]);
      expect(await currentNonce(w, DOMAIN.CREDENTIAL)).to.equal(before + 1n);
      const events = eventsOf(w, receipt);
      expect(events.map((e) => e.name)).to.deep.equal(["ExitCommitted"]);
      expect([...events[0]!.args], "the full preimage is published").to.deep.equal([
        0n,
        d.vault,
        d.codeHash,
        d.generation,
      ]);
    });

    it("commitRecovery on an armed floor takes both factors too, beside the backup's own proof of possession", async function () {
      const w = await armedWorld("ca1-recovery");
      const b = backupOf(w, 0, w.verifiers.honestB);
      expect(await probe(w, await commitRecoveryCalldata(w, b, { pq: null }))).to.equal("BadSignature");
      expect(await probe(w, await commitRecoveryCalldata(w, b, { pq: "public-key-only" }))).to.equal("VerifierDenied");
      expect(await probe(w, await commitRecoveryCalldata(w, b, { credential: b.cred, pq: b.pq }))).to.equal(
        "BadSignature",
      );
      expect(await w.vault.recoveryCommitment()).to.equal(NONE);

      const receipt = await act(w, await commitRecoveryCalldata(w, b));
      expect(await w.vault.recoveryCommitment()).to.equal(
        recoveryCommitmentOf(addrOf(b.cred), pqHash(b.pq), b.verifier),
      );
      const events = eventsOf(w, receipt);
      expect(events.map((e) => e.name)).to.deep.equal(["RecoveryCommitted"]);
      expect([...events[0]!.args]).to.deep.equal([addrOf(b.cred), pqHash(b.pq), b.verifier]);
    });

    it("on the ECDSA-only floor the whole profile is one classical key, and a commitment is exactly as strong as that", async function () {
      const w = await classicalWorld("ca1-classical");
      const d = destinationOf(w);
      expect(await probe(w, await commitExitCalldata(w, 0, d, { credential: w.spareCred[0]! }))).to.equal(
        "BadSignature",
      );
      await act(w, await commitExitCalldata(w, 0, d));
      await act(w, await commitRecoveryCalldata(w, backupOf(w, 0, w.verifiers.honest)));
      expect((await exits(w))[0]).to.equal(exitCommitmentOf(d));
      expect(await w.vault.recoveryCommitment()).to.not.equal(NONE);
    });

    it("a commitment cannot be replayed, outlive its deadline, or be moved to another slot, destination or vault", async function () {
      const w = await armedWorld("ca1-binding", { sibling: true });
      const d = destinationOf(w);
      const d2 = await another(w);

      const expired = await commitExitCalldata(w, 0, d, { deadline: 1n });
      expect(await probe(w, expired), "signed correctly, for a deadline long past").to.equal("Expired");
      expect(await probe(w, await commitExitCalldata(w, 1, d, { signedSlot: 0 })), "signed for slot 0").to.equal(
        "BadSignature",
      );
      expect(
        await probe(w, await commitExitCalldata(w, 0, d2, { signedDestination: d })),
        "signed for another destination",
      ).to.equal("BadSignature");

      const forThisVault = await commitExitCalldata(w, 0, d);
      expect(
        await probe(w, forThisVault, w.sibling!.vaultAddress),
        "the same keys hold a sibling vault: its domain is not this one",
      ).to.equal("BadSignature");
      await act(w, forThisVault);
      expect(await probe(w, forThisVault), "the same bytes, again").to.equal("BadNonce");
      expect(await w.sibling!.vault.exitCommitments(0), "and the sibling committed nothing").to.equal(NONE);
    });

    it("a backup commitment cannot be replayed, outlive its deadline, or be moved to another backup or verifier either", async function () {
      const w = await armedWorld("ca1-backup-binding");
      const b = backupOf(w, 0, w.verifiers.honestB);
      const other = backupOf(w, 1, w.verifiers.honestB);
      const before = await currentNonce(w, DOMAIN.CREDENTIAL);

      expect(await probe(w, await commitRecoveryCalldata(w, b, { deadline: 1n })), "a deadline long past").to.equal(
        "Expired",
      );
      // The credential signed for one backup; the submitter presents another, with that other's own possession.
      const signedFor = await commitRecoveryCalldata(w, b);
      const args = w.vault.interface.decodeFunctionData("commitRecovery", signedFor);
      const substitute = w.vault.interface.decodeFunctionData("commitRecovery", await commitRecoveryCalldata(w, other));
      expect(
        await probe(w, w.vault.interface.encodeFunctionData("commitRecovery", [substitute[0], ...args.slice(1)])),
        "another backup under the first one's authorization",
      ).to.equal("BadSignature");
      expect(
        await probe(
          w,
          w.vault.interface.encodeFunctionData("commitRecovery", [args[0], w.verifiers.honest, ...args.slice(2)]),
        ),
        "the same backup under another verifier",
      ).to.equal("BadSignature");
      expect(await currentNonce(w, DOMAIN.CREDENTIAL), "none of it burned a nonce").to.equal(before);

      await act(w, signedFor);
      expect(await currentNonce(w, DOMAIN.CREDENTIAL)).to.equal(before + 1n);
      await act(w, await commitRecoveryCalldata(w, other));
      expect(await probe(w, signedFor), "the replaced commitment, byte for byte").to.equal("BadNonce");
      expect(await w.vault.recoveryCommitment()).to.equal(
        recoveryCommitmentOf(addrOf(other.cred), pqHash(other.pq), other.verifier),
      );
    });

    it("a commitment signed under one credential generation is void under the next, and the new credential commits afresh", async function () {
      const w = await armedWorld("ca1-generation");
      const d2 = await another(w);
      const next = { cred: w.spareCred[1]!, pq: w.sparePq[1]! };
      // Signed by the outgoing credential in advance, for the nonce it will have after its own rotation.
      const nonce = (await currentNonce(w, DOMAIN.CREDENTIAL)) + 1n;
      const stale = await commitExitCalldata(w, 0, d2, { nonce });
      await act(w, await rotateCalldataUnder(w, next.cred, next.pq));
      expect(await w.vault.credentialGeneration()).to.equal(2n);
      expect(await probe(w, stale), "the outgoing credential's commitment").to.equal("BadSignature");
      expect(
        await probe(
          w,
          await commitExitCalldata(w, 0, d2, { credential: next.cred, pq: next.pq, credentialGeneration: 1n }),
        ),
        "the incoming keys, over the outgoing generation",
      ).to.equal("BadSignature");
      await act(w, await commitExitCalldata(w, 0, d2, { credential: next.cred, pq: next.pq }));
      expect((await exits(w))[0]).to.equal(exitCommitmentOf(d2));
    });

    it("commitments are made in NORMAL only, and there are two exit slots and no third", async function () {
      const w = await armedWorld("ca1-states");
      const d = destinationOf(w);
      const third = await probe(w, await commitExitCalldata(w, 2, d));
      expect(String(third), "slot 2 is refused by the array's own bound").to.match(/panic code 0x32/);

      await act(w, await containmentCalldata(w));
      expect(await refusal(w, () => armedSpend(w)), "contained: no spending").to.equal("BadState");
      expect(await probe(w, await commitExitCalldata(w, 0, d)), "contained: no commitment").to.equal("BadState");
      expect(await probe(w, await commitRecoveryCalldata(w, backupOf(w, 0, w.verifiers.honest)))).to.equal("BadState");
      await advanceTime(3 * 86_400);

      await act(w, await commitExitCalldata(w, 0, d));
      await act(w, await classicalBind(w, d));
      expect(await state(w)).to.equal(MIGRATION_ONLY);
      expect(await probe(w, await commitExitCalldata(w, 1, d)), "bound").to.equal("BadState");
      expect(await probe(w, await commitRecoveryCalldata(w, null))).to.equal("BadState");
    });
  });

  describe("CA-2: committed exits. The conjunction that binds can only reach what was committed", function () {
    it("CONTROL: with no exit committed the quorum and the floor bind any destination, as on the lapse kernel", async function () {
      const w = await armedWorld("ca2-control");
      const stranger = await another(w);
      await act(w, await classicalBind(w, stranger));
      expect(await state(w)).to.equal(MIGRATION_ONLY);
      expect((await w.vault.migration())[0]).to.equal(stranger.vault);
    });

    it("with an exit committed the same signatures are refused for every other destination and accepted for the committed one", async function () {
      const w = await armedWorld("ca2-restricts");
      const d = destinationOf(w);
      const attacker = await another(w);
      await act(w, await commitExitCalldata(w, 0, d));
      const migrationNonce = await currentNonce(w, DOMAIN.MIGRATION);

      expect(await probe(w, await classicalBind(w, attacker))).to.equal("CommitmentMismatch");
      expect(await state(w)).to.equal(NORMAL);
      expect(await currentNonce(w, DOMAIN.MIGRATION), "a refused binding burns no nonce").to.equal(migrationNonce);

      // The trigger itself needs no second factor: this is the exit that stays open when the verifier is gone.
      await act(w, await classicalBind(w, d));
      await advanceTime(BIND_DELAY_SECONDS);
      await (await egress(w, w.token)).wait();
      expect(await assetBalance(w, d.vault)).to.equal(DEFAULT_MINT);
      expect(await assetBalance(w, attacker.vault)).to.equal(0n);
    });

    it("the fallback slot admits a second destination and no third, whichever slots are set", async function () {
      const w = await armedWorld("ca2-fallback");
      const primary = destinationOf(w);
      const fallback = await another(w);
      const third = await another(w);
      await act(w, await commitExitCalldata(w, 1, fallback));
      expect(await exits(w)).to.deep.equal([NONE, exitCommitmentOf(fallback)]);
      expect(await probe(w, await classicalBind(w, primary)), "only the fallback is set").to.equal(
        "CommitmentMismatch",
      );
      await act(w, await commitExitCalldata(w, 0, primary));
      expect(await probe(w, await classicalBind(w, third))).to.equal("CommitmentMismatch");
      // WHICH of the two is bound is the trigger's choice: the slots carry no priority. The quorum and the floor
      // cannot name a third destination, and they do decide between the two the holder named.
      await act(w, await classicalBind(w, fallback));
      expect((await w.vault.migration())[0]).to.equal(fallback.vault);
    });

    it("a destination is its address, its code hash AND its generation: the right address under another generation is not committed", async function () {
      const w = await armedWorld("ca2-identity");
      const d = destinationOf(w);
      await act(w, await commitExitCalldata(w, 0, { ...d, generation: d.generation + 1n }));
      expect(await probe(w, await classicalBind(w, d)), "the world binds generation 3").to.equal("CommitmentMismatch");
      // The right address under a hash its code does not have is refused one guard earlier, as it always was.
      await act(w, await commitExitCalldata(w, 0, { ...d, codeHash: ethers.id("another code") }));
      expect(await probe(w, await classicalBind(w, d))).to.equal("CommitmentMismatch");
      expect(await probe(w, await classicalBind(w, { ...d, codeHash: ethers.id("another code") }))).to.equal(
        "DestinationMismatch",
      );
    });

    it("replacing or revoking a committed exit takes the whole profile, and revoking both returns the vault to the lapse kernel's rule", async function () {
      const w = await armedWorld("ca2-revoke");
      const d = destinationOf(w);
      const d2 = await another(w);
      const d3 = await another(w);
      await act(w, await commitExitCalldata(w, 0, d));

      expect(await probe(w, await commitExitCalldata(w, 0, NO_DESTINATION, { pq: null })), "classical revoke").to.equal(
        "BadSignature",
      );
      expect(await probe(w, await commitExitCalldata(w, 0, d2, { pq: null })), "classical replace").to.equal(
        "BadSignature",
      );
      expect(await probe(w, await commitExitCalldata(w, 1, d2, { pq: "public-key-only" })), "classical add").to.equal(
        "VerifierDenied",
      );
      expect(await exits(w)).to.deep.equal([exitCommitmentOf(d), NONE]);

      await act(w, await commitExitCalldata(w, 0, d2));
      expect(await probe(w, await classicalBind(w, d)), "the replaced destination").to.equal("CommitmentMismatch");

      const receipt = await act(w, await commitExitCalldata(w, 0, NO_DESTINATION));
      expect([...eventsOf(w, receipt)[0]!.args][1], "a revocation publishes the zero vault").to.equal(
        ethers.ZeroAddress,
      );
      expect(await exits(w)).to.deep.equal([NONE, NONE]);
      await act(w, await classicalBind(w, d3));
      expect((await w.vault.migration())[0]).to.equal(d3.vault);
    });

    it("a successor can be committed before it exists, and is bindable from the block its code is there", async function () {
      const w = await armedWorld("ca2-counterfactual");
      const future: Destination = {
        vault: ethers.getAddress(ethers.dataSlice(ethers.id("a successor not yet deployed"), 12)),
        codeHash: w.destinationCodeHash,
        generation: DESTINATION_GENERATION,
      };
      expect(await ethers.provider.getCode(future.vault)).to.equal("0x");
      await act(w, await commitExitCalldata(w, 0, future));
      expect(await probe(w, await classicalBind(w, future)), "committed, and not there yet").to.equal(
        "DestinationMismatch",
      );
      await ethers.provider.send("hardhat_setCode", [future.vault, await ethers.provider.getCode(w.destination)]);
      await act(w, await classicalBind(w, future));
      expect((await w.vault.migration())[0]).to.equal(future.vault);
    });

    it("with the verifier dead, spending, re-commitment and verifier replacement are refused, and a committed exit that takes the asset still empties the vault", async function () {
      const w = await armedWorld("ca2-dead-verifier");
      const d = destinationOf(w);
      const elsewhere = await another(w);
      await act(w, await commitExitCalldata(w, 0, d));
      await killVerifier(w.verifiers.honest);

      expect(await refusal(w, () => armedSpend(w)), "spend").to.equal(VERIFIER_DOWN);
      expect(await probe(w, await commitExitCalldata(w, 0, elsewhere)), "re-commit").to.equal(VERIFIER_DOWN);
      expect(
        await probe(
          w,
          await setVerifierCalldata(w, w.verifiers.honestB, HONEST_FLOOR, {
            pqFor: (digest) => pqLegOf(w, digest, w.verifiers.honest, w.pqKey),
          }),
        ),
        "replace the verifier",
      ).to.equal(VERIFIER_DOWN);
      expect(await exits(w)).to.deep.equal([exitCommitmentOf(d), NONE]);

      await act(w, await classicalBind(w, d));
      await advanceTime(BIND_DELAY_SECONDS);
      await (await egress(w, w.token)).wait();
      expect(await assetBalance(w, d.vault)).to.equal(DEFAULT_MINT);
      expect(await assetBalance(w, w.vaultAddress)).to.equal(0n);
    });
  });

  describe("CA-3: committed recovery, an opt-in profile", function () {
    it("CONTROL: outside the profile the quorum proposes whom it likes, as on the lapse successor", async function () {
      const w = await armedWorld("ca3-control");
      expect(await w.vault.recoveryCommitment()).to.equal(NONE);
      await act(w, await proposal(w, backupOf(w, 2, w.verifiers.honestB)));
      expect((await w.vault.recovery())[0]).to.equal(addrOf(w.spareCred[2]!));
    });

    it("inside the profile the quorum starts a recovery to the committed backup, under its committed verifier, and to nothing else", async function () {
      const w = await armedWorld("ca3-restricts");
      const b = backupOf(w, 0, w.verifiers.honestB);
      await act(w, await commitRecoveryCalldata(w, b));
      const guardianNonce = await currentNonce(w, DOMAIN.GUARDIAN);

      expect(await probe(w, await proposal(w, backupOf(w, 1, b.verifier))), "another credential").to.equal(
        "CommitmentMismatch",
      );
      expect(
        await probe(w, await recoveryCalldata(w, addrOf(b.cred), pqHash(w.sparePq[1]!), b.verifier)),
        "the backup's signer beside another second factor",
      ).to.equal("CommitmentMismatch");
      expect(
        await probe(w, await proposal(w, { ...b, verifier: w.verifiers.honest })),
        "the backup, under a verifier it was not committed with",
      ).to.equal("CommitmentMismatch");
      expect(await currentNonce(w, DOMAIN.GUARDIAN), "a refused proposal burns no nonce").to.equal(guardianNonce);

      await act(w, await proposal(w, b));
      await advanceTime(RECOVERY_DELAY_SECONDS);
      await act(w, await executeRecoveryCalldata(w, b.cred, b.pq, b.verifier));
      expect(await w.vault.ecdsaSigner()).to.equal(addrOf(b.cred));
      expect(await w.vault.pqVerifier()).to.equal(b.verifier);
      expect(await w.vault.credentialGeneration()).to.equal(2n);
      // The backup is now the credential, and it is still what is committed: the holder commits a new one.
      expect(await w.vault.recoveryCommitment()).to.equal(
        recoveryCommitmentOf(addrOf(b.cred), pqHash(b.pq), b.verifier),
      );
    });

    it("a backup is committed only if its holder proves possession, for this vault, through a verifier the vault would admit", async function () {
      const w = await armedWorld("ca3-possession", { sibling: true });
      const b = backupOf(w, 0, w.verifiers.honestB);
      expect(await probe(w, await commitRecoveryCalldata(w, b, { popCred: w.spareCred[2]! })), "ECDSA half").to.equal(
        "BadSignature",
      );
      expect(await probe(w, await commitRecoveryCalldata(w, b, { popPq: w.sparePq[2]! })), "second half").to.equal(
        "BadSignature",
      );
      expect(
        await probe(w, await commitRecoveryCalldata(w, b, { popVault: w.sibling!.vault })),
        "possession stated for a sibling vault",
      ).to.equal("BadSignature");
      const codeless = ethers.getAddress(ethers.dataSlice(ethers.id("no verifier here"), 12));
      expect(await probe(w, await commitRecoveryCalldata(w, { ...b, verifier: codeless }))).to.equal("ZeroAddress");
      expect(await w.vault.recoveryCommitment()).to.equal(NONE);
    });

    it("under the real root a verifier the root did not create cannot be committed with a backup", async function () {
      const w = await armedWorld("ca3-admissible", { authority: "root" });
      const b = backupOf(w, 0, w.verifiers.alwaysTrue);
      expect(await probe(w, await commitRecoveryCalldata(w, b))).to.equal("InadmissibleVerifier");
      await act(w, await commitRecoveryCalldata(w, { ...b, verifier: w.verifiers.honestB }));
      expect(await w.vault.recoveryCommitment()).to.not.equal(NONE);
    });

    it("leaving the profile takes the whole profile, and returns the guardians' choice to them", async function () {
      const w = await armedWorld("ca3-leave");
      const b = backupOf(w, 0, w.verifiers.honestB);
      const other = backupOf(w, 1, w.verifiers.honestB);
      await act(w, await commitRecoveryCalldata(w, b));
      expect(await probe(w, await commitRecoveryCalldata(w, null, { pq: null })), "classical revoke").to.equal(
        "BadSignature",
      );
      expect(await probe(w, await commitRecoveryCalldata(w, other, { pq: null })), "classical replace").to.equal(
        "BadSignature",
      );
      expect(await probe(w, await proposal(w, other))).to.equal("CommitmentMismatch");
      await act(w, await commitRecoveryCalldata(w, null));
      expect(await w.vault.recoveryCommitment()).to.equal(NONE);
      await act(w, await proposal(w, other));
    });

    it("nothing is read at execution: a commitment made or changed after a request was started neither blocks nor redirects it", async function () {
      // A request started inside the profile completes after the holder replaces the commitment...
      const w = await armedWorld("ca3-not-a-veto");
      const b = backupOf(w, 0, w.verifiers.honestB);
      await act(w, await commitRecoveryCalldata(w, b));
      await act(w, await proposal(w, b));
      await act(w, await commitRecoveryCalldata(w, backupOf(w, 1, w.verifiers.honestB)));
      await advanceTime(RECOVERY_DELAY_SECONDS);
      await act(w, await executeRecoveryCalldata(w, b.cred, b.pq, b.verifier));
      expect(await w.vault.ecdsaSigner()).to.equal(addrOf(b.cred));

      // ...and a request started outside it completes after the holder enters it. The credential's veto over an
      // approved request stays the two counted cancellations, and no commitment adds to it.
      const v = await armedWorld("ca3-not-a-veto-2");
      const chosen = backupOf(v, 2, v.verifiers.honestB);
      await act(v, await proposal(v, chosen));
      await act(v, await commitRecoveryCalldata(v, backupOf(v, 0, v.verifiers.honestB)));
      await advanceTime(RECOVERY_DELAY_SECONDS);
      await act(v, await executeRecoveryCalldata(v, chosen.cred, chosen.pq, chosen.verifier));
      expect(await v.vault.ecdsaSigner()).to.equal(addrOf(chosen.cred));
    });
  });

  describe("CA-4: every other authority path leaves a commitment where it was", function () {
    it("rotation, verifier replacement, containment, a roster change, a binding and its lapse: none clears or changes one", async function () {
      const w = await armedWorld("ca4-sticky");
      const d = destinationOf(w);
      const b = backupOf(w, 0, w.verifiers.honestB);
      await act(w, await commitExitCalldata(w, 0, d));
      await act(w, await commitRecoveryCalldata(w, b));
      const standing = [exitCommitmentOf(d), NONE, recoveryCommitmentOf(addrOf(b.cred), pqHash(b.pq), b.verifier)];
      const words = async (): Promise<string[]> => [
        ...(await exits(w)),
        (await w.vault.recoveryCommitment()) as string,
      ];
      expect(await words()).to.deep.equal(standing);

      const next = { cred: w.spareCred[1]!, pq: w.sparePq[1]! };
      await act(w, await rotateCalldataUnder(w, next.cred, next.pq));
      expect(await words(), "after a rotation").to.deep.equal(standing);

      await act(
        w,
        await setVerifierCalldata(w, w.verifiers.honestB, HONEST_FLOOR, {
          credential: next.cred,
          pqFor: (digest) => pqLegOf(w, digest, w.verifiers.honest, next.pq),
        }),
      );
      expect(await w.vault.pqVerifier()).to.equal(w.verifiers.honestB);
      expect(await words(), "after an armed vault replaces its verifier").to.deep.equal(standing);

      await act(w, await containmentCalldata(w));
      expect(await words(), "in containment").to.deep.equal(standing);
      await advanceTime(3 * 86_400);

      await act(w, await setGuardiansCalldata(w, 3n, w.guardians, w.guardianIsContract));
      expect(await w.vault.guardianGeneration()).to.equal(2n);
      expect(await words(), "after the roster changes").to.deep.equal(standing);
      // The new roster is as restricted as the old one. The commitment guard stands before the quorum check.
      expect(await probe(w, await proposal(w, backupOf(w, 2, w.verifiers.honestB)))).to.equal("CommitmentMismatch");
      await act(
        w,
        await setGuardiansCalldata(w, 2n, w.guardians, w.guardianIsContract, (digest) => quorum(w, digest, [0, 1, 2])),
      );

      await act(w, await classicalBind(w, d, next.cred));
      expect(await words(), "while bound").to.deep.equal(standing);
      await advanceTime(BIND_LIFETIME_SECONDS);
      expect(await state(w)).to.equal(NORMAL);
      expect(await words(), "after the binding lapsed").to.deep.equal(standing);
      expect(await probe(w, await classicalBind(w, await another(w), next.cred))).to.equal("CommitmentMismatch");

      // A RECOVERY DOES NOT CLEAR ONE EITHER. Whoever holds the vault after a recovery inherits what the previous
      // credential committed, and has to read it: the three words are public, and so is every event that wrote them.
      await act(w, await proposal(w, b));
      await advanceTime(RECOVERY_DELAY_SECONDS);
      await act(w, await executeRecoveryCalldata(w, b.cred, b.pq, b.verifier));
      expect(await w.vault.credentialGeneration()).to.equal(3n);
      expect(await words(), "after a recovery executed").to.deep.equal(standing);
    });

    it("the arming edge is taken with the ECDSA key alone, so it voids what that key committed; a verifier change that does not arm leaves it", async function () {
      /** Commits all three words with the ECDSA key, then changes the verifier. Returns what that change logged. */
      const edgeEvents: Record<string, string[]> = {};
      const arm = async (label: string, armIt: boolean): Promise<Gen2World> => {
        const w = await classicalWorld(label, { commitPqKey: true });
        await act(w, await commitExitCalldata(w, 0, destinationOf(w)));
        await act(w, await commitExitCalldata(w, 1, await another(w)));
        await act(w, await commitRecoveryCalldata(w, backupOf(w, 0, w.verifiers.honestB)));
        const receipt = await act(
          w,
          await setVerifierCalldata(w, w.verifiers.honestB, armIt ? HONEST_FLOOR : ECDSA_ONLY_FLOOR, {
            pq: { sig: "0x", key: pqKeyBytes(w.pqKey) },
          }),
        );
        edgeEvents[label] = eventsOf(w, receipt).map((e) => e.name);
        return w;
      };

      const control = await arm("ca4-edge-control", false);
      expect(
        (await exits(control)).filter((x) => x !== NONE),
        "CONTROL: no edge, nothing voided",
      ).to.have.length(2);
      expect(await control.vault.recoveryCommitment()).to.not.equal(NONE);
      expect(edgeEvents["ca4-edge-control"], "and nothing said to be").to.not.include("CommitmentsVoided");

      const w = await arm("ca4-edge", true);
      expect(((await w.vault.securityFloor()) as { requirePq: boolean }).requirePq).to.equal(true);
      expect(await exits(w)).to.deep.equal([NONE, NONE]);
      expect(await w.vault.recoveryCommitment()).to.equal(NONE);
      expect(edgeEvents["ca4-edge"], "the edge says so in the log").to.include("CommitmentsVoided");
      // The vault stands where the lapse kernel stands until its armed credential commits: nothing is closed, AND
      // NOTHING IS PROTECTED. Both triggers choose again, so arming and committing belong in one transaction.
      await act(w, await classicalBind(w, await another(w)));
      expect(await state(w)).to.equal(MIGRATION_ONLY);
      const v = await arm("ca4-edge-recovery", true);
      await act(v, await proposal(v, backupOf(v, 2, v.verifiers.honestB)));
      expect((await v.vault.recovery())[0]).to.equal(addrOf(v.spareCred[2]!));
    });

    it("retirement, the only way into the terminal state, takes the quorum AND the whole profile: without the second factor a binding cannot be made permanent", async function () {
      const w = await armedWorld("ca4-retire");
      const d = destinationOf(w);
      await act(w, await commitExitCalldata(w, 0, d));
      await act(w, await classicalBind(w, d));
      await advanceTime(BIND_DELAY_SECONDS);
      expect(await probe(w, await retireCalldata(w, { pq: null })), "quorum and ECDSA key").to.equal("BadSignature");
      expect(await probe(w, await retireCalldata(w, { pq: "public-key-only" }))).to.equal("VerifierDenied");
      expect(await probe(w, await retireCalldata(w, { indices: [0] })), "the profile and one guardian").to.equal(
        "QuorumNotMet",
      );
      expect(await w.vault.safeState()).to.equal(MIGRATION_ONLY);
      await act(w, await retireCalldata(w));
      expect(await w.vault.safeState()).to.equal(RETIRED);

      // On the ECDSA-only floor the profile is the ECDSA key, and retirement is what the lapse kernel had.
      const c = await classicalWorld("ca4-retire-classical");
      await act(c, await classicalBind(c, destinationOf(c)));
      await advanceTime(BIND_DELAY_SECONDS);
      await act(c, await retireCalldata(c));
      expect(await c.vault.safeState()).to.equal(RETIRED);
    });

    it("with the verifier dead a vault cannot be retired: its binding lapses instead", async function () {
      const w = await armedWorld("ca4-retire-dead");
      const d = destinationOf(w);
      await act(w, await commitExitCalldata(w, 0, d));
      await act(w, await classicalBind(w, d));
      await killVerifier(w.verifiers.honest);
      await advanceTime(BIND_DELAY_SECONDS);
      expect(await probe(w, await retireCalldata(w))).to.equal(VERIFIER_DOWN);
      await advanceTime(BIND_LIFETIME_SECONDS - BIND_DELAY_SECONDS);
      expect(await state(w)).to.equal(NORMAL);
    });
  });

  describe("CA-5: forced triggers. What an adversary holding every classical key can and cannot do", function () {
    it("FORCED MIGRATION: the balance can be driven to the holder's own committed destination, and nowhere else", async function () {
      // CONTROL, the lapse kernel: the same adversary names its own destination and takes everything.
      const base = await deployGen2World({ label: "ca5-migration-control", implOverride: lapseUnit() });
      const thief = await another(base);
      await act(base, await classicalBind(base, thief));
      await advanceTime(BIND_DELAY_SECONDS);
      await (await egress(base, base.token)).wait();
      expect(await assetBalance(base, thief.vault), "CONTROL: on the lapse kernel this is theft").to.equal(
        DEFAULT_MINT,
      );

      const w = await armedWorld("ca5-migration");
      const d = destinationOf(w);
      const attacker = await another(w);
      await act(w, await commitExitCalldata(w, 0, d));
      expect(await probe(w, await classicalBind(w, attacker))).to.equal("CommitmentMismatch");
      expect(await probe(w, await commitExitCalldata(w, 1, attacker, { pq: null }))).to.equal("BadSignature");

      // What it CAN do: bind the committed destination against the holder's wishes.
      await act(w, await classicalBind(w, d));
      expect(await refusal(w, () => armedSpend(w)), "the holder is frozen for the window").to.equal("BadState");
      await advanceTime(BIND_DELAY_SECONDS);
      expect(await probe(w, await retireCalldata(w, { pq: null })), "it cannot make that permanent").to.equal(
        "BadSignature",
      );
      await (await egress(w, w.token)).wait();
      expect(await assetBalance(w, d.vault), "the holder's own successor has the balance").to.equal(DEFAULT_MINT);
      expect(await assetBalance(w, attacker.vault)).to.equal(0n);
    });

    it("REPEATED TRIGGERING IS NOT BOUNDED: a forced binding lapses, and the same adversary can bind again at once", async function () {
      const w = await armedWorld("ca5-repeat");
      const d = destinationOf(w);
      await act(w, await commitExitCalldata(w, 0, d));
      await act(w, await classicalBind(w, d));
      await advanceTime(BIND_LIFETIME_SECONDS);
      expect(await state(w)).to.equal(NORMAL);
      await (await armedSpend(w)).wait();
      // DISCLOSED LIMITATION, measured rather than argued away: nothing counts forced bindings.
      await act(w, await classicalBind(w, d));
      expect(await state(w)).to.equal(MIGRATION_ONLY);
      expect(await refusal(w, () => armedSpend(w))).to.equal("BadState");
    });

    it("FORCED RECOVERY: the quorum can start a recovery to the committed backup, cannot finish it, and cannot name another", async function () {
      // CONTROL, the lapse kernel: a forged quorum installs its own credential under a verifier of its choosing.
      const base = await deployGen2World({ label: "ca5-recovery-control", implOverride: lapseUnit() });
      const own = backupOf(base, 2, base.verifiers.honestB);
      await act(base, await proposal(base, own));
      await advanceTime(RECOVERY_DELAY_SECONDS);
      await act(base, await executeRecoveryCalldata(base, own.cred, own.pq, own.verifier));
      expect(await base.vault.ecdsaSigner(), "CONTROL: on the lapse kernel this is a takeover").to.equal(
        addrOf(own.cred),
      );

      const w = await armedWorld("ca5-recovery");
      const b = backupOf(w, 0, w.verifiers.honestB);
      const attacker = backupOf(w, 2, w.verifiers.honestB);
      await act(w, await commitRecoveryCalldata(w, b));
      expect(await probe(w, await proposal(w, attacker))).to.equal("CommitmentMismatch");

      await act(w, await proposal(w, b));
      await advanceTime(RECOVERY_DELAY_SECONDS);
      // The adversary has the backup's ECDSA key, as it has every classical key, and not its second factor.
      const pop = (await w.vault.recoveryPossessionDigest()) as string;
      const forged = w.vault.interface.encodeFunctionData("executeRecovery", [
        {
          newSigner: addrOf(b.cred),
          newPqKeyHash: pqHash(b.pq),
          newPqKey: pqKeyBytes(b.pq),
          newEcdsaPop: sign(b.cred, pop),
          newPqPop: sign(attacker.pq, pop),
        },
      ]);
      expect(await probe(w, forged), "completion needs the backup's second factor").to.equal("BadSignature");
      expect(await w.vault.ecdsaSigner()).to.equal(addrOf(w.credKey));
      // The holder is not frozen by it: a pending recovery leaves the vault NORMAL.
      await (await armedSpend(w)).wait();
    });

    it("MALICIOUS TIMING: a recovery the quorum keeps alive blocks the exit, and the credential's two cancellations are the bound", async function () {
      const w = await armedWorld("ca5-timing");
      const d = destinationOf(w);
      const b = backupOf(w, 0, w.verifiers.honestB);
      await act(w, await commitExitCalldata(w, 0, d));
      await act(w, await commitRecoveryCalldata(w, b));

      for (const round of [1, 2]) {
        await act(w, await proposal(w, b));
        expect(await probe(w, await classicalBind(w, d)), `round ${round}: a live recovery blocks binding`).to.equal(
          "NoRecovery",
        );
        await act(w, await cancelCalldata(w));
      }
      await act(w, await proposal(w, b));
      expect(await probe(w, await cancelCalldata(w)), "the third cancellation").to.equal("ChallengeExhausted");
      expect(await probe(w, await classicalBind(w, d))).to.equal("NoRecovery");

      // DISCLOSED LIMITATION, measured: the request stands for its whole life, and the quorum can renew it.
      await advanceTime(RECOVERY_LIFETIME_SECONDS);
      await act(w, await proposal(w, b));
      expect(await probe(w, await classicalBind(w, d))).to.equal("NoRecovery");

      // WHAT THE PROFILE GIVES THE HOLDER HERE: the request is to the holder's own backup, so the holder can end
      // THIS request by completing it. That also starts a new epoch, so the holder can cancel twice again.
      await advanceTime(RECOVERY_DELAY_SECONDS);
      await act(w, await executeRecoveryCalldata(w, b.cred, b.pq, b.verifier));
      expect(await w.vault.ecdsaSigner()).to.equal(addrOf(b.cred));

      // IT DOES NOT END THE DENIAL. The backup is now the credential and is still what is committed, so the quorum
      // can start the same request again at once. Nothing counts initiations: the exit reopens only when the
      // honest side gets its binding mined first.
      await act(w, await proposal(w, b));
      expect(await probe(w, await classicalBind(w, d, b.cred)), "renewed in the next transaction").to.equal(
        "NoRecovery",
      );
      await act(w, await cancelCalldata(w, b.cred));
      await act(w, await classicalBind(w, d, b.cred));
      expect(await state(w)).to.equal(MIGRATION_ONLY);
    });

    it("A REQUEST STARTED BEFORE THE PROFILE is not undone by entering it: the quorum's own cancellation is what ends it", async function () {
      // The adversary starts a recovery to its own credential while no backup is committed, and spends the
      // credential's two cancellations itself: it holds the ECDSA key they take.
      const prepare = async (label: string): Promise<{ w: Gen2World; own: Backup; b: Backup }> => {
        const w = await armedWorld(label);
        const own = backupOf(w, 2, w.verifiers.honestB);
        const b = backupOf(w, 0, w.verifiers.honestB);
        for (let burned = 0; burned < 2; burned++) {
          await act(w, await proposal(w, own));
          await act(w, await cancelCalldata(w));
        }
        await act(w, await proposal(w, own));
        // The holder enters the profile now. It is not refused, and it does not touch the live request.
        await act(w, await commitRecoveryCalldata(w, b));
        expect(await probe(w, await cancelCalldata(w)), "the holder has no cancellation left").to.equal(
          "ChallengeExhausted",
        );
        return { w, own, b };
      };

      // CONTROL: left alone, the earlier request completes, and the vault is the adversary's.
      const lost = await prepare("ca5-earlier-request-control");
      await advanceTime(RECOVERY_DELAY_SECONDS);
      await act(lost.w, await executeRecoveryCalldata(lost.w, lost.own.cred, lost.own.pq, lost.own.verifier));
      expect(await lost.w.vault.ecdsaSigner(), "CONTROL: a commitment does not undo a trigger already pulled").to.equal(
        addrOf(lost.own.cred),
      );

      // The remedy is the honest guardians': they withdraw the request, and inside the profile no other can start.
      const kept = await prepare("ca5-earlier-request");
      await act(kept.w, await cancelByQuorumCalldata(kept.w));
      expect(await probe(kept.w, await proposal(kept.w, kept.own))).to.equal("CommitmentMismatch");
      expect(await kept.w.vault.ecdsaSigner()).to.equal(addrOf(kept.w.credKey));
    });

    it("THE SAME, WITH THE ROSTER CAPTURED FIRST: nothing in the kernel ends that request, and the holder's one move is to spend out before it matures", async function () {
      // Found by independent review. The adversary replaces the roster, starts a recovery to its own credential
      // under the captured roster, and spends the credential's cancellations. Only then does the holder commit.
      const w = await armedWorld("ca5-earlier-request-captured");
      const d = destinationOf(w);
      const own = backupOf(w, 2, w.verifiers.honestB);
      const b = backupOf(w, 0, w.verifiers.honestB);
      const captured = ascending([0, 1, 2].map((i) => keyOf(`ca5-earlier-captured-${i}`)));
      const prove = proofBy(captured);
      const ownProposal = (): Promise<string> =>
        recoveryCalldataBy(w, addrOf(own.cred), pqHash(own.pq), own.verifier, [0, 1], prove);
      await act(
        w,
        await setGuardiansCalldata(
          w,
          2n,
          captured.map(addrOf),
          captured.map(() => false),
        ),
      );
      for (let burned = 0; burned < 2; burned++) {
        await act(w, await ownProposal());
        await act(w, await cancelCalldata(w));
      }
      await act(w, await ownProposal());

      // The holder commits both outcomes under the whole profile. Both settle, and neither touches the request.
      await act(w, await commitExitCalldata(w, 0, d));
      await act(w, await commitRecoveryCalldata(w, b));
      expect(await probe(w, await cancelCalldata(w)), "no cancellation is left").to.equal("ChallengeExhausted");
      expect(
        await probe(w, await cancelByQuorumCalldata(w)),
        "and the honest guardians are no longer the roster",
      ).to.equal("BadRoster");

      // WHAT IS LEFT: the whole profile still spends, for as long as the request has not matured.
      await (await armedSpend(w)).wait();
      expect(await assetBalance(w, w.recipient)).to.equal(UNIT);

      // DISCLOSED LIMITATION, measured: at maturity the vault is the adversary's, commitments and all.
      await advanceTime(RECOVERY_DELAY_SECONDS);
      await act(w, await executeRecoveryCalldata(w, own.cred, own.pq, own.verifier));
      expect(await w.vault.ecdsaSigner()).to.equal(addrOf(own.cred));
      await act(w, await commitExitCalldata(w, 0, NO_DESTINATION, { credential: own.cred, pq: own.pq }));
      await act(w, await commitRecoveryCalldata(w, null, { credential: own.cred, pq: own.pq }));
      expect(await exits(w)).to.deep.equal([NONE, NONE]);
    });
  });

  describe("CA-5b: denials an adversary with every classical key can sustain, measured", function () {
    it("A FORCED BINDING OF A BAD EXIT freezes a vault whose verifier is alive, and the holder has one block in each cycle to end it", async function () {
      const w = await armedWorld("ca5-bad-exit");
      const d = destinationOf(w);
      const good = await another(w);
      await act(w, await commitExitCalldata(w, 0, d));
      await (await zoo(w).setBlocklisted(d.vault, true)).wait();

      const first = await minedAt(await send(w, await classicalBind(w, d)));
      expect(await refusal(w, () => armedSpend(w)), "the holder cannot spend").to.equal("BadState");
      expect(await probe(w, await commitExitCalldata(w, 0, good)), "nor replace the exit").to.equal("BadState");
      await advanceTime(BIND_DELAY_SECONDS);
      expect(await refusal(w, () => egress(w, w.token)), "and the exit moves nothing").to.equal("TransferFailed");

      // The adversary is first after the lapse: another whole lifetime, and nothing counts how many.
      await mineAt(first + BIND_LIFETIME_SECONDS);
      const second = await minedAt(await send(w, await classicalBind(w, d)));
      expect(await refusal(w, () => armedSpend(w))).to.equal("BadState");

      // The holder is first after the next one: one act of the whole profile ends it, and the adversary's
      // binding, signed with every classical key there is, no longer names a committed destination.
      await mineAt(second + BIND_LIFETIME_SECONDS);
      await act(w, await commitExitCalldata(w, 0, good));
      expect(await probe(w, await classicalBind(w, d))).to.equal("CommitmentMismatch");
      await (await armedSpend(w)).wait();
      expect(await assetBalance(w, w.recipient)).to.equal(UNIT);
    });

    it("ROSTER CAPTURE: the guardians' keys replace the roster, which takes every trigger from the honest side and gives the adversary no choice", async function () {
      const w = await armedWorld("ca5-roster");
      const d = destinationOf(w);
      const b = backupOf(w, 0, w.verifiers.honestB);
      const attackerDestination = await another(w);
      await act(w, await commitExitCalldata(w, 0, d));
      await act(w, await commitRecoveryCalldata(w, b));

      const captured = ascending([0, 1, 2].map((i) => keyOf(`ca5-roster-attacker-${i}`)));
      await act(
        w,
        await setGuardiansCalldata(
          w,
          2n,
          captured.map(addrOf),
          captured.map(() => false),
        ),
      );
      expect(await w.vault.guardianGeneration()).to.equal(2n);

      // The honest guardians hold no trigger any more...
      expect(await probe(w, await classicalBind(w, d)), "the old roster binds nothing").to.equal("BadRoster");
      expect(await probe(w, await proposal(w, b)), "and starts no recovery").to.equal("BadRoster");
      // ...and the new roster is exactly as restricted as the old one was.
      const prove = proofBy(captured);
      expect(await probe(w, await bindCalldataBy(w, attackerDestination, [0, 1], undefined, prove))).to.equal(
        "CommitmentMismatch",
      );
      const own = backupOf(w, 2, w.verifiers.honestB);
      expect(
        await probe(w, await recoveryCalldataBy(w, addrOf(own.cred), pqHash(own.pq), own.verifier, [0, 1], prove)),
      ).to.equal("CommitmentMismatch");
      // DISCLOSED LIMITATION. No function of the kernel lets the credential restore a roster. With the verifier
      // alive the holder spends as before; once it dies, every remaining path is a trigger, and the honest side
      // holds none.
      await (await armedSpend(w)).wait();
      await killVerifier(w.verifiers.honest);
      expect(await refusal(w, () => armedSpend(w))).to.equal(VERIFIER_DOWN);
      expect(await probe(w, await classicalBind(w, d))).to.equal("BadRoster");
    });
  });

  describe("CA-6: the triple failure, and the two mitigations a vault can commit to in advance", function () {
    /** An armed vault, its only committed exit refusing the asset, its verifier dead. */
    async function strandedBehindABadExit(label: string, more: (w: Gen2World) => Promise<void>): Promise<Gen2World> {
      const w = await armedWorld(label);
      await act(w, await commitExitCalldata(w, 0, destinationOf(w)));
      await more(w);
      await (await zoo(w).setBlocklisted(w.destination, true)).wait();
      await killVerifier(w.verifiers.honest);
      return w;
    }

    it("THE TRAP, reproduced: verifier dead, the one committed exit bad, the committed backup behind the same dead verifier", async function () {
      const w = await strandedBehindABadExit("ca6-trap", async (v) => {
        await act(v, await commitRecoveryCalldata(v, backupOf(v, 0, v.verifiers.honest)));
      });
      const d = destinationOf(w);
      const b = backupOf(w, 0, w.verifiers.honest);
      const elsewhere = await another(w);

      expect(await refusal(w, () => armedSpend(w)), "spend").to.equal(VERIFIER_DOWN);
      expect(await probe(w, await commitExitCalldata(w, 1, elsewhere)), "commit another exit").to.equal(VERIFIER_DOWN);
      expect(await probe(w, await classicalBind(w, elsewhere)), "bind elsewhere").to.equal("CommitmentMismatch");
      expect(await probe(w, await proposal(w, backupOf(w, 2, w.verifiers.honestB))), "recover elsewhere").to.equal(
        "CommitmentMismatch",
      );

      // The committed recovery starts and cannot finish: its possession proof goes through the dead verifier.
      await act(w, await proposal(w, b));
      await advanceTime(RECOVERY_DELAY_SECONDS);
      expect(await probe(w, await executeRecoveryCalldata(w, b.cred, b.pq, b.verifier))).to.equal(VERIFIER_DOWN);
      await advanceTime(RECOVERY_LIFETIME_SECONDS);

      // The committed exit binds and cannot move the asset. The binding lapses, and the vault is where it began.
      await act(w, await classicalBind(w, d));
      await advanceTime(BIND_DELAY_SECONDS);
      expect(await refusal(w, () => egress(w, w.token)), "the issuer refuses the destination").to.equal(
        "TransferFailed",
      );
      await advanceTime(BIND_LIFETIME_SECONDS);
      expect(await state(w)).to.equal(NORMAL);
      expect(await assetBalance(w, w.vaultAddress), "DISCLOSED LIMITATION: the balance has no way out").to.equal(
        DEFAULT_MINT,
      );
    });

    it("MITIGATION 1, the fallback exit: the same failures with a second committed destination, and the balance leaves", async function () {
      let fallback: Destination | undefined;
      const w = await strandedBehindABadExit("ca6-fallback", async (v) => {
        fallback = await another(v);
        await act(v, await commitExitCalldata(v, 1, fallback));
        await act(v, await commitRecoveryCalldata(v, backupOf(v, 0, v.verifiers.honest)));
      });
      await act(w, await classicalBind(w, fallback!));
      await advanceTime(BIND_DELAY_SECONDS);
      await (await egress(w, w.token)).wait();
      expect(await assetBalance(w, fallback!.vault)).to.equal(DEFAULT_MINT);
    });

    it("MITIGATION 2, the verifier-diverse backup: the same failures with the backup under another verifier, and the vault lives again", async function () {
      const w = await strandedBehindABadExit("ca6-diverse", async (v) => {
        await act(v, await commitRecoveryCalldata(v, backupOf(v, 0, v.verifiers.honestB)));
      });
      const b = backupOf(w, 0, w.verifiers.honestB);
      const good = await another(w);
      await act(w, await proposal(w, b));
      await advanceTime(RECOVERY_DELAY_SECONDS);
      await act(w, await executeRecoveryCalldata(w, b.cred, b.pq, b.verifier));
      expect(await w.vault.pqVerifier(), "the vault left the dead verifier").to.equal(w.verifiers.honestB);
      // The whole profile works again, so the bad exit can be replaced under it, and spending resumes.
      await act(w, await commitExitCalldata(w, 0, good, { credential: b.cred, pq: b.pq }));
      await (await armedSpend(w, b)).wait();
      expect(await assetBalance(w, w.recipient)).to.equal(UNIT);
    });

    it("the verifier-diverse backup may be the holder's own keys: the recovery then changes the verifier and nothing else", async function () {
      const same = (v: Gen2World): Backup => ({ cred: v.credKey, pq: v.pqKey, verifier: v.verifiers.honestB });
      const w = await strandedBehindABadExit("ca6-same-keys", async (v) => {
        await act(v, await commitRecoveryCalldata(v, same(v)));
      });
      const b = same(w);
      await act(w, await proposal(w, b));
      await advanceTime(RECOVERY_DELAY_SECONDS);
      await act(w, await executeRecoveryCalldata(w, b.cred, b.pq, b.verifier));
      expect(await w.vault.ecdsaSigner()).to.equal(addrOf(w.credKey));
      expect(await w.vault.pqVerifier()).to.equal(w.verifiers.honestB);
      await (await armedSpend(w)).wait();
      expect(await assetBalance(w, w.recipient)).to.equal(UNIT);
    });

    it("OUTSIDE THE RECOVERY PROFILE the lapse successor's escape is intact: the guardians install a credential under a live verifier", async function () {
      const w = await strandedBehindABadExit("ca6-guardians", async () => {});
      const fresh = backupOf(w, 2, w.verifiers.honestB);
      await act(w, await proposal(w, fresh));
      await advanceTime(RECOVERY_DELAY_SECONDS);
      await act(w, await executeRecoveryCalldata(w, fresh.cred, fresh.pq, fresh.verifier));
      await (await armedSpend(w, fresh)).wait();
      expect(await assetBalance(w, w.recipient)).to.equal(UNIT);
    });
  });
});

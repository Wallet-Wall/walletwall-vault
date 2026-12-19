/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION. NOT AUDITED. NO DEPLOYMENT. NOT A KERNEL CANDIDATE.
 *
 * CREDENTIAL ROTATION UNDER A REAL POST-QUANTUM CHECK: THE FIRST AUTHORITY-CHANGING PATH SO GATED.
 * contracts/VaultPqCredentialClosurePrototype.sol has two state-changing functions, `spend` and `rotateCredential`.
 * On a local simulated EVM, with the verifier spike's pinned ML-DSA-65 verifier, this suite shows:
 *
 *   - a rotation signed by BOTH factors of the outgoing credential and BOTH factors of the incoming one succeeds;
 *   - a classical-only rotation fails: without the outgoing ML-DSA-65 signature, and without the incoming one;
 *   - the incoming credential must prove possession of the keys it names, in its own role: a key somebody else
 *     holds, the outgoing signature offered as the incoming one, or a proof made for another act are refused;
 *   - superseded authority is invalid: after a rotation the old credential can neither spend nor rotate, and what
 *     it signed before the rotation is dead, each refusal attributable to the signature that binds it;
 *   - a refused rotation changes nothing: credential, generation, both nonces, balance.
 *
 * WHAT IT DOES NOT ESTABLISH. The spend closure's whole list, unchanged: the verifier is unreviewed; a published
 * key's expansion is unchecked on chain, so "possession" means possession of a key this verifier accepts, not of a
 * key shown to be well formed (PQR-9 is open); genesis is unsigned; code identities are 256-bit hashes. It has no
 * recovery: a credential that is lost is lost. It meets no admission row and changes no verdict.
 */
import { expect } from "chai";
import fs from "node:fs";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

import { compileVendoredVerifier } from "../../pq-verifier-spike/lib/compile.js";
import {
  accounts,
  deployRaw,
  ethers,
  expandToBlob,
  helperRuntimeHex,
  hex,
  unhex,
  with0x,
} from "../../pq-verifier-spike/lib/world.js";

const HERE = "prototype/vnext-kernel/generation-2-pq-credential-closure";
const MEASUREMENTS_PATH = `${HERE}/MEASUREMENTS.json`;
const CTX = {
  spend: "WalletWall/Gen2/credential-closure/1/spend/ML-DSA-65/pure",
  rotate: "WalletWall/Gen2/credential-closure/1/rotate/outgoing/ML-DSA-65/pure",
  possession: "WalletWall/Gen2/credential-closure/1/rotate/incoming/ML-DSA-65/pure",
};
const ECDSA_TAG = "WalletWall/Gen2/credential-closure/1/ECDSA-leg";
const UNIT = 1_000_000n;
const MINT = 100_000n * UNIT;
const AMOUNT = 250n * UNIT;
const DEADLINE = 4_000_000_000n;
const PROBE_GAS = 9_000_000n;
const TX_GAS_CAP = 16_777_216;

type Contract = InstanceType<typeof ethers.Contract>;
const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);

/** A whole credential as its holder has it: both secret keys, and the handle its ML-DSA-65 key is published under. */
interface Holder {
  name: string;
  ecdsa: ethers.SigningKey;
  address: string;
  pqSecret: Uint8Array;
  pqPublic: Uint8Array;
  handle: string;
}

describe("Generation-2 post-quantum credential closure — rotation, actually enforced", function () {
  this.timeout(900_000);

  let signer: Awaited<ReturnType<typeof ethers.getSigner>>;
  let verifier: Contract;
  let verifierAddress: string;
  let asset: Contract;
  let recipient: string;
  let A: Holder; // the credential at birth
  let B: Holder; // the credential it rotates to
  let C: Holder; // a third party with real keys of its own

  async function holder(name: string): Promise<Holder> {
    const ecdsa = new ethers.SigningKey(ethers.id(`pq-credential-closure/${name}/ecdsa`));
    const keys = ml_dsa65.keygen(unhex(ethers.id(`pq-credential-closure/${name}/ml-dsa-65`)));
    const blob = expandToBlob(hex(keys.publicKey));
    const handle = (await verifier.setKey.staticCall(blob)) as string;
    await (await verifier.setKey(blob)).wait();
    return {
      name,
      ecdsa,
      address: ethers.computeAddress(ecdsa.publicKey),
      pqSecret: keys.secretKey,
      pqPublic: keys.publicKey,
      handle,
    };
  }

  const ecdsaBy = (h: Holder, message: string): string =>
    h.ecdsa.sign(ethers.keccak256(ethers.concat([ethers.toUtf8Bytes(ECDSA_TAG), message]))).serialized;
  const pqBy = (h: Holder, message: string, context: string): string =>
    with0x(hex(ml_dsa65.sign(unhex(message), h.pqSecret, { extraEntropy: false, context: utf8(context) })));

  async function deployVault(first: Holder): Promise<Contract> {
    const v = await ethers.deployContract(
      "VaultPqCredentialClosurePrototype",
      [await asset.getAddress(), first.address, verifierAddress, first.handle],
      signer,
    );
    await v.deploymentTransaction()!.wait();
    await (await asset.mint(await v.getAddress(), MINT)).wait();
    return v as unknown as Contract;
  }

  /** The error a refused call died with, or null when it settled. */
  async function outcome(
    send: () => Promise<{ wait: () => Promise<unknown> }>,
    iface: ethers.Interface,
  ): Promise<string | null> {
    try {
      await (await send()).wait();
      return null;
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      const named = /custom error '([A-Za-z0-9_]+)/.exec(message);
      if (named) return named[1]!;
      const data = /return data: (0x[0-9a-fA-F]*)/.exec(message) ?? /data="(0x[0-9a-fA-F]*)"/.exec(message);
      if (data && data[1] !== "0x") return iface.parseError(data[1]!)?.name ?? "UNKNOWN:" + data[1];
      return "UNNAMED:" + message.slice(0, 120).replace(/\s+/g, " ");
    }
  }

  /** Everything a refusal must leave alone. */
  const snapshot = async (v: Contract): Promise<Record<string, string>> => {
    const c = await v.credential();
    return {
      credential: [c.ecdsaSigner, c.pqKeyHandle0, c.pqKeyHandle1, c.pqKeyBlobHash0, c.pqKeyBlobHash1].join("/"),
      generation: String(await v.credentialGeneration()),
      spendNonce: String(await v.spendNonce()),
      credentialNonce: String(await v.credentialNonce()),
      balance: String(await asset.balanceOf(await v.getAddress())),
      verifier: (await v.pqVerifier()) as string,
    };
  };

  interface RotationSigs {
    outgoingEcdsa: string;
    outgoingPq: string;
    incomingEcdsa: string;
    incomingPq: string;
  }

  /** The four signatures an honest rotation from `from` to `to` carries, at the vault's current state. */
  async function rotationSigs(v: Contract, from: Holder, to: Holder, nonce: bigint): Promise<RotationSigs> {
    const incoming = await v.credentialOf(to.address, to.handle);
    const incomingTuple = [
      incoming.ecdsaSigner,
      incoming.pqKeyHandle0,
      incoming.pqKeyHandle1,
      incoming.pqKeyBlobHash0,
      incoming.pqKeyBlobHash1,
    ];
    const message = (await v.rotationMessage(incomingTuple, nonce, DEADLINE)) as string;
    const possession = (await v.possessionMessage(incomingTuple, nonce, DEADLINE)) as string;
    return {
      outgoingEcdsa: ecdsaBy(from, message),
      outgoingPq: pqBy(from, message, CTX.rotate),
      incomingEcdsa: ecdsaBy(to, possession),
      incomingPq: pqBy(to, possession, CTX.possession),
    };
  }

  const rotate = (v: Contract, to: Holder, nonce: bigint, s: RotationSigs, gasLimit: bigint = PROBE_GAS) =>
    outcome(
      () =>
        v.rotateCredential(
          to.address,
          to.handle,
          nonce,
          DEADLINE,
          [s.outgoingEcdsa, s.outgoingPq, s.incomingEcdsa, s.incomingPq],
          { gasLimit },
        ),
      v.interface,
    );

  async function spendSigs(v: Contract, by: Holder, amount: bigint, nonce: bigint): Promise<[string, string]> {
    const message = (await v.spendMessage(recipient, amount, nonce, DEADLINE)) as string;
    return [ecdsaBy(by, message), pqBy(by, message, CTX.spend)];
  }
  const spend = (v: Contract, amount: bigint, nonce: bigint, sigs: [string, string]) =>
    outcome(() => v.spend(recipient, amount, nonce, DEADLINE, sigs[0], sigs[1], { gasLimit: PROBE_GAS }), v.interface);

  before(async function () {
    const [from, second] = await accounts();
    signer = await ethers.getSigner(from!);
    recipient = second!;
    const compiled = compileVendoredVerifier();
    const helper = await deployRaw(helperRuntimeHex());
    const deployed = await new ethers.ContractFactory(compiled.abi as never, compiled.bytecode, signer).deploy(
      helper.address,
    );
    await deployed.deploymentTransaction()!.wait();
    verifierAddress = await deployed.getAddress();
    verifier = new ethers.Contract(verifierAddress, compiled.abi as never, signer);
    asset = (await ethers.deployContract("CredentialClosureMockAsset", [], signer)) as unknown as Contract;
    await asset.deploymentTransaction()!.wait();
    A = await holder("A");
    B = await holder("B");
    C = await holder("C");
  });

  describe("the surface", function () {
    it("two state-changing functions, spend and rotateCredential, and no other way to change who authorizes", function () {
      const artifact = JSON.parse(
        fs.readFileSync(
          `${HERE}/artifacts/${HERE}/contracts/VaultPqCredentialClosurePrototype.sol/VaultPqCredentialClosurePrototype.json`,
          "utf8",
        ),
      ) as { abi: { type: string; name?: string; stateMutability?: string }[]; deployedBytecode: string };
      const changing = artifact.abi
        .filter((f) => f.type === "function" && f.stateMutability !== "view" && f.stateMutability !== "pure")
        .map((f) => f.name)
        .sort();
      expect(changing).to.deep.equal(["rotateCredential", "spend"]);
      expect(artifact.abi.some((f) => f.type === "receive" || f.type === "fallback")).to.equal(false);
      const source = fs.readFileSync(`${HERE}/contracts/VaultPqCredentialClosurePrototype.sol`, "utf8");
      expect(source).to.not.match(/delegatecall/i);
      expect(
        [...source.matchAll(/^\s+credential = /gm)].length,
        "the credential is written at construction and by a rotation, nowhere else",
      ).to.equal(2);
    });
  });

  describe("the spend path keeps its check", function () {
    it("spend: ECDSA valid and no ML-DSA-65 signature is refused by the post-quantum check", async function () {
      const v = await deployVault(A);
      const before_ = await snapshot(v);
      const [ecdsa] = await spendSigs(v, A, AMOUNT, 0n);
      expect(await spend(v, AMOUNT, 0n, [ecdsa, "0x"])).to.equal("PqRejected");
      expect(await spend(v, AMOUNT, 0n, [ecdsa, ecdsa])).to.equal("PqRejected");
      expect(await snapshot(v)).to.deep.equal(before_);
    });

    it("spend: both factors of the credential over the whole message move the asset", async function () {
      const v = await deployVault(A);
      const held = (await asset.balanceOf(recipient)) as bigint;
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, A, AMOUNT, 0n))).to.equal(null);
      expect(await asset.balanceOf(recipient)).to.equal(held + AMOUNT);
    });
  });

  describe("a valid rotation", function () {
    it("signed by both factors of the outgoing credential and both of the incoming one: the credential is replaced, the generation advances, and the new one spends", async function () {
      const v = await deployVault(A);
      const before_ = await snapshot(v);
      expect(await rotate(v, B, 0n, await rotationSigs(v, A, B, 0n))).to.equal(null);
      const after = await snapshot(v);
      expect(after.generation).to.equal("1");
      expect(after.credentialNonce).to.equal("1");
      expect(after.credential.startsWith(B.address)).to.equal(true);
      expect(after.credential).to.not.equal(before_.credential);
      expect(after.spendNonce, "the spend nonce is a separate domain").to.equal(before_.spendNonce);
      expect(after.balance, "a rotation moves nothing").to.equal(before_.balance);
      // The incoming credential now holds the vault.
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, B, AMOUNT, 0n))).to.equal(null);
      expect(await asset.balanceOf(await v.getAddress())).to.equal(MINT - AMOUNT);
    });
  });

  describe("classical-only rotation fails", function () {
    let v: Contract;
    let good: RotationSigs;
    let before_: Record<string, string>;
    before(async function () {
      v = await deployVault(A);
    });
    beforeEach(async function () {
      good = await rotationSigs(v, A, B, 0n);
      before_ = await snapshot(v);
    });
    afterEach(async function () {
      expect(await snapshot(v), "credential, generation, nonces and balance unchanged").to.deep.equal(before_);
    });

    it("both ECDSA signatures valid and NO outgoing ML-DSA-65 signature: refused by the outgoing post-quantum check", async function () {
      expect(await rotate(v, B, 0n, { ...good, outgoingPq: "0x" })).to.equal("PqRejected");
      expect(await rotate(v, B, 0n, { ...good, outgoingPq: good.outgoingEcdsa })).to.equal("PqRejected");
    });

    it("the outgoing credential fully valid and NO incoming ML-DSA-65 signature: refused by the incoming post-quantum check", async function () {
      expect(await rotate(v, B, 0n, { ...good, incomingPq: "0x" })).to.equal("IncomingPqRejected");
      expect(await rotate(v, B, 0n, { ...good, incomingPq: good.incomingEcdsa })).to.equal("IncomingPqRejected");
    });

    it("the two ML-DSA-65 signatures valid and either ECDSA signature missing: refused, so each role is hybrid", async function () {
      expect(await rotate(v, B, 0n, { ...good, outgoingEcdsa: "0x" })).to.equal("BadSignature");
      expect(await rotate(v, B, 0n, { ...good, incomingEcdsa: "0x" })).to.equal("BadIncomingSignature");
    });

    it("a bit flipped in either ML-DSA-65 signature: refused", async function () {
      const flip = (sig: string): string => {
        const bytes = ethers.getBytes(sig);
        bytes[100] = bytes[100]! ^ 0x01;
        return ethers.hexlify(bytes);
      };
      expect(await rotate(v, B, 0n, { ...good, outgoingPq: flip(good.outgoingPq) })).to.equal("PqRejected");
      expect(await rotate(v, B, 0n, { ...good, incomingPq: flip(good.incomingPq) })).to.equal("IncomingPqRejected");
    });
  });

  describe("proof of possession of the replacement credential", function () {
    let v: Contract;
    let before_: Record<string, string>;
    before(async function () {
      v = await deployVault(A);
    });
    beforeEach(async function () {
      before_ = await snapshot(v);
    });
    afterEach(async function () {
      expect(await snapshot(v)).to.deep.equal(before_);
    });

    it("the outgoing credential cannot rotate to keys nobody proved: naming B with a possession proof by C is refused, for each factor", async function () {
      const good = await rotationSigs(v, A, B, 0n);
      const incoming = await v.credentialOf(B.address, B.handle);
      const tuple = [
        incoming.ecdsaSigner,
        incoming.pqKeyHandle0,
        incoming.pqKeyHandle1,
        incoming.pqKeyBlobHash0,
        incoming.pqKeyBlobHash1,
      ];
      const possession = (await v.possessionMessage(tuple, 0n, DEADLINE)) as string;
      // C signs B's possession message with its own, real keys.
      expect(await rotate(v, B, 0n, { ...good, incomingPq: pqBy(C, possession, CTX.possession) })).to.equal(
        "IncomingPqRejected",
      );
      expect(await rotate(v, B, 0n, { ...good, incomingEcdsa: ecdsaBy(C, possession) })).to.equal(
        "BadIncomingSignature",
      );
    });

    it("the roles cannot stand in for each other: the outgoing signatures offered as the incoming proof, and the reverse, are refused", async function () {
      const good = await rotationSigs(v, A, B, 0n);
      expect(await rotate(v, B, 0n, { ...good, incomingPq: good.outgoingPq })).to.equal("IncomingPqRejected");
      expect(await rotate(v, B, 0n, { ...good, outgoingPq: good.incomingPq })).to.equal("PqRejected");
      // B signs the ROTATION message (the outgoing role's) with its own key: a real signature, in the wrong role.
      const incoming = await v.credentialOf(B.address, B.handle);
      const tuple = [
        incoming.ecdsaSigner,
        incoming.pqKeyHandle0,
        incoming.pqKeyHandle1,
        incoming.pqKeyBlobHash0,
        incoming.pqKeyBlobHash1,
      ];
      const rotation = (await v.rotationMessage(tuple, 0n, DEADLINE)) as string;
      expect(await rotate(v, B, 0n, { ...good, incomingPq: pqBy(B, rotation, CTX.possession) })).to.equal(
        "IncomingPqRejected",
      );
      // And the right message under the outgoing role's context.
      const possession = (await v.possessionMessage(tuple, 0n, DEADLINE)) as string;
      expect(await rotate(v, B, 0n, { ...good, incomingPq: pqBy(B, possession, CTX.rotate) })).to.equal(
        "IncomingPqRejected",
      );
    });

    it("a possession proof is for one act: B's proof for another vault, or for a rotation to C, is refused here", async function () {
      const twin = await deployVault(A);
      const forTwin = await rotationSigs(twin, A, B, 0n);
      const here = await rotationSigs(v, A, B, 0n);
      expect(await rotate(v, B, 0n, { ...here, incomingPq: forTwin.incomingPq })).to.equal("IncomingPqRejected");
      expect(await rotate(v, B, 0n, { ...here, outgoingPq: forTwin.outgoingPq })).to.equal("PqRejected");
      // The outgoing credential's authorization names the incoming one: its signature for B does not rotate to C.
      const toC = await rotationSigs(v, A, C, 0n);
      expect(await rotate(v, C, 0n, { ...toC, outgoingPq: here.outgoingPq })).to.equal("PqRejected");
    });

    it("a rotation to the credential already in place is refused", async function () {
      expect(await rotate(v, A, 0n, await rotationSigs(v, A, A, 0n))).to.equal("SameCredential");
    });
  });

  describe("superseded authority is invalid", function () {
    it("after A rotates to B: A can neither spend nor rotate, what A signed before the rotation is dead, and each refusal is the binding signature's", async function () {
      const v = await deployVault(A);
      // Signed by A BEFORE the rotation, for the nonces that will still be current after it.
      const presignedSpend = await spendSigs(v, A, AMOUNT, 0n);
      expect(await rotate(v, B, 0n, await rotationSigs(v, A, B, 0n))).to.equal(null);
      const before_ = await snapshot(v);

      // 1. A's pre-signed spend: the nonce is still 0, the signatures were valid when made, and it is refused.
      expect(await spend(v, AMOUNT, 0n, presignedSpend)).to.equal("BadSignature");
      // 2. A signs afresh, for the vault as it now is: refused by the floor, and with B's ECDSA leg by the PQ check.
      const fresh = await spendSigs(v, A, AMOUNT, 0n);
      expect(await spend(v, AMOUNT, 0n, fresh)).to.equal("BadSignature");
      const byB = await spendSigs(v, B, AMOUNT, 0n);
      expect(await spend(v, AMOUNT, 0n, [byB[0], fresh[1]]), "B's ECDSA with A's ML-DSA").to.equal("PqRejected");
      expect(await spend(v, AMOUNT, 0n, [byB[0], presignedSpend[1]]), "B's ECDSA with A's old ML-DSA").to.equal(
        "PqRejected",
      );
      // 3. A cannot rotate the vault back to itself, or on to C.
      expect(await rotate(v, A, 1n, await rotationSigs(v, A, A, 1n))).to.equal("BadSignature");
      expect(await rotate(v, C, 1n, await rotationSigs(v, A, C, 1n))).to.equal("BadSignature");
      const honest = await rotationSigs(v, B, C, 1n);
      const forged = await rotationSigs(v, A, C, 1n);
      expect(
        await rotate(v, C, 1n, { ...honest, outgoingPq: forged.outgoingPq }),
        "B's ECDSA with A's ML-DSA",
      ).to.equal("PqRejected");
      expect(await snapshot(v), "nothing A did changed anything").to.deep.equal(before_);

      // CONTROL: the vault is live under B, for a spend and for a further rotation.
      expect(await spend(v, AMOUNT, 0n, byB)).to.equal(null);
      expect(await rotate(v, C, 1n, honest)).to.equal(null);
      expect((await snapshot(v)).generation).to.equal("2");
    });

    it("a rotation authorization is good once: replayed after it took effect, it is refused, and under the next nonce the old signatures are refused by the generation they name", async function () {
      const v = await deployVault(A);
      const sigs = await rotationSigs(v, A, B, 0n);
      expect(await rotate(v, B, 0n, sigs)).to.equal(null);
      expect(await rotate(v, B, 0n, sigs)).to.equal("BadNonce");
      const before_ = await snapshot(v);
      // B rotates to C honestly signed, except that the outgoing ML-DSA signature is the one A made at generation 0.
      const next = await rotationSigs(v, B, C, 1n);
      expect(await rotate(v, C, 1n, { ...next, outgoingPq: sigs.outgoingPq })).to.equal("PqRejected");
      expect(await rotate(v, C, 1n, { ...next, incomingPq: sigs.incomingPq })).to.equal("IncomingPqRejected");
      expect(await snapshot(v)).to.deep.equal(before_);
    });
  });

  describe("fail closed, and what it costs", function () {
    it("MEASURED: a rotation verifies two ML-DSA-65 signatures; its gas, the least limit it completes under, and that less than that changes nothing", async function () {
      const v = await deployVault(A);
      const sigs = await rotationSigs(v, A, B, 0n);
      const data = v.interface.encodeFunctionData("rotateCredential", [
        B.address,
        B.handle,
        0n,
        DEADLINE,
        [sigs.outgoingEcdsa, sigs.outgoingPq, sigs.incomingEcdsa, sigs.incomingPq],
      ]);
      const completes = async (gas: number): Promise<boolean> => {
        try {
          await ethers.provider.call({ to: await v.getAddress(), data, gasLimit: gas, from: signer.address });
          return true;
        } catch {
          return false;
        }
      };
      let low = 21_000;
      let high = 8_000_000;
      expect(await completes(high)).to.equal(true);
      while (high - low > 1) {
        const mid = (low + high) >> 1;
        if (await completes(mid)) high = mid;
        else low = mid;
      }
      const before_ = await snapshot(v);
      expect(await rotate(v, B, 0n, sigs, BigInt(low)), "one below the least limit").to.not.equal(null);
      expect(await snapshot(v)).to.deep.equal(before_);
      const tx = await v.rotateCredential(B.address, B.handle, 0n, DEADLINE, [
        sigs.outgoingEcdsa,
        sigs.outgoingPq,
        sigs.incomingEcdsa,
        sigs.incomingPq,
      ]);
      const receipt = await tx.wait();
      const spendTx = await v.spend(recipient, UNIT, 0n, DEADLINE, ...(await spendSigs(v, B, UNIT, 0n)));
      const artifact = JSON.parse(
        fs.readFileSync(
          `${HERE}/artifacts/${HERE}/contracts/VaultPqCredentialClosurePrototype.sol/VaultPqCredentialClosurePrototype.json`,
          "utf8",
        ),
      ) as { deployedBytecode: string };
      const measured = {
        _WARNING:
          "EXPERIMENTAL. Measured on a local simulated EVM (Hardhat EDR, Osaka rules). Not a cost claim for any network; Base costs are not measured.",
        schema: "gen2-pq-credential-closure/measurements.v1",
        rotateCredential: {
          mlDsa65VerificationsPerCall: 2,
          gasUsed: Number(receipt!.gasUsed),
          leastGasLimitThatCompletes: high,
          calldataBytes: (data.length - 2) / 2,
        },
        spend: { mlDsa65VerificationsPerCall: 1, gasUsed: Number((await spendTx.wait())!.gasUsed) },
        limits: {
          eip7825TransactionGasCap: TX_GAS_CAP,
          headroomUnderTheCapForARotation: TX_GAS_CAP - high,
          closureRuntimeBytes: (artifact.deployedBytecode.length - 2) / 2,
          eip170CodeSizeLimit: 24_576,
        },
      };
      expect(high).to.be.lessThan(TX_GAS_CAP);
      console.log("      " + JSON.stringify(measured.rotateCredential));
      console.log("      " + JSON.stringify(measured.limits));
      const text = JSON.stringify(measured, null, 2) + "\n";
      try {
        fs.writeFileSync(MEASUREMENTS_PATH, text, { flag: "wx" });
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
      }
      expect(fs.readFileSync(MEASUREMENTS_PATH, "utf8").split("\r\n").join("\n"), "the committed record").to.equal(
        text,
      );
    });
  });

  describe("a verifier that reverts, and one that answers false, refuse alike and change nothing", function () {
    // The pinned verifier says no in two ways. To a signature of the right length that does not verify it ANSWERS
    // false. To a signature of any other length it REVERTS, where FIPS 204 section 3.6.2 asks an implementation that
    // can take such a length to return false. Both must end in the same refusal, with nothing changed. The WalletWall
    // Quantum Lab measured the two behaviours on this verifier's bytes; see the README. This is about the closure's
    // handling of them, which that evidence does not cover.
    let v: Contract;
    let good: RotationSigs;
    let before_: Record<string, string>;
    const short = (sig: string): string => ethers.dataSlice(sig, 0, ethers.dataLength(sig) - 1);
    const long = (sig: string): string => ethers.concat([sig, "0x00"]);
    const flipped = (sig: string): string => {
      const bytes = ethers.getBytes(sig);
      bytes[100] = bytes[100]! ^ 0x01;
      return ethers.hexlify(bytes);
    };
    /** What the verifier itself does with one signature: "true", "false", or "reverts". */
    const verifierSays = async (h: Holder, message: string, sig: string, context: string): Promise<string> => {
      try {
        const ok = (await verifier["verify(bytes,bytes,bytes,bytes)"].staticCall(
          h.handle,
          message,
          sig,
          utf8(context),
        )) as boolean;
        return ok ? "true" : "false";
      } catch {
        return "reverts";
      }
    };

    before(async function () {
      v = await deployVault(A);
      good = await rotationSigs(v, A, B, 0n);
    });
    beforeEach(async function () {
      before_ = await snapshot(v);
    });
    afterEach(async function () {
      expect(await snapshot(v), "a refusal changes nothing").to.deep.equal(before_);
    });

    it("the source states the lengths the encoder produces: a 332-byte head, a 444-byte spend message, 496-byte rotation and possession messages", async function () {
      const incoming = await v.credentialOf(B.address, B.handle);
      const tuple = [
        incoming.ecdsaSigner,
        incoming.pqKeyHandle0,
        incoming.pqKeyHandle1,
        incoming.pqKeyBlobHash0,
        incoming.pqKeyBlobHash1,
      ];
      const measured = {
        spend: ethers.dataLength((await v.spendMessage(recipient, AMOUNT, 0n, DEADLINE)) as string),
        rotation: ethers.dataLength((await v.rotationMessage(tuple, 0n, DEADLINE)) as string),
        possession: ethers.dataLength((await v.possessionMessage(tuple, 0n, DEADLINE)) as string),
      };
      expect(measured).to.deep.equal({ spend: 444, rotation: 496, possession: 496 });
      // every message is the head, then its own fields: 20 + 20 + 32 + 32 + 8 for a spend, a 124-byte credential and 32 + 8 for the others
      const head = measured.spend - 112;
      expect(head).to.equal(332);
      expect(measured.rotation - 124 - 40).to.equal(head);
      const source = fs.readFileSync(`${HERE}/contracts/VaultPqCredentialClosurePrototype.sol`, "utf8");
      const stated = [...source.matchAll(/(?<![\d,])(\d+)[ -]bytes?\b/g)]
        .map((m) => Number(m[1]))
        .filter((n) => n > 100);
      expect(stated, "every length the source states").to.deep.equal([
        head,
        measured.spend,
        measured.rotation,
        measured.possession,
      ]);
    });

    it("the verifier itself: false for a signature of the right length that does not verify, a revert for any other length", async function () {
      const message = (await v.spendMessage(recipient, AMOUNT, 0n, DEADLINE)) as string;
      const [, pq] = await spendSigs(v, A, AMOUNT, 0n);
      expect(await verifierSays(A, message, pq, CTX.spend), "control: the real signature").to.equal("true");
      expect(await verifierSays(A, message, flipped(pq), CTX.spend)).to.equal("false");
      expect(await verifierSays(A, message, pq, CTX.rotate), "another context").to.equal("false");
      expect(await verifierSays(A, message, short(pq), CTX.spend)).to.equal("reverts");
      expect(await verifierSays(A, message, long(pq), CTX.spend)).to.equal("reverts");
      expect(await verifierSays(A, message, "0x", CTX.spend)).to.equal("reverts");
    });

    it("spend: whichever way the verifier says no, the refusal is PqRejected", async function () {
      const [ecdsa, pq] = await spendSigs(v, A, AMOUNT, 0n);
      for (const [name, bad] of [
        ["answers false", flipped(pq)],
        ["reverts, one byte short", short(pq)],
        ["reverts, one byte long", long(pq)],
        ["reverts, empty", "0x"],
      ] as const) {
        expect(await spend(v, AMOUNT, 0n, [ecdsa, bad]), name).to.equal("PqRejected");
      }
    });

    it("rotation: whichever way the verifier says no, each leg is refused by its own check", async function () {
      for (const [name, change] of [
        ["answers false", flipped],
        ["reverts, one byte short", short],
        ["reverts, one byte long", long],
      ] as const) {
        expect(await rotate(v, B, 0n, { ...good, outgoingPq: change(good.outgoingPq) }), `outgoing ${name}`).to.equal(
          "PqRejected",
        );
        expect(await rotate(v, B, 0n, { ...good, incomingPq: change(good.incomingPq) }), `incoming ${name}`).to.equal(
          "IncomingPqRejected",
        );
      }
    });

    it("a closure whose named verifier reverts, answers false, or answers anything but exactly true refuses both functions", async function () {
      const substitutes: [string, string][] = [
        ["always reverts", "0x60006000fd"],
        ["always answers false", "0x600060005260206000f3"],
        ["answers 2, which is not true", "0x600260005260206000f3"],
        ["answers true in 31 bytes", "0x6001600052601f6000f3"],
        ["answers true in 64 bytes", "0x600160005260406000f3"],
        ["succeeds and answers nothing", "0x00"],
      ];
      for (const [name, code] of substitutes) {
        const stub = await deployRaw(code);
        const hollow = (await ethers.deployContract(
          "VaultPqCredentialClosurePrototype",
          [await asset.getAddress(), A.address, stub.address, A.handle],
          signer,
        )) as unknown as Contract;
        await hollow.deploymentTransaction()!.wait();
        await (await asset.mint(await hollow.getAddress(), MINT)).wait();
        const at = await snapshot(hollow);
        // real, valid signatures by the right keys over this instance's own messages: only the verifier's answer differs
        expect(await spend(hollow, AMOUNT, 0n, await spendSigs(hollow, A, AMOUNT, 0n)), `${name}: spend`).to.equal(
          "PqRejected",
        );
        expect(await rotate(hollow, B, 0n, await rotationSigs(hollow, A, B, 0n)), `${name}: rotation`).to.equal(
          "PqRejected",
        );
        expect(await snapshot(hollow), `${name}: nothing changed`).to.deep.equal(at);
      }
    });

    it("CONTROL: the same vault, untouched by every refusal above, still accepts the honest rotation", async function () {
      expect(await rotate(v, B, 0n, good)).to.equal(null);
      before_ = await snapshot(v);
      expect(before_.generation).to.equal("1");
    });
  });
});

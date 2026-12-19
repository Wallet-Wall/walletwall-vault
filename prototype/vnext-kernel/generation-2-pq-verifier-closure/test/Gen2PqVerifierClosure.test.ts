/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION. NOT AUDITED. NO DEPLOYMENT. NOT A KERNEL CANDIDATE.
 *
 * VERIFIER REPLACEMENT UNDER HYBRID AUTHORIZATION, WITH NO DOWNGRADE.
 * contracts/VaultPqVerifierClosurePrototype.sol has two state-changing functions, `spend` and `replaceVerifier`. On a
 * local simulated EVM, with several deployments of the verifier spike's pinned ML-DSA-65 verifier, this suite shows:
 *
 *   - a replacement authorized by the credential's ECDSA key, its ML-DSA-65 key under the verifier IN PLACE, and its
 *     ML-DSA-65 key under the INCOMING verifier succeeds, and the credential spends under the new verifier;
 *   - classical-only replacement fails, at either verifier;
 *   - NO DOWNGRADE: a verifier whose code is not one of the hashes fixed at birth is refused EVEN WHEN THE CREDENTIAL
 *     FULLY AUTHORIZES IT, a verifier that answers true to everything included;
 *   - the key does not change, a replaced verifier cannot be returned to, and everything signed under the superseded
 *     verifier is dead;
 *   - a vault whose verifier is dead CANNOT replace it by this path. That limit is shown, not hidden.
 *
 * WHAT IT DOES NOT ESTABLISH. That any admissible verifier is sound: admissibility here is "the code hash was named
 * at birth", and the ablation shows a vault is worth exactly what that set is. The spend closure's list is unchanged:
 * unreviewed verifier, unchecked key expansion (PQR-9), unsigned genesis, 256-bit code identities. It meets no
 * admission row and changes no verdict.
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

const HERE = "prototype/vnext-kernel/generation-2-pq-verifier-closure";
const CONTRACT = "VaultPqVerifierClosurePrototype";
const SOURCE = `${HERE}/contracts/${CONTRACT}.sol`;
const ARTIFACT = `${HERE}/artifacts/${HERE}/contracts/${CONTRACT}.sol/${CONTRACT}.json`;
const MEASUREMENTS_PATH = `${HERE}/MEASUREMENTS.json`;
const CTX = {
  spend: "WalletWall/Gen2/verifier-closure/1/spend/ML-DSA-65/pure",
  replace: "WalletWall/Gen2/verifier-closure/1/replace/outgoing-verifier/ML-DSA-65/pure",
  continuity: "WalletWall/Gen2/verifier-closure/1/replace/incoming-verifier/ML-DSA-65/pure",
};
const ECDSA_TAG = "WalletWall/Gen2/verifier-closure/1/ECDSA-leg";
const UNIT = 1_000_000n;
const MINT = 100_000n * UNIT;
const AMOUNT = 250n * UNIT;
const DEADLINE = 4_000_000_000n;
const PROBE_GAS = 12_000_000n;
const TX_GAS_CAP = 16_777_216;
const ZERO_HASH = ethers.ZeroHash;
/** Runtime code that answers the 32-byte word 1 to every call: a verifier that accepts everything. */
const ALWAYS_TRUE = "0x600160005260206000f3";
/** Runtime code that reverts on every call: a verifier that is dead. */
const ALWAYS_REVERTS = "0x60006000fd";

type Contract = InstanceType<typeof ethers.Contract>;
const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);

/** One deployment of a verifier, and the handle each holder's key is published under there. */
interface Verifier {
  name: string;
  address: string;
  codeHash: string;
  contract: Contract | null;
  handles: Record<string, string>;
}
interface Holder {
  name: string;
  ecdsa: ethers.SigningKey;
  address: string;
  pqSecret: Uint8Array;
  pqPublic: Uint8Array;
}
interface ReplacementSigs {
  ecdsa: string;
  outgoingPq: string;
  incomingPq: string;
}

describe("Generation-2 post-quantum verifier closure — replacement under hybrid authorization, and no downgrade", function () {
  this.timeout(1_800_000);

  let signer: Awaited<ReturnType<typeof ethers.getSigner>>;
  let asset: Contract;
  let recipient: string;
  let A: Holder; // the credential
  let B: Holder; // another holder with real keys
  let V1: Verifier; // the verifier at birth
  let V2: Verifier; // a second deployment of the same code
  let V2b: Verifier; // a third deployment of the same code
  let ALT: Verifier; // the pinned verifier built over another helper: genuine, and possibly another code hash
  let TRUE_: Verifier; // answers true to everything
  let DEAD: Verifier; // reverts on everything

  function holder(name: string): Holder {
    const ecdsa = new ethers.SigningKey(ethers.id(`pq-verifier-closure/${name}/ecdsa`));
    const keys = ml_dsa65.keygen(unhex(ethers.id(`pq-verifier-closure/${name}/ml-dsa-65`)));
    return { name, ecdsa, address: ethers.computeAddress(ecdsa.publicKey), pqSecret: keys.secretKey, pqPublic: keys.publicKey };
  }

  const codeHashOf = async (address: string): Promise<string> => ethers.keccak256(await ethers.provider.getCode(address));

  async function realVerifier(name: string, helperAddress: string, holders: Holder[]): Promise<Verifier> {
    const compiled = compileVendoredVerifier();
    const deployed = await new ethers.ContractFactory(compiled.abi as never, compiled.bytecode, signer).deploy(helperAddress);
    await deployed.deploymentTransaction()!.wait();
    const address = await deployed.getAddress();
    const contract = new ethers.Contract(address, compiled.abi as never, signer);
    const handles: Record<string, string> = {};
    for (const h of holders) {
      const blob = expandToBlob(hex(h.pqPublic));
      handles[h.name] = (await contract.setKey.staticCall(blob)) as string;
      await (await contract.setKey(blob)).wait();
    }
    return { name, address, codeHash: await codeHashOf(address), contract, handles };
  }
  async function stubVerifier(name: string, runtime: string, borrowHandlesFrom: Verifier): Promise<Verifier> {
    const stub = await deployRaw(runtime);
    // A stub publishes no key. The credential's blobs exist already, so their handle is offered to it as it is.
    return { name, address: stub.address, codeHash: await codeHashOf(stub.address), contract: null, handles: borrowHandlesFrom.handles };
  }

  const ecdsaBy = (h: Holder, message: string): string =>
    h.ecdsa.sign(ethers.keccak256(ethers.concat([ethers.toUtf8Bytes(ECDSA_TAG), message]))).serialized;
  const pqBy = (h: Holder, message: string, context: string): string =>
    with0x(hex(ml_dsa65.sign(unhex(message), h.pqSecret, { extraEntropy: false, context: utf8(context) })));

  async function deployVault(birth: Verifier = V1, alternate: string = ZERO_HASH, first: Holder = A): Promise<Contract> {
    const v = await ethers.deployContract(CONTRACT, [await asset.getAddress(), first.address, birth.address, birth.handles[first.name]!, alternate], signer);
    await v.deploymentTransaction()!.wait();
    await (await asset.mint(await v.getAddress(), MINT)).wait();
    return v as unknown as Contract;
  }

  /** The error a refused call died with, or null when it settled. */
  async function outcome(send: () => Promise<{ wait: () => Promise<unknown> }>, iface: ethers.Interface): Promise<string | null> {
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
      verifier: (await v.pqVerifier()) as string,
      verifierCodeHash: (await v.pqVerifierCodeHash()) as string,
      verifierGeneration: String(await v.verifierGeneration()),
      credential: [c.ecdsaSigner, c.pqKeyHandle0, c.pqKeyHandle1, c.pqKeyBlobHash0, c.pqKeyBlobHash1].join("/"),
      spendNonce: String(await v.spendNonce()),
      verifierNonce: String(await v.verifierNonce()),
      balance: String(await asset.balanceOf(await v.getAddress())),
    };
  };

  /** What an honest replacement to `to` carries, signed by `by` and naming `by`'s handle there (or `handle`). */
  async function replacementSigs(v: Contract, by: Holder, to: Verifier, nonce: bigint, handle: string = to.handles[by.name]!): Promise<ReplacementSigs> {
    const message = (await v.replacementMessage(to.address, handle, nonce, DEADLINE)) as string;
    const continuity = (await v.continuityMessage(to.address, handle, nonce, DEADLINE)) as string;
    return { ecdsa: ecdsaBy(by, message), outgoingPq: pqBy(by, message, CTX.replace), incomingPq: pqBy(by, continuity, CTX.continuity) };
  }
  const replacementCall = (to: Verifier, handle: string, nonce: bigint, s: ReplacementSigs): unknown[] => [
    to.address,
    handle,
    nonce,
    DEADLINE,
    [s.ecdsa, s.outgoingPq, s.incomingPq],
  ];
  const replace = (v: Contract, to: Verifier, nonce: bigint, s: ReplacementSigs, handle: string = to.handles.A!, gasLimit: bigint = PROBE_GAS) =>
    outcome(() => v.replaceVerifier(...replacementCall(to, handle, nonce, s), { gasLimit }), v.interface);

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
    asset = (await ethers.deployContract("VerifierClosureMockAsset", [], signer)) as unknown as Contract;
    await asset.deploymentTransaction()!.wait();
    A = holder("A");
    B = holder("B");
    const helper = await deployRaw(helperRuntimeHex());
    const otherHelper = await deployRaw(helperRuntimeHex());
    V1 = await realVerifier("V1", helper.address, [A, B]);
    V2 = await realVerifier("V2", helper.address, [A, B]);
    V2b = await realVerifier("V2b", helper.address, [A, B]);
    ALT = await realVerifier("ALT", otherHelper.address, [A, B]);
    TRUE_ = await stubVerifier("always-true", ALWAYS_TRUE, V1);
    DEAD = await stubVerifier("always-reverts", ALWAYS_REVERTS, V1);
  });

  describe("the surface, and what the verifiers here are", function () {
    it("two state-changing functions; the verifier is written at birth and by a replacement, and the admissible set by nothing", function () {
      const artifact = JSON.parse(fs.readFileSync(ARTIFACT, "utf8")) as {
        abi: { type: string; name?: string; stateMutability?: string }[];
      };
      const changing = artifact.abi
        .filter((f) => f.type === "function" && f.stateMutability !== "view" && f.stateMutability !== "pure")
        .map((f) => f.name)
        .sort();
      expect(changing).to.deep.equal(["replaceVerifier", "spend"]);
      expect(artifact.abi.some((f) => f.type === "receive" || f.type === "fallback")).to.equal(false);
      const source = fs.readFileSync(SOURCE, "utf8");
      expect(source).to.not.match(/delegatecall/i);
      expect([...source.matchAll(/^\s+pqVerifier = /gm)].length, "the verifier: at birth and by a replacement").to.equal(2);
      expect(source).to.match(/bytes32 public immutable admissibleVerifierCodeHash0;/);
      expect(source).to.match(/bytes32 public immutable admissibleVerifierCodeHash1;/);
      expect([...source.matchAll(/^\s+admissibleVerifierCodeHash[01] = /gm)].length, "each admissible hash is assigned once, in the constructor").to.equal(2);
    });

    it("deployments of the pinned verifier share one runtime code hash at different addresses, and one key published under each has blobs of the same code", async function () {
      expect(new Set([V1.address, V2.address, V2b.address, ALT.address]).size).to.equal(4);
      expect(V2.codeHash, "same code, same helper").to.equal(V1.codeHash);
      expect(V2b.codeHash).to.equal(V1.codeHash);
      expect(TRUE_.codeHash).to.not.equal(V1.codeHash);
      expect(DEAD.codeHash).to.not.equal(V1.codeHash);
      const v = await deployVault();
      const underV1 = await v.credentialOf(V1.handles.A!);
      const underV2 = await v.credentialOf(V2.handles.A!);
      expect(V2.handles.A, "a different handle").to.not.equal(V1.handles.A);
      expect([underV2.pqKeyBlobHash0, underV2.pqKeyBlobHash1], "the same expanded key").to.deep.equal([underV1.pqKeyBlobHash0, underV1.pqKeyBlobHash1]);
      const other = await v.credentialOf(V2.handles.B!);
      expect([other.pqKeyBlobHash0, other.pqKeyBlobHash1], "another holder's key is another key").to.not.deep.equal([
        underV1.pqKeyBlobHash0,
        underV1.pqKeyBlobHash1,
      ]);
      expect(await v.isAdmissibleCodeHash(V1.codeHash)).to.equal(true);
      expect(await v.isAdmissibleCodeHash(TRUE_.codeHash)).to.equal(false);
      expect(await v.isAdmissibleCodeHash(ZERO_HASH), "zero is never admissible, though the alternate slot holds it").to.equal(false);
    });
  });

  describe("the spend path keeps its check", function () {
    it("spend: ECDSA valid and no ML-DSA-65 signature is refused by the post-quantum check", async function () {
      const v = await deployVault();
      const before_ = await snapshot(v);
      const [ecdsa] = await spendSigs(v, A, AMOUNT, 0n);
      expect(await spend(v, AMOUNT, 0n, [ecdsa, "0x"])).to.equal("PqRejected");
      expect(await spend(v, AMOUNT, 0n, [ecdsa, ecdsa])).to.equal("PqRejected");
      expect(await snapshot(v)).to.deep.equal(before_);
    });

    it("spend: both factors of the credential over the whole message move the asset", async function () {
      const v = await deployVault();
      const held = (await asset.balanceOf(recipient)) as bigint;
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, A, AMOUNT, 0n))).to.equal(null);
      expect(await asset.balanceOf(recipient)).to.equal(held + AMOUNT);
    });
  });

  describe("a valid replacement", function () {
    it("the credential's ECDSA signature, its ML-DSA-65 signature under the verifier in place and its ML-DSA-65 signature under the incoming verifier: the verifier is replaced, its generation advances, and the credential spends under the new one", async function () {
      const v = await deployVault();
      const before_ = await snapshot(v);
      // Signed under the first verifier while it was in place, for after.
      const preSigned = await spendSigs(v, A, AMOUNT, 0n);
      expect(await replace(v, V2, 0n, await replacementSigs(v, A, V2, 0n))).to.equal(null);
      const after = await snapshot(v);
      expect(after.verifier).to.equal(V2.address);
      expect(after.verifierCodeHash, "the same implementation").to.equal(before_.verifierCodeHash);
      expect(after.verifierGeneration).to.equal("1");
      expect(after.verifierNonce).to.equal("1");
      expect(after.credential.split("/")[0], "the same ECDSA key").to.equal(A.address);
      expect(after.credential.split("/").slice(3), "the same ML-DSA-65 key, by its blobs' code").to.deep.equal(before_.credential.split("/").slice(3));
      expect(after.credential.split("/").slice(1, 3), "under the handle it has at the new verifier").to.not.deep.equal(before_.credential.split("/").slice(1, 3));
      expect(after.spendNonce, "a separate nonce domain").to.equal(before_.spendNonce);
      expect(after.balance, "a replacement moves nothing").to.equal(before_.balance);
      expect(await v.retiredVerifier(V1.address)).to.equal(true);

      // Everything signed under the superseded verifier is dead.
      expect(await spend(v, AMOUNT, 0n, preSigned), "pre-signed").to.equal("BadSignature");
      const fresh = await spendSigs(v, A, AMOUNT, 0n);
      expect(await spend(v, AMOUNT, 0n, [fresh[0], preSigned[1]]), "its ML-DSA-65 signature, beside a fresh ECDSA one").to.equal("PqRejected");
      expect(await snapshot(v)).to.deep.equal(after);

      // The credential holds the vault under the new verifier.
      expect(await spend(v, AMOUNT, 0n, fresh)).to.equal(null);
      expect(await asset.balanceOf(await v.getAddress())).to.equal(MINT - AMOUNT);
    });
  });

  describe("replacement: what is refused", function () {
    let v: Contract;
    let other: Contract;
    let good: ReplacementSigs;
    let before_: Record<string, string>;
    before(async function () {
      v = await deployVault();
      other = await deployVault();
    });
    beforeEach(async function () {
      good = await replacementSigs(v, A, V2, 0n);
      before_ = await snapshot(v);
    });
    afterEach(async function () {
      expect(await snapshot(v), "verifier, generation, credential, nonces and balance unchanged").to.deep.equal(before_);
    });

    it("replaceVerifier: the ECDSA signature valid and NO ML-DSA-65 signature under the verifier in place is refused by the post-quantum check", async function () {
      expect(await replace(v, V2, 0n, { ...good, outgoingPq: "0x" })).to.equal("PqRejected");
      expect(await replace(v, V2, 0n, { ...good, outgoingPq: good.ecdsa })).to.equal("PqRejected");
      // The signature made for the incoming verifier is not the authorization under the one in place.
      expect(await replace(v, V2, 0n, { ...good, outgoingPq: good.incomingPq })).to.equal("PqRejected");
    });

    it("the authorization fully valid and NO ML-DSA-65 signature under the incoming verifier: refused by the continuity check", async function () {
      expect(await replace(v, V2, 0n, { ...good, incomingPq: "0x" })).to.equal("IncomingPqRejected");
      expect(await replace(v, V2, 0n, { ...good, incomingPq: good.outgoingPq }), "the authorization, offered as continuity").to.equal("IncomingPqRejected");
      const continuity = (await v.continuityMessage(V2.address, V2.handles.A!, 0n, DEADLINE)) as string;
      expect(await replace(v, V2, 0n, { ...good, incomingPq: pqBy(A, continuity, CTX.replace) }), "under the other context").to.equal("IncomingPqRejected");
      expect(await replace(v, V2, 0n, { ...good, incomingPq: pqBy(B, continuity, CTX.continuity) }), "by another holder's key").to.equal("IncomingPqRejected");
    });

    it("both ML-DSA-65 signatures valid and the ECDSA signature missing, or another holder's: refused, so the authorization is hybrid", async function () {
      expect(await replace(v, V2, 0n, { ...good, ecdsa: "0x" })).to.equal("BadSignature");
      const message = (await v.replacementMessage(V2.address, V2.handles.A!, 0n, DEADLINE)) as string;
      expect(await replace(v, V2, 0n, { ...good, ecdsa: ecdsaBy(B, message) })).to.equal("BadSignature");
    });

    it("the key does not change: a replacement that names another holder's key at the incoming verifier is refused before any signature is read", async function () {
      const sigs = await replacementSigs(v, A, V2, 0n, V2.handles.B!);
      expect(await replace(v, V2, 0n, sigs, V2.handles.B!)).to.equal("KeyChanged");
      // Even with that other holder's own continuity signature, which the incoming verifier would accept.
      const continuity = (await v.continuityMessage(V2.address, V2.handles.B!, 0n, DEADLINE)) as string;
      expect(await replace(v, V2, 0n, { ...sigs, incomingPq: pqBy(B, continuity, CTX.continuity) }, V2.handles.B!)).to.equal("KeyChanged");
    });

    it("an authorization is for one incoming verifier, one vault and one nonce", async function () {
      // For another deployment of the very same code.
      const forV2b = await replacementSigs(v, A, V2b, 0n);
      expect(await replace(v, V2b, 0n, good), "V2's authorization, offered for V2b").to.equal("BadSignature");
      expect(await replace(v, V2b, 0n, { ...forV2b, outgoingPq: good.outgoingPq }), "with the ECDSA leg re-signed").to.equal("PqRejected");
      expect(await replace(v, V2b, 0n, { ...forV2b, incomingPq: good.incomingPq }), "V2's continuity, offered for V2b").to.equal("IncomingPqRejected");
      // For another vault with the same credential and verifier.
      const elsewhere = await replacementSigs(other, A, V2, 0n);
      expect(await replace(v, V2, 0n, elsewhere)).to.equal("BadSignature");
      expect(await replace(v, V2, 0n, { ...good, outgoingPq: elsewhere.outgoingPq })).to.equal("PqRejected");
      expect(await replace(v, V2, 0n, { ...good, incomingPq: elsewhere.incomingPq })).to.equal("IncomingPqRejected");
      expect(await replace(v, V2, 1n, await replacementSigs(v, A, V2, 1n)), "a nonce that is not the next").to.equal("BadNonce");
      expect(await replace(v, V1, 0n, await replacementSigs(v, A, V1, 0n)), "the verifier already in place").to.equal("SameVerifier");
    });
  });

  describe("no downgrade: admissibility is read from the incoming verifier's code, and no signature widens it", function () {
    it("a verifier that answers true to everything is refused though the credential fully authorizes it", async function () {
      const v = await deployVault();
      const before_ = await snapshot(v);
      // Everything the credential can sign, it has signed: for this verifier, at this nonce, with both factors.
      const sigs = await replacementSigs(v, A, TRUE_, 0n);
      expect(await replace(v, TRUE_, 0n, sigs)).to.equal("VerifierNotAdmissible");
      // The stub would have accepted any continuity signature at all. It is never asked.
      expect(await replace(v, TRUE_, 0n, { ...sigs, incomingPq: "0x" })).to.equal("VerifierNotAdmissible");
      expect(await snapshot(v)).to.deep.equal(before_);
    });

    it("a dead verifier, and an address with no code, are refused the same way", async function () {
      const v = await deployVault();
      const before_ = await snapshot(v);
      expect(await replace(v, DEAD, 0n, await replacementSigs(v, A, DEAD, 0n))).to.equal("VerifierNotAdmissible");
      const empty: Verifier = { name: "no code", address: recipient, codeHash: ZERO_HASH, contract: null, handles: V1.handles };
      expect(await replace(v, empty, 0n, await replacementSigs(v, A, empty, 0n))).to.equal("NoCode");
      expect(await snapshot(v)).to.deep.equal(before_);
    });

    it("the set is the vault's, fixed at birth: the pinned verifier built over another helper is admissible only where its code hash was named", async function () {
      if (ALT.codeHash === V1.codeHash) this.skip(); // the helper is not part of the verifier's runtime code here
      const narrow = await deployVault(V1, ZERO_HASH);
      expect(await replace(narrow, ALT, 0n, await replacementSigs(narrow, A, ALT, 0n))).to.equal("VerifierNotAdmissible");
      const wide = await deployVault(V1, ALT.codeHash);
      expect(await wide.admissibleVerifierCodeHash1()).to.equal(ALT.codeHash);
      expect(await replace(wide, ALT, 0n, await replacementSigs(wide, A, ALT, 0n))).to.equal(null);
      expect((await snapshot(wide)).verifierCodeHash).to.equal(ALT.codeHash);
      expect(await spend(wide, AMOUNT, 0n, await spendSigs(wide, A, AMOUNT, 0n)), "and the credential spends under it").to.equal(null);
    });

    it("ABLATION: a vault born with the always-true verifier's code hash in its admissible set moves to it and then spends on ECDSA alone, so the set is the whole defence", async function () {
      const hollow = await deployVault(V1, TRUE_.codeHash);
      const sigs = await replacementSigs(hollow, A, TRUE_, 0n);
      expect(await replace(hollow, TRUE_, 0n, { ...sigs, incomingPq: "0x" }), "no continuity signature, and it settles").to.equal(null);
      const [ecdsa] = await spendSigs(hollow, A, AMOUNT, 0n);
      expect(await spend(hollow, AMOUNT, 0n, [ecdsa, "0x"]), "and now a spend needs no second signature").to.equal(null);
      // Which is the trust model's first line, executed: genesis is unsigned, and genesis names the admissible set.
    });
  });

  describe("no return, and what a dead verifier means", function () {
    it("a replaced verifier is never admissible again at that address, though its code still is at another", async function () {
      const v = await deployVault();
      expect(await replace(v, V2, 0n, await replacementSigs(v, A, V2, 0n))).to.equal(null);
      const before_ = await snapshot(v);
      // Fully authorized under V2, with continuity proved under V1, whose code hash is admissible.
      expect(await replace(v, V1, 1n, await replacementSigs(v, A, V1, 1n))).to.equal("VerifierRetired");
      expect(await snapshot(v)).to.deep.equal(before_);
      expect(await replace(v, V2b, 1n, await replacementSigs(v, A, V2b, 1n)), "another deployment of the same code").to.equal(null);
      expect(await v.retiredVerifier(V2.address)).to.equal(true);
      expect((await snapshot(v)).verifierGeneration).to.equal("2");
    });

    it("a vault whose verifier is dead cannot replace it by this path: the replacement needs the yes of the verifier in place", async function () {
      // Born over a verifier that reverts on everything, with the pinned verifier's code named as the alternate.
      const stranded = await deployVault(DEAD, V1.codeHash);
      const before_ = await snapshot(stranded);
      const sigs = await replacementSigs(stranded, A, V1, 0n);
      expect(await replace(stranded, V1, 0n, sigs), "to an admissible, working verifier, fully signed").to.equal("PqRejected");
      expect(await spend(stranded, AMOUNT, 0n, await spendSigs(stranded, A, AMOUNT, 0n)), "and it cannot spend").to.equal("PqRejected");
      expect(await snapshot(stranded)).to.deep.equal(before_);
      // No path here gets this vault out. On the kernels a recovery carries a replacement verifier; none is built here.
    });
  });

  describe("a verifier that reverts, and one that answers false, refuse alike and change nothing", function () {
    const short = (sig: string): string => ethers.dataSlice(sig, 0, ethers.dataLength(sig) - 1);
    const long = (sig: string): string => ethers.concat([sig, "0x00"]);
    const flipped = (sig: string): string => {
      const bytes = ethers.getBytes(sig);
      bytes[100] = bytes[100]! ^ 0x01;
      return ethers.hexlify(bytes);
    };
    const verifierSays = async (at_: Verifier, message: string, sig: string, context: string): Promise<string> => {
      try {
        return (await at_.contract!["verify(bytes,bytes,bytes,bytes)"].staticCall(at_.handles.A!, message, sig, utf8(context))) ? "true" : "false";
      } catch {
        return "reverts";
      }
    };
    const WAYS = [
      ["answers false", flipped, "false"],
      ["reverts, one byte short", short, "reverts"],
      ["reverts, one byte long", long, "reverts"],
      ["reverts, empty", () => "0x", "reverts"],
    ] as const;

    it("the source states the lengths the encoder produces: a 332-byte head, a 444-byte spend message, a 464-byte replacement message and a 424-byte continuity message", async function () {
      const v = await deployVault();
      const measured = {
        spend: ethers.dataLength((await v.spendMessage(recipient, AMOUNT, 0n, DEADLINE)) as string),
        replacement: ethers.dataLength((await v.replacementMessage(V2.address, V2.handles.A!, 0n, DEADLINE)) as string),
        continuity: ethers.dataLength((await v.continuityMessage(V2.address, V2.handles.A!, 0n, DEADLINE)) as string),
      };
      expect(measured).to.deep.equal({ spend: 444, replacement: 464, continuity: 424 });
      const head = measured.spend - (20 + 20 + 32 + 32 + 8);
      expect(head).to.equal(332);
      expect(measured.replacement - (20 + 32 + 20 + 20) - (32 + 8)).to.equal(head);
      expect(measured.continuity - (20 + 32) - (32 + 8)).to.equal(head);
      const source = fs.readFileSync(SOURCE, "utf8");
      const stated = [...source.matchAll(/(?<![\d,])(\d+)[ -]bytes?\b/g)].map((m) => Number(m[1])).filter((n) => n > 100);
      expect(stated, "every length the source states").to.deep.equal([head, measured.spend, measured.replacement, measured.continuity]);
    });

    it("at the verifier in place and at the incoming one: whichever way it says no, the refusal is that leg's", async function () {
      const v = await deployVault();
      const good = await replacementSigs(v, A, V2, 0n);
      const message = (await v.replacementMessage(V2.address, V2.handles.A!, 0n, DEADLINE)) as string;
      const continuity = (await v.continuityMessage(V2.address, V2.handles.A!, 0n, DEADLINE)) as string;
      expect(await verifierSays(V1, message, good.outgoingPq, CTX.replace), "control: the verifier in place").to.equal("true");
      expect(await verifierSays(V2, continuity, good.incomingPq, CTX.continuity), "control: the incoming one").to.equal("true");
      const before_ = await snapshot(v);
      for (const [name, damage, says] of WAYS) {
        const badOutgoing = damage(good.outgoingPq);
        expect(await verifierSays(V1, message, badOutgoing, CTX.replace), `in place: ${name}`).to.equal(says);
        expect(await replace(v, V2, 0n, { ...good, outgoingPq: badOutgoing }), `in place: ${name}`).to.equal("PqRejected");
        const badIncoming = damage(good.incomingPq);
        expect(await verifierSays(V2, continuity, badIncoming, CTX.continuity), `incoming: ${name}`).to.equal(says);
        expect(await replace(v, V2, 0n, { ...good, incomingPq: badIncoming }), `incoming: ${name}`).to.equal("IncomingPqRejected");
      }
      expect(await snapshot(v)).to.deep.equal(before_);
      expect(await replace(v, V2, 0n, good), "control: undamaged, it is accepted").to.equal(null);
    });
  });

  describe("fail closed, and what it costs", function () {
    it("MEASURED: a replacement verifies two ML-DSA-65 signatures, one at each verifier; its gas, the least limit it completes under, and that less than that changes nothing", async function () {
      const v = await deployVault();
      const sigs = await replacementSigs(v, A, V2, 0n);
      const data = v.interface.encodeFunctionData("replaceVerifier", replacementCall(V2, V2.handles.A!, 0n, sigs));
      const completes = async (gas: number): Promise<boolean> => {
        try {
          await ethers.provider.call({ to: await v.getAddress(), data, gasLimit: gas, from: signer.address });
          return true;
        } catch {
          return false;
        }
      };
      let low = 21_000;
      let high = Number(PROBE_GAS);
      expect(await completes(high)).to.equal(true);
      while (high - low > 1) {
        const mid = (low + high) >> 1;
        if (await completes(mid)) high = mid;
        else low = mid;
      }
      const before_ = await snapshot(v);
      expect(await replace(v, V2, 0n, sigs, V2.handles.A!, BigInt(low)), "one below the least limit").to.not.equal(null);
      expect(await snapshot(v)).to.deep.equal(before_);
      const receipt = await (await v.replaceVerifier(...replacementCall(V2, V2.handles.A!, 0n, sigs))).wait();
      const spendTx = await v.spend(recipient, UNIT, 0n, DEADLINE, ...(await spendSigs(v, A, UNIT, 0n)));
      const artifact = JSON.parse(fs.readFileSync(ARTIFACT, "utf8")) as { deployedBytecode: string };
      const measured = {
        _WARNING:
          "EXPERIMENTAL. Measured on a local simulated EVM (Hardhat EDR, Osaka rules). Not a cost claim for any network; Base costs are not measured.",
        schema: "gen2-pq-verifier-closure/measurements.v1",
        replaceVerifier: {
          mlDsa65VerificationsPerCall: 2,
          verifiedBy: "one by the verifier in place, one by the incoming verifier",
          gasUsed: Number(receipt!.gasUsed),
          leastGasLimitThatCompletes: high,
          calldataBytes: (data.length - 2) / 2,
        },
        spendAfterReplacement: { mlDsa65VerificationsPerCall: 1, gasUsed: Number((await spendTx.wait())!.gasUsed) },
        limits: {
          eip7825TransactionGasCap: TX_GAS_CAP,
          headroomUnderTheCapForAReplacement: TX_GAS_CAP - high,
          closureRuntimeBytes: (artifact.deployedBytecode.length - 2) / 2,
          eip170CodeSizeLimit: 24_576,
        },
      };
      expect(high).to.be.lessThan(TX_GAS_CAP);
      console.log("      " + JSON.stringify(measured.replaceVerifier));
      console.log("      " + JSON.stringify(measured.limits));
      const text = JSON.stringify(measured, null, 2) + "\n";
      try {
        fs.writeFileSync(MEASUREMENTS_PATH, text, { flag: "wx" });
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
      }
      expect(fs.readFileSync(MEASUREMENTS_PATH, "utf8").split("\r\n").join("\n"), "the committed record").to.equal(text);
    });
  });
});

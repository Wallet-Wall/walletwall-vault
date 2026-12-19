/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION. NOT AUDITED. NO DEPLOYMENT. NOT A KERNEL CANDIDATE.
 *
 * THE FIRST AUTHORITY PATH IN THIS REPOSITORY ON WHICH A POST-QUANTUM SIGNATURE IS ACTUALLY VERIFIED BEFORE AN
 * ASSET MOVES. contracts/VaultPqSpendClosurePrototype.sol has one state-changing function, `spend`, and this suite
 * shows, on a local simulated EVM, with the verifier spike's pinned ML-DSA-65 verifier compiled by the spike's own
 * unchanged compiler path:
 *
 *   - a spend with the credential's ECDSA signature AND a valid ML-DSA-65 signature over the complete message moves
 *     the asset;
 *   - every classical-only authorization is refused, with the ECDSA leg valid and every unsigned input valid, so the
 *     refusal is the post-quantum check's and nobody else's;
 *   - the post-quantum signature alone is refused too: the path is hybrid;
 *   - each field of the message is bound by the post-quantum signature itself: with the ECDSA leg re-signed for the
 *     changed message, the old post-quantum signature is refused;
 *   - an unavailable or replaced verifier refuses, and consumes no nonce.
 *
 * WHAT IT DOES NOT ESTABLISH. That the verifier is correct: it is a pinned third-party implementation, unreviewed,
 * and section 6 of the requirement says vectors passing and implementations agreeing are not soundness. That the
 * published key is a well-formed key: nothing on chain checks the expansion (PQR-9 is open, and the spike records
 * hostile keys this verifier accepts). Anything about deployment identity at the strength section 5b requires: the
 * code identities here are 256-bit Keccak hashes. Anything about recovery, rotation, migration or an emergency
 * escape: this contract has none, which is why it is a closure of one path and not a vault. It meets no admission
 * row and changes no verdict.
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
  rpc,
  unhex,
  with0x,
} from "../../pq-verifier-spike/lib/world.js";
import { coverageOf, type CoverageInputs, type VerifierFacts } from "../../generation-2-pq-coverage/coverage.js";

const HERE = "prototype/vnext-kernel/generation-2-pq-spend-closure";
const CONTEXT = "WalletWall/Gen2/spend-closure/1/ML-DSA-65/pure";
const ECDSA_TAG = "WalletWall/Gen2/spend-closure/1/ECDSA-leg";
const MESSAGE_TYPE = ethers.id("WalletWall.Gen2.SpendClosure.Spend.v1");
const UNIT = 1_000_000n;
const MINT = 1_000n * UNIT;
const AMOUNT = 250n * UNIT;
const DEADLINE = 4_000_000_000n;
const ML_DSA_65_SIGNATURE_BYTES = 3309;
const PROBE_GAS = 6_000_000n;

type Contract = InstanceType<typeof ethers.Contract>;
const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);
const seed = (label: string): Uint8Array => unhex(ethers.id(label));

interface Act {
  to: string;
  amount: bigint;
  nonce: bigint;
  deadline: bigint;
}

describe("Generation-2 post-quantum spend closure — one path, actually enforced", function () {
  this.timeout(900_000);

  let signer: Awaited<ReturnType<typeof ethers.getSigner>>;
  let verifier: Contract;
  let verifierAddress: string;
  let handle: string;
  let asset: Contract;
  let vault: Contract;
  let vaultAddress: string;
  let recipient: string;

  const credential = new ethers.SigningKey(ethers.id("pq-spend-closure/credential"));
  const strangerEcdsa = new ethers.SigningKey(ethers.id("pq-spend-closure/not-the-credential"));
  const pq = ml_dsa65.keygen(seed("pq-spend-closure/ml-dsa-65"));
  const otherPq = ml_dsa65.keygen(seed("pq-spend-closure/another-ml-dsa-65-key"));

  /** The message, encoded HERE, independently of the contract: fixed widths, fixed order. */
  async function encodeMessage(target: Contract, a: Act): Promise<string> {
    const address = await target.getAddress();
    const { chainId } = await ethers.provider.getNetwork();
    return ethers.solidityPacked(
      [
        "bytes32",
        "uint256",
        "address",
        "address",
        "bytes32",
        "bytes20",
        "bytes20",
        "bytes32",
        "bytes32",
        "address",
        "address",
        "address",
        "uint256",
        "uint256",
        "uint64",
      ],
      [
        MESSAGE_TYPE,
        chainId,
        address,
        verifierAddress,
        ethers.keccak256(await rpc<string>("eth_getCode", [verifierAddress, "latest"])),
        handle.slice(0, 42),
        "0x" + handle.slice(42),
        ethers.keccak256(await rpc<string>("eth_getCode", [handle.slice(0, 42), "latest"])),
        ethers.keccak256(await rpc<string>("eth_getCode", ["0x" + handle.slice(42), "latest"])),
        ethers.computeAddress(credential.publicKey),
        await asset.getAddress(),
        a.to,
        a.amount,
        a.nonce,
        a.deadline,
      ],
    );
  }

  const ecdsaLeg = (message: string, key: ethers.SigningKey = credential): string =>
    key.sign(ethers.keccak256(ethers.concat([ethers.toUtf8Bytes(ECDSA_TAG), message]))).serialized;

  const pqLeg = (message: string, secretKey: Uint8Array = pq.secretKey, context: string = CONTEXT): string =>
    with0x(hex(ml_dsa65.sign(unhex(message), secretKey, { extraEntropy: false, context: utf8(context) })));

  /** Sends a spend. Returns null when it settled, or the name of the error it was refused with. */
  async function attempt(
    target: Contract,
    a: Act,
    ecdsaSig: string,
    pqSig: string,
    gasLimit: bigint = PROBE_GAS,
  ): Promise<string | null> {
    try {
      const tx = await target.spend(a.to, a.amount, a.nonce, a.deadline, ecdsaSig, pqSig, { gasLimit });
      await tx.wait();
      return null;
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      const named = /custom error '([A-Za-z0-9_]+)/.exec(message);
      if (named) return named[1]!;
      const data = /return data: (0x[0-9a-fA-F]*)/.exec(message) ?? /data="(0x[0-9a-fA-F]*)"/.exec(message);
      if (data && data[1] !== "0x") return target.interface.parseError(data[1]!)?.name ?? "UNKNOWN:" + data[1];
      if (/out of gas/i.test(message)) return "OUT_OF_GAS";
      return "UNNAMED:" + message.slice(0, 120).replace(/\s+/g, " ");
    }
  }

  const state = async (target: Contract): Promise<{ nonce: bigint; balance: bigint }> => ({
    nonce: (await target.spendNonce()) as bigint,
    balance: (await asset.balanceOf(await target.getAddress())) as bigint,
  });

  async function deployVault(): Promise<Contract> {
    const v = await ethers.deployContract(
      "VaultPqSpendClosurePrototype",
      [await asset.getAddress(), ethers.computeAddress(credential.publicKey), verifierAddress, handle],
      signer,
    );
    await v.deploymentTransaction()!.wait();
    await (await asset.mint(await v.getAddress(), MINT)).wait();
    return v as unknown as Contract;
  }

  before(async function () {
    const [from, second] = await accounts();
    signer = await ethers.getSigner(from!);
    recipient = second!;

    // The pinned verifier and its Keccak helper, exactly as the verifier spike builds and deploys them.
    const compiled = compileVendoredVerifier();
    const helper = await deployRaw(helperRuntimeHex());
    const deployed = await new ethers.ContractFactory(compiled.abi as never, compiled.bytecode, signer).deploy(
      helper.address,
    );
    await deployed.deploymentTransaction()!.wait();
    verifierAddress = await deployed.getAddress();
    verifier = new ethers.Contract(verifierAddress, compiled.abi as never, signer);

    // The credential's ML-DSA-65 key, expanded off chain and published under a 40-byte handle.
    const blob = expandToBlob(hex(pq.publicKey));
    handle = (await verifier.setKey.staticCall(blob)) as string;
    await (await verifier.setKey(blob)).wait();
    expect(ethers.getBytes(handle).length, "the handle is two addresses").to.equal(40);

    asset = (await ethers.deployContract("SpendClosureMockAsset", [], signer)) as unknown as Contract;
    await asset.deploymentTransaction()!.wait();
    vault = await deployVault();
    vaultAddress = await vault.getAddress();
  });

  describe("the surface: one path, and nothing that changes authority", function () {
    it("spend is the only state-changing function, and every authority is an immutable", function () {
      const artifact = JSON.parse(
        fs.readFileSync(
          `${HERE}/artifacts/${HERE}/contracts/VaultPqSpendClosurePrototype.sol/VaultPqSpendClosurePrototype.json`,
          "utf8",
        ),
      ) as { abi: { type: string; name?: string; stateMutability?: string }[]; deployedBytecode: string };
      const changing = artifact.abi
        .filter((f) => f.type === "function" && f.stateMutability !== "view" && f.stateMutability !== "pure")
        .map((f) => f.name);
      expect(changing).to.deep.equal(["spend"]);
      expect(
        artifact.abi.some((f) => f.type === "receive" || f.type === "fallback"),
        "no receive, no fallback",
      ).to.equal(false);
      const source = fs.readFileSync(`${HERE}/contracts/VaultPqSpendClosurePrototype.sol`, "utf8");
      const stateful = [...source.matchAll(/^ {4}(?:address|bytes32|bytes20|uint256) public (immutable )?(\w+);/gm)];
      expect(
        stateful.filter((m) => !m[1]).map((m) => m[2]),
        "the nonce is the only storage",
      ).to.deep.equal(["spendNonce"]);
      expect(source, "built under the kernel constraints: no delegatecall").to.not.match(/delegatecall/i);
      expect((artifact.deployedBytecode.length - 2) / 2, "runtime size, bytes").to.be.lessThan(6_000);
    });

    it("on the coverage matrix's own judgement, three of the four conditions now hold on this path; the one left is assurance, not code", function () {
      const verifyWithContext = verifier.interface.getFunction("verify(bytes,bytes,bytes,bytes)")!;
      const facts: VerifierFacts = {
        interfaceSignature: verifyWithContext.format("sighash"),
        messageArgumentType: verifyWithContext.inputs[1]!.type,
        root: "none: the verifier is named at construction",
        rootCreates: ["ZKNOX_dilithium65"],
        className: "ZKNOX_dilithium65",
        classVerifySignature: verifyWithContext.format("sighash"),
        classVerifyPrimitives: ["an ML-DSA-65 verification, by a pinned third-party implementation, unreviewed"],
        soundPostQuantumClass: false,
      };
      const inputs: CoverageInputs = {
        kind: "SUFFICIENT",
        mechanisms: ["HYBRID"],
        reachesVerifier: true,
        verifier: facts,
        secondFactorMandatoryFromGenesis: true,
      };
      expect(facts.messageArgumentType, "the verifier is handed the message, not a digest").to.equal("bytes");
      const judged = coverageOf(inputs);
      expect(judged.reasons, "exactly one reason is left").to.have.length(1);
      expect(judged.reasons[0]).to.match(/not a registered post-quantum class/);
      expect(judged.coverage, "so the matrix does not count it as verified, and should not").to.equal(
        "VERIFIER_LEG_NOT_PQ",
      );
      // What would move it: registration of the class, which needs the review PQR-3 and PQR-10 name. Nothing here.
      expect(coverageOf({ ...inputs, verifier: { ...facts, soundPostQuantumClass: true } }).coverage).to.equal(
        "PQ_SIGNATURE_VERIFIED",
      );
    });
  });

  describe("the authorization message", function () {
    it("is one fixed-width encoding of 372 bytes, and an independent encoder produces the same bytes", async function () {
      const act: Act = { to: recipient, amount: AMOUNT, nonce: 0n, deadline: DEADLINE };
      const onChain = (await vault.authorizationMessage(act.to, act.amount, act.nonce, act.deadline)) as string;
      expect(onChain).to.equal(await encodeMessage(vault, act));
      expect(ethers.getBytes(onChain).length).to.equal(372);
      expect(
        ethers.toUtf8String((await vault.PQ_CONTEXT()) as string),
        "the context names algorithm and mode",
      ).to.equal(CONTEXT);
      // No two acts share an encoding: each field moves its own bytes and no others.
      const variants: Act[] = [
        { ...act, to: vaultAddress },
        { ...act, amount: AMOUNT + 1n },
        { ...act, nonce: 1n },
        { ...act, deadline: DEADLINE + 1n },
      ];
      const seen = new Set([onChain]);
      for (const v of variants) seen.add(await encodeMessage(vault, v));
      expect(seen.size).to.equal(5);
    });
  });

  describe("valid post-quantum authorization succeeds", function () {
    it("ECDSA by the credential AND an ML-DSA-65 signature over the whole message: the asset moves, once", async function () {
      const act: Act = { to: recipient, amount: AMOUNT, nonce: 0n, deadline: DEADLINE };
      const message = await encodeMessage(vault, act);
      const sig = pqLeg(message);
      expect(ethers.getBytes(sig).length).to.equal(ML_DSA_65_SIGNATURE_BYTES);
      // An independent implementation agrees the signature is valid for this message, key and context.
      expect(ml_dsa65.verify(unhex(sig), unhex(message), pq.publicKey, { context: utf8(CONTEXT) })).to.equal(true);

      const tx = await vault.spend(act.to, act.amount, act.nonce, act.deadline, ecdsaLeg(message), sig);
      const receipt = await tx.wait();
      expect(await asset.balanceOf(recipient)).to.equal(AMOUNT);
      expect(await state(vault)).to.deep.equal({ nonce: 1n, balance: MINT - AMOUNT });
      console.log(`      (gas used by the spend, local simulated EVM, not a cost claim: ${receipt!.gasUsed})`);
      expect(Number(receipt!.gasUsed), "under the EIP-7825 per-transaction cap").to.be.lessThan(16_777_216);

      // The same two signatures again: the nonce has moved.
      expect(await attempt(vault, act, ecdsaLeg(message), sig)).to.equal("BadNonce");
    });
  });

  describe("classical-only authorization fails", function () {
    let act: Act;
    let message: string;
    let before_: { nonce: bigint; balance: bigint };

    beforeEach(async function () {
      before_ = await state(vault);
      act = { to: recipient, amount: AMOUNT, nonce: before_.nonce, deadline: DEADLINE };
      message = await encodeMessage(vault, act);
    });
    afterEach(async function () {
      expect(await state(vault), "nothing moved and no nonce was consumed").to.deep.equal(before_);
    });

    const classical: [string, (m: string) => string][] = [
      ["no second signature at all", () => "0x"],
      ["the credential's own ECDSA signature offered as the second factor", (m) => ecdsaLeg(m)],
      [
        "a classical attestation: an ECDSA signature by another key over a statement that a verification happened",
        (m) =>
          ethers.AbiCoder.defaultAbiCoder().encode(
            ["bytes", "uint256", "bytes32", "bytes32"],
            [
              ecdsaLeg(m, strangerEcdsa),
              DEADLINE,
              ethers.keccak256(m),
              ethers.id("an-ml-dsa-signature-someone-checked"),
            ],
          ),
      ],
      ["3,309 zero bytes, the right length and nothing else", () => "0x" + "00".repeat(ML_DSA_65_SIGNATURE_BYTES)],
      ["a hash of the message, 32 bytes", (m) => ethers.keccak256(m)],
    ];
    for (const [name, make] of classical) {
      it(`${name}: refused by the post-quantum check, with the ECDSA leg valid`, async function () {
        expect(await attempt(vault, act, ecdsaLeg(message), make(message))).to.equal("PqRejected");
      });
    }

    it("a VALID ML-DSA-65 signature over the same message by a different ML-DSA key: refused", async function () {
      const sig = pqLeg(message, otherPq.secretKey);
      expect(
        ml_dsa65.verify(unhex(sig), unhex(message), otherPq.publicKey, { context: utf8(CONTEXT) }),
        "it is a real signature, under its own key",
      ).to.equal(true);
      expect(await attempt(vault, act, ecdsaLeg(message), sig)).to.equal("PqRejected");
    });

    it("POSITIVE CONTROL: the same act, with the real second signature, is accepted", async function () {
      expect(await attempt(vault, act, ecdsaLeg(message), pqLeg(message))).to.equal(null);
      before_ = { nonce: before_.nonce + 1n, balance: before_.balance - AMOUNT };
    });
  });

  describe("the path is hybrid: the post-quantum signature alone fails too", function () {
    it("a valid ML-DSA-65 signature with no ECDSA signature, or one by another key, is refused by the floor", async function () {
      const before_ = await state(vault);
      const act: Act = { to: recipient, amount: AMOUNT, nonce: before_.nonce, deadline: DEADLINE };
      const message = await encodeMessage(vault, act);
      const sig = pqLeg(message);
      expect(await attempt(vault, act, "0x", sig)).to.equal("BadSignature");
      expect(await attempt(vault, act, ecdsaLeg(message, strangerEcdsa), sig)).to.equal("BadSignature");
      expect(await state(vault)).to.deep.equal(before_);
    });
  });

  describe("every field is bound by the post-quantum signature itself", function () {
    it("with the ECDSA leg RE-SIGNED for the changed act, the post-quantum signature for the original act is refused", async function () {
      const before_ = await state(vault);
      const signed: Act = { to: recipient, amount: AMOUNT, nonce: before_.nonce, deadline: DEADLINE };
      const sig = pqLeg(await encodeMessage(vault, signed));
      const changed: [string, Act][] = [
        ["recipient", { ...signed, to: vaultAddress }],
        ["amount", { ...signed, amount: AMOUNT * 2n }],
        ["deadline", { ...signed, deadline: DEADLINE + 1n }],
      ];
      for (const [field, act] of changed) {
        // Every unsigned check passes and the ECDSA leg is valid for the act submitted: only the ML-DSA check is left.
        expect(await attempt(vault, act, ecdsaLeg(await encodeMessage(vault, act)), sig), field).to.equal("PqRejected");
      }
      expect(await state(vault)).to.deep.equal(before_);
    });

    it("and by the ECDSA signature: with the post-quantum leg re-signed for the changed act, the old ECDSA leg is refused", async function () {
      const before_ = await state(vault);
      const signed: Act = { to: recipient, amount: AMOUNT, nonce: before_.nonce, deadline: DEADLINE };
      const old = ecdsaLeg(await encodeMessage(vault, signed));
      const act: Act = { ...signed, amount: AMOUNT * 2n };
      expect(await attempt(vault, act, old, pqLeg(await encodeMessage(vault, act)))).to.equal("BadSignature");
      expect(await state(vault)).to.deep.equal(before_);
    });

    it("replay under the next nonce: the post-quantum signature for a spent nonce is refused with a fresh ECDSA leg", async function () {
      const start = await state(vault);
      const first: Act = { to: recipient, amount: UNIT, nonce: start.nonce, deadline: DEADLINE };
      const firstMessage = await encodeMessage(vault, first);
      const firstSig = pqLeg(firstMessage);
      expect(await attempt(vault, first, ecdsaLeg(firstMessage), firstSig)).to.equal(null);
      const next: Act = { ...first, nonce: start.nonce + 1n };
      expect(await attempt(vault, next, ecdsaLeg(await encodeMessage(vault, next)), firstSig)).to.equal("PqRejected");
      expect(await state(vault)).to.deep.equal({ nonce: start.nonce + 1n, balance: start.balance - UNIT });
    });

    it("cross-deployment: a signature for one instance is refused by another with the same keys, asset and verifier", async function () {
      const twin = await deployVault();
      const act: Act = { to: recipient, amount: AMOUNT, nonce: 0n, deadline: DEADLINE };
      const forVault = await encodeMessage(vault, { ...act, nonce: 0n });
      const forTwin = await encodeMessage(twin, act);
      expect(forTwin, "the two instances' messages differ only in the vault's address").to.not.equal(forVault);
      expect(await attempt(twin, act, ecdsaLeg(forTwin), pqLeg(forVault))).to.equal("PqRejected");
      expect(await state(twin)).to.deep.equal({ nonce: 0n, balance: MINT });
      // CONTROL: the twin is live, and takes its own signature.
      expect(await attempt(twin, act, ecdsaLeg(forTwin), pqLeg(forTwin))).to.equal(null);
    });

    it("cross-construction: the right key over the right message under another construction is refused", async function () {
      const before_ = await state(vault);
      const act: Act = { to: recipient, amount: AMOUNT, nonce: before_.nonce, deadline: DEADLINE };
      const message = await encodeMessage(vault, act);
      const others: [string, string][] = [
        ["pure ML-DSA under another context", pqLeg(message, pq.secretKey, "WalletWall/Gen2/another-act/1")],
        ["pure ML-DSA under the empty context", pqLeg(message, pq.secretKey, "")],
        [
          "application-level digest signing: a signature over the Keccak-256 of the message",
          pqLeg(ethers.keccak256(message)),
        ],
        ["application-level digest signing over SHA-512 of the message", pqLeg(ethers.sha512(message))],
      ];
      for (const [name, sig] of others)
        expect(await attempt(vault, act, ecdsaLeg(message), sig), name).to.equal("PqRejected");
      expect(await state(vault)).to.deep.equal(before_);
    });
  });

  describe("fail closed", function () {
    it("a verifier whose code is no longer the pinned code is not consulted: an always-true contract at its address gives nothing", async function () {
      const before_ = await state(vault);
      const act: Act = { to: recipient, amount: AMOUNT, nonce: before_.nonce, deadline: DEADLINE };
      const message = await encodeMessage(vault, act);
      const original = await rpc<string>("eth_getCode", [verifierAddress, "latest"]);
      // PUSH1 1, PUSH1 0, MSTORE, PUSH1 32, PUSH1 0, RETURN: answers `true` to everything.
      await rpc("hardhat_setCode", [verifierAddress, "0x600160005260206000f3"]);
      try {
        expect(await attempt(vault, act, ecdsaLeg(message), "0x")).to.equal("IdentityChanged");
      } finally {
        await rpc("hardhat_setCode", [verifierAddress, original]);
      }
      expect(await state(vault)).to.deep.equal(before_);
      // CONTROL: with the pinned code back, the same act is accepted on a real signature.
      expect(await attempt(vault, act, ecdsaLeg(message), pqLeg(message))).to.equal(null);
    });

    it("ABLATION: the same contract built over a verifier that answers true to everything spends on ECDSA alone, so the refusals above are the ML-DSA check's", async function () {
      const alwaysTrue = await deployRaw("0x600160005260206000f3");
      const hollow = (await ethers.deployContract(
        "VaultPqSpendClosurePrototype",
        [await asset.getAddress(), ethers.computeAddress(credential.publicKey), alwaysTrue.address, handle],
        signer,
      )) as unknown as Contract;
      await hollow.deploymentTransaction()!.wait();
      await (await asset.mint(await hollow.getAddress(), MINT)).wait();
      const act: Act = { to: recipient, amount: AMOUNT, nonce: 0n, deadline: DEADLINE };
      const message = (await hollow.authorizationMessage(act.to, act.amount, act.nonce, act.deadline)) as string;
      expect(await attempt(hollow, act, ecdsaLeg(message), "0x"), "no second signature, and it settles").to.equal(null);
      expect(await state(hollow)).to.deep.equal({ nonce: 1n, balance: MINT - AMOUNT });
      // Which is the trust model's first line, executed: the closure is worth exactly what its named verifier is.
    });

    it("a verification that cannot complete for lack of gas refuses the spend and consumes no nonce", async function () {
      const before_ = await state(vault);
      const act: Act = { to: recipient, amount: UNIT, nonce: before_.nonce, deadline: DEADLINE };
      const message = await encodeMessage(vault, act);
      const refused = await attempt(vault, act, ecdsaLeg(message), pqLeg(message), 600_000n);
      expect(refused, "refused, by whichever name the starved call dies under").to.not.equal(null);
      expect(await state(vault)).to.deep.equal(before_);
    });

    it("a passed deadline refuses a fully signed spend", async function () {
      const before_ = await state(vault);
      const act: Act = { to: recipient, amount: UNIT, nonce: before_.nonce, deadline: 1n };
      const message = await encodeMessage(vault, act);
      expect(await attempt(vault, act, ecdsaLeg(message), pqLeg(message))).to.equal("Expired");
      expect(await state(vault)).to.deep.equal(before_);
    });
  });
});

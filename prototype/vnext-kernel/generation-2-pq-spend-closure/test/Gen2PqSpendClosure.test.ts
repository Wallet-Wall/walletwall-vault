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
import {
  CLOSURES,
  SOUND_POST_QUANTUM_CLASSES,
  coverageOf,
  deriveClosure,
  type CoverageInputs,
  type VerifierFacts,
} from "../../generation-2-pq-coverage/coverage.js";

const HERE = "prototype/vnext-kernel/generation-2-pq-spend-closure";
const CONTEXT = "WalletWall/Gen2/spend-closure/1/ML-DSA-65/pure";
const ECDSA_TAG = "WalletWall/Gen2/spend-closure/1/ECDSA-leg";
const MESSAGE_TYPE = ethers.id("WalletWall.Gen2.SpendClosure.Spend.v1");
const ROLE = ethers.id("WalletWall.Gen2.Role.Credential");
const TX_GAS_CAP = 16_777_216; // EIP-7825
const MEASUREMENTS_PATH = "prototype/vnext-kernel/generation-2-pq-spend-closure/MEASUREMENTS.json";
const UNIT = 1_000_000n;
const MINT = 100_000n * UNIT;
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
  async function encodeMessage(
    target: Contract,
    a: Act,
    other: { messageType?: string; role?: string; chainId?: bigint } = {},
  ): Promise<string> {
    const address = await target.getAddress();
    const { chainId } = await ethers.provider.getNetwork();
    return ethers.solidityPacked(
      [
        "bytes32",
        "bytes32",
        "uint256",
        "address",
        "bytes32",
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
        other.messageType ?? MESSAGE_TYPE,
        other.role ?? ROLE,
        other.chainId ?? chainId,
        address,
        ethers.keccak256(await rpc<string>("eth_getCode", [address, "latest"])),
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

  /** Everything that says who authorizes and what checks it. All of it is immutable, and this reads it back. */
  const authority = async (target: Contract): Promise<Record<string, string>> => ({
    asset: (await target.asset()) as string,
    ecdsaSigner: (await target.ecdsaSigner()) as string,
    pqVerifier: (await target.pqVerifier()) as string,
    pqVerifierCodeHash: (await target.pqVerifierCodeHash()) as string,
    pqKeyHandle0: (await target.pqKeyHandle0()) as string,
    pqKeyHandle1: (await target.pqKeyHandle1()) as string,
    pqKeyBlobHash0: (await target.pqKeyBlobHash0()) as string,
    pqKeyBlobHash1: (await target.pqKeyBlobHash1()) as string,
    code: ethers.keccak256(await rpc<string>("eth_getCode", [await target.getAddress(), "latest"])),
  });
  let authorityAtBirth: Record<string, string>;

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
    authorityAtBirth = await authority(vault);
  });

  afterEach(async function () {
    // After every test, accepted or refused: who authorizes, and what checks it, is what it was at birth.
    expect(await authority(vault), "authority unchanged").to.deep.equal(authorityAtBirth);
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

    it("on the coverage matrix: every condition that is code holds on this path, and it is reported as experimental and unreviewed, never as verified", function () {
      const row = deriveClosure(CLOSURES.find((c) => c.id === "gen2-pq-spend-closure")!).rows.find(
        (r) => r.function === "spend",
      )!;
      expect(row.verifierCall, "the call is in spend's own body").to.equal("DIRECT");
      expect(row.whatAnswers).to.equal("POST_QUANTUM_SIGNATURE_UNREVIEWED");
      expect(row.coverage).to.equal("EXPERIMENTAL_PQ_CHECK_UNREVIEWED");
      expect(row.reasons, "exactly one reason is left").to.have.length(1);
      expect(row.reasons[0]).to.match(/not a registered post-quantum class/);
      expect(row.enforcement).to.equal("IMPLEMENTED_AND_EXECUTED");
      expect(row.classicalChecks).to.deep.equal(["ecrecover (secp256k1)"]);
      expect(row.stateEffects, "it writes the nonce and nothing else").to.deep.equal(["spendNonce"]);

      // The verifier the suite deploys takes the message itself: the entry point's second argument is `bytes`.
      const verifyWithContext = verifier.interface.getFunction("verify(bytes,bytes,bytes,bytes)")!;
      expect(verifyWithContext.inputs[1]!.type).to.equal("bytes");
      const facts: VerifierFacts = {
        interfaceSignature: verifyWithContext.format("sighash"),
        messageArgumentType: verifyWithContext.inputs[1]!.type,
        root: "none",
        rootCreates: ["ZKNOX_dilithium65"],
        className: "ZKNOX_dilithium65",
        classVerifySignature: verifyWithContext.format("sighash"),
        classVerifyPrimitives: [],
        soundPostQuantumClass: false,
        experimentalPostQuantumClass: true,
      };
      const inputs: CoverageInputs = {
        kind: "SUFFICIENT",
        mechanisms: [],
        reachesVerifier: true,
        verifier: facts,
        secondFactorMandatoryFromGenesis: true,
      };
      expect(coverageOf(inputs).coverage).to.equal("EXPERIMENTAL_PQ_CHECK_UNREVIEWED");
      // Experimental is not a way round any other condition: hand it a digest, and it is an ordinary failure again.
      expect(coverageOf({ ...inputs, verifier: { ...facts, messageArgumentType: "bytes32" } }).coverage).to.equal(
        "VERIFIER_LEG_NOT_PQ",
      );
      expect(coverageOf({ ...inputs, secondFactorMandatoryFromGenesis: false }).coverage).to.equal(
        "VERIFIER_LEG_NOT_PQ",
      );
      // And a class nobody has named experimental is not one.
      expect(coverageOf({ ...inputs, verifier: { ...facts, experimentalPostQuantumClass: false } }).coverage).to.equal(
        "VERIFIER_LEG_NOT_PQ",
      );
      // What would make it count: registration as sound, which needs the review PQR-3 and PQR-10 name. Nothing here.
      expect(SOUND_POST_QUANTUM_CLASSES.has("ZKNOX_dilithium65")).to.equal(false);
    });
  });

  describe("the authorization message", function () {
    it("is one fixed-width encoding of 436 bytes, and an independent encoder produces the same bytes", async function () {
      const act: Act = { to: recipient, amount: AMOUNT, nonce: 0n, deadline: DEADLINE };
      const onChain = (await vault.authorizationMessage(act.to, act.amount, act.nonce, act.deadline)) as string;
      expect(onChain).to.equal(await encodeMessage(vault, act));
      expect(ethers.getBytes(onChain).length).to.equal(436);
      expect(await vault.ROLE()).to.equal(ROLE);
      expect(await vault.MESSAGE_TYPE()).to.equal(MESSAGE_TYPE);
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

  describe("what the message binds, field by field, each refusal the post-quantum signature's own", function () {
    it("the operation, the role, the chain, the deployment, the verifier, the key, the credential, the asset, the recipient, the amount, the nonce and the deadline each occupy their own bytes", async function () {
      const act: Act = { to: recipient, amount: AMOUNT, nonce: 7n, deadline: DEADLINE };
      const message = ethers.getBytes(await encodeMessage(vault, act));
      const { chainId } = await ethers.provider.getNetwork();
      const a = authorityAtBirth;
      const word = (v: bigint | string): string => ethers.zeroPadValue(ethers.toBeHex(v), 32);
      const layout: [string, number, string][] = [
        ["operation (message type)", 32, MESSAGE_TYPE],
        ["authorization role", 32, ROLE],
        ["chain id", 32, word(chainId)],
        ["this contract", 20, vaultAddress],
        ["this contract's code hash (the implementation identity)", 32, a.code!],
        ["verifier", 20, a.pqVerifier!],
        ["verifier code hash", 32, a.pqVerifierCodeHash!],
        ["key handle, first half", 20, a.pqKeyHandle0!],
        ["key handle, second half", 20, a.pqKeyHandle1!],
        ["key blob code hash, first", 32, a.pqKeyBlobHash0!],
        ["key blob code hash, second", 32, a.pqKeyBlobHash1!],
        ["credential (ECDSA signer)", 20, a.ecdsaSigner!],
        ["asset", 20, a.asset!],
        ["recipient", 20, act.to],
        ["amount", 32, word(act.amount)],
        ["nonce", 32, word(act.nonce)],
        ["deadline", 8, ethers.zeroPadValue(ethers.toBeHex(act.deadline), 8)],
      ];
      let at = 0;
      for (const [name, width, expected] of layout) {
        expect(ethers.hexlify(message.slice(at, at + width)), name).to.equal(expected.toLowerCase());
        at += width;
      }
      expect(at, "and nothing else is in it").to.equal(message.length);
    });

    it("cross-operation, cross-role and cross-chain: a real signature by the right key over a message that differs only there is refused", async function () {
      const before_ = await state(vault);
      const act: Act = { to: recipient, amount: AMOUNT, nonce: before_.nonce, deadline: DEADLINE };
      const message = await encodeMessage(vault, act);
      const { chainId } = await ethers.provider.getNetwork();
      const elsewhere: [string, { messageType?: string; role?: string; chainId?: bigint }][] = [
        ["another operation", { messageType: ethers.id("WalletWall.Gen2.SpendClosure.RotateCredential.v1") }],
        ["another role", { role: ethers.id("WalletWall.Gen2.Role.Guardian") }],
        ["another chain", { chainId: chainId + 1n }],
      ];
      for (const [name, other] of elsewhere) {
        const foreign = await encodeMessage(vault, act, other);
        expect(foreign, name).to.not.equal(message);
        const sig = pqLeg(foreign);
        expect(ml_dsa65.verify(unhex(sig), unhex(foreign), pq.publicKey, { context: utf8(CONTEXT) }), name).to.equal(
          true,
        );
        // The ECDSA leg is valid for the act submitted, so only the ML-DSA check stands in the way.
        expect(await attempt(vault, act, ecdsaLeg(message), sig), name).to.equal("PqRejected");
      }
      expect(await state(vault)).to.deep.equal(before_);
    });
  });

  describe("malformed and invalid ML-DSA-65 signatures, against an independent implementation", function () {
    it("truncated, extended, bit-flipped in each of its three parts, and for a changed message: every one refused, and the independent verifier agrees on every verdict", async function () {
      const before_ = await state(vault);
      const act: Act = { to: recipient, amount: AMOUNT, nonce: before_.nonce, deadline: DEADLINE };
      const message = await encodeMessage(vault, act);
      const good = ethers.getBytes(pqLeg(message));
      const flip = (at: number): string => {
        const copy = Uint8Array.from(good);
        copy[at] = copy[at]! ^ 0x01;
        return ethers.hexlify(copy);
      };
      const cases: [string, string][] = [
        ["one byte short", ethers.hexlify(good.slice(0, good.length - 1))],
        ["one byte long", ethers.hexlify(ethers.concat([good, "0x00"]))],
        ["empty", "0x"],
        ["a bit flipped in the challenge (c~)", flip(0)],
        ["a bit flipped in the response (z)", flip(48 + 1600)],
        ["a bit flipped in the hint (h)", flip(48 + 3200 + 5)],
        ["a bit flipped in the last byte", flip(good.length - 1)],
        ["all 0xff", "0x" + "ff".repeat(ML_DSA_65_SIGNATURE_BYTES)],
      ];
      for (const [name, sig] of cases) {
        let independent: boolean;
        try {
          independent = ml_dsa65.verify(unhex(sig), unhex(message), pq.publicKey, { context: utf8(CONTEXT) });
        } catch {
          independent = false; // the independent implementation refuses a wrong length by throwing
        }
        expect(independent, `${name}: the independent verifier`).to.equal(false);
        expect(await attempt(vault, act, ecdsaLeg(message), sig), name).to.equal("PqRejected");
      }
      expect(await state(vault)).to.deep.equal(before_);
      // CONTROL: the unmodified signature is accepted by both.
      expect(ml_dsa65.verify(good, unhex(message), pq.publicKey, { context: utf8(CONTEXT) })).to.equal(true);
      expect(await attempt(vault, act, ecdsaLeg(message), ethers.hexlify(good))).to.equal(null);
    });
  });

  describe("fail closed", function () {
    it("every way the pinned verifier's code can be made to fail or lie is refused before it is asked: reverting, answering false, answering garbage, having no code", async function () {
      const before_ = await state(vault);
      const act: Act = { to: recipient, amount: AMOUNT, nonce: before_.nonce, deadline: DEADLINE };
      const message = await encodeMessage(vault, act);
      const original = await rpc<string>("eth_getCode", [verifierAddress, "latest"]);
      const substitutes: [string, string][] = [
        ["always reverts", "0x60006000fd"],
        ["always answers false", "0x600060005260206000f3"],
        ["answers 2, which is not true", "0x600260005260206000f3"],
        ["answers with 31 bytes", "0x6001600052601f6000f3"],
        ["no code at all", "0x"],
      ];
      for (const [name, code] of substitutes) {
        await rpc("hardhat_setCode", [verifierAddress, code]);
        try {
          // With a REAL, valid signature: a failed verifier does not let it through, and does not let anything else.
          expect(await attempt(vault, act, ecdsaLeg(message), pqLeg(message)), name).to.equal("IdentityChanged");
          expect(await attempt(vault, act, ecdsaLeg(message), "0x"), name + ", classical only").to.equal(
            "IdentityChanged",
          );
        } finally {
          await rpc("hardhat_setCode", [verifierAddress, original]);
        }
      }
      expect(await state(vault)).to.deep.equal(before_);
    });

    it("a replaced key blob is refused: the key the message names must still be the key that is there", async function () {
      const before_ = await state(vault);
      const act: Act = { to: recipient, amount: AMOUNT, nonce: before_.nonce, deadline: DEADLINE };
      const message = await encodeMessage(vault, act);
      const half = authorityAtBirth.pqKeyHandle1!;
      const original = await rpc<string>("eth_getCode", [half, "latest"]);
      await rpc("hardhat_setCode", [half, original.slice(0, -2) + (original.endsWith("00") ? "01" : "00")]);
      try {
        expect(await attempt(vault, act, ecdsaLeg(message), pqLeg(message))).to.equal("IdentityChanged");
      } finally {
        await rpc("hardhat_setCode", [half, original]);
      }
      expect(await state(vault)).to.deep.equal(before_);
    });

    it("MEASURED: the gas a spend uses, the least gas limit it completes under, and that anything less fails closed", async function () {
      const fresh = await deployVault();
      const used: number[] = [];
      for (let i = 0; i < 6; i++) {
        const act: Act = { to: recipient, amount: UNIT * BigInt(i + 1), nonce: BigInt(i), deadline: DEADLINE };
        const message = (await fresh.authorizationMessage(act.to, act.amount, act.nonce, act.deadline)) as string;
        const tx = await fresh.spend(act.to, act.amount, act.nonce, act.deadline, ecdsaLeg(message), pqLeg(message));
        used.push(Number((await tx.wait())!.gasUsed));
      }
      // The least gas limit one fixed spend completes under, by bisection on the simulated EVM.
      const act: Act = { to: recipient, amount: UNIT, nonce: 6n, deadline: DEADLINE };
      const message = (await fresh.authorizationMessage(act.to, act.amount, act.nonce, act.deadline)) as string;
      const data = fresh.interface.encodeFunctionData("spend", [
        act.to,
        act.amount,
        act.nonce,
        act.deadline,
        ecdsaLeg(message),
        pqLeg(message),
      ]);
      const completes = async (gas: number): Promise<boolean> => {
        try {
          await ethers.provider.call({ to: await fresh.getAddress(), data, gasLimit: gas, from: signer.address });
          return true;
        } catch {
          return false;
        }
      };
      let low = 21_000;
      let high = 4_000_000;
      expect(await completes(high)).to.equal(true);
      while (high - low > 1) {
        const mid = (low + high) >> 1;
        if (await completes(mid)) high = mid;
        else low = mid;
      }
      // One below the least limit, sent for real: refused, nothing consumed. At it: accepted.
      const before_ = await state(fresh);
      expect(await attempt(fresh, act, ecdsaLeg(message), pqLeg(message), BigInt(low))).to.not.equal(null);
      expect(await state(fresh)).to.deep.equal(before_);
      expect(await attempt(fresh, act, ecdsaLeg(message), pqLeg(message), BigInt(high))).to.equal(null);

      const artifact = JSON.parse(
        fs.readFileSync(
          `${HERE}/artifacts/${HERE}/contracts/VaultPqSpendClosurePrototype.sol/VaultPqSpendClosurePrototype.json`,
          "utf8",
        ),
      ) as { deployedBytecode: string };
      const measured = {
        _WARNING:
          "EXPERIMENTAL. Measured on a local simulated EVM (Hardhat EDR, Osaka rules). Not a cost claim for any network; Base costs are not measured.",
        schema: "gen2-pq-spend-closure/measurements.v1",
        spend: {
          transactions: used.length,
          gasUsedMin: Math.min(...used),
          gasUsedMax: Math.max(...used),
          leastGasLimitThatCompletes: high,
          calldataBytes: (data.length - 2) / 2,
          authorizationMessageBytes: (message.length - 2) / 2,
          mlDsa65SignatureBytes: ML_DSA_65_SIGNATURE_BYTES,
        },
        limits: {
          eip7825TransactionGasCap: TX_GAS_CAP,
          headroomUnderTheCap: TX_GAS_CAP - high,
          spendsThatFitOneCapAtTheLeastLimit: Math.floor(TX_GAS_CAP / high),
          closureRuntimeBytes: (artifact.deployedBytecode.length - 2) / 2,
          eip170CodeSizeLimit: 24_576,
        },
      };
      expect(high).to.be.lessThan(TX_GAS_CAP);
      console.log("      " + JSON.stringify(measured.spend));
      console.log("      " + JSON.stringify(measured.limits));
      const text = JSON.stringify(measured, null, 2) + "\n";
      // Created only if absent, in one step: a check followed by a write would race with the file system.
      try {
        fs.writeFileSync(MEASUREMENTS_PATH, text, { flag: "wx" });
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
      }
      expect(fs.readFileSync(MEASUREMENTS_PATH, "utf8").split("\r\n").join("\n"), "the committed record").to.equal(
        text,
      );
    });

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

    it("a verifier that reverts and one that answers false refuse alike: the pinned verifier does both, and both end in PqRejected with nothing changed", async function () {
      // To a signature of the right length that does not verify the pinned verifier ANSWERS false; to one of any other
      // length it REVERTS (FIPS 204 section 3.6.2 asks for false there). The closure must not tell them apart.
      const before_ = await state(vault);
      const act: Act = { to: recipient, amount: UNIT, nonce: before_.nonce, deadline: DEADLINE };
      const message = await encodeMessage(vault, act);
      const pq = pqLeg(message);
      const says = async (sig: string): Promise<string> => {
        try {
          return (await verifier["verify(bytes,bytes,bytes,bytes)"].staticCall(
            handle,
            message,
            sig,
            new TextEncoder().encode(CONTEXT),
          ))
            ? "true"
            : "false";
        } catch {
          return "reverts";
        }
      };
      const bytes = ethers.getBytes(pq);
      bytes[100] = bytes[100]! ^ 0x01;
      const cases: [string, string, string][] = [
        ["a bit flipped", ethers.hexlify(bytes), "false"],
        ["one byte short", ethers.dataSlice(pq, 0, ethers.dataLength(pq) - 1), "reverts"],
        ["one byte long", ethers.concat([pq, "0x00"]), "reverts"],
        ["empty", "0x", "reverts"],
      ];
      expect(await says(pq), "control: the real signature").to.equal("true");
      for (const [name, sig, verifierAnswer] of cases) {
        expect(await says(sig), `the verifier itself, ${name}`).to.equal(verifierAnswer);
        expect(await attempt(vault, act, ecdsaLeg(message), sig), `the closure, ${name}`).to.equal("PqRejected");
      }
      expect(await state(vault)).to.deep.equal(before_);
    });

    it("a closure whose NAMED verifier reverts, answers false, or answers anything but exactly true refuses a fully signed spend", async function () {
      // Not a replaced verifier (that is refused before it is asked, above): the verifier the instance was built over.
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
          "VaultPqSpendClosurePrototype",
          [await asset.getAddress(), ethers.computeAddress(credential.publicKey), stub.address, handle],
          signer,
        )) as unknown as Contract;
        await hollow.deploymentTransaction()!.wait();
        await (await asset.mint(await hollow.getAddress(), MINT)).wait();
        const act: Act = { to: recipient, amount: AMOUNT, nonce: 0n, deadline: DEADLINE };
        const message = (await hollow.authorizationMessage(act.to, act.amount, act.nonce, act.deadline)) as string;
        expect(await attempt(hollow, act, ecdsaLeg(message), pqLeg(message)), name).to.equal("PqRejected");
        expect(await state(hollow), `${name}: nothing changed`).to.deep.equal({ nonce: 0n, balance: MINT });
      }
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

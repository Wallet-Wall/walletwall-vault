/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION. NOT AUDITED. NO DEPLOYMENT. NOT A KERNEL CANDIDATE.
 *
 * VERIFIER-INDEPENDENT RECOVERY: DELAYED RECOVERY THAT CAN REPLACE AN UNAVAILABLE VERIFIER.
 * contracts/VaultPqVerifierRecoveryClosurePrototype.sol has six state-changing functions: `spend`,
 * `initiateRecovery`, `initiateVerifierRecovery`, `executeRecovery`, `cancelRecovery` and `cancelRecoveryByQuorum`.
 * On a local simulated EVM, with deployments of the verifier spike's pinned ML-DSA-65 verifier and stubs, it shows:
 *
 *   - a vault whose verifier is unavailable can neither spend nor recover under it, and CAN recover through
 *     `initiateVerifierRecovery`: two guardian seats with both factors each, checked by the incoming verifier, then
 *     the delay, then the incoming credential's proof installs the credential and the verifier in one call;
 *   - unauthorized replacements are refused: while the verifier in place answers its known answer no replacing
 *     request can be opened; the probe is not starved at any gas limit tried; an ineligible verifier is refused
 *     whatever is signed; accept-everything code is refused even where its hash was named at birth;
 *   - approvals bind the incoming credential, the verifier's address and code hash, and the generations, and stale
 *     ones are refused;
 *   - cancellation is as in the delayed recovery, and the classical one works with a dead verifier while its count
 *     is unspent; a request the guardians cannot withdraw expires if nobody executes it; a failed execution installs
 *     nothing.
 *
 * THE TRUST ASSUMPTION, CARRIED OUT. With the verifier in place dead, only the incoming verifier can check the
 * guardians, so it validates its own installation. An ablation builds a verifier that passes both known answers and
 * accepts forgeries, names its code at birth, and shows a holder of ECDSA keys alone taking the vault after the
 * delay. Two known answers are a sanity check, not a proof.
 *
 * WHAT IT DOES NOT ESTABLISH. The spend closure's list, unchanged: unreviewed verifiers, unchecked key expansion
 * (PQR-9), unsigned genesis, 256-bit code identities. Every number is an experimental constructor argument. It meets
 * no admission row and changes no verdict.
 */
import { expect } from "chai";
import fs from "node:fs";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import type { Interface, SigningKey } from "ethers";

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

const HERE = "prototype/vnext-kernel/generation-2-pq-verifier-recovery-closure";
const CONTRACT = "VaultPqVerifierRecoveryClosurePrototype";
const SOURCE = `${HERE}/contracts/${CONTRACT}.sol`;
const ARTIFACT = `${HERE}/artifacts/${HERE}/contracts/${CONTRACT}.sol/${CONTRACT}.json`;
const MEASUREMENTS_PATH = `${HERE}/MEASUREMENTS.json`;
const CANDIDATE_SOURCE = "prototype/vnext-kernel/generation-2/contracts/VaultKernelGen2Prototype.sol";
const P = "WalletWall/Gen2/verifier-recovery-closure/1/";
const CTX = {
  spend: `${P}spend/ML-DSA-65/pure`,
  recover: `${P}recover/guardian/ML-DSA-65/pure`,
  verifierRecover: `${P}recover-with-verifier/guardian/ML-DSA-65/pure`,
  recoverPossession: `${P}recover/incoming-credential/ML-DSA-65/pure`,
  cancelQuorum: `${P}cancel-recovery/guardian/ML-DSA-65/pure`,
  knownAnswer: `${P}known-answer/ML-DSA-65/pure`,
};
const KNOWN_ANSWER_MESSAGE = `${P}known-answer/message`;
const ECDSA_TAG = `${P}ECDSA-leg`;
const UNIT = 1_000_000n;
const MINT = 100_000n * UNIT;
const AMOUNT = 250n * UNIT;
const DEADLINE = 4_000_000_000n;
const PROBE_GAS = 16_000_000n;
const TX_GAS_CAP = 16_777_216;
const DAY = 86_400;
const ZERO_HASH = ethers.ZeroHash;
/** The fixed chain time the measured test runs from, so that its messages are the same on every run. */
const MEASURED_FROM = 2_100_000_000;
const ALWAYS_TRUE = "0x600160005260206000f3";
const ALWAYS_REVERTS = "0x60006000fd";
/** One INVALID opcode: a dead verifier that burns every unit of gas it is given. */
const BURNS_ALL_GAS = "0xfe";

function candidateConstant(name: string): number {
  const source = fs.readFileSync(CANDIDATE_SOURCE, "utf8");
  const days = new RegExp(`constant ${name} = (\\d+) days;`).exec(source);
  if (days) return Number(days[1]) * DAY;
  const plain = new RegExp(`constant ${name} = (\\d+);`).exec(source);
  if (plain) return Number(plain[1]);
  throw new Error(`the candidate declares no constant ${name}`);
}
interface Numbers {
  delay: number;
  expiry: number;
  limit: number;
  probeGas: number;
}
/** Experimental inputs: the candidate's own delay, window and limit, and a probe allowance of three million gas. */
const NUMBERS: Numbers = {
  delay: candidateConstant("RECOVERY_DELAY"),
  expiry: candidateConstant("RECOVERY_EXPIRY"),
  limit: candidateConstant("CHALLENGE_LIMIT"),
  probeGas: 3_000_000,
};

type Contract = InstanceType<typeof ethers.Contract>;
type Tuple = string[];
const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);

interface Holder {
  name: string;
  ecdsa: SigningKey;
  address: string;
  pqSecret: Uint8Array;
  handle: string;
}
interface Verifier {
  name: string;
  address: string;
  codeHash: string;
  contract: Contract | null;
}
interface Pair {
  ecdsa: string;
  pq: string;
}
interface QuorumSigs {
  seats: number[];
  approvals: Pair[];
}

describe("Generation-2 post-quantum verifier-independent recovery closure — a delayed recovery that can replace an unavailable verifier", function () {
  this.timeout(1_800_000);

  let signer: Awaited<ReturnType<typeof ethers.getSigner>>;
  let asset: Contract;
  let recipient: string;
  let A: Holder; // the credential at birth
  let N: Holder; // the credential a recovery installs
  let X: Holder; // an outsider with real keys of its own
  let K: Holder; // the known-answer key: it authorizes nothing
  let G: Holder[]; // the roster
  let V1: Verifier; // a working deployment of the pinned verifier, where every key here is published
  let V2: Verifier; // another deployment of the same code
  let ALT: Verifier; // the pinned verifier built over another helper: genuine, another code hash
  let DEAD: Verifier; // reverts on everything
  let DEAD2: Verifier; // another deployment of that dead code
  let BURNER: Verifier; // dead, and burns all the gas it is given
  let TRUE_: Verifier; // answers true to everything
  let WEAK: Verifier; // passes both known answers and accepts every forgery
  let KNOWN_ANSWER: string; // the one signature committed at birth
  let DAMAGED_ANSWER: string; // it, with the bit the contract changes

  const codeHashOf = async (address: string): Promise<string> => ethers.keccak256(await ethers.provider.getCode(address));
  const stub = async (name: string, runtime: string): Promise<Verifier> => {
    const s = await deployRaw(runtime);
    return { name, address: ethers.getAddress(s.address), codeHash: await codeHashOf(s.address), contract: null };
  };
  async function realVerifier(name: string, helperAddress: string): Promise<Verifier> {
    const compiled = compileVendoredVerifier();
    const deployed = await new ethers.ContractFactory(compiled.abi as never, compiled.bytecode, signer).deploy(helperAddress);
    await deployed.deploymentTransaction()!.wait();
    const address = await deployed.getAddress();
    return { name, address, codeHash: await codeHashOf(address), contract: new ethers.Contract(address, compiled.abi as never, signer) };
  }
  /** A holder whose ML-DSA-65 key is published once, at V1. The handle is good at any deployment of that code. */
  async function holder(name: string): Promise<Holder> {
    const ecdsa = new ethers.SigningKey(ethers.id(`pq-verifier-recovery-closure/${name}/ecdsa`));
    const keys = ml_dsa65.keygen(unhex(ethers.id(`pq-verifier-recovery-closure/${name}/ml-dsa-65`)));
    const blob = expandToBlob(hex(keys.publicKey));
    const handle = (await V1.contract!.setKey.staticCall(blob)) as string;
    await (await V1.contract!.setKey(blob)).wait();
    return { name, ecdsa, address: ethers.computeAddress(ecdsa.publicKey), pqSecret: keys.secretKey, handle };
  }

  const ecdsaBy = (h: Holder, message: string): string =>
    h.ecdsa.sign(ethers.keccak256(ethers.concat([ethers.toUtf8Bytes(ECDSA_TAG), message]))).serialized;
  const pqBy = (h: Holder, message: string, context: string): string =>
    with0x(hex(ml_dsa65.sign(unhex(message), h.pqSecret, { extraEntropy: false, context: utf8(context) })));
  const both = (h: Holder, message: string, context: string): Pair => ({ ecdsa: ecdsaBy(h, message), pq: pqBy(h, message, context) });
  const classicalOnly = (p: Pair): Pair => ({ ecdsa: p.ecdsa, pq: "0x" });

  const latest = async (): Promise<number> => Number((await ethers.provider.getBlock("latest"))!.timestamp);
  const advance = async (seconds: number): Promise<void> => {
    await ethers.provider.send("evm_increaseTime", [seconds]);
    await ethers.provider.send("evm_mine", []);
  };
  const at = async (timestamp: number | bigint): Promise<void> => {
    await ethers.provider.send("evm_setNextBlockTimestamp", [Number(timestamp)]);
  };

  const deployArgs = (birth: Verifier, alternate: string, n: Numbers = NUMBERS, commitment: string = ethers.keccak256(KNOWN_ANSWER)): unknown[] => [
    asset.target,
    birth.address,
    alternate,
    A.address,
    A.handle,
    G.map((g) => g.address),
    G.map((g) => g.handle),
    K.handle,
    commitment,
    [n.delay, n.expiry, n.limit, n.probeGas],
  ];
  async function deployVault(birth: Verifier, alternate: string, n: Numbers = NUMBERS): Promise<Contract> {
    const v = await ethers.deployContract(CONTRACT, deployArgs(birth, alternate, n), signer);
    await v.deploymentTransaction()!.wait();
    await (await asset.mint(await v.getAddress(), MINT)).wait();
    return v as unknown as Contract;
  }
  /** A vault whose verifier is unavailable from birth, with the working pinned code named as eligible. */
  const stranded = (birth: Verifier = DEAD): Promise<Contract> => deployVault(birth, V1.codeHash);
  /** A vault whose verifier works, with the other genuine build named as eligible. */
  const healthy = (): Promise<Contract> => deployVault(V1, ALT.codeHash);

  /** The error a refused call died with, or null when it settled. */
  async function outcome(send: () => Promise<{ wait: () => Promise<unknown> }>, iface: Interface): Promise<string | null> {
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

  type PrincipalLike = { ecdsaSigner: string; pqKeyHandle0: string; pqKeyHandle1: string; pqKeyBlobHash0: string; pqKeyBlobHash1: string };
  const tuple = (p: PrincipalLike): Tuple => [p.ecdsaSigner, p.pqKeyHandle0, p.pqKeyHandle1, p.pqKeyBlobHash0, p.pqKeyBlobHash1];
  const principal = async (v: Contract, h: Holder): Promise<Tuple> => tuple(await v.principalOf(h.address, h.handle));

  interface Request {
    incoming: string;
    verifier: string;
    replacesVerifier: boolean;
    initiatedAt: bigint;
    executableAt: bigint;
    expiresAt: bigint;
    nonce: bigint;
    active: boolean;
  }
  const request = async (v: Contract): Promise<Request> => {
    const r = await v.recovery();
    return {
      incoming: tuple(r.incoming).join("/"),
      verifier: r.verifier as string,
      replacesVerifier: r.replacesVerifier as boolean,
      initiatedAt: r.initiatedAt as bigint,
      executableAt: r.executableAt as bigint,
      expiresAt: r.expiresAt as bigint,
      nonce: r.nonce as bigint,
      active: r.active as boolean,
    };
  };

  /** Everything a refusal must leave alone: who authorizes, what verifies, and the request. */
  const snapshot = async (v: Contract): Promise<Record<string, string>> => {
    const r = await request(v);
    return {
      credential: tuple(await v.credential()).join("/"),
      roster: ((await v.guardianRoster()) as PrincipalLike[]).map((g) => tuple(g).join("/")).join(" | "),
      verifier: (await v.pqVerifier()) as string,
      verifierCodeHash: (await v.pqVerifierCodeHash()) as string,
      verifierGeneration: String(await v.verifierGeneration()),
      credentialGeneration: String(await v.credentialGeneration()),
      spendNonce: String(await v.spendNonce()),
      guardianNonce: String(await v.guardianNonce()),
      cancelNonce: String(await v.cancelNonce()),
      request: [r.incoming, r.verifier, r.replacesVerifier, r.initiatedAt, r.executableAt, r.expiresAt, r.nonce, r.active].join(","),
      challengesUsed: String(await v.challengesUsed()),
      secondsUsed: String(await v.classicalCancellationSecondsUsed()),
      balance: String(await asset.balanceOf(await v.getAddress())),
    };
  };

  // ---- the acts --------------------------------------------------------------------------------------------
  const quorumArgs = (s: QuorumSigs): unknown[] => [s.seats, s.approvals.flatMap((p) => [p.ecdsa, p.pq])];

  /** An approval of a recovery that replaces the verifier with `to`, by the named seats, installing `incoming`. */
  async function replacingSigs(v: Contract, seats: number[], incoming: Holder, to: Verifier, nonce: bigint, signers: Holder[] = G): Promise<QuorumSigs> {
    const p = await principal(v, incoming);
    const approvals: Pair[] = [];
    for (const seat of seats)
      approvals.push(both(signers[seat]!, (await v.verifierRecoveryApprovalMessage(seat, p, to.address, nonce, DEADLINE)) as string, CTX.verifierRecover));
    return { seats, approvals };
  }
  const replacingCall = (incoming: Holder, to: Verifier, nonce: bigint, s: QuorumSigs, knownAnswer: string = KNOWN_ANSWER): unknown[] => [
    incoming.address,
    incoming.handle,
    to.address,
    knownAnswer,
    nonce,
    DEADLINE,
    ...quorumArgs(s),
  ];
  const initiateReplacing = (v: Contract, incoming: Holder, to: Verifier, nonce: bigint, s: QuorumSigs, knownAnswer: string = KNOWN_ANSWER, gasLimit: bigint = PROBE_GAS) =>
    outcome(() => v.initiateVerifierRecovery(...replacingCall(incoming, to, nonce, s, knownAnswer), { gasLimit }), v.interface);
  /** An honest replacing initiation by seats 0 and 1, at the vault's current guardian nonce. */
  async function openReplacing(v: Contract, incoming: Holder = N, to: Verifier = V1): Promise<Request> {
    const nonce = (await v.guardianNonce()) as bigint;
    expect(await initiateReplacing(v, incoming, to, nonce, await replacingSigs(v, [0, 1], incoming, to, nonce)), "an honest initiation").to.equal(null);
    return request(v);
  }

  async function ordinarySigs(v: Contract, seats: number[], incoming: Holder, nonce: bigint): Promise<QuorumSigs> {
    const p = await principal(v, incoming);
    const approvals: Pair[] = [];
    for (const seat of seats)
      approvals.push(both(G[seat]!, (await v.recoveryApprovalMessage(seat, p, nonce, DEADLINE)) as string, CTX.recover));
    return { seats, approvals };
  }
  const initiateOrdinary = (v: Contract, incoming: Holder, nonce: bigint, s: QuorumSigs) =>
    outcome(() => v.initiateRecovery(incoming.address, incoming.handle, nonce, DEADLINE, ...quorumArgs(s), { gasLimit: PROBE_GAS }), v.interface);

  const possession = async (v: Contract, by: Holder): Promise<Pair> =>
    both(by, (await v.recoveryPossessionMessage()) as string, CTX.recoverPossession);
  const execute = (v: Contract, p: Pair, gasLimit: bigint = PROBE_GAS) =>
    outcome(() => v.executeRecovery(p.ecdsa, p.pq, { gasLimit }), v.interface);

  const cancelSig = async (v: Contract, by: Holder, nonce: bigint): Promise<string> =>
    ecdsaBy(by, (await v.classicalCancelMessage(nonce, DEADLINE)) as string);
  const cancel = (v: Contract, nonce: bigint, sig: string) =>
    outcome(() => v.cancelRecovery(nonce, DEADLINE, sig, { gasLimit: PROBE_GAS }), v.interface);
  const cancelNow = async (v: Contract, by: Holder = A): Promise<string | null> => {
    const nonce = (await v.cancelNonce()) as bigint;
    return cancel(v, nonce, await cancelSig(v, by, nonce));
  };

  async function quorumCancelSigs(v: Contract, seats: number[], nonce: bigint): Promise<QuorumSigs> {
    const approvals: Pair[] = [];
    for (const seat of seats)
      approvals.push(both(G[seat]!, (await v.quorumCancelMessage(seat, nonce, DEADLINE)) as string, CTX.cancelQuorum));
    return { seats, approvals };
  }
  const quorumCancel = (v: Contract, nonce: bigint, s: QuorumSigs) =>
    outcome(() => v.cancelRecoveryByQuorum(nonce, DEADLINE, ...quorumArgs(s), { gasLimit: PROBE_GAS }), v.interface);

  async function spendSigs(v: Contract, by: Holder, amount: bigint, nonce: bigint): Promise<Pair> {
    return both(by, (await v.spendMessage(recipient, amount, nonce, DEADLINE)) as string, CTX.spend);
  }
  const spend = (v: Contract, amount: bigint, nonce: bigint, s: Pair) =>
    outcome(() => v.spend(recipient, amount, nonce, DEADLINE, s.ecdsa, s.pq, { gasLimit: PROBE_GAS }), v.interface);

  before(async function () {
    const [from, second] = await accounts();
    signer = await ethers.getSigner(from!);
    recipient = second!;
    asset = (await ethers.deployContract("VerifierRecoveryClosureMockAsset", [], signer)) as unknown as Contract;
    await asset.deploymentTransaction()!.wait();
    const helper = await deployRaw(helperRuntimeHex());
    const otherHelper = await deployRaw(helperRuntimeHex());
    V1 = await realVerifier("V1", helper.address);
    V2 = await realVerifier("V2", helper.address);
    ALT = await realVerifier("ALT", otherHelper.address);
    DEAD = await stub("reverts", ALWAYS_REVERTS);
    DEAD2 = await stub("reverts, again", ALWAYS_REVERTS);
    BURNER = await stub("burns all gas", BURNS_ALL_GAS);
    TRUE_ = await stub("always true", ALWAYS_TRUE);
    A = await holder("A");
    N = await holder("N");
    X = await holder("X");
    K = await holder("known-answer");
    G = [await holder("G0"), await holder("G1"), await holder("G2")];
    KNOWN_ANSWER = pqBy(K, ethers.hexlify(utf8(KNOWN_ANSWER_MESSAGE)), CTX.knownAnswer);
    const bytes = ethers.getBytes(KNOWN_ANSWER);
    bytes[bytes.length >> 1] = bytes[bytes.length >> 1]! ^ 0x01;
    DAMAGED_ANSWER = ethers.hexlify(bytes);
    const weak = await ethers.deployContract("VerifierRecoveryClosureWeakVerifier", [ethers.keccak256(DAMAGED_ANSWER)], signer);
    await weak.deploymentTransaction()!.wait();
    WEAK = { name: "weak", address: await weak.getAddress(), codeHash: await codeHashOf(await weak.getAddress()), contract: null };
  });

  describe("the surface, the parameters, and what the verifiers here are", function () {
    it("six state-changing functions; the credential and the verifier each change in one place after birth, the same place, and the eligible set by nothing", function () {
      const artifact = JSON.parse(fs.readFileSync(ARTIFACT, "utf8")) as {
        abi: { type: string; name?: string; stateMutability?: string }[];
      };
      const changing = artifact.abi
        .filter((f) => f.type === "function" && f.stateMutability !== "view" && f.stateMutability !== "pure")
        .map((f) => f.name)
        .sort();
      expect(changing).to.deep.equal([
        "cancelRecovery",
        "cancelRecoveryByQuorum",
        "executeRecovery",
        "initiateRecovery",
        "initiateVerifierRecovery",
        "spend",
      ]);
      expect(artifact.abi.some((f) => f.type === "receive" || f.type === "fallback")).to.equal(false);
      const source = fs.readFileSync(SOURCE, "utf8");
      expect(source).to.not.match(/delegatecall/i);
      const execution = source.slice(source.indexOf("function executeRecovery"), source.indexOf("function cancelRecovery("));
      expect([...source.matchAll(/^\s+credential = /gm)].length, "at birth and in executeRecovery").to.equal(2);
      expect([...source.matchAll(/^\s+pqVerifier = /gm)].length, "at birth and in executeRecovery").to.equal(2);
      expect(execution).to.include("credential = r.incoming;");
      expect(execution).to.include("pqVerifier = r.verifier;");
      expect([...source.matchAll(/^\s+challengesUsed = 0;/gm)].length, "the epoch's one reset").to.equal(1);
      expect([...source.matchAll(/^\s+eligibleVerifierCodeHash[01] = /gm)].length, "each eligible hash is assigned once, in the constructor").to.equal(2);
      const code = source.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, "");
      expect(code, "no time unit appears in code").to.not.match(/\b(seconds|minutes|hours|days|weeks)\b/);
    });

    it("every number is a constructor argument with no default, and a vault is refused a zero delay, window, probe allowance or commitment", async function () {
      expect(NUMBERS, "the candidate's delay, window and limit today, and this suite's probe allowance").to.deep.equal({
        delay: 7 * DAY,
        expiry: 14 * DAY,
        limit: 2,
        probeGas: 3_000_000,
      });
      const v = await healthy();
      expect([Number(await v.recoveryDelay()), Number(await v.recoveryExpiry()), Number(await v.challengeLimit()), Number(await v.probeGas())]).to.deep.equal([
        NUMBERS.delay,
        NUMBERS.expiry,
        NUMBERS.limit,
        NUMBERS.probeGas,
      ]);
      const born = async (args: unknown[]): Promise<string | null> =>
        outcome(async () => (await ethers.deployContract(CONTRACT, args, signer)).deploymentTransaction()!, v.interface);
      expect(await born(deployArgs(V1, ZERO_HASH, { ...NUMBERS, delay: 0 }))).to.equal("BadParameter");
      expect(await born(deployArgs(V1, ZERO_HASH, { ...NUMBERS, expiry: 0 }))).to.equal("BadParameter");
      expect(await born(deployArgs(V1, ZERO_HASH, { ...NUMBERS, probeGas: 0 }))).to.equal("BadParameter");
      expect(await born(deployArgs(V1, ZERO_HASH, NUMBERS, ZERO_HASH))).to.equal("BadParameter");
      expect(await born(deployArgs(V1, V1.codeHash)), "the alternate must be another implementation").to.equal("BadParameter");
    });

    it("a key published at one deployment of the pinned verifier verifies at every other, so no handle changes in a replacement", async function () {
      expect(V2.codeHash).to.equal(V1.codeHash);
      expect(ALT.codeHash, "another helper is another runtime code").to.not.equal(V1.codeHash);
      expect(DEAD2.codeHash).to.equal(DEAD.codeHash);
      const message = ethers.hexlify(utf8(KNOWN_ANSWER_MESSAGE));
      for (const verifier of [V1, V2, ALT]) {
        const ask = verifier.contract!["verify(bytes,bytes,bytes,bytes)"];
        expect(await ask.staticCall(K.handle, message, KNOWN_ANSWER, utf8(CTX.knownAnswer)), `${verifier.name}: the known answer`).to.equal(true);
        expect(await ask.staticCall(K.handle, message, DAMAGED_ANSWER, utf8(CTX.knownAnswer)), `${verifier.name}: the damaged one`).to.equal(false);
      }
    });
  });

  describe("an unavailable verifier", function () {
    it("a vault whose verifier does not answer can neither spend nor recover under it", async function () {
      const v = await stranded();
      const before_ = await snapshot(v);
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, A, AMOUNT, 0n)), "a fully signed spend").to.equal("PqRejected");
      expect(await initiateOrdinary(v, N, 0n, await ordinarySigs(v, [0, 1], N, 0n)), "a fully signed ordinary recovery").to.equal("GuardianPqRejected");
      expect(await snapshot(v)).to.deep.equal(before_);
    });

    it("initiateVerifierRecovery: every ECDSA signature valid and NO guardian ML-DSA-65 signature is refused by the incoming verifier's check", async function () {
      const v = await stranded();
      const before_ = await snapshot(v);
      const good = await replacingSigs(v, [0, 1], N, V1, 0n);
      expect(await initiateReplacing(v, N, V1, 0n, { ...good, approvals: good.approvals.map(classicalOnly) }), "neither seat").to.equal("GuardianPqRejected");
      expect(await initiateReplacing(v, N, V1, 0n, { ...good, approvals: [good.approvals[0]!, classicalOnly(good.approvals[1]!)] }), "one seat").to.equal(
        "GuardianPqRejected",
      );
      expect(await initiateReplacing(v, N, V1, 0n, { ...good, approvals: [{ ecdsa: "0x", pq: good.approvals[0]!.pq }, good.approvals[1]!] }), "hybrid").to.equal(
        "BadGuardianSignature",
      );
      expect(await initiateReplacing(v, N, V1, 0n, { seats: [1, 1], approvals: [good.approvals[1]!, good.approvals[1]!] }), "one seat twice").to.equal("BadSeats");
      expect(await snapshot(v)).to.deep.equal(before_);
    });

    it("two guardian seats with both factors each, checked by the incoming verifier, record a request that installs nothing; after the delay the incoming credential's proof installs the credential and the verifier in one call, and the vault spends again", async function () {
      const v = await stranded();
      const before_ = await snapshot(v);
      const r = await openReplacing(v);
      const pending = await snapshot(v);
      for (const key of ["credential", "roster", "verifier", "verifierCodeHash", "verifierGeneration", "credentialGeneration", "balance"])
        expect(pending[key], `${key}: nothing is installed by an initiation`).to.equal(before_[key]);
      expect(r.replacesVerifier).to.equal(true);
      expect(r.verifier).to.equal(V1.address);
      expect(r.executableAt - r.initiatedAt).to.equal(BigInt(NUMBERS.delay));

      const proof = await possession(v, N);
      expect(await execute(v, proof), "at once").to.equal("TooEarly");
      await at(r.executableAt - 1n);
      expect(await execute(v, proof), "one second before the delay has passed").to.equal("TooEarly");
      expect(await snapshot(v), "premature execution installs nothing").to.deep.equal(pending);

      await at(r.executableAt);
      const tx = await v.executeRecovery(proof.ecdsa, proof.pq, { gasLimit: PROBE_GAS });
      const receipt = await tx.wait();
      const names = receipt.logs.map((log: { topics: string[]; data: string }) => v.interface.parseLog(log)?.name);
      expect(names, "both installations are one transaction's").to.deep.equal(["RecoveryExecuted", "VerifierReplaced"]);
      const after = await snapshot(v);
      expect(after.credential.startsWith(N.address)).to.equal(true);
      expect(after.verifier).to.equal(V1.address);
      expect(after.verifierCodeHash).to.equal(V1.codeHash);
      expect(after.verifierGeneration).to.equal("1");
      expect(after.credentialGeneration).to.equal("1");
      expect(after.roster, "the roster and its handles are untouched").to.equal(before_.roster);
      expect(after.balance).to.equal(before_.balance);
      expect(await v.retiredVerifier(DEAD.address)).to.equal(true);

      // The vault works again, for the recovered credential and nobody else.
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, A, AMOUNT, 0n)), "the superseded credential").to.equal("BadSignature");
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, N, AMOUNT, 0n))).to.equal(null);
      expect(await asset.balanceOf(await v.getAddress())).to.equal(MINT - AMOUNT);
    });

    it("a dead verifier that burns all the gas it is given is recovered from too: the probe has a fixed allowance", async function () {
      const v = await stranded(BURNER);
      const r = await openReplacing(v);
      await at(r.executableAt);
      expect(await execute(v, await possession(v, N))).to.equal(null);
      expect((await snapshot(v)).verifier).to.equal(V1.address);
    });
  });

  describe("unauthorized replacements", function () {
    it("while the verifier in place answers its known answer a replacing request cannot be opened, whatever the guardians sign", async function () {
      const v = await healthy();
      const before_ = await snapshot(v);
      // Fully signed by a real quorum, to a genuine, eligible verifier.
      expect(await initiateReplacing(v, N, ALT, 0n, await replacingSigs(v, [0, 1], N, ALT, 0n))).to.equal("VerifierAvailable");
      expect(await snapshot(v)).to.deep.equal(before_);
    });

    it("a caller cannot make a working verifier look unavailable by starving the probe: at every gas limit tried the call is refused and nothing changes", async function () {
      const v = await healthy();
      const before_ = await snapshot(v);
      const sigs = await replacingSigs(v, [0, 1], N, ALT, 0n);
      const seen = new Set<string>();
      for (const gasLimit of [400_000n, 1_000_000n, 2_000_000n, 3_000_000n, 3_050_000n, 3_200_000n, 3_600_000n, 5_000_000n, 9_000_000n, PROBE_GAS]) {
        const refused = await initiateReplacing(v, N, ALT, 0n, sigs, KNOWN_ANSWER, gasLimit);
        expect(refused, `gas limit ${gasLimit}`).to.not.equal(null);
        seen.add(refused!.startsWith("UNNAMED") ? "out of gas" : refused!);
      }
      expect(await snapshot(v)).to.deep.equal(before_);
      expect([...seen], "underfunded, and with enough gas, available").to.include.members(["ProbeUnderfunded", "VerifierAvailable"]);
      expect([...seen].filter((s) => !["ProbeUnderfunded", "VerifierAvailable", "out of gas"].includes(s)), "and by no other route").to.deep.equal([]);
    });

    it("the known answer is the one committed at birth: another signature, a damaged one or none is refused before any verifier is asked", async function () {
      const v = await stranded();
      const before_ = await snapshot(v);
      const sigs = await replacingSigs(v, [0, 1], N, V1, 0n);
      const another = pqBy(K, ethers.hexlify(utf8("another message")), CTX.knownAnswer);
      for (const offered of [another, DAMAGED_ANSWER, "0x", sigs.approvals[0]!.pq])
        expect(await initiateReplacing(v, N, V1, 0n, sigs, offered)).to.equal("BadKnownAnswer");
      expect(await snapshot(v)).to.deep.equal(before_);
    });

    it("eligibility is read from the incoming verifier's code and no signature widens it: a genuine build that was not named, an address with no code and the verifier in place are refused", async function () {
      const v = await stranded();
      const before_ = await snapshot(v);
      expect(await initiateReplacing(v, N, ALT, 0n, await replacingSigs(v, [0, 1], N, ALT, 0n)), "genuine, not named at birth").to.equal("VerifierNotEligible");
      expect(await initiateReplacing(v, N, TRUE_, 0n, await replacingSigs(v, [0, 1], N, TRUE_, 0n)), "accepts everything").to.equal("VerifierNotEligible");
      const empty: Verifier = { name: "no code", address: recipient, codeHash: ZERO_HASH, contract: null };
      expect(await initiateReplacing(v, N, empty, 0n, await replacingSigs(v, [0, 1], N, empty, 0n))).to.equal("NoCode");
      expect(await initiateReplacing(v, N, DEAD, 0n, await replacingSigs(v, [0, 1], N, DEAD, 0n))).to.equal("SameVerifier");
      expect(await snapshot(v)).to.deep.equal(before_);
    });

    it("eligible code must still pass both known answers: another deployment of the dead code, and accept-everything code whose hash WAS named at birth, are refused", async function () {
      // The dead code is eligible in a vault born over it: eligibility is identity. It fails the first known answer.
      const v = await stranded();
      expect(await v.isEligibleCodeHash(DEAD2.codeHash)).to.equal(true);
      expect(await initiateReplacing(v, N, DEAD2, 0n, await replacingSigs(v, [0, 1], N, DEAD2, 0n))).to.equal("VerifierFailsKnownAnswers");
      // Accept-everything code, named at an unsigned genesis. It passes the first known answer and fails the second.
      const named = await deployVault(DEAD, TRUE_.codeHash);
      expect(await named.isEligibleCodeHash(TRUE_.codeHash)).to.equal(true);
      const before_ = await snapshot(named);
      const sigs = await replacingSigs(named, [0, 1], N, TRUE_, 0n);
      expect(await initiateReplacing(named, N, TRUE_, 0n, sigs)).to.equal("VerifierFailsKnownAnswers");
      expect(await initiateReplacing(named, N, TRUE_, 0n, { ...sigs, approvals: sigs.approvals.map(classicalOnly) })).to.equal("VerifierFailsKnownAnswers");
      expect(await snapshot(named)).to.deep.equal(before_);
    });
  });

  describe("the trust this path introduces: the incoming verifier validates its own installation", function () {
    it("ABLATION: an eligible verifier that passes both known answers and accepts forgeries lets a holder of ECDSA keys alone take the vault after the delay; the credential's counted cancellations delay it and do not stop it", async function () {
      const v = await deployVault(DEAD, WEAK.codeHash);
      const attacker = X; // holds the guardians' ECDSA keys here, and no ML-DSA-65 key of anybody's
      const forge = async (): Promise<void> => {
        const nonce = (await v.guardianNonce()) as bigint;
        const signed = await replacingSigs(v, [0, 1], attacker, WEAK, nonce);
        expect(await initiateReplacing(v, attacker, WEAK, nonce, { ...signed, approvals: signed.approvals.map(classicalOnly) }), "no ML-DSA-65 signature").to.equal(null);
      };
      // The real credential refuses, classically, as often as it is allowed to.
      for (let i = 0; i < NUMBERS.limit; i += 1) {
        await forge();
        expect(await cancelNow(v)).to.equal(null);
      }
      await forge();
      expect(await cancelNow(v), "the count is spent").to.equal("ChallengeExhausted");
      const r = await request(v);
      await at(r.executableAt);
      expect(await execute(v, classicalOnly(await possession(v, attacker))), "and no ML-DSA-65 signature here either").to.equal(null);
      const after = await snapshot(v);
      expect(after.credential.startsWith(attacker.address)).to.equal(true);
      expect(after.verifier).to.equal(WEAK.address);
      // Three things had to be true: the verifier in place was dead, the weak code was named at an unsigned genesis,
      // and it passed two known answers. The closure checks the first and the third. Nothing checks the second.
    });

    it("a request to the same weak verifier, named the same way, cannot be opened while the verifier in place answers its known answer", async function () {
      const v = await deployVault(V1, WEAK.codeHash);
      const before_ = await snapshot(v);
      const signed = await replacingSigs(v, [0, 1], X, WEAK, 0n);
      expect(await initiateReplacing(v, X, WEAK, 0n, { ...signed, approvals: signed.approvals.map(classicalOnly) })).to.equal("VerifierAvailable");
      expect(await initiateReplacing(v, X, WEAK, 0n, signed), "nor with a real quorum's full signatures").to.equal("VerifierAvailable");
      expect(await snapshot(v)).to.deep.equal(before_);
    });
  });

  describe("what an approval binds, and stale approvals", function () {
    it("an approval is for one incoming credential, one verifier address, one vault and one kind of recovery", async function () {
      const v = await stranded();
      const other = await stranded();
      const before_ = await snapshot(v);
      const good = await replacingSigs(v, [0, 1], N, V1, 0n);
      // With the ECDSA legs signed for the act submitted, only the guardians' ML-DSA-65 signatures stand in the way.
      const mixedWith = (fresh: QuorumSigs, stale: QuorumSigs): QuorumSigs => ({ ...fresh, approvals: fresh.approvals.map((p, i) => ({ ecdsa: p.ecdsa, pq: stale.approvals[i]!.pq })) });
      const forX = await replacingSigs(v, [0, 1], X, V1, 0n);
      expect(await initiateReplacing(v, X, V1, 0n, good), "approvals for N, offered for X").to.equal("BadGuardianSignature");
      expect(await initiateReplacing(v, X, V1, 0n, mixedWith(forX, good))).to.equal("GuardianPqRejected");
      // Another deployment of the very same code: the same code hash, another address.
      const forV2 = await replacingSigs(v, [0, 1], N, V2, 0n);
      expect(await initiateReplacing(v, N, V2, 0n, mixedWith(forV2, good)), "approvals for V1, offered for V2").to.equal("GuardianPqRejected");
      const elsewhere = await replacingSigs(other, [0, 1], N, V1, 0n);
      expect(await initiateReplacing(v, N, V1, 0n, mixedWith(good, elsewhere)), "another vault's").to.equal("GuardianPqRejected");
      // An approval of an ordinary recovery to N is not an approval of one that replaces the verifier.
      const ordinary = await ordinarySigs(v, [0, 1], N, 0n);
      expect(await initiateReplacing(v, N, V1, 0n, mixedWith(good, ordinary)), "an ordinary recovery's").to.equal("GuardianPqRejected");
      // The credential and an outsider are not guardians.
      const byOthers = await replacingSigs(v, [0, 1], N, V1, 0n, [A, X, G[2]!]);
      expect(await initiateReplacing(v, N, V1, 0n, byOthers)).to.equal("BadGuardianSignature");
      expect(await initiateReplacing(v, N, V1, 0n, mixedWith(good, byOthers))).to.equal("GuardianPqRejected");
      expect(await snapshot(v)).to.deep.equal(before_);
    });

    it("stale approvals are refused: after a cancellation, after an expiry, and once the recovery they were made beside has executed", async function () {
      const v = await stranded();
      const used = await replacingSigs(v, [0, 1], N, V1, 0n);
      expect(await initiateReplacing(v, N, V1, 0n, used)).to.equal(null);
      expect(await initiateReplacing(v, N, V1, 0n, used), "while the request is live").to.equal("RecoveryLive");
      expect(await cancelNow(v)).to.equal(null);
      expect(await initiateReplacing(v, N, V1, 0n, used), "after a cancellation: the nonce is spent").to.equal("BadNonce");
      const fresh = await replacingSigs(v, [0, 1], N, V1, 1n);
      expect(await initiateReplacing(v, N, V1, 1n, { ...fresh, approvals: fresh.approvals.map((p, i) => ({ ecdsa: p.ecdsa, pq: used.approvals[i]!.pq })) })).to.equal(
        "GuardianPqRejected",
      );
      // Left to expire, then offered again.
      expect(await initiateReplacing(v, N, V1, 1n, fresh)).to.equal(null);
      const r = await request(v);
      await at(r.expiresAt);
      await ethers.provider.send("evm_mine", []);
      expect(await initiateReplacing(v, N, V1, 1n, fresh), "after an expiry").to.equal("BadNonce");
      // Approved in advance for the nonce after next, to V2 and X; then a recovery to V1 executes.
      const ahead = await replacingSigs(v, [0, 1], X, V2, 3n);
      const live = await openReplacing(v);
      await at(live.executableAt);
      expect(await execute(v, await possession(v, N))).to.equal(null);
      expect(await initiateReplacing(v, X, V2, 3n, ahead), "the verifier in place works now, and the path is shut").to.equal("VerifierAvailable");
    });

    it("executeRecovery: the incoming ECDSA signature valid and NO incoming ML-DSA-65 signature is refused by the check of the verifier the request names", async function () {
      const v = await stranded();
      const r = await openReplacing(v);
      await at(r.executableAt);
      await ethers.provider.send("evm_mine", []);
      const proof = await possession(v, N);
      const before_ = await snapshot(v);
      expect(await execute(v, classicalOnly(proof))).to.equal("IncomingPqRejected");
      expect(await execute(v, { ecdsa: "0x", pq: proof.pq }), "hybrid").to.equal("BadIncomingSignature");
      const byX = await possession(v, X);
      expect(await execute(v, byX), "another holder's keys").to.equal("BadIncomingSignature");
      expect(await execute(v, { ecdsa: proof.ecdsa, pq: byX.pq })).to.equal("IncomingPqRejected");
      // A FAILED TRANSITION INSTALLS NOTHING: neither the credential nor the verifier, and the request stands.
      expect(await snapshot(v)).to.deep.equal(before_);
      expect(await v.retiredVerifier(DEAD.address)).to.equal(false);
      expect(await execute(v, proof), "control").to.equal(null);
    });

    it("a proof of possession names one request: the proof made for a cancelled request does not execute the next one", async function () {
      const v = await stranded();
      await openReplacing(v);
      const stale = await possession(v, N);
      expect(await cancelNow(v)).to.equal(null);
      const r = await openReplacing(v);
      await at(r.executableAt);
      await ethers.provider.send("evm_mine", []);
      const fresh = await possession(v, N);
      expect(await execute(v, stale)).to.equal("BadIncomingSignature");
      expect(await execute(v, { ecdsa: fresh.ecdsa, pq: stale.pq })).to.equal("IncomingPqRejected");
      expect(await execute(v, fresh)).to.equal(null);
    });
  });

  describe("cancellation and expiry, with the verifier dead", function () {
    it("the credential's classical cancellation needs no verifier: it works, it is counted, and after challengeLimit of them the recovery executes", async function () {
      const v = await stranded();
      for (let i = 0; i < NUMBERS.limit; i += 1) {
        const r = await openReplacing(v);
        await at(r.expiresAt - 1n);
        expect(await cancelNow(v), `cancellation ${i + 1}, in the last second it can be`).to.equal(null);
        expect(await execute(v, await possession(v, N)), "a cancelled request never executes").to.equal("NoRecovery");
      }
      const used = (await v.classicalCancellationSecondsUsed()) as bigint;
      expect(used <= ((await v.classicalCancellationSecondsBound()) as bigint)).to.equal(true);
      const r = await openReplacing(v);
      expect(await cancelNow(v), "a perfectly signed cancellation by the real credential").to.equal("ChallengeExhausted");
      await at(r.executableAt);
      expect(await execute(v, await possession(v, N))).to.equal(null);
      expect(String(await v.challengesUsed()), "the one reset").to.equal("0");
      expect((await snapshot(v)).verifier).to.equal(V1.address);
    });

    it("the guardians cannot withdraw a request while the verifier in place is dead; left unexecuted, it expires: it is refused at the second its window closes, and blocks nothing", async function () {
      const v = await stranded();
      const r = await openReplacing(v);
      const nonce = (await v.guardianNonce()) as bigint;
      expect(await quorumCancel(v, nonce, await quorumCancelSigs(v, [0, 1], nonce)), "fully signed, checked by the dead verifier").to.equal("GuardianPqRejected");
      const proof = await possession(v, N);
      await at(r.expiresAt);
      expect(await execute(v, proof)).to.equal("RecoveryExpired");
      expect(await v.recoveryIsLive()).to.equal(false);
      expect((await snapshot(v)).verifier, "nothing was installed").to.equal(DEAD.address);
      expect((await openReplacing(v, X)).incoming.startsWith(X.address), "a fresh request is recorded over it").to.equal(true);
    });
  });

  describe("with a working verifier, recovery, spending and withdrawal are the delayed recovery's", function () {
    it("spend: ECDSA valid and no ML-DSA-65 signature is refused by the post-quantum check", async function () {
      const v = await healthy();
      const before_ = await snapshot(v);
      const good = await spendSigs(v, A, AMOUNT, 0n);
      expect(await spend(v, AMOUNT, 0n, classicalOnly(good))).to.equal("PqRejected");
      expect(await snapshot(v)).to.deep.equal(before_);
    });

    it("spend: both factors of the credential over the whole message move the asset", async function () {
      const v = await healthy();
      const held = (await asset.balanceOf(recipient)) as bigint;
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, A, AMOUNT, 0n))).to.equal(null);
      expect(await asset.balanceOf(recipient)).to.equal(held + AMOUNT);
    });

    it("initiateRecovery: every ECDSA signature valid and NO guardian ML-DSA-65 signature is refused by the guardian post-quantum check", async function () {
      const v = await healthy();
      const before_ = await snapshot(v);
      const good = await ordinarySigs(v, [0, 1], N, 0n);
      expect(await initiateOrdinary(v, N, 0n, { ...good, approvals: good.approvals.map(classicalOnly) })).to.equal("GuardianPqRejected");
      // An approval of a replacing recovery is not an approval of an ordinary one.
      const replacing = await replacingSigs(v, [0, 1], N, ALT, 0n);
      expect(await initiateOrdinary(v, N, 0n, { ...good, approvals: good.approvals.map((p, i) => ({ ecdsa: p.ecdsa, pq: replacing.approvals[i]!.pq })) })).to.equal(
        "GuardianPqRejected",
      );
      expect(await snapshot(v)).to.deep.equal(before_);
    });

    it("an ordinary recovery, two guardian seats with both factors each, replaces the credential after the delay and leaves the verifier where it was", async function () {
      const v = await healthy();
      const before_ = await snapshot(v);
      expect(await initiateOrdinary(v, N, 0n, await ordinarySigs(v, [0, 1], N, 0n))).to.equal(null);
      const r = await request(v);
      expect(r.replacesVerifier).to.equal(false);
      expect(r.verifier).to.equal(V1.address);
      await at(r.executableAt);
      const receipt = await (await v.executeRecovery(...Object.values(await possession(v, N)), { gasLimit: PROBE_GAS })).wait();
      expect(receipt.logs.map((log: { topics: string[]; data: string }) => v.interface.parseLog(log)?.name)).to.deep.equal(["RecoveryExecuted"]);
      const after = await snapshot(v);
      expect(after.credential.startsWith(N.address)).to.equal(true);
      for (const key of ["verifier", "verifierCodeHash", "verifierGeneration"]) expect(after[key], key).to.equal(before_[key]);
      expect(await v.retiredVerifier(V1.address)).to.equal(false);
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, N, AMOUNT, 0n))).to.equal(null);
    });

    it("cancelRecoveryByQuorum: every ECDSA signature valid and NO guardian ML-DSA-65 signature is refused by the guardian post-quantum check", async function () {
      const v = await healthy();
      expect(await initiateOrdinary(v, N, 0n, await ordinarySigs(v, [0, 1], N, 0n))).to.equal(null);
      const before_ = await snapshot(v);
      const good = await quorumCancelSigs(v, [0, 1], 1n);
      expect(await quorumCancel(v, 1n, { ...good, approvals: good.approvals.map(classicalOnly) })).to.equal("GuardianPqRejected");
      expect(await snapshot(v)).to.deep.equal(before_);
    });

    it("two seats with both factors each withdraw the request, and it costs the credential none of its count", async function () {
      const v = await healthy();
      expect(await initiateOrdinary(v, N, 0n, await ordinarySigs(v, [0, 1], N, 0n))).to.equal(null);
      expect(await quorumCancel(v, 1n, await quorumCancelSigs(v, [0, 2], 1n))).to.equal(null);
      expect(await v.recoveryIsLive()).to.equal(false);
      expect(String(await v.challengesUsed())).to.equal("0");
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
    const WAYS = [
      ["answers false", flipped],
      ["reverts, one byte short", short],
      ["reverts, one byte long", long],
      ["reverts, empty", () => "0x"],
    ] as const;

    it("the source states the length the encoder produces: a 340-byte head on every message", async function () {
      const v = await stranded();
      const incoming = await principal(v, N);
      await openReplacing(v);
      const length = async (message: Promise<unknown>): Promise<number> => ethers.dataLength((await message) as string);
      const PRINCIPAL = 20 + 20 + 20 + 32 + 32;
      const TAIL = 1 + PRINCIPAL + PRINCIPAL + 32 + 8 + 8 + 8;
      const own = {
        spend: 20 + 20 + 32 + 32 + 8,
        recoveryApproval: TAIL,
        verifierRecoveryApproval: 20 + 32 + TAIL,
        recoveryPossession: PRINCIPAL + 20 + 32 + 32 + 8 + 8,
        classicalCancel: 32 + 32 + 8,
        quorumCancel: 1 + 32 + 32 + 8,
      };
      const measured = {
        spend: await length(v.spendMessage(recipient, AMOUNT, 0n, DEADLINE)),
        recoveryApproval: await length(v.recoveryApprovalMessage(0, incoming, 1n, DEADLINE)),
        verifierRecoveryApproval: await length(v.verifierRecoveryApprovalMessage(0, incoming, V1.address, 1n, DEADLINE)),
        recoveryPossession: await length(v.recoveryPossessionMessage()),
        classicalCancel: await length(v.classicalCancelMessage(0n, DEADLINE)),
        quorumCancel: await length(v.quorumCancelMessage(0, 1n, DEADLINE)),
      };
      const heads = Object.keys(own).map((k) => measured[k as keyof typeof own] - own[k as keyof typeof own]);
      expect(new Set(heads).size, `one head length under every message: ${heads.join(", ")}`).to.equal(1);
      expect(heads[0]).to.equal(340);
      const source = fs.readFileSync(SOURCE, "utf8");
      const stated = [...source.matchAll(/(?<![\d,])(\d+)[ -]bytes?\b/g)].map((m) => Number(m[1])).filter((n) => n > 100);
      expect(stated, "every length the source states").to.deep.equal([340]);
    });

    it("at the incoming verifier: whichever way it says no to a guardian's signature, or to the incoming credential's, the refusal is that party's", async function () {
      const v = await stranded();
      const good = await replacingSigs(v, [0, 1], N, V1, 0n);
      let before_ = await snapshot(v);
      for (const [name, damage] of WAYS)
        expect(await initiateReplacing(v, N, V1, 0n, { ...good, approvals: [good.approvals[0]!, { ecdsa: good.approvals[1]!.ecdsa, pq: damage(good.approvals[1]!.pq) }] }), name).to.equal(
          "GuardianPqRejected",
        );
      expect(await snapshot(v)).to.deep.equal(before_);
      expect(await initiateReplacing(v, N, V1, 0n, good), "control").to.equal(null);
      const r = await request(v);
      await at(r.executableAt);
      await ethers.provider.send("evm_mine", []);
      const proof = await possession(v, N);
      before_ = await snapshot(v);
      for (const [name, damage] of WAYS) expect(await execute(v, { ecdsa: proof.ecdsa, pq: damage(proof.pq) }), name).to.equal("IncomingPqRejected");
      expect(await snapshot(v)).to.deep.equal(before_);
      expect(await execute(v, proof), "control").to.equal(null);
    });
  });

  describe("fail closed, and what it costs", function () {
    it("MEASURED: a recovery that replaces a dead verifier: the gas of its initiation and its execution, the least limit each completes under, and that less than that installs nothing", async function () {
      const v = await stranded();
      const leastLimit = async (data: string): Promise<number> => {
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
        return high;
      };
      const size = (data: string): number => (data.length - 2) / 2;
      // Every transaction here is mined at a fixed time: the possession message carries the request's window.
      let clock = MEASURED_FROM;
      const gasOf = async (send: () => Promise<{ wait: () => Promise<{ gasUsed: bigint } | null> }>): Promise<number> => {
        clock += 100;
        await at(clock);
        return Number((await (await send()).wait())!.gasUsed);
      };
      expect(await latest(), "the fixed clock is ahead of the chain").to.be.lessThan(MEASURED_FROM);

      // A request, cancelled classically; then one that executes.
      let sigs = await replacingSigs(v, [0, 1], N, V1, 0n);
      const first = sigs;
      const initiateData = v.interface.encodeFunctionData("initiateVerifierRecovery", replacingCall(N, V1, 0n, sigs));
      const initiateLeast = await leastLimit(initiateData);
      let before_ = await snapshot(v);
      expect(await initiateReplacing(v, N, V1, 0n, sigs, KNOWN_ANSWER, BigInt(initiateLeast - 1)), "one below the least limit").to.not.equal(null);
      expect(await snapshot(v)).to.deep.equal(before_);
      const initiateGas = await gasOf(() => v.initiateVerifierRecovery(...replacingCall(N, V1, 0n, first)));
      const cancelSignature = await cancelSig(v, A, 0n);
      const cancelGas = await gasOf(() => v.cancelRecovery(0n, DEADLINE, cancelSignature));

      sigs = await replacingSigs(v, [0, 1], N, V1, 1n);
      const second = sigs;
      await gasOf(() => v.initiateVerifierRecovery(...replacingCall(N, V1, 1n, second)));
      const r = await request(v);
      await at(r.executableAt);
      await ethers.provider.send("evm_mine", []);
      const proof = await possession(v, N);
      const executeData = v.interface.encodeFunctionData("executeRecovery", [proof.ecdsa, proof.pq]);
      const executeLeast = await leastLimit(executeData);
      before_ = await snapshot(v);
      expect(await execute(v, proof, BigInt(executeLeast - 1)), "one below the least limit").to.not.equal(null);
      expect(await snapshot(v), "neither the credential nor the verifier").to.deep.equal(before_);
      clock = Number(r.executableAt) + 900;
      const executeGas = await gasOf(() => v.executeRecovery(proof.ecdsa, proof.pq));
      const spendSignatures = await spendSigs(v, N, UNIT, 0n);
      const spendGas = await gasOf(() => v.spend(recipient, UNIT, 0n, DEADLINE, spendSignatures.ecdsa, spendSignatures.pq));

      const artifact = JSON.parse(fs.readFileSync(ARTIFACT, "utf8")) as { deployedBytecode: string };
      const measured = {
        _WARNING:
          "EXPERIMENTAL. Measured on a local simulated EVM (Hardhat EDR, Osaka rules). Not a cost claim for any network; Base costs are not measured.",
        schema: "gen2-pq-verifier-recovery-closure/measurements.v1",
        experimentalParameters: {
          _WARNING:
            "Constructor arguments of this deployment. The delay, window and limit are read from the admission candidate's source for a like-for-like comparison; the probe allowance is this suite's. Not admitted parameters, and not the requirement's cumulative bound, which no decision has selected.",
          recoveryDelaySeconds: NUMBERS.delay,
          recoveryExpirySeconds: NUMBERS.expiry,
          challengeLimit: NUMBERS.limit,
          probeGas: NUMBERS.probeGas,
        },
        initiateVerifierRecovery: {
          verifierInPlace: "a stub that reverts on every call",
          mlDsa65VerificationsByTheIncomingVerifier: 4,
          of: "the known answer, the damaged known answer, and two guardian approvals",
          gasUsed: initiateGas,
          leastGasLimitThatCompletes: initiateLeast,
          calldataBytes: size(initiateData),
        },
        executeRecovery: {
          installs: "the credential and the verifier",
          mlDsa65VerificationsPerCall: 1,
          gasUsed: executeGas,
          leastGasLimitThatCompletes: executeLeast,
          calldataBytes: size(executeData),
        },
        cancelRecovery: { mlDsa65VerificationsPerCall: 0, gasUsed: cancelGas },
        spendAfterRecovery: { mlDsa65VerificationsPerCall: 1, gasUsed: spendGas },
        limits: {
          eip7825TransactionGasCap: TX_GAS_CAP,
          headroomUnderTheCapForAnInitiation: TX_GAS_CAP - initiateLeast,
          closureRuntimeBytes: (artifact.deployedBytecode.length - 2) / 2,
          eip170CodeSizeLimit: 24_576,
        },
      };
      expect(initiateLeast).to.be.lessThan(TX_GAS_CAP);
      expect(measured.limits.closureRuntimeBytes).to.be.lessThan(24_576);
      for (const key of ["initiateVerifierRecovery", "executeRecovery", "cancelRecovery"] as const) console.log(`      ${key} ` + JSON.stringify(measured[key]));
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

  // Placed after the measured test on purpose: these deployments must not move the addresses that record depends on.
  describe("recovery availability: what happens, and what is left unresolved", function () {
    /** A verifier that works while switched on and reverts while off, with one code hash throughout. */
    async function switchable(): Promise<Verifier & { set: (on: boolean) => Promise<void> }> {
      const fixture = await ethers.deployContract("VerifierRecoveryClosureSwitchableVerifier", [V1.address], signer);
      await fixture.deploymentTransaction()!.wait();
      const address = await fixture.getAddress();
      return {
        name: "switchable",
        address,
        codeHash: await codeHashOf(address),
        contract: null,
        set: async (on: boolean) => {
          await (await fixture.set(on)).wait();
        },
      };
    }

    it("no eligible replacement is available: a vault whose verifier is dead and whose eligible set holds nothing that works stays shut, whatever is signed", async function () {
      // Born over dead code, with no alternate: the only eligible code is the dead code itself.
      const alone = await deployVault(DEAD, ZERO_HASH);
      // Born over dead code, with other dead code named as the alternate.
      const both_ = await deployVault(DEAD, BURNER.codeHash);
      for (const v of [alone, both_]) {
        const before_ = await snapshot(v);
        expect(await initiateReplacing(v, N, V1, 0n, await replacingSigs(v, [0, 1], N, V1, 0n)), "a working verifier that was not named").to.equal("VerifierNotEligible");
        expect(await initiateReplacing(v, N, DEAD2, 0n, await replacingSigs(v, [0, 1], N, DEAD2, 0n)), "eligible, and dead").to.equal("VerifierFailsKnownAnswers");
        expect(await spend(v, AMOUNT, 0n, await spendSigs(v, A, AMOUNT, 0n)), "and it cannot spend").to.equal("PqRejected");
        expect(await initiateOrdinary(v, N, 0n, await ordinarySigs(v, [0, 1], N, 0n)), "nor recover under the dead verifier").to.equal("GuardianPqRejected");
        expect(await snapshot(v)).to.deep.equal(before_);
      }
      expect(await initiateReplacing(both_, N, BURNER, 0n, await replacingSigs(both_, [0, 1], N, BURNER, 0n)), "the named alternate, dead too").to.equal(
        "VerifierFailsKnownAnswers",
      );
      // UNRESOLVED: nothing in this closure gets these vaults out. That is the emergency escape, which is not built.
    });

    it("the verifier in place decides whether a replacing request can be opened: while it answers none can, and when it stops one can", async function () {
      const sw = await switchable();
      await sw.set(true);
      const v = await deployVault(sw, V1.codeHash);
      const sigs = await replacingSigs(v, [0, 1], N, V1, 0n);
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, A, AMOUNT, 0n)), "it works: the credential spends").to.equal(null);
      expect(await initiateReplacing(v, N, V1, 0n, sigs), "and no replacing request can be opened").to.equal("VerifierAvailable");
      await sw.set(false);
      expect(await spend(v, AMOUNT, 1n, await spendSigs(v, A, AMOUNT, 1n)), "it stops: the credential cannot spend").to.equal("PqRejected");
      expect(await initiateReplacing(v, N, V1, 0n, sigs), "and the same approvals now open the path").to.equal(null);
    });

    it("the verifier answers again while a recovery is pending: the credential spends again, and the guardians can withdraw the request, which they could not while it was dead; after that withdrawal a replacing initiation is refused as VerifierAvailable", async function () {
      const sw = await switchable();
      const v = await deployVault(sw, V1.codeHash);
      await openReplacing(v);
      const nonce = (await v.guardianNonce()) as bigint;
      const withdrawal = await quorumCancelSigs(v, [0, 1], nonce);
      expect(await quorumCancel(v, nonce, withdrawal), "while the verifier is dead").to.equal("GuardianPqRejected");
      await sw.set(true);
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, A, AMOUNT, 0n)), "the credential, under the verifier that answers again").to.equal(null);
      expect(await quorumCancel(v, nonce, withdrawal), "the very same withdrawal, now checkable").to.equal(null);
      expect(await v.recoveryIsLive()).to.equal(false);
      const again = (await v.guardianNonce()) as bigint;
      expect(await initiateReplacing(v, N, V1, again, await replacingSigs(v, [0, 1], N, V1, again)), "the path is shut again").to.equal("VerifierAvailable");
      expect(await initiateOrdinary(v, N, again, await ordinarySigs(v, [0, 1], N, again)), "and ordinary recovery is open again").to.equal(null);
    });

    it("BASELINE BEHAVIOUR, AN OWNER DECISION: a replacing request recorded while the verifier was dead still executes after its delay if nobody cancels it, though the verifier answers again; availability is tested at initiation and not again", async function () {
      const sw = await switchable();
      const v = await deployVault(sw, V1.codeHash);
      const r = await openReplacing(v);
      await sw.set(true);
      // The guardians, and the credential, whose count is unspent here, each have a refusal that works now. Here neither uses it.
      await at(r.executableAt);
      expect(await execute(v, await possession(v, N))).to.equal(null);
      const after = await snapshot(v);
      expect(after.verifier, "a verifier that was answering has been replaced").to.equal(V1.address);
      expect(after.credential.startsWith(N.address)).to.equal(true);
      expect(await v.retiredVerifier(sw.address)).to.equal(true);
    });

    it("the same, refused in time: with the verifier answering again, the credential's classical cancellation stops the pending replacement while its count is unspent, and it is counted", async function () {
      const sw = await switchable();
      const v = await deployVault(sw, V1.codeHash);
      await openReplacing(v);
      await sw.set(true);
      expect(await cancelNow(v)).to.equal(null);
      expect(String(await v.challengesUsed())).to.equal("1");
      expect((await snapshot(v)).verifier, "nothing was installed").to.equal(sw.address);
      const nonce = (await v.guardianNonce()) as bigint;
      expect(await initiateReplacing(v, N, V1, nonce, await replacingSigs(v, [0, 1], N, V1, nonce))).to.equal("VerifierAvailable");
    });

    it("authority does not change under a pending request: a second request of either kind is refused while one is live, and the credential that an executed recovery supersedes cannot cancel the next", async function () {
      const v = await stranded();
      const r = await openReplacing(v);
      const nonce = (await v.guardianNonce()) as bigint;
      const before_ = await snapshot(v);
      expect(await initiateReplacing(v, X, V2, nonce, await replacingSigs(v, [0, 1], X, V2, nonce)), "another replacing request").to.equal("RecoveryLive");
      expect(await initiateOrdinary(v, X, nonce, await ordinarySigs(v, [0, 1], X, nonce)), "an ordinary one").to.equal("RecoveryLive");
      expect(await snapshot(v), "and neither burns a nonce").to.deep.equal(before_);
      await at(r.executableAt);
      expect(await execute(v, await possession(v, N))).to.equal(null);
      // V1 works, so the next recovery is an ordinary one. The superseded credential has no say in it.
      const next = (await v.guardianNonce()) as bigint;
      expect(await initiateOrdinary(v, X, next, await ordinarySigs(v, [0, 1], X, next))).to.equal(null);
      expect(await cancelNow(v, A), "the superseded credential").to.equal("BadSignature");
      expect(String(await v.cancelNonce()), "the cancellation nonce is continuous: it was not returned to zero").to.equal("0");
      expect(await cancelNow(v, N), "the credential in place").to.equal(null);
    });

    it("a limit of zero: no classical cancellation is accepted while the verifier is dead, and the recovery executes after its delay", async function () {
      const v = await deployVault(DEAD, V1.codeHash, { ...NUMBERS, limit: 0 });
      const r = await openReplacing(v);
      expect(await cancelNow(v), "a perfectly signed cancellation").to.equal("ChallengeExhausted");
      expect(Number(await v.classicalCancellationSecondsBound())).to.equal(0);
      await at(r.executableAt);
      expect(await execute(v, await possession(v, N))).to.equal(null);
    });

    // The WalletWall Quantum Lab's verifier conformance 02, findings V-A1, V-C13 and V-A2, each pinned against the
    // unchanged contract. The first two turn on which refusal answers when. The third turns on what a known answer
    // that is not a valid signature does to each of the two checks that use it.
    it("V-A1: a second initiation while a replacing request is live is refused as RecoveryLive, whether the verifier answers or not; once the request is withdrawn or has expired and the verifier answers, a replacing initiation is refused as VerifierAvailable", async function () {
      const sw = await switchable();
      const v = await deployVault(sw, V1.codeHash);
      await openReplacing(v);
      let nonce = (await v.guardianNonce()) as bigint;
      const replacing = await replacingSigs(v, [0, 1], X, V2, nonce);
      const ordinary = await ordinarySigs(v, [0, 1], X, nonce);

      // SEQUENCE 1: the request is live. The live request answers first, whatever the verifier in place is doing.
      expect(await initiateReplacing(v, X, V2, nonce, replacing), "pending, the verifier not answering").to.equal("RecoveryLive");
      expect(await initiateOrdinary(v, X, nonce, ordinary), "an ordinary one, in the same state").to.equal("RecoveryLive");
      await sw.set(true);
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, A, AMOUNT, 0n)), "the verifier answers again: the credential spends").to.equal(null);
      const pending = await snapshot(v);
      expect(await initiateReplacing(v, X, V2, nonce, replacing), "pending, the verifier answering again").to.equal("RecoveryLive");
      expect(await initiateOrdinary(v, X, nonce, ordinary), "an ordinary one, in the same state").to.equal("RecoveryLive");
      expect(await snapshot(v), "the request stands and no nonce is burnt").to.deep.equal(pending);

      // SEQUENCE 2: the guardians withdraw it. With no request live, it is the availability of the verifier that answers.
      expect(await quorumCancel(v, nonce, await quorumCancelSigs(v, [0, 1], nonce)), "the guardians' withdrawal").to.equal(null);
      nonce = (await v.guardianNonce()) as bigint;
      expect(await initiateReplacing(v, X, V2, nonce, await replacingSigs(v, [0, 1], X, V2, nonce)), "after the withdrawal").to.equal("VerifierAvailable");

      // The same at an expiry: RecoveryLive in the request's last live second, VerifierAvailable in the second it expires.
      await sw.set(false);
      const r = await openReplacing(v);
      await sw.set(true);
      nonce = (await v.guardianNonce()) as bigint;
      const later = await replacingSigs(v, [0, 1], X, V2, nonce);
      await at(r.expiresAt - 1n);
      expect(await initiateReplacing(v, X, V2, nonce, later), "in the request's last live second").to.equal("RecoveryLive");
      await at(r.expiresAt);
      expect(await initiateReplacing(v, X, V2, nonce, later), "in the second it expires").to.equal("VerifierAvailable");
    });

    it("V-C13: with the verifier answering again and the credential's count spent, its cancellation is refused as ChallengeExhausted; the guardians' withdrawal is still accepted; and when they do not use it the request is executed in the block after the verifier in place answered a spend at maturity, and replaces that verifier", async function () {
      const sw = await switchable();
      const v = await deployVault(sw, V1.codeHash);
      // The count is spent while the verifier is out: challengeLimit requests, each cancelled classically.
      for (let i = 0; i < NUMBERS.limit; i += 1) {
        await openReplacing(v);
        expect(await cancelNow(v), `cancellation ${i + 1}`).to.equal(null);
      }
      expect([Number(await v.challengesUsed()), Number(await v.challengeLimit())], "the count is spent").to.deep.equal([NUMBERS.limit, NUMBERS.limit]);

      await openReplacing(v);
      await sw.set(true);
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, A, AMOUNT, 0n)), "the verifier answers again: the credential spends").to.equal(null);
      const pending = await snapshot(v);
      expect(await cancelNow(v), "a perfectly signed cancellation by the credential in place").to.equal("ChallengeExhausted");
      expect(await snapshot(v), "the request stands").to.deep.equal(pending);
      // The guardians' withdrawal is the one refusal left, and in this state it is accepted.
      const nonce = (await v.guardianNonce()) as bigint;
      expect(await quorumCancel(v, nonce, await quorumCancelSigs(v, [0, 1], nonce)), "the guardians' withdrawal").to.equal(null);
      expect(await v.recoveryIsLive()).to.equal(false);
      expect(Number(await v.challengesUsed()), "which refunds the credential nothing").to.equal(NUMBERS.limit);

      // The same state again, and this time the guardians do not withdraw.
      await sw.set(false);
      const r = await openReplacing(v);
      await sw.set(true);
      expect(await cancelNow(v), "the credential still has no refusal").to.equal("ChallengeExhausted");
      await at(r.executableAt);
      expect(await spend(v, AMOUNT, 1n, await spendSigs(v, A, AMOUNT, 1n)), "at maturity the verifier in place answers a spend").to.equal(null);
      // NO RE-TEST AT EXECUTION. The next block's call replaces that verifier, and asks the verifier in place nothing.
      expect(await execute(v, await possession(v, N)), "and the request executes").to.equal(null);
      const after = await snapshot(v);
      expect(after.verifier, "a verifier that was answering has been replaced").to.equal(V1.address);
      expect(after.credential.startsWith(N.address)).to.equal(true);
      expect(await v.retiredVerifier(sw.address)).to.equal(true);
      expect(after.challengesUsed, "the epoch's one reset").to.equal("0");
    });

    it("V-C13: with a limit of zero the credential never has a refusal: the verifier answering again, its cancellation is refused and the request executes", async function () {
      const sw = await switchable();
      const v = await deployVault(sw, V1.codeHash, { ...NUMBERS, limit: 0 });
      const r = await openReplacing(v);
      await sw.set(true);
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, A, AMOUNT, 0n)), "the verifier answers again: the credential spends").to.equal(null);
      expect(await cancelNow(v), "a perfectly signed cancellation").to.equal("ChallengeExhausted");
      await at(r.executableAt);
      expect(await execute(v, await possession(v, N))).to.equal(null);
      expect((await snapshot(v)).verifier, "a verifier that was answering has been replaced").to.equal(V1.address);
    });

    /** A vault born committing to `answer` as its known answer, whatever that signature is worth. Genesis checks nothing. */
    async function bornCommittingTo(birth: Verifier, alternate: string, answer: string): Promise<Contract> {
      const v = await ethers.deployContract(CONTRACT, deployArgs(birth, alternate, NUMBERS, ethers.keccak256(answer)), signer);
      await v.deploymentTransaction()!.wait();
      await (await asset.mint(await v.getAddress(), MINT)).wait();
      return v as unknown as Contract;
    }
    /** A real ML-DSA-65 signature by the known-answer key over ANOTHER text: well formed, and not valid for the known answer's. */
    const invalidAnswer = (): string => pqBy(K, ethers.hexlify(utf8("not the text of the known answer")), CTX.knownAnswer);

    it("V-A2: a known answer that is not a valid signature fails the availability probe of a verifier that works, and does not qualify an incoming verifier that works either: a replacing initiation is refused as VerifierFailsKnownAnswers", async function () {
      const INVALID = invalidAnswer();
      const message = ethers.hexlify(utf8(KNOWN_ANSWER_MESSAGE));
      for (const verifier of [V1, ALT])
        expect(await verifier.contract!["verify(bytes,bytes,bytes,bytes)"].staticCall(K.handle, message, INVALID, utf8(CTX.knownAnswer)), `${verifier.name} does not accept it`).to.equal(false);

      const v = await bornCommittingTo(V1, ALT.codeHash, INVALID);
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, A, AMOUNT, 0n)), "the verifier in place works: the credential spends").to.equal(null);
      const before_ = await snapshot(v);
      const sigs = await replacingSigs(v, [0, 1], N, ALT, 0n);
      // The probe of the verifier in place fails, so the call is NOT refused as VerifierAvailable. The same answer is then
      // put to the incoming verifier, which verifies correctly and therefore does not accept it.
      expect(await initiateReplacing(v, N, ALT, 0n, sigs, INVALID), "fully approved, to a working eligible verifier, with the answer committed").to.equal("VerifierFailsKnownAnswers");
      expect(await initiateReplacing(v, N, ALT, 0n, sigs, KNOWN_ANSWER), "the valid signature is not the one committed").to.equal("BadKnownAnswer");
      expect(await snapshot(v), "nothing is recorded").to.deep.equal(before_);

      // CONTROL: the same two working verifiers in a vault whose known answer is valid. There it is the probe that refuses.
      const control = await healthy();
      expect(await initiateReplacing(control, N, ALT, 0n, await replacingSigs(control, [0, 1], N, ALT, 0n)), "with a valid known answer").to.equal("VerifierAvailable");
    });

    it("V-A2: the availability consequence: a vault born over such a known answer can never move to a verifier that works, so when its own verifier does not answer it stays shut to every verifier that works", async function () {
      const INVALID = invalidAnswer();
      // The verifier in place is dead from birth and working code is named as eligible: the case this path exists for.
      const v = await bornCommittingTo(DEAD, V1.codeHash, INVALID);
      const before_ = await snapshot(v);
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, A, AMOUNT, 0n)), "it cannot spend").to.equal("PqRejected");
      expect(await initiateOrdinary(v, N, 0n, await ordinarySigs(v, [0, 1], N, 0n)), "nor recover under the dead verifier").to.equal("GuardianPqRejected");
      for (const to of [V1, V2])
        expect(await initiateReplacing(v, N, to, 0n, await replacingSigs(v, [0, 1], N, to, 0n), INVALID), `to ${to.name}, working and eligible`).to.equal("VerifierFailsKnownAnswers");
      expect(await initiateReplacing(v, N, V1, 0n, await replacingSigs(v, [0, 1], N, V1, 0n), KNOWN_ANSWER), "the valid signature is not the one committed").to.equal("BadKnownAnswer");
      expect(await snapshot(v), "whatever is signed, nothing is recorded").to.deep.equal(before_);

      // CONTROL: the same vault born with a valid known answer accepts this very call.
      const control = await stranded();
      expect(await initiateReplacing(control, N, V1, 0n, await replacingSigs(control, [0, 1], N, V1, 0n)), "with a valid known answer").to.equal(null);
    });

    it("V-A2: what such a known answer does leave open from birth, whether the verifier in place works or not: the path to the weak fixture, eligible code that wrongly accepts that signature, on ECDSA signatures alone", async function () {
      const INVALID = invalidAnswer();
      const damaged = ethers.getBytes(INVALID);
      damaged[damaged.length >> 1] = damaged[damaged.length >> 1]! ^ 0x01;
      // The weak fixture, built to refuse this answer's damaged form: it accepts the invalid answer and every forgery.
      const fixture = await ethers.deployContract("VerifierRecoveryClosureWeakVerifier", [ethers.keccak256(damaged)], signer);
      await fixture.deploymentTransaction()!.wait();
      const weak: Verifier = { name: "weak, for the invalid answer", address: await fixture.getAddress(), codeHash: await codeHashOf(await fixture.getAddress()), contract: null };

      const v = await bornCommittingTo(V1, weak.codeHash, INVALID);
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, A, AMOUNT, 0n)), "the verifier in place works: the credential spends").to.equal(null);
      const signed = await replacingSigs(v, [0, 1], X, weak, 0n);
      expect(await initiateReplacing(v, X, weak, 0n, { ...signed, approvals: signed.approvals.map(classicalOnly) }, INVALID), "no ML-DSA-65 signature of anybody's").to.equal(null);
      const r = await request(v);
      expect([r.replacesVerifier, r.verifier, r.active], "a replacing request is recorded under a verifier that answers").to.deep.equal([true, weak.address, true]);

      // The same under a verifier that does not answer, where the guardians cannot withdraw what is recorded.
      const dead = await bornCommittingTo(DEAD, weak.codeHash, INVALID);
      const forgedDead = await replacingSigs(dead, [0, 1], X, weak, 0n);
      expect(await initiateReplacing(dead, X, weak, 0n, { ...forgedDead, approvals: forgedDead.approvals.map(classicalOnly) }, INVALID), "under a dead verifier").to.equal(null);
      const nonce = (await dead.guardianNonce()) as bigint;
      expect(await quorumCancel(dead, nonce, await quorumCancelSigs(dead, [0, 1], nonce)), "the guardians' fully signed withdrawal").to.equal("GuardianPqRejected");

      // CONTROL: with a valid known answer, no request to weak code named the same way can be opened while the verifier answers.
      const control = await deployVault(V1, WEAK.codeHash);
      const forged = await replacingSigs(control, [0, 1], X, WEAK, 0n);
      expect(await initiateReplacing(control, X, WEAK, 0n, { ...forged, approvals: forged.approvals.map(classicalOnly) }), "with a valid known answer").to.equal("VerifierAvailable");
    });
  });

  // The convention for T-A5 of the WalletWall Quantum Lab's stateful conformance studies, as this closure has it,
  // read from the revert data: until this test, no test in this suite read an error's argument.
  describe("error arguments, as the conventions state them", function () {
    /** The error a refused call died with AND its arguments, decoded from the revert data: "Name(1)". Null when it settled. */
    async function refusal(send: () => Promise<{ wait: () => Promise<unknown> }>, iface: Interface): Promise<string | null> {
      try {
        await (await send()).wait();
        return null;
      } catch (e) {
        const data = (e as { data?: unknown }).data;
        if (typeof data !== "string" || !/^0x[0-9a-fA-F]{8,}$/.test(data)) return "NO REVERT DATA";
        const parsed = iface.parseError(data);
        return parsed ? `${parsed.name}(${[...parsed.args].map(String).join(",")})` : "UNKNOWN:" + data;
      }
    }

    it("T-A5: a guardian's refusal carries its roster seat, at an initiation and at a withdrawal; in this closure the incoming credential's two refusals are declared with no argument and carry none", async function () {
      const patched = (pairs: Pair[], index: number, patch: Partial<Pair>): Pair[] => pairs.map((p, i) => (i === index ? { ...p, ...patch } : p));
      const v = await stranded();
      let before_ = await snapshot(v);
      const initiating = (s: QuorumSigs) => refusal(() => v.initiateVerifierRecovery(...replacingCall(N, V1, 0n, s), { gasLimit: PROBE_GAS }), v.interface);
      // Approved by seats 1 and 2, so that a seat is told apart from a position in the call.
      const approved = await replacingSigs(v, [1, 2], N, V1, 0n);
      expect(await initiating({ ...approved, approvals: patched(approved.approvals, 0, { ecdsa: "0x" }) }), "the first approval, of seat 1").to.equal("BadGuardianSignature(1)");
      expect(await initiating({ ...approved, approvals: patched(approved.approvals, 1, { ecdsa: "0x" }) }), "the second approval, of seat 2").to.equal("BadGuardianSignature(2)");
      expect(await initiating({ ...approved, approvals: patched(approved.approvals, 0, { pq: "0x" }) })).to.equal("GuardianPqRejected(1)");
      expect(await initiating({ ...approved, approvals: patched(approved.approvals, 1, { pq: "0x" }) })).to.equal("GuardianPqRejected(2)");
      expect(await snapshot(v), "every refusal left the vault as it was").to.deep.equal(before_);
      expect(await initiating(approved), "control: the same approvals, whole").to.equal(null);

      // A withdrawal by seats 1 and 2, checked by the verifier in place, which is dead here.
      const nonce = (await v.guardianNonce()) as bigint;
      const withdrawal = await quorumCancelSigs(v, [1, 2], nonce);
      const withdrawing = (s: QuorumSigs) => refusal(() => v.cancelRecoveryByQuorum(nonce, DEADLINE, ...quorumArgs(s), { gasLimit: PROBE_GAS }), v.interface);
      before_ = await snapshot(v);
      expect(await withdrawing({ ...withdrawal, approvals: patched(withdrawal.approvals, 0, { ecdsa: "0x" }) })).to.equal("BadGuardianSignature(1)");
      expect(await withdrawing(withdrawal), "fully signed: the dead verifier refuses the first approving seat").to.equal("GuardianPqRejected(1)");

      // At execution the incoming credential's two errors are declared with no argument, and carry none.
      const r = await request(v);
      await at(r.executableAt);
      await ethers.provider.send("evm_mine", []);
      const proof = await possession(v, N);
      const executing = (p: Pair) => refusal(() => v.executeRecovery(p.ecdsa, p.pq, { gasLimit: PROBE_GAS }), v.interface);
      expect(await executing({ ecdsa: "0x", pq: proof.pq })).to.equal("BadIncomingSignature()");
      expect(await executing({ ecdsa: proof.ecdsa, pq: "0x" })).to.equal("IncomingPqRejected()");
      expect(await snapshot(v), "every refusal left the vault as it was").to.deep.equal(before_);
      const inputs = (name: string): string[] => v.interface.getError(name)!.inputs.map((i: { type: string; name: string }) => `${i.type} ${i.name}`);
      expect(
        [inputs("BadGuardianSignature"), inputs("GuardianPqRejected"), inputs("BadIncomingSignature"), inputs("IncomingPqRejected")],
        "as declared",
      ).to.deep.equal([["uint256 seat"], ["uint256 seat"], [], []]);
      expect(await executing(proof), "control: the same proof, whole").to.equal(null);
    });
  });
});

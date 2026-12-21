/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION. NOT AUDITED. NO DEPLOYMENT. NOT A KERNEL CANDIDATE.
 *
 * DELAYED RECOVERY UNDER A REAL POST-QUANTUM CHECK, WITH CLASSICAL CANCELLATION BOUNDED.
 * contracts/VaultPqDelayedRecoveryClosurePrototype.sol has six state-changing functions: `spend`,
 * `initiateRecovery`, `executeRecovery`, `cancelRecovery`, `cancelRecoveryByQuorum` and `rotateGuardians`. On a
 * local simulated EVM, with the verifier spike's pinned ML-DSA-65 verifier, this suite shows:
 *
 *   - initiation takes two guardian seats with BOTH factors each, and changes nobody's authority;
 *   - execution is refused one second before the delay has passed, succeeds after it on the incoming credential's
 *     proof of possession with BOTH of its factors, and is refused once the window has closed;
 *   - the credential can cancel on its ECDSA signature ALONE, a counted number of times; after that the cancellation
 *     is refused and the recovery executes. Nothing classical resets the count;
 *   - the guardians' own cancellation takes both factors, so it is not classical refusal authority;
 *   - the superseded credential and the superseded roster lose authority, and an approved request survives a
 *     roster replacement, as on the kernels;
 *   - spending and roster replacement behave as in the closures beside this one.
 *
 * THE PARAMETERS ARE EXPERIMENTAL. The delay, the window and the cancellation limit are constructor arguments. The
 * values this suite deploys with are read from the admission candidate's own source, so that the comparison is like
 * for like, plus two other sets to show nothing depends on them. None is proposed for any network, and none is the
 * requirement's admitted cumulative bound: that row still reads FAIL, and this suite checks that it does.
 *
 * WHAT IT DOES NOT ESTABLISH. The spend closure's whole list, unchanged: the verifier is unreviewed; a published
 * key's expansion is unchecked on chain (PQR-9 is open); genesis is unsigned; code identities are 256-bit hashes.
 * It meets no admission row and changes no verdict.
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

const HERE = "prototype/vnext-kernel/generation-2-pq-recovery-closure";
const CONTRACT = "VaultPqDelayedRecoveryClosurePrototype";
const SOURCE = `${HERE}/contracts/${CONTRACT}.sol`;
const ARTIFACT = `${HERE}/artifacts/${HERE}/contracts/${CONTRACT}.sol/${CONTRACT}.json`;
const MEASUREMENTS_PATH = `${HERE}/MEASUREMENTS.json`;
const CANDIDATE_SOURCE = "prototype/vnext-kernel/generation-2/contracts/VaultKernelGen2Prototype.sol";
const CRITERIA_PATH = "prototype/vnext-kernel/generation-2/ADMISSION_CRITERIA.json";
const CTX = {
  spend: "WalletWall/Gen2/recovery-closure/1/spend/ML-DSA-65/pure",
  recover: "WalletWall/Gen2/recovery-closure/1/recover/guardian/ML-DSA-65/pure",
  recoverPossession: "WalletWall/Gen2/recovery-closure/1/recover/incoming-credential/ML-DSA-65/pure",
  cancelQuorum: "WalletWall/Gen2/recovery-closure/1/cancel-recovery/guardian/ML-DSA-65/pure",
  roster: "WalletWall/Gen2/recovery-closure/1/roster/guardian/ML-DSA-65/pure",
  rosterPossession: "WalletWall/Gen2/recovery-closure/1/roster/incoming-guardian/ML-DSA-65/pure",
};
const ECDSA_TAG = "WalletWall/Gen2/recovery-closure/1/ECDSA-leg";
const UNIT = 1_000_000n;
const MINT = 100_000n * UNIT;
const AMOUNT = 250n * UNIT;
const DEADLINE = 4_000_000_000n;
const PROBE_GAS = 16_000_000n;
const TX_GAS_CAP = 16_777_216;
const DAY = 86_400;
/** The fixed chain time the measured test runs from: 2036, so that its messages are the same on every run. */
const MEASURED_FROM = 2_100_000_000;

/** The admission candidate's own constants, read from its source: experimental inputs here, admitted nowhere. */
function candidateConstant(name: string): number {
  const source = fs.readFileSync(CANDIDATE_SOURCE, "utf8");
  const days = new RegExp(`constant ${name} = (\\d+) days;`).exec(source);
  if (days) return Number(days[1]) * DAY;
  const plain = new RegExp(`constant ${name} = (\\d+);`).exec(source);
  if (plain) return Number(plain[1]);
  throw new Error(`the candidate declares no constant ${name}`);
}
interface Parameters_ {
  delay: number;
  expiry: number;
  limit: number;
}
const CANDIDATE: Parameters_ = {
  delay: candidateConstant("RECOVERY_DELAY"),
  expiry: candidateConstant("RECOVERY_EXPIRY"),
  limit: candidateConstant("CHALLENGE_LIMIT"),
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
interface Pair {
  ecdsa: string;
  pq: string;
}
interface QuorumSigs {
  seats: number[];
  approvals: Pair[];
}
interface RosterSigs extends QuorumSigs {
  incoming: Pair[];
}

describe("Generation-2 post-quantum delayed recovery closure — two stages, and classical cancellation bounded", function () {
  this.timeout(1_800_000);

  let signer: Awaited<ReturnType<typeof ethers.getSigner>>;
  let verifier: Contract;
  let verifierAddress: string;
  let asset: Contract;
  let recipient: string;
  let A: Holder; // the credential at birth
  let N: Holder; // the credential a recovery installs
  let X: Holder; // an outsider with real keys of its own
  let G: Holder[]; // the roster at birth
  let H: Holder[]; // the roster it is replaced by

  async function holder(name: string): Promise<Holder> {
    const ecdsa = new ethers.SigningKey(ethers.id(`pq-recovery-closure/${name}/ecdsa`));
    const keys = ml_dsa65.keygen(unhex(ethers.id(`pq-recovery-closure/${name}/ml-dsa-65`)));
    const blob = expandToBlob(hex(keys.publicKey));
    const handle = (await verifier.setKey.staticCall(blob)) as string;
    await (await verifier.setKey(blob)).wait();
    return { name, ecdsa, address: ethers.computeAddress(ecdsa.publicKey), pqSecret: keys.secretKey, handle };
  }

  const ecdsaBy = (h: Holder, message: string): string =>
    h.ecdsa.sign(ethers.keccak256(ethers.concat([ethers.toUtf8Bytes(ECDSA_TAG), message]))).serialized;
  const pqBy = (h: Holder, message: string, context: string): string =>
    with0x(hex(ml_dsa65.sign(unhex(message), h.pqSecret, { extraEntropy: false, context: utf8(context) })));
  const both = (h: Holder, message: string, context: string): Pair => ({
    ecdsa: ecdsaBy(h, message),
    pq: pqBy(h, message, context),
  });
  const classicalOnly = (p: Pair): Pair => ({ ecdsa: p.ecdsa, pq: "0x" });

  // ---- time ------------------------------------------------------------------------------------------------
  const latest = async (): Promise<number> => Number((await ethers.provider.getBlock("latest"))!.timestamp);
  const advance = async (seconds: number): Promise<void> => {
    await ethers.provider.send("evm_increaseTime", [seconds]);
    await ethers.provider.send("evm_mine", []);
  };
  /** The next transaction is mined at exactly `timestamp`. */
  const at = async (timestamp: number | bigint): Promise<void> => {
    await ethers.provider.send("evm_setNextBlockTimestamp", [Number(timestamp)]);
  };

  // ---- deployment ------------------------------------------------------------------------------------------
  const deployArgs = async (p: Parameters_, first: Holder = A, roster: Holder[] = G): Promise<unknown[]> => [
    await asset.getAddress(),
    verifierAddress,
    first.address,
    first.handle,
    roster.map((g) => g.address),
    roster.map((g) => g.handle),
    p.delay,
    p.expiry,
    p.limit,
  ];
  async function deployVault(p: Parameters_ = CANDIDATE): Promise<Contract> {
    const v = await ethers.deployContract(CONTRACT, await deployArgs(p), signer);
    await v.deploymentTransaction()!.wait();
    await (await asset.mint(await v.getAddress(), MINT)).wait();
    return v as unknown as Contract;
  }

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
    initiatedAt: bigint;
    executableAt: bigint;
    expiresAt: bigint;
    boundGuardianGeneration: bigint;
    nonce: bigint;
    active: boolean;
  }
  const request = async (v: Contract): Promise<Request> => {
    const r = await v.recovery();
    return {
      incoming: tuple(r.incoming).join("/"),
      initiatedAt: r.initiatedAt as bigint,
      executableAt: r.executableAt as bigint,
      expiresAt: r.expiresAt as bigint,
      boundGuardianGeneration: r.boundGuardianGeneration as bigint,
      nonce: r.nonce as bigint,
      active: r.active as boolean,
    };
  };

  /** Everything a refusal must leave alone. */
  const snapshot = async (v: Contract): Promise<Record<string, string>> => {
    const r = await request(v);
    return {
      credential: tuple(await v.credential()).join("/"),
      roster: ((await v.guardianRoster()) as PrincipalLike[]).map((g) => tuple(g).join("/")).join(" | "),
      credentialGeneration: String(await v.credentialGeneration()),
      guardianGeneration: String(await v.guardianGeneration()),
      spendNonce: String(await v.spendNonce()),
      guardianNonce: String(await v.guardianNonce()),
      cancelNonce: String(await v.cancelNonce()),
      request: [r.incoming, r.initiatedAt, r.executableAt, r.expiresAt, r.boundGuardianGeneration, r.nonce, r.active].join(","),
      challengesUsed: String(await v.challengesUsed()),
      secondsUsed: String(await v.classicalCancellationSecondsUsed()),
      balance: String(await asset.balanceOf(await v.getAddress())),
    };
  };

  // ---- the acts --------------------------------------------------------------------------------------------
  const quorumArgs = (s: QuorumSigs): unknown[] => [s.seats, s.approvals.flatMap((p) => [p.ecdsa, p.pq])];

  async function initiationSigs(v: Contract, roster: Holder[], seats: number[], to: Holder, nonce: bigint): Promise<QuorumSigs> {
    const incoming = await principal(v, to);
    const approvals: Pair[] = [];
    for (const seat of seats)
      approvals.push(both(roster[seat]!, (await v.recoveryApprovalMessage(seat, incoming, nonce, DEADLINE)) as string, CTX.recover));
    return { seats, approvals };
  }
  const initiationCall = (to: Holder, nonce: bigint, s: QuorumSigs): unknown[] => [to.address, to.handle, nonce, DEADLINE, ...quorumArgs(s)];
  const initiate = (v: Contract, to: Holder, nonce: bigint, s: QuorumSigs) =>
    outcome(() => v.initiateRecovery(...initiationCall(to, nonce, s), { gasLimit: PROBE_GAS }), v.interface);
  /** An honest initiation by the birth roster's first two seats, at the vault's current guardian nonce. */
  async function open(v: Contract, to: Holder = N, roster: Holder[] = G): Promise<Request> {
    const nonce = (await v.guardianNonce()) as bigint;
    expect(await initiate(v, to, nonce, await initiationSigs(v, roster, [0, 1], to, nonce)), "an honest initiation").to.equal(null);
    return request(v);
  }

  const possession = async (v: Contract, by: Holder): Promise<Pair> =>
    both(by, (await v.recoveryPossessionMessage()) as string, CTX.recoverPossession);
  const execute = (v: Contract, p: Pair, gasLimit: bigint = PROBE_GAS) =>
    outcome(() => v.executeRecovery(p.ecdsa, p.pq, { gasLimit }), v.interface);

  /** The credential's classical cancellation: one ECDSA signature and nothing else. */
  const cancelSig = async (v: Contract, by: Holder, nonce: bigint): Promise<string> =>
    ecdsaBy(by, (await v.classicalCancelMessage(nonce, DEADLINE)) as string);
  const cancel = (v: Contract, nonce: bigint, sig: string) =>
    outcome(() => v.cancelRecovery(nonce, DEADLINE, sig, { gasLimit: PROBE_GAS }), v.interface);
  const cancelNow = async (v: Contract, by: Holder = A): Promise<string | null> => {
    const nonce = (await v.cancelNonce()) as bigint;
    return cancel(v, nonce, await cancelSig(v, by, nonce));
  };

  async function quorumCancelSigs(v: Contract, roster: Holder[], seats: number[], nonce: bigint): Promise<QuorumSigs> {
    const approvals: Pair[] = [];
    for (const seat of seats)
      approvals.push(both(roster[seat]!, (await v.quorumCancelMessage(seat, nonce, DEADLINE)) as string, CTX.cancelQuorum));
    return { seats, approvals };
  }
  const quorumCancel = (v: Contract, nonce: bigint, s: QuorumSigs) =>
    outcome(() => v.cancelRecoveryByQuorum(nonce, DEADLINE, ...quorumArgs(s), { gasLimit: PROBE_GAS }), v.interface);

  async function rosterSigs(v: Contract, current: Holder[], seats: number[], next: Holder[], nonce: bigint): Promise<RosterSigs> {
    const incoming = [await principal(v, next[0]!), await principal(v, next[1]!), await principal(v, next[2]!)];
    const approvals: Pair[] = [];
    for (const seat of seats)
      approvals.push(both(current[seat]!, (await v.rosterApprovalMessage(seat, incoming, nonce, DEADLINE)) as string, CTX.roster));
    const proofs: Pair[] = [];
    for (let seat = 0; seat < 3; seat += 1)
      proofs.push(both(next[seat]!, (await v.rosterPossessionMessage(seat, incoming, nonce, DEADLINE)) as string, CTX.rosterPossession));
    return { seats, approvals, incoming: proofs };
  }
  const rosterCall = (next: Holder[], nonce: bigint, s: RosterSigs): unknown[] => [
    next.map((h) => h.address),
    next.map((h) => h.handle),
    nonce,
    DEADLINE,
    s.seats,
    [...s.approvals.flatMap((p) => [p.ecdsa, p.pq]), ...s.incoming.flatMap((p) => [p.ecdsa, p.pq])],
  ];
  const rotate = (v: Contract, next: Holder[], nonce: bigint, s: RosterSigs) =>
    outcome(() => v.rotateGuardians(...rosterCall(next, nonce, s), { gasLimit: PROBE_GAS }), v.interface);
  async function replaceRoster(v: Contract, current: Holder[] = G, next: Holder[] = H): Promise<void> {
    const nonce = (await v.guardianNonce()) as bigint;
    expect(await rotate(v, next, nonce, await rosterSigs(v, current, [0, 1], next, nonce)), "an honest replacement").to.equal(null);
  }

  async function spendSigs(v: Contract, by: Holder, amount: bigint, nonce: bigint): Promise<Pair> {
    return both(by, (await v.spendMessage(recipient, amount, nonce, DEADLINE)) as string, CTX.spend);
  }
  const spend = (v: Contract, amount: bigint, nonce: bigint, s: Pair) =>
    outcome(() => v.spend(recipient, amount, nonce, DEADLINE, s.ecdsa, s.pq, { gasLimit: PROBE_GAS }), v.interface);

  before(async function () {
    const [from, second] = await accounts();
    signer = await ethers.getSigner(from!);
    recipient = second!;
    const compiled = compileVendoredVerifier();
    const helper = await deployRaw(helperRuntimeHex());
    const deployed = await new ethers.ContractFactory(compiled.abi as never, compiled.bytecode, signer).deploy(helper.address);
    await deployed.deploymentTransaction()!.wait();
    verifierAddress = await deployed.getAddress();
    verifier = new ethers.Contract(verifierAddress, compiled.abi as never, signer);
    asset = (await ethers.deployContract("RecoveryClosureMockAsset", [], signer)) as unknown as Contract;
    await asset.deploymentTransaction()!.wait();
    A = await holder("A");
    N = await holder("N");
    X = await holder("X");
    G = [await holder("G0"), await holder("G1"), await holder("G2")];
    H = [await holder("H0"), await holder("H1"), await holder("H2")];
  });

  describe("the surface, and the parameters", function () {
    it("six state-changing functions; the credential changes in one place after birth, and the cancellation count returns to zero in one place", function () {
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
        "rotateGuardians",
        "spend",
      ]);
      expect(artifact.abi.some((f) => f.type === "receive" || f.type === "fallback")).to.equal(false);
      const source = fs.readFileSync(SOURCE, "utf8");
      expect(source).to.not.match(/delegatecall/i);
      expect([...source.matchAll(/^\s+credential = /gm)].length, "at birth and in executeRecovery").to.equal(2);
      expect([...source.matchAll(/^\s+challengesUsed = 0;/gm)].length, "the epoch's one reset").to.equal(1);
      const execution = source.slice(source.indexOf("function executeRecovery"), source.indexOf("function cancelRecovery("));
      expect(execution, "and that reset is inside executeRecovery").to.include("challengesUsed = 0;");
    });

    it("the delay, the window and the limit are constructor arguments with no default: the source fixes no duration, and each vault reports its own", async function () {
      const source = fs.readFileSync(SOURCE, "utf8");
      const code = source.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, "");
      expect(code, "no time unit appears in code").to.not.match(/\b(seconds|minutes|hours|days|weeks)\b/);
      expect(code).to.match(/uint64 public immutable recoveryDelay;/);
      expect(code).to.match(/uint64 public immutable recoveryExpiry;/);
      expect(code).to.match(/uint32 public immutable challengeLimit;/);
      for (const p of [CANDIDATE, { delay: 3_600, expiry: 7_200, limit: 5 }, { delay: 1, expiry: 1, limit: 0 }]) {
        const v = await deployVault(p);
        expect([Number(await v.recoveryDelay()), Number(await v.recoveryExpiry()), Number(await v.challengeLimit())]).to.deep.equal([
          p.delay,
          p.expiry,
          p.limit,
        ]);
        expect(await v.classicalCancellationSecondsBound(), "the bound is derived from them").to.equal(
          BigInt(p.limit) * BigInt(p.delay + p.expiry),
        );
      }
      const iface = (await deployVault()).interface;
      const born = async (p: Parameters_): Promise<string | null> =>
        outcome(async () => (await ethers.deployContract(CONTRACT, await deployArgs(p), signer)).deploymentTransaction()!, iface);
      expect(await born({ delay: 0, expiry: 100, limit: 1 }), "no delay is the immediate baseline, not this").to.equal("BadParameter");
      expect(await born({ delay: 100, expiry: 0, limit: 1 }), "no window can never execute").to.equal("BadParameter");
    });

    it("the values deployed here are the admission candidate's, read from its source, and the admitted cumulative bound is still not selected", function () {
      expect(CANDIDATE, "the candidate's constants today").to.deep.equal({ delay: 7 * DAY, expiry: 14 * DAY, limit: 2 });
      const criteria = JSON.parse(fs.readFileSync(CRITERIA_PATH, "utf8")) as Record<string, unknown>;
      const rows: { id: string; measuredVariantA?: string; statement?: string }[] = [];
      const collect = (node: unknown): void => {
        if (Array.isArray(node)) node.forEach(collect);
        else if (node !== null && typeof node === "object") {
          const o = node as Record<string, unknown>;
          if (typeof o.id === "string") rows.push(o as never);
          Object.values(o).forEach(collect);
        }
      };
      collect(criteria);
      const row = rows.find((r) => r.id === "G2-PQ-REFUSAL-BOUND");
      expect(row, "the row exists").to.not.equal(undefined);
      expect(row!.measuredVariantA, "and is not passed by anything here").to.equal("FAIL");
      expect(row!.statement, "and still selects no bound").to.include("this row selects none");
      expect(fs.readFileSync(CRITERIA_PATH, "utf8"), "the admission record does not cite this closure").to.not.include("recovery-closure");
    });
  });

  describe("spending is as it was, and a pending recovery does not interrupt it", function () {
    it("spend: ECDSA valid and no ML-DSA-65 signature is refused by the post-quantum check", async function () {
      const v = await deployVault();
      const before_ = await snapshot(v);
      const good = await spendSigs(v, A, AMOUNT, 0n);
      expect(await spend(v, AMOUNT, 0n, classicalOnly(good))).to.equal("PqRejected");
      expect(await spend(v, AMOUNT, 0n, { ...good, pq: good.ecdsa })).to.equal("PqRejected");
      expect(await snapshot(v)).to.deep.equal(before_);
    });

    it("spend: both factors of the credential over the whole message move the asset", async function () {
      const v = await deployVault();
      const held = (await asset.balanceOf(recipient)) as bigint;
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, A, AMOUNT, 0n))).to.equal(null);
      expect(await asset.balanceOf(recipient)).to.equal(held + AMOUNT);
    });

    it("while a recovery is pending the credential still spends, and a guardian still cannot", async function () {
      const v = await deployVault();
      await open(v);
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, G[0]!, AMOUNT, 0n))).to.equal("BadSignature");
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, N, AMOUNT, 0n)), "nor the incoming credential, before execution").to.equal(
        "BadSignature",
      );
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, A, AMOUNT, 0n))).to.equal(null);
      expect(await asset.balanceOf(await v.getAddress())).to.equal(MINT - AMOUNT);
    });
  });

  describe("stage one: initiation", function () {
    it("initiateRecovery: every ECDSA signature valid and NO guardian ML-DSA-65 signature is refused by the guardian post-quantum check", async function () {
      const v = await deployVault();
      const before_ = await snapshot(v);
      const good = await initiationSigs(v, G, [0, 1], N, 0n);
      expect(await initiate(v, N, 0n, { ...good, approvals: good.approvals.map(classicalOnly) }), "neither seat").to.equal("GuardianPqRejected");
      expect(await initiate(v, N, 0n, { ...good, approvals: [good.approvals[0]!, classicalOnly(good.approvals[1]!)] }), "one seat").to.equal(
        "GuardianPqRejected",
      );
      expect(await initiate(v, N, 0n, { ...good, approvals: [{ ecdsa: "0x", pq: good.approvals[0]!.pq }, good.approvals[1]!] }), "hybrid").to.equal(
        "BadGuardianSignature",
      );
      expect(await snapshot(v)).to.deep.equal(before_);
    });

    it("two guardian seats with both factors each record a request: nobody's authority changes, and it is executable only after the delay", async function () {
      const v = await deployVault();
      const before_ = await snapshot(v);
      const r = await open(v);
      const after = await snapshot(v);
      for (const key of ["credential", "roster", "credentialGeneration", "guardianGeneration", "spendNonce", "balance", "challengesUsed"])
        expect(after[key], key).to.equal(before_[key]);
      expect(r.active).to.equal(true);
      expect(r.incoming.startsWith(N.address)).to.equal(true);
      expect(r.executableAt - r.initiatedAt, "the delay").to.equal(BigInt(CANDIDATE.delay));
      expect(r.expiresAt - r.executableAt, "the window").to.equal(BigInt(CANDIDATE.expiry));
      expect(await v.recoveryIsLive()).to.equal(true);

      // A live request is never overwritten, and the refusal burns no nonce.
      const again = await initiationSigs(v, G, [0, 2], X, 1n);
      expect(await initiate(v, X, 1n, again)).to.equal("RecoveryLive");
      expect(await snapshot(v)).to.deep.equal(after);
    });

    it("an approval is for one incoming credential, one quorum of two different seats, and the guardians alone", async function () {
      const v = await deployVault();
      const before_ = await snapshot(v);
      const forN = await initiationSigs(v, G, [0, 1], N, 0n);
      const forX = await initiationSigs(v, G, [0, 1], X, 0n);
      // With the ECDSA legs signed for the act submitted, only the guardians' ML-DSA-65 signatures stand in the way.
      const mixed = forX.approvals.map((p, i) => ({ ecdsa: p.ecdsa, pq: forN.approvals[i]!.pq }));
      expect(await initiate(v, X, 0n, { ...forX, approvals: mixed })).to.equal("GuardianPqRejected");
      expect(await initiate(v, N, 0n, { seats: [0, 0], approvals: [forN.approvals[0]!, forN.approvals[0]!] })).to.equal("BadSeats");
      expect(await initiate(v, N, 0n, { ...forN, approvals: [forN.approvals[0]!, forN.approvals[0]!] })).to.equal("BadGuardianSignature");
      const incoming = await principal(v, N);
      const byCredential = both(A, (await v.recoveryApprovalMessage(1, incoming, 0n, DEADLINE)) as string, CTX.recover);
      expect(await initiate(v, N, 0n, { ...forN, approvals: [forN.approvals[0]!, byCredential] })).to.equal("BadGuardianSignature");
      expect(await initiate(v, N, 0n, { ...forN, approvals: [forN.approvals[0]!, { ecdsa: forN.approvals[1]!.ecdsa, pq: byCredential.pq }] })).to.equal(
        "GuardianPqRejected",
      );
      expect(await initiate(v, A, 0n, await initiationSigs(v, G, [0, 1], A, 0n)), "not to the credential in place").to.equal("SameCredential");
      expect(await snapshot(v)).to.deep.equal(before_);
    });
  });

  describe("stage two: execution", function () {
    it("premature execution is rejected: with the complete valid proof, at every moment up to one second before the delay has passed", async function () {
      const v = await deployVault();
      const r = await open(v);
      const proof = await possession(v, N);
      const before_ = await snapshot(v);
      expect(await execute(v, proof), "at once").to.equal("TooEarly");
      await advance(CANDIDATE.delay / 2);
      expect(await execute(v, proof), "half way").to.equal("TooEarly");
      await at(r.executableAt - 1n);
      expect(await execute(v, proof), "one second before").to.equal("TooEarly");
      expect(await snapshot(v)).to.deep.equal(before_);
      expect(BigInt(await latest())).to.be.lessThan(r.executableAt);
    });

    it("executeRecovery: the incoming ECDSA signature valid and NO incoming ML-DSA-65 signature is refused by the incoming post-quantum check", async function () {
      const v = await deployVault();
      const r = await open(v);
      await at(r.executableAt);
      const proof = await possession(v, N);
      const before_ = await snapshot(v);
      expect(await execute(v, classicalOnly(proof)), "no ML-DSA-65 signature").to.equal("IncomingPqRejected");
      expect(await execute(v, { ecdsa: proof.ecdsa, pq: proof.ecdsa }), "the ECDSA signature again").to.equal("IncomingPqRejected");
      expect(await execute(v, { ecdsa: "0x", pq: proof.pq }), "hybrid").to.equal("BadIncomingSignature");
      const byX = await possession(v, X);
      expect(await execute(v, byX), "another holder's keys").to.equal("BadIncomingSignature");
      expect(await execute(v, { ecdsa: proof.ecdsa, pq: byX.pq })).to.equal("IncomingPqRejected");
      // A guardian's approval of this very request is not the incoming credential's proof.
      const approval = pqBy(N, (await v.recoveryPossessionMessage()) as string, CTX.recover);
      expect(await execute(v, { ecdsa: proof.ecdsa, pq: approval }), "the proof under the guardian context").to.equal("IncomingPqRejected");
      expect(await snapshot(v)).to.deep.equal(before_);
    });

    it("after the delay, on the incoming credential's proof of possession with both factors: the credential is replaced, its generation advances, and the recovered credential spends", async function () {
      const v = await deployVault();
      // Signed by the old credential while it still held the vault, for after.
      const preSigned = await spendSigs(v, A, AMOUNT, 0n);
      const r = await open(v);
      const before_ = await snapshot(v);
      await at(r.executableAt);
      expect(await execute(v, await possession(v, N)), "at the first second it is allowed").to.equal(null);
      const after = await snapshot(v);
      expect(after.credential.startsWith(N.address)).to.equal(true);
      expect(after.credentialGeneration).to.equal("1");
      expect(after.roster, "the roster is untouched").to.equal(before_.roster);
      expect(after.balance, "a recovery moves nothing").to.equal(before_.balance);
      expect((await request(v)).active, "the request is spent").to.equal(false);

      // The superseded credential: what it signed before is dead, and it can no longer refuse anything.
      expect(await spend(v, AMOUNT, 0n, preSigned), "pre-signed").to.equal("BadSignature");
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, A, AMOUNT, 0n)), "freshly signed").to.equal("BadSignature");
      const byNew = await spendSigs(v, N, AMOUNT, 0n);
      expect(await spend(v, AMOUNT, 0n, { ecdsa: byNew.ecdsa, pq: preSigned.pq }), "its ML-DSA-65 signature").to.equal("PqRejected");
      await open(v, X);
      expect(await cancelNow(v, A), "the old credential cannot cancel the next recovery").to.equal("BadSignature");
      expect(await cancelNow(v, N), "the recovered one can").to.equal(null);

      expect(await spend(v, AMOUNT, 0n, byNew)).to.equal(null);
      expect(await asset.balanceOf(await v.getAddress())).to.equal(MINT - AMOUNT);
    });

    it("the window is half-open: executable in its last second, refused at the second it closes, and an expired request blocks nothing", async function () {
      const lastSecond = await deployVault();
      let r = await open(lastSecond);
      await at(r.expiresAt - 1n);
      expect(await execute(lastSecond, await possession(lastSecond, N))).to.equal(null);

      const closed = await deployVault();
      r = await open(closed);
      const proof = await possession(closed, N);
      await at(r.expiresAt);
      expect(await execute(closed, proof)).to.equal("RecoveryExpired");
      expect(await closed.recoveryIsLive(), "expiry needs no transaction").to.equal(false);
      expect(await cancelNow(closed), "and an expired request is no target for a cancellation").to.equal("NoRecovery");
      expect((await open(closed, X)).incoming.startsWith(X.address), "a fresh request is recorded over it").to.equal(true);
    });

    it("a proof of possession names one request: the proof made for a cancelled request does not execute the next one to the same credential", async function () {
      const v = await deployVault();
      await open(v);
      const stale = await possession(v, N);
      expect(await cancelNow(v)).to.equal(null);
      const r = await open(v);
      await at(r.executableAt);
      const fresh = await possession(v, N);
      expect(await execute(v, stale)).to.equal("BadIncomingSignature");
      expect(await execute(v, { ecdsa: fresh.ecdsa, pq: stale.pq })).to.equal("IncomingPqRejected");
      expect(await execute(v, fresh)).to.equal(null);
    });
  });

  describe("classical cancellation: allowed, counted, and bounded", function () {
    it("the credential cancels on its ECDSA signature alone: the request dies, the count and the seconds are recorded, and nothing else changes", async function () {
      const v = await deployVault();
      const r = await open(v);
      const before_ = await snapshot(v);
      await advance(3 * DAY);
      expect(await cancelNow(v), "one 65-byte ECDSA signature, no ML-DSA-65 signature anywhere in the call").to.equal(null);
      const after = await snapshot(v);
      expect(after.challengesUsed).to.equal("1");
      expect(after.cancelNonce).to.equal("1");
      expect(BigInt(after.secondsUsed)).to.equal(BigInt(await latest()) - r.initiatedAt);
      for (const key of ["credential", "roster", "credentialGeneration", "guardianGeneration", "spendNonce", "guardianNonce", "balance"])
        expect(after[key], key).to.equal(before_[key]);
      expect(await v.recoveryIsLive()).to.equal(false);
      await advance(CANDIDATE.delay);
      expect(await execute(v, await possession(v, N)), "a cancelled request never executes").to.equal("NoRecovery");
    });

    it("only the credential cancels, only a live request, and a cancellation is for one request", async function () {
      const v = await deployVault();
      expect(await cancelNow(v), "nothing pending").to.equal("NoRecovery");
      await open(v);
      const before_ = await snapshot(v);
      for (const other of [G[0]!, N, X]) expect(await cancelNow(v, other), other.name).to.equal("BadSignature");
      expect(await snapshot(v)).to.deep.equal(before_);
      const used = await cancelSig(v, A, 0n);
      expect(await cancel(v, 0n, used)).to.equal(null);
      await open(v);
      expect(await cancel(v, 0n, used), "the same signature against the next request").to.equal("BadNonce");
      // Signed for the first request under the nonce the second one needs: it names the wrong request.
      expect(await cancel(v, 1n, used)).to.equal("BadSignature");
    });

    it("cancellation cannot block a valid recovery indefinitely: after challengeLimit classical cancellations the next is refused, and the recovery executes after its delay", async function () {
      const v = await deployVault();
      const limit = CANDIDATE.limit;
      const bound = (await v.classicalCancellationSecondsBound()) as bigint;
      const started = BigInt(await latest());
      // The worst case for the recovery: every request is cancelled in the last second it can be.
      for (let i = 0; i < limit; i += 1) {
        const r = await open(v);
        await at(r.expiresAt - 1n);
        expect(await cancelNow(v), `cancellation ${i + 1}`).to.equal(null);
      }
      expect(Number(await v.challengesUsed())).to.equal(limit);
      const used = (await v.classicalCancellationSecondsUsed()) as bigint;
      expect(used <= bound, `${used} seconds discarded, within the derived bound of ${bound}`).to.equal(true);
      expect(bound - used, "and the worst case comes within a second per cancellation of it").to.equal(BigInt(limit));

      const r = await open(v);
      const before_ = await snapshot(v);
      // A perfectly well-formed cancellation by the real credential.
      expect(await cancelNow(v)).to.equal("ChallengeExhausted");
      await advance(CANDIDATE.delay / 2);
      expect(await cancelNow(v)).to.equal("ChallengeExhausted");
      expect(await snapshot(v)).to.deep.equal(before_);
      await at(r.executableAt);
      expect(await execute(v, await possession(v, N))).to.equal(null);
      expect((await snapshot(v)).credential.startsWith(N.address)).to.equal(true);

      // From the first initiation to the executed recovery: the bound, one delay, and the blocks in between.
      const elapsed = BigInt(await latest()) - started;
      expect(elapsed <= bound + BigInt(CANDIDATE.delay) + 60n, `${elapsed} seconds end to end`).to.equal(true);
    });

    it("nothing classical resets the count, and a recovery that executes does: expiry, the guardians' own cancellation and a roster replacement leave it standing", async function () {
      const v = await deployVault();
      for (let i = 0; i < CANDIDATE.limit; i += 1) {
        await open(v);
        expect(await cancelNow(v)).to.equal(null);
      }
      const exhausted = String(CANDIDATE.limit);
      // A request left to expire.
      let r = await open(v);
      await at(r.expiresAt);
      await ethers.provider.send("evm_mine", []);
      expect(String(await v.challengesUsed()), "after an expiry").to.equal(exhausted);
      // A request the guardians withdraw themselves.
      await open(v);
      let nonce = (await v.guardianNonce()) as bigint;
      expect(await quorumCancel(v, nonce, await quorumCancelSigs(v, G, [0, 1], nonce))).to.equal(null);
      expect(String(await v.challengesUsed()), "after a quorum cancellation").to.equal(exhausted);
      // A roster replacement.
      await replaceRoster(v);
      expect(String(await v.challengesUsed()), "after a roster replacement").to.equal(exhausted);
      r = await open(v, N, H);
      expect(await cancelNow(v), "still exhausted").to.equal("ChallengeExhausted");
      // The one reset: a recovery that executes, which takes post-quantum signatures.
      await at(r.executableAt);
      expect(await execute(v, await possession(v, N))).to.equal(null);
      expect(String(await v.challengesUsed())).to.equal("0");
      expect(String(await v.classicalCancellationSecondsUsed())).to.equal("0");
      nonce = (await v.guardianNonce()) as bigint;
      await open(v, X, H);
      expect(await cancelNow(v, N), "the recovered credential has a count of its own").to.equal(null);
    });

    it("the limit is the deployment's: at zero no classical cancellation is accepted at all, and at five the sixth is refused", async function () {
      const none = await deployVault({ delay: 3_600, expiry: 7_200, limit: 0 });
      await open(none);
      expect(await cancelNow(none)).to.equal("ChallengeExhausted");
      const five = await deployVault({ delay: 3_600, expiry: 7_200, limit: 5 });
      for (let i = 0; i < 5; i += 1) {
        await open(five);
        expect(await cancelNow(five), `cancellation ${i + 1}`).to.equal(null);
      }
      const r = await open(five);
      expect(await cancelNow(five)).to.equal("ChallengeExhausted");
      await at(r.executableAt);
      expect(await execute(five, await possession(five, N))).to.equal(null);
    });

    it("a party holding EVERY ECDSA key in the vault and no ML-DSA-65 key can cancel challengeLimit times, and can do nothing else", async function () {
      const v = await deployVault();
      await open(v);
      const before_ = await snapshot(v);
      const next = (await v.guardianNonce()) as bigint;
      expect(await spend(v, AMOUNT, 0n, classicalOnly(await spendSigs(v, A, AMOUNT, 0n))), "spend").to.equal("PqRejected");
      const quorum = await quorumCancelSigs(v, G, [0, 1], next);
      expect(await quorumCancel(v, next, { ...quorum, approvals: quorum.approvals.map(classicalOnly) }), "withdraw as guardians").to.equal(
        "GuardianPqRejected",
      );
      const roster = await rosterSigs(v, G, [0, 1], H, next);
      expect(
        await rotate(v, H, next, { ...roster, approvals: roster.approvals.map(classicalOnly), incoming: roster.incoming.map(classicalOnly) }),
        "replace the roster",
      ).to.equal("GuardianPqRejected");
      expect(await snapshot(v)).to.deep.equal(before_);
      await advance(CANDIDATE.delay);
      const afterDelay = await snapshot(v);
      expect(await execute(v, classicalOnly(await possession(v, N))), "execute").to.equal("IncomingPqRejected");
      expect(await snapshot(v)).to.deep.equal(afterDelay);
      // What is left to it: the counted cancellations, which move nothing and change no authority.
      for (let i = 0; i < CANDIDATE.limit; i += 1) {
        expect(await cancelNow(v)).to.equal(null);
        const fresh = (await v.guardianNonce()) as bigint;
        const start = await initiationSigs(v, G, [0, 1], N, fresh);
        expect(await initiate(v, N, fresh, { ...start, approvals: start.approvals.map(classicalOnly) }), "initiate").to.equal("GuardianPqRejected");
        await open(v);
      }
      expect(await cancelNow(v)).to.equal("ChallengeExhausted");
      const end = await snapshot(v);
      for (const key of ["credential", "roster", "credentialGeneration", "guardianGeneration", "spendNonce", "balance"])
        expect(end[key], key).to.equal(before_[key]);
    });
  });

  describe("the guardians' own cancellation is not classical", function () {
    it("cancelRecoveryByQuorum: every ECDSA signature valid and NO guardian ML-DSA-65 signature is refused by the guardian post-quantum check", async function () {
      const v = await deployVault();
      await open(v);
      const before_ = await snapshot(v);
      const good = await quorumCancelSigs(v, G, [0, 1], 1n);
      expect(await quorumCancel(v, 1n, { ...good, approvals: good.approvals.map(classicalOnly) })).to.equal("GuardianPqRejected");
      expect(await quorumCancel(v, 1n, { ...good, approvals: [good.approvals[0]!, classicalOnly(good.approvals[1]!)] })).to.equal("GuardianPqRejected");
      expect(await quorumCancel(v, 1n, { seats: [1, 1], approvals: [good.approvals[1]!, good.approvals[1]!] })).to.equal("BadSeats");
      // An approval of the initiation is not an approval of its withdrawal.
      const initiation = await initiationSigs(v, G, [0, 1], N, 1n);
      const mixed = good.approvals.map((p, i) => ({ ecdsa: p.ecdsa, pq: initiation.approvals[i]!.pq }));
      expect(await quorumCancel(v, 1n, { ...good, approvals: mixed })).to.equal("GuardianPqRejected");
      expect(await snapshot(v)).to.deep.equal(before_);
    });

    it("two seats with both factors each withdraw the request, and it costs the credential none of its count", async function () {
      const v = await deployVault();
      await open(v);
      expect(await quorumCancel(v, 1n, await quorumCancelSigs(v, G, [0, 2], 1n))).to.equal(null);
      expect(await v.recoveryIsLive()).to.equal(false);
      expect(String(await v.challengesUsed())).to.equal("0");
      expect(String(await v.guardianNonce())).to.equal("2");
      expect(await quorumCancel(v, 2n, await quorumCancelSigs(v, G, [0, 2], 2n)), "nothing live to withdraw").to.equal("NoRecovery");
    });
  });

  describe("roster replacement, and what a superseded roster keeps", function () {
    it("rotateGuardians: every ECDSA signature valid and NO approving ML-DSA-65 signature is refused by the guardian post-quantum check", async function () {
      const v = await deployVault();
      const before_ = await snapshot(v);
      const good = await rosterSigs(v, G, [0, 1], H, 0n);
      expect(await rotate(v, H, 0n, { ...good, approvals: good.approvals.map(classicalOnly) })).to.equal("GuardianPqRejected");
      expect(await rotate(v, H, 0n, { ...good, incoming: [good.incoming[0]!, good.incoming[1]!, classicalOnly(good.incoming[2]!)] })).to.equal(
        "IncomingPqRejected",
      );
      expect(await snapshot(v)).to.deep.equal(before_);
    });

    it("two seats of the current roster with both factors each and all three incoming seats' proofs of possession: the roster is replaced, and the superseded roster can neither initiate nor withdraw", async function () {
      const v = await deployVault();
      await replaceRoster(v);
      const after = await snapshot(v);
      expect(after.roster.split(" | ").map((s) => s.split("/")[0])).to.deep.equal(H.map((h) => h.address));
      expect(after.guardianGeneration).to.equal("1");
      expect(await initiate(v, N, 1n, await initiationSigs(v, G, [0, 1], N, 1n)), "the old roster initiates").to.equal("BadGuardianSignature");
      const byNew = await initiationSigs(v, H, [0, 1], N, 1n);
      const byOld = await initiationSigs(v, G, [0, 1], N, 1n);
      const mixed = byNew.approvals.map((p, i) => ({ ecdsa: p.ecdsa, pq: byOld.approvals[i]!.pq }));
      expect(await initiate(v, N, 1n, { ...byNew, approvals: mixed }), "its ML-DSA-65 approvals beside the new seats' ECDSA ones").to.equal(
        "GuardianPqRejected",
      );
      expect(await snapshot(v)).to.deep.equal(after);
      expect(await initiate(v, N, 1n, byNew), "the new roster initiates").to.equal(null);
      expect(await quorumCancel(v, 2n, await quorumCancelSigs(v, G, [0, 1], 2n)), "the old roster withdraws").to.equal("BadGuardianSignature");
    });

    it("a request the old roster approved survives the replacement and executes after its delay: a quorum cannot veto its own request by rotating, and the new roster can still withdraw it with both factors", async function () {
      const v = await deployVault();
      const r = await open(v);
      await replaceRoster(v);
      const kept = await request(v);
      expect(kept.active, "still recorded").to.equal(true);
      expect(kept.boundGuardianGeneration, "under the generation that approved it").to.equal(0n);
      expect(String(await v.guardianGeneration())).to.equal("1");
      await at(r.executableAt);
      expect(await execute(v, await possession(v, N))).to.equal(null);
      expect((await snapshot(v)).credential.startsWith(N.address)).to.equal(true);

      const w = await deployVault();
      await open(w);
      await replaceRoster(w);
      const nonce = (await w.guardianNonce()) as bigint;
      expect(await quorumCancel(w, nonce, await quorumCancelSigs(w, H, [0, 1], nonce))).to.equal(null);
      expect(await w.recoveryIsLive()).to.equal(false);
    });
  });

  describe("a verifier that reverts, and one that answers false, refuse alike and change nothing", function () {
    // The pinned verifier says no in two ways: to a signature of the right length that does not verify it ANSWERS
    // false, and to a signature of any other length it REVERTS. Both must end in the same refusal at each stage.
    const short = (sig: string): string => ethers.dataSlice(sig, 0, ethers.dataLength(sig) - 1);
    const long = (sig: string): string => ethers.concat([sig, "0x00"]);
    const flipped = (sig: string): string => {
      const bytes = ethers.getBytes(sig);
      bytes[100] = bytes[100]! ^ 0x01;
      return ethers.hexlify(bytes);
    };
    const verifierSays = async (h: Holder, message: string, sig: string, context: string): Promise<string> => {
      try {
        return (await verifier["verify(bytes,bytes,bytes,bytes)"].staticCall(h.handle, message, sig, utf8(context))) ? "true" : "false";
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

    it("the source states the length the encoder produces: a 340-byte head on every message", async function () {
      const v = await deployVault();
      const incoming = await principal(v, N);
      const roster = [await principal(v, H[0]!), await principal(v, H[1]!), await principal(v, H[2]!)];
      await open(v);
      const length = async (message: Promise<unknown>): Promise<number> => ethers.dataLength((await message) as string);
      // Each message is the head and then its own fields, counted here from the contract's encoder.
      const PRINCIPAL = 20 + 20 + 20 + 32 + 32;
      const own = {
        spend: 20 + 20 + 32 + 32 + 8,
        recoveryApproval: 1 + PRINCIPAL + PRINCIPAL + 32 + 8 + 8 + 8,
        recoveryPossession: PRINCIPAL + 32 + 8 + 8,
        classicalCancel: 32 + 32 + 8,
        quorumCancel: 1 + 32 + 32 + 8,
        rosterApproval: 1 + 3 * PRINCIPAL + 32 + 8,
        rosterPossession: 1 + 3 * PRINCIPAL + 32 + 8,
      };
      const measured = {
        spend: await length(v.spendMessage(recipient, AMOUNT, 0n, DEADLINE)),
        recoveryApproval: await length(v.recoveryApprovalMessage(0, incoming, 1n, DEADLINE)),
        recoveryPossession: await length(v.recoveryPossessionMessage()),
        classicalCancel: await length(v.classicalCancelMessage(0n, DEADLINE)),
        quorumCancel: await length(v.quorumCancelMessage(0, 1n, DEADLINE)),
        rosterApproval: await length(v.rosterApprovalMessage(0, roster, 1n, DEADLINE)),
        rosterPossession: await length(v.rosterPossessionMessage(0, roster, 1n, DEADLINE)),
      };
      const heads = Object.keys(own).map((k) => measured[k as keyof typeof own] - own[k as keyof typeof own]);
      expect(new Set(heads).size, `one head length under every message: ${heads.join(", ")}`).to.equal(1);
      expect(heads[0]).to.equal(340);
      const source = fs.readFileSync(SOURCE, "utf8");
      const stated = [...source.matchAll(/(?<![\d,])(\d+)[ -]bytes?\b/g)].map((m) => Number(m[1])).filter((n) => n > 100);
      expect(stated, "every length the source states").to.deep.equal([340]);
    });

    it("initiation: whichever way the verifier says no to a guardian's signature, the refusal is GuardianPqRejected", async function () {
      const v = await deployVault();
      const good = await initiationSigs(v, G, [0, 1], N, 0n);
      const message = (await v.recoveryApprovalMessage(1, await principal(v, N), 0n, DEADLINE)) as string;
      expect(await verifierSays(G[1]!, message, good.approvals[1]!.pq, CTX.recover), "control: the real signature").to.equal("true");
      const before_ = await snapshot(v);
      for (const [name, damage, says] of WAYS) {
        const bad = damage(good.approvals[1]!.pq);
        expect(await verifierSays(G[1]!, message, bad, CTX.recover), `the verifier: ${name}`).to.equal(says);
        expect(await initiate(v, N, 0n, { ...good, approvals: [good.approvals[0]!, { ecdsa: good.approvals[1]!.ecdsa, pq: bad }] }), name).to.equal(
          "GuardianPqRejected",
        );
      }
      expect(await snapshot(v)).to.deep.equal(before_);
      expect(await initiate(v, N, 0n, good), "control: undamaged, it is accepted").to.equal(null);
    });

    it("execution: whichever way the verifier says no to the incoming credential's signature, the refusal is IncomingPqRejected", async function () {
      const v = await deployVault();
      const r = await open(v);
      await at(r.executableAt);
      await ethers.provider.send("evm_mine", []);
      const proof = await possession(v, N);
      const message = (await v.recoveryPossessionMessage()) as string;
      expect(await verifierSays(N, message, proof.pq, CTX.recoverPossession), "control: the real signature").to.equal("true");
      const before_ = await snapshot(v);
      for (const [name, damage, says] of WAYS) {
        const bad = damage(proof.pq);
        expect(await verifierSays(N, message, bad, CTX.recoverPossession), `the verifier: ${name}`).to.equal(says);
        expect(await execute(v, { ecdsa: proof.ecdsa, pq: bad }), name).to.equal("IncomingPqRejected");
      }
      expect(await snapshot(v)).to.deep.equal(before_);
      expect(await execute(v, proof), "control: undamaged, it is accepted").to.equal(null);
    });
  });

  describe("what the refusals rest on", function () {
    it("ABLATION: the same contract built over a verifier that answers true to everything initiates and executes a recovery on ECDSA signatures alone, and still waits out the delay", async function () {
      const alwaysTrue = await deployRaw("0x600160005260206000f3");
      const args = await deployArgs(CANDIDATE);
      args[1] = alwaysTrue.address;
      const hollow = (await ethers.deployContract(CONTRACT, args, signer)) as unknown as Contract;
      await hollow.deploymentTransaction()!.wait();
      const start = await initiationSigs(hollow, G, [0, 1], N, 0n);
      expect(await initiate(hollow, N, 0n, { ...start, approvals: start.approvals.map(classicalOnly) }), "no ML-DSA-65 signature, and it settles").to.equal(
        null,
      );
      const proof = classicalOnly(await possession(hollow, N));
      // The delay and the count are the contract's own, not the verifier's.
      expect(await execute(hollow, proof)).to.equal("TooEarly");
      await at((await request(hollow)).executableAt);
      expect(await execute(hollow, proof)).to.equal(null);
    });
  });

  describe("fail closed, and what it costs", function () {
    it("MEASURED: the gas of each act and the least limit the two recovery stages complete under; classical cancellation verifies no ML-DSA-65 signature", async function () {
      const v = await deployVault();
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
      // EVERY TRANSACTION HERE IS MINED AT A FIXED TIME. The execution message carries the request's window, so a
      // wall-clock timestamp would change the message, the signature over it and the gas of verifying it from one
      // run to the next, and the record below could not be compared. MEASURED_FROM is later than anything the
      // suite above reaches and earlier than every deadline.
      let clock = MEASURED_FROM;
      const gasOf = async (send: () => Promise<{ wait: () => Promise<{ gasUsed: bigint } | null> }>): Promise<number> => {
        clock += 100;
        await at(clock);
        return Number((await (await send()).wait())!.gasUsed);
      };
      expect(await latest(), "the fixed clock is ahead of the chain").to.be.lessThan(MEASURED_FROM);

      // A request, cancelled classically.
      let s = await initiationSigs(v, G, [0, 1], N, 0n);
      const initiateData = v.interface.encodeFunctionData("initiateRecovery", initiationCall(N, 0n, s));
      const initiateLeast = await leastLimit(initiateData);
      const initiateGas = await gasOf(() => v.initiateRecovery(...initiationCall(N, 0n, s)));
            const cancelSignature = await cancelSig(v, A, 0n);
      const cancelData = v.interface.encodeFunctionData("cancelRecovery", [0n, DEADLINE, cancelSignature]);
      const cancelGas = await gasOf(() => v.cancelRecovery(0n, DEADLINE, cancelSignature));

      // A request, withdrawn by the guardians.
      s = await initiationSigs(v, G, [0, 1], N, 1n);
      const secondSigs = s;
      await gasOf(() => v.initiateRecovery(...initiationCall(N, 1n, secondSigs)));
      const withdraw = await quorumCancelSigs(v, G, [0, 1], 2n);
      const withdrawData = v.interface.encodeFunctionData("cancelRecoveryByQuorum", [2n, DEADLINE, ...quorumArgs(withdraw)]);
      const withdrawGas = await gasOf(() => v.cancelRecoveryByQuorum(2n, DEADLINE, ...quorumArgs(withdraw)));

      // A roster replacement, then a request by the new roster, executed.
      const roster = await rosterSigs(v, G, [0, 1], H, 3n);
      const rosterData = v.interface.encodeFunctionData("rotateGuardians", rosterCall(H, 3n, roster));
      const rosterGas = await gasOf(() => v.rotateGuardians(...rosterCall(H, 3n, roster)));
      s = await initiationSigs(v, H, [0, 1], N, 4n);
      const lastSigs = s;
      await gasOf(() => v.initiateRecovery(...initiationCall(N, 4n, lastSigs)));
      const r = await request(v);
      await at(r.executableAt);
      await ethers.provider.send("evm_mine", []);
      const proof = await possession(v, N);
      const executeData = v.interface.encodeFunctionData("executeRecovery", [proof.ecdsa, proof.pq]);
      const executeLeast = await leastLimit(executeData);
      const before_ = await snapshot(v);
      expect(await execute(v, proof, BigInt(executeLeast - 1)), "one below the least limit").to.not.equal(null);
      expect(await snapshot(v)).to.deep.equal(before_);
      clock = Number(r.executableAt) + 900;
      const executeGas = await gasOf(() => v.executeRecovery(proof.ecdsa, proof.pq));

      const artifact = JSON.parse(fs.readFileSync(ARTIFACT, "utf8")) as { deployedBytecode: string };
      const measured = {
        _WARNING:
          "EXPERIMENTAL. Measured on a local simulated EVM (Hardhat EDR, Osaka rules). Not a cost claim for any network; Base costs are not measured.",
        schema: "gen2-pq-recovery-closure/measurements.v1",
        experimentalParameters: {
          _WARNING:
            "Constructor arguments of this deployment, read from the admission candidate's source for a like-for-like comparison. Not admitted parameters, and not the requirement's cumulative bound, which no decision has selected.",
          recoveryDelaySeconds: CANDIDATE.delay,
          recoveryExpirySeconds: CANDIDATE.expiry,
          challengeLimit: CANDIDATE.limit,
          derivedClassicalCancellationSecondsBound: CANDIDATE.limit * (CANDIDATE.delay + CANDIDATE.expiry),
        },
        roster: { seats: 3, threshold: 2 },
        initiateRecovery: { mlDsa65VerificationsPerCall: 2, gasUsed: initiateGas, leastGasLimitThatCompletes: initiateLeast, calldataBytes: size(initiateData) },
        executeRecovery: { mlDsa65VerificationsPerCall: 1, gasUsed: executeGas, leastGasLimitThatCompletes: executeLeast, calldataBytes: size(executeData) },
        cancelRecovery: { mlDsa65VerificationsPerCall: 0, gasUsed: cancelGas, calldataBytes: size(cancelData) },
        cancelRecoveryByQuorum: { mlDsa65VerificationsPerCall: 2, gasUsed: withdrawGas, calldataBytes: size(withdrawData) },
        rotateGuardians: { mlDsa65VerificationsPerCall: 5, gasUsed: rosterGas, calldataBytes: size(rosterData) },
        limits: {
          eip7825TransactionGasCap: TX_GAS_CAP,
          headroomUnderTheCapForTheLargestAct: TX_GAS_CAP - rosterGas,
          closureRuntimeBytes: (artifact.deployedBytecode.length - 2) / 2,
          eip170CodeSizeLimit: 24_576,
        },
      };
      expect(cancelGas, "a classical cancellation costs a small fraction of one verification").to.be.lessThan(200_000);
      expect(measured.limits.closureRuntimeBytes).to.be.lessThan(24_576);
      for (const key of ["initiateRecovery", "executeRecovery", "cancelRecovery", "cancelRecoveryByQuorum", "rotateGuardians"] as const)
        console.log(`      ${key} ` + JSON.stringify(measured[key]));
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

  // Placed after the measured test on purpose: its deployments must not move the addresses that record depends on.
  describe("discarded pending time is not the total recovery delay", function () {
    it("the contract bounds the seconds classical cancellation discards, and not the time slow guardians add: with almost nothing discarded, the total still exceeds the bound plus one delay", async function () {
      const p: Parameters_ = { delay: 1_000, expiry: 2_000, limit: 2 };
      const v = await deployVault(p);
      const bound = Number(await v.classicalCancellationSecondsBound());
      expect(bound).to.equal(p.limit * (p.delay + p.expiry));
      const EARLY = 10; // each request is cancelled ten seconds after it is initiated
      const SLOW = 5_000; // and the guardians take this long to sign again: their time, which nothing here bounds
      let clock = (await latest()) + 1_000;
      const initiateAt = async (time: number): Promise<void> => {
        const nonce = (await v.guardianNonce()) as bigint;
        const sigs = await initiationSigs(v, G, [0, 1], N, nonce);
        await at(time);
        expect(await initiate(v, N, nonce, sigs)).to.equal(null);
      };
      const first = clock;
      for (let i = 0; i < p.limit; i += 1) {
        await initiateAt(clock);
        const nonce = (await v.cancelNonce()) as bigint;
        const sig = await cancelSig(v, A, nonce);
        await at(clock + EARLY);
        expect(await cancel(v, nonce, sig)).to.equal(null);
        clock += EARLY + SLOW;
      }
      await initiateAt(clock);
      expect(await cancelNow(v), "the count is spent, though almost no time was").to.equal("ChallengeExhausted");
      const r = await request(v);
      const proof = await possession(v, N);
      await at(r.executableAt);
      expect(await execute(v, proof)).to.equal(null);
      // The epoch's accounting is read before execution reset it: recompute it from the schedule.
      const discarded = p.limit * EARLY;
      const total = Number(r.executableAt) - first;
      expect(total, "the four parts, exactly").to.equal(discarded + p.limit * SLOW + p.delay + 0);
      expect(discarded, "almost nothing was discarded").to.be.lessThan(bound / 100);
      expect(total, "and the total is still longer than the bound plus one delay").to.be.greaterThan(bound + p.delay);
      expect(String(await v.classicalCancellationSecondsUsed()), "the accounting resets with the count").to.equal("0");
    });

    it("the accounting is of elapsed time, and the count is what runs out: two cancellations a second after initiation use two seconds and the whole count", async function () {
      const p: Parameters_ = { delay: 1_000, expiry: 2_000, limit: 2 };
      const v = await deployVault(p);
      let clock = (await latest()) + 1_000;
      for (let i = 0; i < p.limit; i += 1) {
        const gNonce = (await v.guardianNonce()) as bigint;
        const sigs = await initiationSigs(v, G, [0, 1], N, gNonce);
        await at(clock);
        expect(await initiate(v, N, gNonce, sigs)).to.equal(null);
        const nonce = (await v.cancelNonce()) as bigint;
        const sig = await cancelSig(v, A, nonce);
        await at(clock + 1);
        expect(await cancel(v, nonce, sig)).to.equal(null);
        clock += 100;
      }
      expect(String(await v.classicalCancellationSecondsUsed())).to.equal(String(p.limit));
      expect(Number(await v.challengesUsed())).to.equal(p.limit);
      expect(Number(await v.classicalCancellationSecondsBound()), "of a bound of six thousand").to.equal(6_000);
      await open(v);
      expect(await cancelNow(v)).to.equal("ChallengeExhausted");
    });
  });

  // The applicable findings of the WalletWall Quantum Lab's stateful conformance 02 (T-A1 to T-A9), each either
  // changed and pinned here or confirmed as intended and pinned here. Placed after the measured test.
  describe("recovery consistency: the stateful conformance findings", function () {
    it("T-A7: a roster replacement cannot seat the incoming credential of a pending recovery, so a roster change cannot make that recovery unexecutable; the recovery then executes", async function () {
      const v = await deployVault();
      const r = await open(v);
      const before_ = await snapshot(v);
      // N is the incoming credential of the live request. This roster seats N, with N's own proof of possession.
      for (const overlapping of [[N, H[1]!, H[2]!], [H[0]!, H[1]!, N]]) {
        const nonce = (await v.guardianNonce()) as bigint;
        expect(await rotate(v, overlapping, nonce, await rosterSigs(v, G, [0, 1], overlapping, nonce)), "fully signed, N included").to.equal("PrincipalReused");
      }
      expect(await snapshot(v), "the request and the roster stand").to.deep.equal(before_);
      // A roster that does not overlap is still accepted while the request is pending, and the request survives it.
      await replaceRoster(v);
      await at(r.executableAt);
      expect(await execute(v, await possession(v, N))).to.equal(null);
      expect((await snapshot(v)).credential.startsWith(N.address)).to.equal(true);
    });

    it("T-A7: the refusal is for a LIVE request only: once the request is cancelled or has expired, its incoming credential may take a seat", async function () {
      const cancelled = await deployVault();
      await open(cancelled);
      expect(await cancelNow(cancelled)).to.equal(null);
      let roster = [N, H[1]!, H[2]!];
      let nonce = (await cancelled.guardianNonce()) as bigint;
      expect(await rotate(cancelled, roster, nonce, await rosterSigs(cancelled, G, [0, 1], roster, nonce)), "after a cancellation").to.equal(null);

      const expired = await deployVault();
      const r = await open(expired);
      roster = [H[0]!, N, H[2]!];
      nonce = (await expired.guardianNonce()) as bigint;
      const sigs = await rosterSigs(expired, G, [0, 1], roster, nonce);
      await at(r.expiresAt - 1n);
      expect(await rotate(expired, roster, nonce, sigs), "in the last second the request is live").to.equal("PrincipalReused");
      await at(r.expiresAt);
      expect(await rotate(expired, roster, nonce, sigs), "at the second it expires").to.equal(null);
    });

    it("T-A8: a superseded credential and a superseded roster hold no authority, and can be appointed again only as anyone can: by a fresh quorum under the current generations and their own fresh proof", async function () {
      const v = await deployVault();
      // Signed by A and by the first roster while they held the vault, for after.
      const staleRoster = await rosterSigs(v, G, [0, 1], H, 2n);
      let r = await open(v);
      await at(r.executableAt);
      expect(await execute(v, await possession(v, N))).to.equal(null); // A is superseded by N
      await replaceRoster(v); // G is superseded by H
      // Neither has any authority now.
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, A, AMOUNT, 0n)), "the superseded credential spends").to.equal("BadSignature");
      expect(await initiate(v, X, 2n, await initiationSigs(v, G, [0, 1], X, 2n)), "the superseded roster initiates").to.equal("BadGuardianSignature");
      expect(await rotate(v, H, 2n, staleRoster), "what the superseded roster signed before").to.equal("BadGuardianSignature");
      // Reappointment is a new act: the CURRENT roster approves it, and the returning party proves possession again.
      const nonce = (await v.guardianNonce()) as bigint;
      expect(await initiate(v, A, nonce, await initiationSigs(v, G, [0, 1], A, nonce)), "the old roster cannot reappoint the old credential").to.equal("BadGuardianSignature");
      expect(await initiate(v, A, nonce, await initiationSigs(v, H, [0, 1], A, nonce)), "the current roster can").to.equal(null);
      r = await request(v);
      await at(r.executableAt);
      expect(await execute(v, await possession(v, N)), "and only on the returning credential's own fresh proof").to.equal("BadIncomingSignature");
      expect(await execute(v, await possession(v, A))).to.equal(null);
      expect(String(await v.credentialGeneration()), "under a new generation: it is a third credential epoch, not the first restored").to.equal("2");
      const back = (await v.guardianNonce()) as bigint;
      expect(await rotate(v, G, back, await rosterSigs(v, H, [0, 1], G, back)), "and a superseded roster likewise, by the current one").to.equal(null);
      expect(String(await v.guardianGeneration())).to.equal("2");
    });

    it("T-A1: the cancellation nonce is continuous across epochs: an executed recovery returns the count and the seconds to zero and leaves the nonce where it was", async function () {
      const v = await deployVault();
      await open(v);
      expect(await cancelNow(v)).to.equal(null);
      const r = await open(v);
      await at(r.executableAt);
      expect(await execute(v, await possession(v, N))).to.equal(null);
      expect([String(await v.challengesUsed()), String(await v.classicalCancellationSecondsUsed()), String(await v.cancelNonce())]).to.deep.equal(["0", "0", "1"]);
      await open(v, X);
      const stale = await cancelSig(v, N, 0n);
      expect(await cancel(v, 0n, stale), "the new credential does not start again at nonce zero").to.equal("BadNonce");
      expect(await cancelNow(v, N)).to.equal(null);
      expect(String(await v.cancelNonce()), "it only ever rises").to.equal("2");
    });

    it("T-A2, T-A3: the seconds accounted run from initiation to cancellation, the time after maturity included, and the reported figure is an upper bound that the attainable maximum falls short of by one second per cancellation", async function () {
      const p: Parameters_ = { delay: 1_000, expiry: 2_000, limit: 3 };
      const v = await deployVault(p);
      const used = async (): Promise<number> => Number(await v.classicalCancellationSecondsUsed());
      const cancelAt = async (offset: (r: Request) => bigint): Promise<number> => {
        const before = await used();
        const r = await open(v);
        const nonce = (await v.cancelNonce()) as bigint;
        const sig = await cancelSig(v, A, nonce);
        await at(offset(r));
        expect(await cancel(v, nonce, sig)).to.equal(null);
        return (await used()) - before;
      };
      expect(await cancelAt((r) => r.executableAt - 1n), "one second before maturity").to.equal(p.delay - 1);
      expect(await cancelAt((r) => r.executableAt), "at the first executable second: time after maturity counts").to.equal(p.delay);
      expect(await cancelAt((r) => r.expiresAt - 1n), "in the last live second: the most one cancellation can account").to.equal(p.delay + p.expiry - 1);
      const bound = Number(await v.classicalCancellationSecondsBound());
      expect(bound).to.equal(p.limit * (p.delay + p.expiry));
      expect(await used(), "always under the reported bound").to.be.lessThan(bound);
      expect(p.limit * (p.delay + p.expiry - 1), "the attainable maximum").to.equal(bound - p.limit);
    });

    it("timing boundaries: a cancellation is accepted in the very second of its request's initiation and in its last live second, and refused in the second of expiry", async function () {
      const p: Parameters_ = { delay: 1_000, expiry: 2_000, limit: 2 };
      const v = await deployVault(p);
      // On a fresh vault the first request's nonce is zero, so its cancellation can be signed before it exists.
      const sigs = await initiationSigs(v, G, [0, 1], N, 0n);
      const cancelSignature = await cancelSig(v, A, 0n);
      // Both transactions in one block, so in one second.
      await ethers.provider.send("evm_setAutomine", [false]);
      let hashes: string[] = [];
      try {
        const first = await v.initiateRecovery(...initiationCall(N, 0n, sigs), { gasLimit: PROBE_GAS });
        const second = await v.cancelRecovery(0n, DEADLINE, cancelSignature, { gasLimit: 1_000_000n });
        hashes = [first.hash, second.hash];
        await ethers.provider.send("evm_mine", []);
      } finally {
        await ethers.provider.send("evm_setAutomine", [true]);
      }
      const receipts = await Promise.all(hashes.map((h) => ethers.provider.getTransactionReceipt(h)));
      expect(receipts.map((r) => r?.status), "both settle").to.deep.equal([1, 1]);
      expect(receipts[0]!.blockNumber, "in one block, so in the same second").to.equal(receipts[1]!.blockNumber);
      expect(String(await v.classicalCancellationSecondsUsed()), "zero seconds discarded").to.equal("0");
      expect(String(await v.challengesUsed()), "and one of the count").to.equal("1");

      const r = await open(v);
      const n = (await v.cancelNonce()) as bigint;
      const sig = await cancelSig(v, A, n);
      await at(r.expiresAt);
      expect(await cancel(v, n, sig), "in the second of expiry").to.equal("NoRecovery");
      const again = await open(v);
      const sigAgain = await cancelSig(v, A, n);
      await at(again.expiresAt - 1n);
      expect(await cancel(v, n, sigAgain), "in the last live second").to.equal(null);
    });

    it("T-A9: deadlines are inclusive and expiries are exclusive: a spend, an initiation and a cancellation are each accepted in the second of their deadline, and refused one second after it", async function () {
      const p: Parameters_ = { delay: 1_000, expiry: 2_000, limit: 2 };
      const incoming = async (v: Contract): Promise<Tuple> => principal(v, N);
      const spendAt = async (v: Contract, deadline: bigint, when: bigint): Promise<string | null> => {
        const pair = both(A, (await v.spendMessage(recipient, AMOUNT, 0n, deadline)) as string, CTX.spend);
        await at(when);
        return outcome(() => v.spend(recipient, AMOUNT, 0n, deadline, pair.ecdsa, pair.pq, { gasLimit: PROBE_GAS }), v.interface);
      };
      const initiateAt = async (v: Contract, deadline: bigint, when: bigint): Promise<string | null> => {
        const target = await incoming(v);
        const pairs = [
          both(G[0]!, (await v.recoveryApprovalMessage(0, target, 0n, deadline)) as string, CTX.recover),
          both(G[1]!, (await v.recoveryApprovalMessage(1, target, 0n, deadline)) as string, CTX.recover),
        ];
        await at(when);
        return outcome(
          () => v.initiateRecovery(N.address, N.handle, 0n, deadline, [0, 1], pairs.flatMap((x) => [x.ecdsa, x.pq]), { gasLimit: PROBE_GAS }),
          v.interface,
        );
      };
      const cancelAt = async (v: Contract, deadline: bigint, when: bigint): Promise<string | null> => {
        const sig = ecdsaBy(A, (await v.classicalCancelMessage(0n, deadline)) as string);
        await at(when);
        return outcome(() => v.cancelRecovery(0n, deadline, sig, { gasLimit: PROBE_GAS }), v.interface);
      };
      let t = BigInt((await latest()) + 10_000);
      const late = await deployVault(p);
      expect(await spendAt(late, t, t + 1n), "a spend, one second late").to.equal("Expired");
      t += 100n;
      expect(await initiateAt(late, t, t + 1n), "an initiation, one second late").to.equal("Expired");
      t += 100n;
      const onTime = await deployVault(p);
      expect(await spendAt(onTime, t, t), "a spend, in the second of its deadline").to.equal(null);
      t += 100n;
      expect(await initiateAt(onTime, t, t), "an initiation, in the second of its deadline").to.equal(null);
      t += 100n;
      expect(await cancelAt(onTime, t - 1n, t), "a cancellation, one second late").to.equal("Expired");
      t += 100n;
      expect(await cancelAt(onTime, t, t), "a cancellation, in the second of its deadline").to.equal(null);
    });

    it("T-A4, T-A6: what a caller with no key can learn is what the contract already publishes, and one expired request answers by what is asked of it", async function () {
      const v = await deployVault({ delay: 1_000, expiry: 2_000, limit: 0 });
      const r = await open(v);
      // With the count spent (here a limit of zero) a cancellation is refused before its nonce or signature is read.
      expect(await cancel(v, 99n, "0x"), "no key, a wrong nonce, no signature").to.equal("ChallengeExhausted");
      expect([Number(await v.challengesUsed()), Number(await v.challengeLimit())], "which says no more than these two public values").to.deep.equal([0, 0]);
      const proof = await possession(v, N);
      await at(r.expiresAt);
      expect(await execute(v, proof), "an execution is told the request expired").to.equal("RecoveryExpired");
      expect(await cancel(v, 0n, "0x"), "a cancellation is told there is nothing live to cancel").to.equal("NoRecovery");
      const kept = await request(v);
      expect([kept.active, kept.nonce], "an expired request keeps its fields until another is recorded over it").to.deep.equal([true, 0n]);
    });

    // Until this test, no test in this suite read an error's argument: the lab's stateful conformance 03 found the
    // convention stated in the guardian closure's README and not in this closure's.
    it("T-A5: error arguments: a guardian's refusal carries its roster seat; an incoming seat's refusal carries that seat in a roster replacement, and the incoming credential's at execution carries a constant 0", async function () {
      /** The error a refused call died with AND its arguments, decoded from the revert data: "Name(1)". Null when it settled. */
      const refusal = async (send: () => Promise<{ wait: () => Promise<unknown> }>, iface: Interface): Promise<string | null> => {
        try {
          await (await send()).wait();
          return null;
        } catch (e) {
          const data = (e as { data?: unknown }).data;
          if (typeof data !== "string" || !/^0x[0-9a-fA-F]{8,}$/.test(data)) return "NO REVERT DATA";
          const parsed = iface.parseError(data);
          return parsed ? `${parsed.name}(${[...parsed.args].map(String).join(",")})` : "UNKNOWN:" + data;
        }
      };
      const patched = (pairs: Pair[], index: number, patch: Partial<Pair>): Pair[] => pairs.map((p, i) => (i === index ? { ...p, ...patch } : p));

      // An initiation approved by seats 1 and 2, so that a seat is told apart from a position in the call.
      const v = await deployVault();
      let before_ = await snapshot(v);
      const initiating = (s: QuorumSigs) => refusal(() => v.initiateRecovery(...initiationCall(N, 0n, s), { gasLimit: PROBE_GAS }), v.interface);
      const approved = await initiationSigs(v, G, [1, 2], N, 0n);
      expect(await initiating({ ...approved, approvals: patched(approved.approvals, 0, { ecdsa: "0x" }) }), "the first approval, of seat 1").to.equal("BadGuardianSignature(1)");
      expect(await initiating({ ...approved, approvals: patched(approved.approvals, 1, { ecdsa: "0x" }) }), "the second approval, of seat 2").to.equal("BadGuardianSignature(2)");
      expect(await initiating({ ...approved, approvals: patched(approved.approvals, 0, { pq: "0x" }) })).to.equal("GuardianPqRejected(1)");
      expect(await initiating({ ...approved, approvals: patched(approved.approvals, 1, { pq: "0x" }) })).to.equal("GuardianPqRejected(2)");
      expect(await snapshot(v), "every refusal left the vault as it was").to.deep.equal(before_);
      expect(await initiating(approved), "control: the same approvals, whole").to.equal(null);

      // The incoming credential has no seat: at execution the two incoming errors carry a constant 0.
      const r = await request(v);
      await at(r.executableAt);
      await ethers.provider.send("evm_mine", []);
      const proof = await possession(v, N);
      const executing = (p: Pair) => refusal(() => v.executeRecovery(p.ecdsa, p.pq, { gasLimit: PROBE_GAS }), v.interface);
      before_ = await snapshot(v);
      expect(await executing({ ecdsa: "0x", pq: proof.pq })).to.equal("BadIncomingSignature(0)");
      expect(await executing({ ecdsa: proof.ecdsa, pq: "0x" })).to.equal("IncomingPqRejected(0)");
      expect(await snapshot(v), "every refusal left the vault as it was").to.deep.equal(before_);
      expect(await executing(proof), "control: the same proof, whole").to.equal(null);

      // In a roster replacement the same two errors carry the INCOMING seat, and a guardian's still its own.
      const w = await deployVault();
      before_ = await snapshot(w);
      const rotating = (s: RosterSigs) => refusal(() => w.rotateGuardians(...rosterCall(H, 0n, s), { gasLimit: PROBE_GAS }), w.interface);
      const roster = await rosterSigs(w, G, [1, 2], H, 0n);
      expect(await rotating({ ...roster, approvals: patched(roster.approvals, 1, { pq: "0x" }) }), "an approving seat").to.equal("GuardianPqRejected(2)");
      for (const seat of [0, 1, 2]) {
        expect(await rotating({ ...roster, incoming: patched(roster.incoming, seat, { ecdsa: "0x" }) }), `incoming seat ${seat}, no ECDSA signature`).to.equal(`BadIncomingSignature(${seat})`);
        expect(await rotating({ ...roster, incoming: patched(roster.incoming, seat, { pq: "0x" }) }), `incoming seat ${seat}, no ML-DSA-65 signature`).to.equal(`IncomingPqRejected(${seat})`);
      }
      expect(await snapshot(w), "every refusal left the vault as it was").to.deep.equal(before_);
      // So a 0 names incoming seat 0 when rotateGuardians answers, and the incoming credential when executeRecovery does.
      expect(await rotating(roster), "control: the same signatures, whole").to.equal(null);
    });
  });
});

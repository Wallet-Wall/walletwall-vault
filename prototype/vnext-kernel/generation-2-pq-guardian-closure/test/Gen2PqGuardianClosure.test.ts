/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION. NOT AUDITED. NO DEPLOYMENT. NOT A KERNEL CANDIDATE.
 *
 * THE GUARDIAN PLANE UNDER A REAL POST-QUANTUM CHECK: RECOVERY AND ROSTER REPLACEMENT.
 * contracts/VaultPqGuardianClosurePrototype.sol has three state-changing functions: `spend`, `recover` and
 * `rotateGuardians`. On a local simulated EVM, with the verifier spike's pinned ML-DSA-65 verifier, this suite shows:
 *
 *   - a recovery approved by two guardian seats, each with BOTH factors, and proved by the incoming credential with
 *     BOTH of its factors, succeeds; the recovered credential spends and the superseded one cannot;
 *   - a roster replacement approved by two seats of the current roster and proved by ALL THREE incoming seats
 *     succeeds; the new roster recovers and the superseded one cannot;
 *   - classical-only recovery and classical-only roster replacement fail, for every party whose signature is needed;
 *   - a quorum is two DIFFERENT seats; one guardian, one guardian twice, an outsider or the credential is not one;
 *   - approvals and proofs are for one act, one vault, one role and one generation;
 *   - a refusal changes nothing: credential, roster, both generations, both nonces, balance.
 *
 * WHAT IT DOES NOT ESTABLISH. The spend closure's whole list, unchanged: the verifier is unreviewed; a published
 * key's expansion is unchecked on chain, so "possession" means possession of a key this verifier accepts (PQR-9 is
 * open); genesis is unsigned; code identities are 256-bit hashes. It has no recovery delay and no cancellation, so
 * a quorum of the roster takes the vault at once. It meets no admission row and changes no verdict.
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

const HERE = "prototype/vnext-kernel/generation-2-pq-guardian-closure";
const ARTIFACT = `${HERE}/artifacts/${HERE}/contracts/VaultPqGuardianClosurePrototype.sol/VaultPqGuardianClosurePrototype.json`;
const MEASUREMENTS_PATH = `${HERE}/MEASUREMENTS.json`;
const CTX = {
  spend: "WalletWall/Gen2/guardian-closure/1/spend/ML-DSA-65/pure",
  recover: "WalletWall/Gen2/guardian-closure/1/recover/guardian/ML-DSA-65/pure",
  recoverPossession: "WalletWall/Gen2/guardian-closure/1/recover/incoming-credential/ML-DSA-65/pure",
  roster: "WalletWall/Gen2/guardian-closure/1/roster/guardian/ML-DSA-65/pure",
  rosterPossession: "WalletWall/Gen2/guardian-closure/1/roster/incoming-guardian/ML-DSA-65/pure",
};
const ECDSA_TAG = "WalletWall/Gen2/guardian-closure/1/ECDSA-leg";
const UNIT = 1_000_000n;
const MINT = 100_000n * UNIT;
const AMOUNT = 250n * UNIT;
const DEADLINE = 4_000_000_000n;
const PROBE_GAS = 16_000_000n;
const TX_GAS_CAP = 16_777_216;

type Contract = InstanceType<typeof ethers.Contract>;
type Tuple = string[];
const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);

/** One party as it holds its keys: both secret keys, and the handle its ML-DSA-65 key is published under. */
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
interface RecoverySigs {
  seats: number[];
  approvals: Pair[];
  incoming: Pair;
}
interface RosterSigs {
  seats: number[];
  approvals: Pair[];
  incoming: Pair[];
}

describe("Generation-2 post-quantum guardian closure — recovery and roster replacement, actually enforced", function () {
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
    const ecdsa = new ethers.SigningKey(ethers.id(`pq-guardian-closure/${name}/ecdsa`));
    const keys = ml_dsa65.keygen(unhex(ethers.id(`pq-guardian-closure/${name}/ml-dsa-65`)));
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

  const deployArgs = async (first: Holder, roster: Holder[]): Promise<unknown[]> => [
    await asset.getAddress(),
    verifierAddress,
    first.address,
    first.handle,
    roster.map((g) => g.address),
    roster.map((g) => g.handle),
  ];
  async function deployVault(first: Holder = A, roster: Holder[] = G): Promise<Contract> {
    const v = await ethers.deployContract("VaultPqGuardianClosurePrototype", await deployArgs(first, roster), signer);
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

  const tuple = (p: { ecdsaSigner: string; pqKeyHandle0: string; pqKeyHandle1: string; pqKeyBlobHash0: string; pqKeyBlobHash1: string }): Tuple => [
    p.ecdsaSigner,
    p.pqKeyHandle0,
    p.pqKeyHandle1,
    p.pqKeyBlobHash0,
    p.pqKeyBlobHash1,
  ];
  const principal = async (v: Contract, h: Holder): Promise<Tuple> => tuple(await v.principalOf(h.address, h.handle));

  /** Everything a refusal must leave alone. */
  const snapshot = async (v: Contract): Promise<Record<string, string>> => ({
    credential: tuple(await v.credential()).join("/"),
    roster: ((await v.guardianRoster()) as Parameters<typeof tuple>[0][]).map((g) => tuple(g).join("/")).join(" | "),
    credentialGeneration: String(await v.credentialGeneration()),
    guardianGeneration: String(await v.guardianGeneration()),
    spendNonce: String(await v.spendNonce()),
    guardianNonce: String(await v.guardianNonce()),
    balance: String(await asset.balanceOf(await v.getAddress())),
    verifier: (await v.pqVerifier()) as string,
  });

  /** What an honest recovery to `to` carries: the named seats of `roster`, and the incoming credential's proof. */
  async function recoverySigs(v: Contract, roster: Holder[], seats: number[], to: Holder, nonce: bigint): Promise<RecoverySigs> {
    const incoming = await principal(v, to);
    const approvals: Pair[] = [];
    for (const seat of seats)
      approvals.push(both(roster[seat]!, (await v.recoveryApprovalMessage(seat, incoming, nonce, DEADLINE)) as string, CTX.recover));
    const possession = (await v.recoveryPossessionMessage(incoming, nonce, DEADLINE)) as string;
    return { seats, approvals, incoming: both(to, possession, CTX.recoverPossession) };
  }
  const recoveryCall = (to: Holder, nonce: bigint, s: RecoverySigs): unknown[] => [
    to.address,
    to.handle,
    nonce,
    DEADLINE,
    s.seats,
    [s.approvals[0]!.ecdsa, s.approvals[0]!.pq, s.approvals[1]!.ecdsa, s.approvals[1]!.pq, s.incoming.ecdsa, s.incoming.pq],
  ];
  const recover = (v: Contract, to: Holder, nonce: bigint, s: RecoverySigs, gasLimit: bigint = PROBE_GAS) =>
    outcome(() => v.recover(...recoveryCall(to, nonce, s), { gasLimit }), v.interface);

  /** What an honest roster replacement carries: the named seats of `current`, and every incoming seat's proof. */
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
  const rotate = (v: Contract, next: Holder[], nonce: bigint, s: RosterSigs, gasLimit: bigint = PROBE_GAS) =>
    outcome(() => v.rotateGuardians(...rosterCall(next, nonce, s), { gasLimit }), v.interface);

  async function spendSigs(v: Contract, by: Holder, amount: bigint, nonce: bigint): Promise<Pair> {
    return both(by, (await v.spendMessage(recipient, amount, nonce, DEADLINE)) as string, CTX.spend);
  }
  const spend = (v: Contract, amount: bigint, nonce: bigint, s: Pair) =>
    outcome(() => v.spend(recipient, amount, nonce, DEADLINE, s.ecdsa, s.pq, { gasLimit: PROBE_GAS }), v.interface);

  /** Replaces one approval or proof, leaving the rest as they were. */
  const withApproval = <T extends RecoverySigs | RosterSigs>(s: T, index: number, patch: Partial<Pair>): T => ({
    ...s,
    approvals: s.approvals.map((p, i) => (i === index ? { ...p, ...patch } : p)),
  });
  const withProof = (s: RosterSigs, index: number, patch: Partial<Pair>): RosterSigs => ({
    ...s,
    incoming: s.incoming.map((p, i) => (i === index ? { ...p, ...patch } : p)),
  });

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
    asset = (await ethers.deployContract("GuardianClosureMockAsset", [], signer)) as unknown as Contract;
    await asset.deploymentTransaction()!.wait();
    A = await holder("A");
    N = await holder("N");
    X = await holder("X");
    G = [await holder("G0"), await holder("G1"), await holder("G2")];
    H = [await holder("H0"), await holder("H1"), await holder("H2")];
  });

  describe("the surface", function () {
    it("three state-changing functions, and one place each where the credential and the roster can change after birth", function () {
      const artifact = JSON.parse(fs.readFileSync(ARTIFACT, "utf8")) as {
        abi: { type: string; name?: string; stateMutability?: string }[];
      };
      const changing = artifact.abi
        .filter((f) => f.type === "function" && f.stateMutability !== "view" && f.stateMutability !== "pure")
        .map((f) => f.name)
        .sort();
      expect(changing).to.deep.equal(["recover", "rotateGuardians", "spend"]);
      expect(artifact.abi.some((f) => f.type === "receive" || f.type === "fallback")).to.equal(false);
      const source = fs.readFileSync(`${HERE}/contracts/VaultPqGuardianClosurePrototype.sol`, "utf8");
      expect(source).to.not.match(/delegatecall/i);
      expect([...source.matchAll(/^\s+credential = /gm)].length, "the credential: at birth and by a recovery").to.equal(2);
      expect([...source.matchAll(/guardians\[i\] = /g)].length, "the roster: at birth and by a replacement").to.equal(2);
    });

    it("a vault cannot be born with one holder in two places: a key repeated in the roster, or the credential's key in a seat", async function () {
      const born = async (first: Holder, roster: Holder[]): Promise<string | null> =>
        outcome(
          async () => (await ethers.deployContract("VaultPqGuardianClosurePrototype", await deployArgs(first, roster), signer)).deploymentTransaction()!,
          (await deployVault()).interface,
        );
      expect(await born(A, [G[0]!, G[0]!, G[2]!]), "one guardian in two seats").to.equal("PrincipalReused");
      expect(await born(A, [A, G[1]!, G[2]!]), "the credential in a seat").to.equal("PrincipalReused");
      const chimera: Holder = { ...G[0]!, handle: G[1]!.handle };
      expect(await born(A, [chimera, G[1]!, G[2]!]), "one ML-DSA-65 key under two ECDSA keys").to.equal("PrincipalReused");
      expect(await born(A, G), "the control").to.equal(null);
    });
  });

  describe("the spend path keeps its check, and is the credential's alone", function () {
    it("spend: ECDSA valid and no ML-DSA-65 signature is refused by the post-quantum check", async function () {
      const v = await deployVault();
      const before_ = await snapshot(v);
      const good = await spendSigs(v, A, AMOUNT, 0n);
      expect(await spend(v, AMOUNT, 0n, { ...good, pq: "0x" })).to.equal("PqRejected");
      expect(await spend(v, AMOUNT, 0n, { ...good, pq: good.ecdsa })).to.equal("PqRejected");
      expect(await snapshot(v)).to.deep.equal(before_);
    });

    it("spend: both factors of the credential over the whole message move the asset", async function () {
      const v = await deployVault();
      const held = (await asset.balanceOf(recipient)) as bigint;
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, A, AMOUNT, 0n))).to.equal(null);
      expect(await asset.balanceOf(recipient)).to.equal(held + AMOUNT);
    });

    it("a guardian cannot spend: its own two signatures are refused, and beside the credential's ECDSA signature its ML-DSA-65 signature is refused", async function () {
      const v = await deployVault();
      const before_ = await snapshot(v);
      const byGuardian = await spendSigs(v, G[0]!, AMOUNT, 0n);
      const byCredential = await spendSigs(v, A, AMOUNT, 0n);
      expect(await spend(v, AMOUNT, 0n, byGuardian)).to.equal("BadSignature");
      expect(await spend(v, AMOUNT, 0n, { ecdsa: byCredential.ecdsa, pq: byGuardian.pq })).to.equal("PqRejected");
      expect(await snapshot(v)).to.deep.equal(before_);
    });
  });

  describe("a valid recovery", function () {
    it("two guardian seats with both factors each and the incoming credential's proof of possession: the credential is replaced, its generation advances, and the recovered credential spends", async function () {
      const v = await deployVault();
      const before_ = await snapshot(v);
      // Signed by the old credential while it still held the vault, for after.
      const preSigned = await spendSigs(v, A, AMOUNT, 0n);
      expect(await recover(v, N, 0n, await recoverySigs(v, G, [0, 2], N, 0n))).to.equal(null);
      const after = await snapshot(v);
      expect(after.credential.startsWith(N.address)).to.equal(true);
      expect(after.credentialGeneration).to.equal("1");
      expect(after.guardianNonce).to.equal("1");
      expect(after.roster, "a recovery does not touch the roster").to.equal(before_.roster);
      expect(after.guardianGeneration).to.equal(before_.guardianGeneration);
      expect(after.spendNonce).to.equal(before_.spendNonce);
      expect(after.balance, "a recovery moves nothing").to.equal(before_.balance);

      // The superseded credential: what it signed before is dead, and what it signs now is refused.
      expect(await spend(v, AMOUNT, 0n, preSigned), "pre-signed").to.equal("BadSignature");
      expect(await spend(v, AMOUNT, 0n, await spendSigs(v, A, AMOUNT, 0n)), "freshly signed").to.equal("BadSignature");
      const byNew = await spendSigs(v, N, AMOUNT, 0n);
      expect(await spend(v, AMOUNT, 0n, { ecdsa: byNew.ecdsa, pq: preSigned.pq }), "its ML-DSA-65 signature, beside the new ECDSA one").to.equal(
        "PqRejected",
      );
      expect(await snapshot(v)).to.deep.equal(after);

      // The recovered credential holds the vault.
      expect(await spend(v, AMOUNT, 0n, byNew)).to.equal(null);
      expect(await asset.balanceOf(await v.getAddress())).to.equal(MINT - AMOUNT);
    });
  });

  describe("recovery: what is refused", function () {
    let v: Contract;
    let other: Contract;
    let good: RecoverySigs;
    let before_: Record<string, string>;
    before(async function () {
      v = await deployVault();
      other = await deployVault();
    });
    beforeEach(async function () {
      good = await recoverySigs(v, G, [0, 1], N, 0n);
      before_ = await snapshot(v);
    });
    afterEach(async function () {
      expect(await snapshot(v), "credential, roster, generations, nonces and balance unchanged").to.deep.equal(before_);
    });

    it("recover: every ECDSA signature valid and NO guardian ML-DSA-65 signature is refused by the guardian post-quantum check", async function () {
      const none = withApproval(withApproval(good, 0, { pq: "0x" }), 1, { pq: "0x" });
      expect(await recover(v, N, 0n, none), "neither seat").to.equal("GuardianPqRejected");
      expect(await recover(v, N, 0n, withApproval(good, 1, { pq: "0x" })), "one seat of the two").to.equal("GuardianPqRejected");
      expect(await recover(v, N, 0n, withApproval(good, 0, { pq: good.approvals[0]!.ecdsa })), "the ECDSA signature again").to.equal(
        "GuardianPqRejected",
      );
    });

    it("the quorum fully valid and NO incoming ML-DSA-65 signature: refused by the incoming post-quantum check", async function () {
      expect(await recover(v, N, 0n, { ...good, incoming: { ...good.incoming, pq: "0x" } })).to.equal("IncomingPqRejected");
    });

    it("every ML-DSA-65 signature valid and any one ECDSA signature missing: refused, so every party is hybrid", async function () {
      expect(await recover(v, N, 0n, withApproval(good, 0, { ecdsa: "0x" }))).to.equal("BadGuardianSignature");
      expect(await recover(v, N, 0n, withApproval(good, 1, { ecdsa: "0x" }))).to.equal("BadGuardianSignature");
      expect(await recover(v, N, 0n, { ...good, incoming: { ...good.incoming, ecdsa: "0x" } })).to.equal("BadIncomingSignature");
    });

    it("a quorum is two different seats: one seat twice, seats out of order and a seat that does not exist are refused", async function () {
      expect(await recover(v, N, 0n, { ...good, seats: [0, 0], approvals: [good.approvals[0]!, good.approvals[0]!] })).to.equal("BadSeats");
      expect(await recover(v, N, 0n, { ...good, seats: [1, 0], approvals: [good.approvals[1]!, good.approvals[0]!] })).to.equal("BadSeats");
      expect(await recover(v, N, 0n, { ...good, seats: [1, 3] })).to.equal("BadSeats");
      // One guardian's valid approval, offered for its own seat and for another's.
      expect(await recover(v, N, 0n, { ...good, approvals: [good.approvals[0]!, good.approvals[0]!] })).to.equal("BadGuardianSignature");
    });

    it("an outsider and the credential are not guardians: their signatures in a seat are refused, by the ML-DSA-65 check when the ECDSA leg is the seat's own", async function () {
      const incoming = await principal(v, N);
      const message = (await v.recoveryApprovalMessage(1, incoming, 0n, DEADLINE)) as string;
      for (const intruder of [X, A]) {
        const theirs = both(intruder, message, CTX.recover);
        expect(await recover(v, N, 0n, withApproval(good, 1, theirs)), intruder.name).to.equal("BadGuardianSignature");
        expect(await recover(v, N, 0n, withApproval(good, 1, { pq: theirs.pq })), intruder.name).to.equal("GuardianPqRejected");
      }
    });

    it("an approval is for one incoming credential: approvals for N do not install X, though X proves possession", async function () {
      const forX = await recoverySigs(v, G, [0, 1], X, 0n);
      expect(await recover(v, X, 0n, { ...forX, approvals: good.approvals })).to.equal("BadGuardianSignature");
      // With the ECDSA legs signed for the act submitted, only the guardians' ML-DSA-65 signatures stand in the way.
      const mixed = forX.approvals.map((p, i) => ({ ecdsa: p.ecdsa, pq: good.approvals[i]!.pq }));
      expect(await recover(v, X, 0n, { ...forX, approvals: mixed })).to.equal("GuardianPqRejected");
    });

    it("possession is proved by the keys named: a proof by another holder, and a proof made in the guardian role, are refused", async function () {
      const incoming = await principal(v, N);
      const possession = (await v.recoveryPossessionMessage(incoming, 0n, DEADLINE)) as string;
      const byX = both(X, possession, CTX.recoverPossession);
      expect(await recover(v, N, 0n, { ...good, incoming: byX })).to.equal("BadIncomingSignature");
      expect(await recover(v, N, 0n, { ...good, incoming: { ecdsa: good.incoming.ecdsa, pq: byX.pq } })).to.equal("IncomingPqRejected");
      const wrongRole = pqBy(N, possession, CTX.recover);
      expect(await recover(v, N, 0n, { ...good, incoming: { ecdsa: good.incoming.ecdsa, pq: wrongRole } })).to.equal("IncomingPqRejected");
      // A guardian's approval is not the incoming credential's proof.
      expect(await recover(v, N, 0n, { ...good, incoming: good.approvals[0]! })).to.equal("BadIncomingSignature");
    });

    it("approvals are for one vault: a whole valid recovery signed for another vault with the same credential and roster is refused here", async function () {
      const elsewhere = await recoverySigs(other, G, [0, 1], N, 0n);
      expect(await recover(v, N, 0n, elsewhere)).to.equal("BadGuardianSignature");
      const mixed = good.approvals.map((p, i) => ({ ecdsa: p.ecdsa, pq: elsewhere.approvals[i]!.pq }));
      expect(await recover(v, N, 0n, { ...good, approvals: mixed })).to.equal("GuardianPqRejected");
      expect(await recover(v, N, 0n, { ...good, incoming: { ecdsa: good.incoming.ecdsa, pq: elsewhere.incoming.pq } })).to.equal(
        "IncomingPqRejected",
      );
    });

    it("approvals are for one act: a quorum's approval of a roster replacement does not recover", async function () {
      const roster = await rosterSigs(v, G, [0, 1], H, 0n);
      const mixed = good.approvals.map((p, i) => ({ ecdsa: p.ecdsa, pq: roster.approvals[i]!.pq }));
      expect(await recover(v, N, 0n, { ...good, approvals: mixed })).to.equal("GuardianPqRejected");
    });

    it("a recovery cannot install a holder who is already here: the credential in place, or a sitting guardian", async function () {
      expect(await recover(v, A, 0n, await recoverySigs(v, G, [0, 1], A, 0n))).to.equal("SameCredential");
      expect(await recover(v, G[2]!, 0n, await recoverySigs(v, G, [0, 1], G[2]!, 0n))).to.equal("PrincipalReused");
    });
  });

  describe("a recovery is good once", function () {
    it("replayed after it took effect it is refused, and under the next nonce the old ML-DSA-65 signatures are refused by what they name", async function () {
      const v = await deployVault();
      const used = await recoverySigs(v, G, [0, 1], N, 0n);
      expect(await recover(v, N, 0n, used)).to.equal(null);
      const before_ = await snapshot(v);
      expect(await recover(v, N, 0n, used), "the same call again").to.equal("BadNonce");
      // A second recovery, to X, honestly signed at the new state, with the first recovery's ML-DSA-65 approvals.
      const fresh = await recoverySigs(v, G, [0, 1], X, 1n);
      const mixed = fresh.approvals.map((p, i) => ({ ecdsa: p.ecdsa, pq: used.approvals[i]!.pq }));
      expect(await recover(v, X, 1n, { ...fresh, approvals: mixed })).to.equal("GuardianPqRejected");
      expect(await snapshot(v)).to.deep.equal(before_);
      expect(await recover(v, X, 1n, fresh), "the control: the fresh one is good").to.equal(null);
    });
  });

  describe("a valid roster replacement", function () {
    it("two seats of the current roster with both factors each and all three incoming seats' proofs of possession: the roster is replaced, its generation advances, and the new roster recovers", async function () {
      const v = await deployVault();
      const before_ = await snapshot(v);
      // Approved by the old roster while it still sat, for after: a recovery to X under the next nonce.
      const preSigned = await recoverySigs(v, G, [0, 1], X, 1n);
      expect(await rotate(v, H, 0n, await rosterSigs(v, G, [1, 2], H, 0n))).to.equal(null);
      const after = await snapshot(v);
      expect(after.roster).to.not.equal(before_.roster);
      expect(after.roster.split(" | ").map((s) => s.split("/")[0])).to.deep.equal(H.map((h) => h.address));
      expect(after.guardianGeneration).to.equal("1");
      expect(after.guardianNonce).to.equal("1");
      expect(after.credential, "a roster replacement does not touch the credential").to.equal(before_.credential);
      expect(after.credentialGeneration).to.equal(before_.credentialGeneration);
      expect(after.balance).to.equal(before_.balance);

      // The superseded roster: what it approved before is dead, and what it approves now is refused.
      expect(await recover(v, X, 1n, preSigned), "pre-signed").to.equal("BadGuardianSignature");
      expect(await recover(v, X, 1n, await recoverySigs(v, G, [0, 1], X, 1n)), "freshly signed").to.equal("BadGuardianSignature");
      const byNew = await recoverySigs(v, H, [0, 1], X, 1n);
      const mixed = byNew.approvals.map((p, i) => ({ ecdsa: p.ecdsa, pq: preSigned.approvals[i]!.pq }));
      expect(await recover(v, X, 1n, { ...byNew, approvals: mixed }), "its ML-DSA-65 approvals, beside the new seats' ECDSA ones").to.equal(
        "GuardianPqRejected",
      );
      expect(await snapshot(v)).to.deep.equal(after);

      // The new roster holds the guardian plane.
      expect(await recover(v, N, 1n, await recoverySigs(v, H, [0, 2], N, 1n))).to.equal(null);
      expect((await snapshot(v)).credential.startsWith(N.address)).to.equal(true);
    });
  });

  describe("roster replacement: what is refused", function () {
    let v: Contract;
    let good: RosterSigs;
    let before_: Record<string, string>;
    before(async function () {
      v = await deployVault();
    });
    beforeEach(async function () {
      good = await rosterSigs(v, G, [0, 1], H, 0n);
      before_ = await snapshot(v);
    });
    afterEach(async function () {
      expect(await snapshot(v), "credential, roster, generations, nonces and balance unchanged").to.deep.equal(before_);
    });

    it("rotateGuardians: every ECDSA signature valid and NO approving ML-DSA-65 signature is refused by the guardian post-quantum check", async function () {
      const none = withApproval(withApproval(good, 0, { pq: "0x" }), 1, { pq: "0x" });
      expect(await rotate(v, H, 0n, none), "neither seat").to.equal("GuardianPqRejected");
      expect(await rotate(v, H, 0n, withApproval(good, 1, { pq: "0x" })), "one seat of the two").to.equal("GuardianPqRejected");
    });

    it("EVERY incoming seat proves possession: any one of the three without its ML-DSA-65 signature, or without its ECDSA signature, is refused", async function () {
      for (let seat = 0; seat < 3; seat += 1) {
        expect(await rotate(v, H, 0n, withProof(good, seat, { pq: "0x" })), `seat ${seat}, no ML-DSA-65`).to.equal("IncomingPqRejected");
        expect(await rotate(v, H, 0n, withProof(good, seat, { ecdsa: "0x" })), `seat ${seat}, no ECDSA`).to.equal("BadIncomingSignature");
      }
    });

    it("the current quorum cannot seat keys nobody proved: a seat naming H2 with a proof by X, and a proof made for another seat, are refused", async function () {
      const incoming = [await principal(v, H[0]!), await principal(v, H[1]!), await principal(v, H[2]!)];
      const message = (await v.rosterPossessionMessage(2, incoming, 0n, DEADLINE)) as string;
      const byX = both(X, message, CTX.rosterPossession);
      expect(await rotate(v, H, 0n, withProof(good, 2, byX))).to.equal("BadIncomingSignature");
      expect(await rotate(v, H, 0n, withProof(good, 2, { pq: byX.pq }))).to.equal("IncomingPqRejected");
      // H1's honest proof for seat 1, offered for seat 2.
      expect(await rotate(v, H, 0n, withProof(good, 2, good.incoming[1]!))).to.equal("BadIncomingSignature");
    });

    it("an approval and a proof are for one whole roster: signed for [H0, H1, X], they do not seat [H0, H1, H2]", async function () {
      const forOther = await rosterSigs(v, G, [0, 1], [H[0]!, H[1]!, X], 0n);
      expect(await rotate(v, H, 0n, { ...good, approvals: forOther.approvals })).to.equal("BadGuardianSignature");
      const mixed = good.approvals.map((p, i) => ({ ecdsa: p.ecdsa, pq: forOther.approvals[i]!.pq }));
      expect(await rotate(v, H, 0n, { ...good, approvals: mixed }), "the approval").to.equal("GuardianPqRejected");
      // H0 sits in seat 0 of both rosters, and its proof names the roster it joins.
      expect(await rotate(v, H, 0n, withProof(good, 0, { pq: forOther.incoming[0]!.pq })), "the proof").to.equal("IncomingPqRejected");
    });

    it("approvals are for one act: a quorum's approval of a recovery does not replace the roster", async function () {
      const recovery = await recoverySigs(v, G, [0, 1], N, 0n);
      const mixed = good.approvals.map((p, i) => ({ ecdsa: p.ecdsa, pq: recovery.approvals[i]!.pq }));
      expect(await rotate(v, H, 0n, { ...good, approvals: mixed })).to.equal("GuardianPqRejected");
    });

    it("one seat is not a quorum, and the credential cannot replace the roster that can replace it", async function () {
      expect(await rotate(v, H, 0n, { ...good, seats: [1, 1], approvals: [good.approvals[1]!, good.approvals[1]!] })).to.equal("BadSeats");
      const incoming = [await principal(v, H[0]!), await principal(v, H[1]!), await principal(v, H[2]!)];
      const message = (await v.rosterApprovalMessage(1, incoming, 0n, DEADLINE)) as string;
      const byCredential = both(A, message, CTX.roster);
      expect(await rotate(v, H, 0n, withApproval(good, 1, byCredential))).to.equal("BadGuardianSignature");
      expect(await rotate(v, H, 0n, withApproval(good, 1, { pq: byCredential.pq }))).to.equal("GuardianPqRejected");
    });

    it("an incoming roster with one holder in two seats, or with the credential in a seat, is refused before any signature is read", async function () {
      const twice = [H[0]!, H[0]!, H[2]!];
      expect(await rotate(v, twice, 0n, await rosterSigs(v, G, [0, 1], twice, 0n))).to.equal("PrincipalReused");
      const withCredential = [H[0]!, A, H[2]!];
      expect(await rotate(v, withCredential, 0n, good)).to.equal("PrincipalReused");
    });
  });

  describe("a verifier that reverts, and one that answers false, refuse alike and change nothing", function () {
    // The pinned verifier says no in two ways: to a signature of the right length that does not verify it ANSWERS
    // false, and to a signature of any other length it REVERTS. Both must end in the same refusal.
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
      const length = async (message: Promise<unknown>): Promise<number> => ethers.dataLength((await message) as string);
      // Each message is the head and then its own fields, counted here from the contract's encoder.
      const PRINCIPAL = 20 + 20 + 20 + 32 + 32;
      const own = {
        spend: 20 + 20 + 32 + 32 + 8,
        recoveryApproval: 1 + PRINCIPAL + PRINCIPAL + 32 + 8,
        recoveryPossession: PRINCIPAL + 32 + 8,
        rosterApproval: 1 + 3 * PRINCIPAL + 32 + 8,
        rosterPossession: 1 + 3 * PRINCIPAL + 32 + 8,
      };
      const measured = {
        spend: await length(v.spendMessage(recipient, AMOUNT, 0n, DEADLINE)),
        recoveryApproval: await length(v.recoveryApprovalMessage(0, incoming, 0n, DEADLINE)),
        recoveryPossession: await length(v.recoveryPossessionMessage(incoming, 0n, DEADLINE)),
        rosterApproval: await length(v.rosterApprovalMessage(0, roster, 0n, DEADLINE)),
        rosterPossession: await length(v.rosterPossessionMessage(0, roster, 0n, DEADLINE)),
      };
      const heads = Object.keys(own).map((k) => measured[k as keyof typeof own] - own[k as keyof typeof own]);
      expect(new Set(heads).size, `one head length under every message: ${heads.join(", ")}`).to.equal(1);
      expect(heads[0]).to.equal(340);
      const source = fs.readFileSync(`${HERE}/contracts/VaultPqGuardianClosurePrototype.sol`, "utf8");
      const stated = [...source.matchAll(/(?<![\d,])(\d+)[ -]bytes?\b/g)].map((m) => Number(m[1])).filter((n) => n > 100);
      expect(stated, "every length the source states").to.deep.equal([340]);
    });

    it("recovery: whichever way the verifier says no, to a guardian's signature or to the incoming credential's, the refusal is that party's", async function () {
      const v = await deployVault();
      const good = await recoverySigs(v, G, [0, 1], N, 0n);
      const incoming = await principal(v, N);
      const approval = (await v.recoveryApprovalMessage(1, incoming, 0n, DEADLINE)) as string;
      const possession = (await v.recoveryPossessionMessage(incoming, 0n, DEADLINE)) as string;
      expect(await verifierSays(G[1]!, approval, good.approvals[1]!.pq, CTX.recover), "control: the guardian's real signature").to.equal("true");
      expect(await verifierSays(N, possession, good.incoming.pq, CTX.recoverPossession), "control: the incoming one").to.equal("true");
      const before_ = await snapshot(v);
      for (const [name, damage, says] of WAYS) {
        const badApproval = damage(good.approvals[1]!.pq);
        expect(await verifierSays(G[1]!, approval, badApproval, CTX.recover), `the verifier, guardian: ${name}`).to.equal(says);
        expect(await recover(v, N, 0n, withApproval(good, 1, { pq: badApproval })), `guardian: ${name}`).to.equal("GuardianPqRejected");
        const badProof = damage(good.incoming.pq);
        expect(await verifierSays(N, possession, badProof, CTX.recoverPossession), `the verifier, incoming: ${name}`).to.equal(says);
        expect(await recover(v, N, 0n, { ...good, incoming: { ecdsa: good.incoming.ecdsa, pq: badProof } }), `incoming: ${name}`).to.equal(
          "IncomingPqRejected",
        );
      }
      expect(await snapshot(v)).to.deep.equal(before_);
      expect(await recover(v, N, 0n, good), "control: undamaged, it is accepted").to.equal(null);
    });

    it("roster replacement: whichever way the verifier says no to an incoming seat's signature, the refusal is IncomingPqRejected", async function () {
      const v = await deployVault();
      const good = await rosterSigs(v, G, [0, 1], H, 0n);
      const before_ = await snapshot(v);
      for (const [name, damage] of WAYS)
        expect(await rotate(v, H, 0n, withProof(good, 2, { pq: damage(good.incoming[2]!.pq) })), name).to.equal("IncomingPqRejected");
      expect(await snapshot(v)).to.deep.equal(before_);
      expect(await rotate(v, H, 0n, good), "control: undamaged, it is accepted").to.equal(null);
    });
  });

  describe("what the refusals rest on", function () {
    it("ABLATION: the same contract built over a verifier that answers true to everything recovers and replaces its roster on ECDSA signatures alone, so the refusals above are the ML-DSA check's", async function () {
      const alwaysTrue = await deployRaw("0x600160005260206000f3");
      const args = await deployArgs(A, G);
      args[1] = alwaysTrue.address;
      const hollow = (await ethers.deployContract("VaultPqGuardianClosurePrototype", args, signer)) as unknown as Contract;
      await hollow.deploymentTransaction()!.wait();
      const strip = (p: Pair): Pair => ({ ecdsa: p.ecdsa, pq: "0x" });
      const recovery = await recoverySigs(hollow, G, [0, 1], N, 0n);
      const classicalRecovery = { ...recovery, approvals: recovery.approvals.map(strip), incoming: strip(recovery.incoming) };
      expect(await recover(hollow, N, 0n, classicalRecovery), "no ML-DSA-65 signature anywhere, and it settles").to.equal(null);
      const roster = await rosterSigs(hollow, G, [0, 1], H, 1n);
      const classicalRoster = { ...roster, approvals: roster.approvals.map(strip), incoming: roster.incoming.map(strip) };
      expect(await rotate(hollow, H, 1n, classicalRoster), "and again for the roster").to.equal(null);
      // The ECDSA legs are still the contract's own: without them even the hollow verifier's vault refuses.
      const again = await recoverySigs(hollow, H, [0, 1], X, 2n);
      expect(await recover(hollow, X, 2n, { ...again, approvals: again.approvals.map((p) => ({ ecdsa: "0x", pq: p.pq })) })).to.equal(
        "BadGuardianSignature",
      );
      // Which is the trust model's first line, executed: the closure is worth exactly what its named verifier is.
    });

    it("a vault cannot be born naming a verifier that has no code", async function () {
      const args = await deployArgs(A, G);
      args[1] = recipient; // an address with no code
      const iface = (await deployVault()).interface;
      expect(
        await outcome(
          async () => (await ethers.deployContract("VaultPqGuardianClosurePrototype", args, signer)).deploymentTransaction()!,
          iface,
        ),
      ).to.equal("NoCode");
    });
  });

  describe("fail closed, and what it costs", function () {
    it("MEASURED: a recovery verifies three ML-DSA-65 signatures and a roster replacement five; the gas of each, the least limit each completes under, and that less than that changes nothing", async function () {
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

      // The roster replacement first, by the birth roster; then a recovery approved by the new one.
      const rosterS = await rosterSigs(v, G, [0, 1], H, 0n);
      const rosterData = v.interface.encodeFunctionData("rotateGuardians", rosterCall(H, 0n, rosterS));
      const rosterLeast = await leastLimit(rosterData);
      let before_ = await snapshot(v);
      expect(await rotate(v, H, 0n, rosterS, BigInt(rosterLeast - 1)), "one below the least limit").to.not.equal(null);
      expect(await snapshot(v)).to.deep.equal(before_);
      const rosterReceipt = await (await v.rotateGuardians(...rosterCall(H, 0n, rosterS))).wait();

      const recoveryS = await recoverySigs(v, H, [0, 1], N, 1n);
      const recoveryData = v.interface.encodeFunctionData("recover", recoveryCall(N, 1n, recoveryS));
      const recoveryLeast = await leastLimit(recoveryData);
      before_ = await snapshot(v);
      expect(await recover(v, N, 1n, recoveryS, BigInt(recoveryLeast - 1)), "one below the least limit").to.not.equal(null);
      expect(await snapshot(v)).to.deep.equal(before_);
      const recoveryReceipt = await (await v.recover(...recoveryCall(N, 1n, recoveryS))).wait();

      const artifact = JSON.parse(fs.readFileSync(ARTIFACT, "utf8")) as { deployedBytecode: string };
      const measured = {
        _WARNING:
          "EXPERIMENTAL. Measured on a local simulated EVM (Hardhat EDR, Osaka rules). Not a cost claim for any network; Base costs are not measured.",
        schema: "gen2-pq-guardian-closure/measurements.v1",
        roster: { seats: 3, threshold: 2 },
        recover: {
          mlDsa65VerificationsPerCall: 3,
          gasUsed: Number(recoveryReceipt!.gasUsed),
          leastGasLimitThatCompletes: recoveryLeast,
          calldataBytes: (recoveryData.length - 2) / 2,
        },
        rotateGuardians: {
          mlDsa65VerificationsPerCall: 5,
          gasUsed: Number(rosterReceipt!.gasUsed),
          leastGasLimitThatCompletes: rosterLeast,
          calldataBytes: (rosterData.length - 2) / 2,
        },
        limits: {
          eip7825TransactionGasCap: TX_GAS_CAP,
          headroomUnderTheCapForARecovery: TX_GAS_CAP - recoveryLeast,
          headroomUnderTheCapForARosterReplacement: TX_GAS_CAP - rosterLeast,
          closureRuntimeBytes: (artifact.deployedBytecode.length - 2) / 2,
          eip170CodeSizeLimit: 24_576,
        },
      };
      expect(rosterLeast).to.be.lessThan(TX_GAS_CAP);
      expect(measured.limits.closureRuntimeBytes).to.be.lessThan(24_576);
      console.log("      " + JSON.stringify(measured.recover));
      console.log("      " + JSON.stringify(measured.rotateGuardians));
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

  // The convention the README states for T-A5 of the WalletWall Quantum Lab's stateful conformance studies, read here
  // from the revert data: until this test, no test in this suite read an error's argument. Placed after the measured
  // test on purpose: these deployments must not move the addresses that record depends on.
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

    it("T-A5: a guardian's refusal carries its roster seat; an incoming seat's refusal carries that seat in a roster replacement, and the incoming credential's carries a constant 0", async function () {
      // A recovery approved by seats 1 and 2, so that a seat is told apart from a position in the call.
      const v = await deployVault();
      let before_ = await snapshot(v);
      const recovering = (s: RecoverySigs) => refusal(() => v.recover(...recoveryCall(N, 0n, s), { gasLimit: PROBE_GAS }), v.interface);
      const recovery = await recoverySigs(v, G, [1, 2], N, 0n);
      expect(await recovering(withApproval(recovery, 0, { ecdsa: "0x" })), "the first approval, of seat 1").to.equal("BadGuardianSignature(1)");
      expect(await recovering(withApproval(recovery, 1, { ecdsa: "0x" })), "the second approval, of seat 2").to.equal("BadGuardianSignature(2)");
      expect(await recovering(withApproval(recovery, 0, { pq: "0x" }))).to.equal("GuardianPqRejected(1)");
      expect(await recovering(withApproval(recovery, 1, { pq: "0x" }))).to.equal("GuardianPqRejected(2)");
      // The incoming credential has no seat: a constant 0.
      expect(await recovering({ ...recovery, incoming: { ...recovery.incoming, ecdsa: "0x" } })).to.equal("BadIncomingSignature(0)");
      expect(await recovering({ ...recovery, incoming: { ...recovery.incoming, pq: "0x" } })).to.equal("IncomingPqRejected(0)");
      expect(await snapshot(v), "every refusal left the vault as it was").to.deep.equal(before_);
      expect(await recovering(recovery), "control: the same signatures, whole").to.equal(null);

      // In a roster replacement the same two errors carry the INCOMING seat, and a guardian's still its own.
      const w = await deployVault();
      before_ = await snapshot(w);
      const rotating = (s: RosterSigs) => refusal(() => w.rotateGuardians(...rosterCall(H, 0n, s), { gasLimit: PROBE_GAS }), w.interface);
      const roster = await rosterSigs(w, G, [1, 2], H, 0n);
      expect(await rotating(withApproval(roster, 1, { pq: "0x" })), "an approving seat").to.equal("GuardianPqRejected(2)");
      for (const seat of [0, 1, 2]) {
        expect(await rotating(withProof(roster, seat, { ecdsa: "0x" })), `incoming seat ${seat}, no ECDSA signature`).to.equal(`BadIncomingSignature(${seat})`);
        expect(await rotating(withProof(roster, seat, { pq: "0x" })), `incoming seat ${seat}, no ML-DSA-65 signature`).to.equal(`IncomingPqRejected(${seat})`);
      }
      expect(await snapshot(w), "every refusal left the vault as it was").to.deep.equal(before_);
      // So a 0 names incoming seat 0 when rotateGuardians answers, and the incoming credential when recover does.
      expect(await rotating(roster), "control: the same signatures, whole").to.equal(null);
    });
  });
});

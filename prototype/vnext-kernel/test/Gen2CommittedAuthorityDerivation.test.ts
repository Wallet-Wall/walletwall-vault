/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION.
 *
 * THE COMMITTED-AUTHORITY SUCCESSOR IS THE BINDING-LAPSE SUCCESSOR PLUS THE DECLARED DELTA, AND NOTHING ELSE. It lives
 * in its own tree so the lapse successor's merged record stays what it measured, which means its relation to that
 * kernel has to be enforced rather than remembered: this suite applies the declared edits to the lapse kernel's
 * statements and requires the successor's statements to be that sequence exactly. An edit that is not listed, a moved
 * statement, or a change to the lapse kernel fails here. test/Gen2BindingLapseDerivation.test.ts pins the lapse kernel
 * to the admission candidate the same way, so the chain from the candidate to this file has no unlisted statement.
 */
import { expect } from "chai";
import fs from "node:fs";
import path from "node:path";

import { LAPSE_KERNEL, LAPSE_SOURCE, lapseUnit } from "../generation-2-binding-lapse/compile.js";
import {
  COMMITTED_KERNEL,
  COMMITTED_ROOT,
  COMMITTED_SOURCE,
  committedUnit,
} from "../generation-2-committed-authority/compile.js";

const lf = (s: string): string => s.split("\r\n").join("\n");
const read = (p: string): string => lf(fs.readFileSync(p, "utf8"));

/** Only the executable statements, read out of both sides with comments stripped. */
function code(source: string): string[] {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .split("\n")
    .map((l) => l.replace(/\/\/.*$/, "").trim())
    .filter((l) => l !== "");
}

/** One statement, by its only occurrence: a declared edit whose anchor moved or doubled must not apply quietly. */
function only(lines: string[], statement: string): number {
  const at = lines.indexOf(statement);
  if (at < 0 || lines.lastIndexOf(statement) !== at) throw new Error("not exactly one occurrence: " + statement);
  return at;
}

const RETIRE_BEFORE =
  "function retire(QuorumProof calldata proof, uint256 nonce, uint64 deadline, bytes calldata ecdsaSig) external {";
const RETIRE_AFTER = [
  "function retire(",
  "QuorumProof calldata proof,",
  "uint256 nonce,",
  "uint64 deadline,",
  "bytes calldata ecdsaSig,",
  "bytes calldata pqSig,",
  "bytes calldata pqKey",
  ") external {",
];
const FLOOR_LEG = "if (!_floorAuthorises(digest, ecdsaSig)) revert BadSignature();";
const FULL_PROFILE = "_authorise(digest, ecdsaSig, pqSig, pqKey);";
const EXIT_GUARD = "if (!_exitAdmits(destination)) revert CommitmentMismatch();";
const RECOVERY_GUARD = [
  "if (",
  "recoveryCommitment != bytes32(0) &&",
  "_recoveryCommitmentOf(proposedSigner, proposedPqKeyHash, proposedVerifier) != recoveryCommitment",
  ") revert CommitmentMismatch();",
];
const ARMING_EDGE = "if (!securityFloor.requirePq && floor.requirePq) _voidCommitments();";

/** The whole of the new section, in order: one view gate, two commitments, their helpers, the one eraser. */
const COMMITTED_OUTCOMES = [
  "function _requireCommitmentAuthorised(",
  "bytes32 action,",
  "bytes32 params,",
  "uint256 nonce,",
  "uint64 deadline,",
  "bytes calldata ecdsaSig,",
  "bytes calldata pqSig,",
  "bytes calldata pqKey",
  ") internal view {",
  "_authorise(_digest(action, credentialGeneration, params, DOMAIN_CREDENTIAL, nonce, deadline), ecdsaSig, pqSig, pqKey);",
  "}",
  "function commitExit(",
  "uint256 slot,",
  "Destination calldata destination,",
  "uint256 nonce,",
  "uint64 deadline,",
  "bytes calldata ecdsaSig,",
  "bytes calldata pqSig,",
  "bytes calldata pqKey",
  ") external {",
  "_requireNormal();",
  "_requireCommitmentAuthorised(",
  "ACTION_COMMIT_EXIT,",
  "keccak256(abi.encode(slot, destination.vault, destination.codeHash, destination.generation)),",
  "nonce,",
  "deadline,",
  "ecdsaSig,",
  "pqSig,",
  "pqKey",
  ");",
  "_consume(DOMAIN_CREDENTIAL, nonce, deadline);",
  "exitCommitments[slot] = destination.vault == address(0) ? bytes32(0) : _exitCommitmentOf(destination);",
  "emit ExitCommitted(slot, destination.vault, destination.codeHash, destination.generation);",
  "}",
  "function _exitCommitmentOf(Destination calldata destination) internal pure returns (bytes32) {",
  "return keccak256(abi.encode(destination.vault, destination.codeHash, destination.generation));",
  "}",
  "function _exitAdmits(Destination calldata destination) internal view returns (bool) {",
  "bytes32 primary = exitCommitments[0];",
  "bytes32 secondary = exitCommitments[1];",
  "if (primary == bytes32(0) && secondary == bytes32(0)) return true;",
  "bytes32 commitment = _exitCommitmentOf(destination);",
  "return commitment == primary || commitment == secondary;",
  "}",
  "function commitRecovery(",
  "CredentialChange calldata c,",
  "address verifier,",
  "uint256 nonce,",
  "uint64 deadline,",
  "bytes calldata ecdsaSig,",
  "bytes calldata pqSig,",
  "bytes calldata pqKey",
  ") external {",
  "_requireNormal();",
  "bytes32 commitment = _recoveryCommitmentOf(c.newSigner, c.newPqKeyHash, verifier);",
  "_requireCommitmentAuthorised(ACTION_COMMIT_RECOVERY, commitment, nonce, deadline, ecdsaSig, pqSig, pqKey);",
  "_requireCommittableBackup(c, verifier);",
  "_consume(DOMAIN_CREDENTIAL, nonce, deadline);",
  "recoveryCommitment = c.newSigner == address(0) ? bytes32(0) : commitment;",
  "emit RecoveryCommitted(c.newSigner, c.newPqKeyHash, verifier);",
  "}",
  "function _recoveryCommitmentOf(address signer, bytes32 pqKeyHash, address verifier) internal pure returns (bytes32) {",
  "return keccak256(abi.encode(signer, pqKeyHash, verifier));",
  "}",
  "function _requireCommittableBackup(CredentialChange calldata c, address verifier) internal view {",
  "if (c.newSigner == address(0)) return;",
  "if (verifier.code.length == 0) revert ZeroAddress();",
  "_requireAdmissibleVerifier(verifier);",
  "_requireIncomingPossession(",
  "credentialPossessionDigest(c.newSigner, c.newPqKeyHash),",
  "c.newSigner,",
  "c.newPqKeyHash,",
  "verifier,",
  "c",
  ");",
  "}",
  "function _voidCommitments() internal {",
  "delete exitCommitments;",
  "delete recoveryCommitment;",
  "emit CommitmentsVoided();",
  "}",
];

/** The declared delta, applied to the lapse kernel's statements. Each step names its anchor by its only occurrence. */
function declaredSuccessor(): string[] {
  const d = code(read(LAPSE_SOURCE));

  // 1. Its own name. The plane interface is imported by the same relative path: the two trees are siblings.
  d[only(d, `contract ${LAPSE_KERNEL} {`)] = `contract ${COMMITTED_KERNEL} {`;

  // 2. Three words of state, appended after every inherited one.
  d.splice(
    only(d, "MigrationBinding public migration;") + 1,
    0,
    "bytes32[2] public exitCommitments;",
    "bytes32 public recoveryCommitment;",
  );

  // 3. One error, three events, two action tags.
  d.splice(only(d, "error InadmissibleVerifier();") + 1, 0, "error CommitmentMismatch();");
  d.splice(
    only(d, "event Retired();") + 1,
    0,
    "event ExitCommitted(uint256 indexed slot, address indexed vault, bytes32 codeHash, uint64 generation);",
    "event RecoveryCommitted(address indexed signer, bytes32 pqKeyHash, address indexed verifier);",
    "event CommitmentsVoided();",
  );
  d.splice(
    only(d, 'bytes32 private constant ACTION_RETIRE_MIGRATION = keccak256("RETIRE_MIGRATION");') + 1,
    0,
    'bytes32 private constant ACTION_COMMIT_EXIT = keccak256("COMMIT_EXIT");',
    'bytes32 private constant ACTION_COMMIT_RECOVERY = keccak256("COMMIT_RECOVERY");',
  );

  // 4. setVerifier: the arming edge voids every commitment, after the gate and the nonce, before the floor is written.
  d.splice(only(d, "pqVerifier = verifier;"), 0, ARMING_EDGE);

  // 5. initiateRecovery: inside the profile, the committed proposal and no other.
  d.splice(only(d, "_requireAdmissibleVerifier(proposedVerifier);") + 1, 0, ...RECOVERY_GUARD);

  // 6. The new section, whole, before bindMigration.
  d.splice(only(d, "function bindMigration("), 0, ...COMMITTED_OUTCOMES);

  // 7. bindMigration: while any exit is committed, a committed destination and no other.
  d.splice(
    only(d, "if (destination.vault.codehash != destination.codeHash) revert DestinationMismatch();") + 1,
    0,
    EXIT_GUARD,
  );

  // 8. retire: the credential's whole active profile where the floor alone stood. The same guard text stands in
  //    bindMigration, which keeps it, so this one is found from retire's own signature.
  const retire = only(d, RETIRE_BEFORE);
  const leg = d.indexOf(FLOOR_LEG, retire);
  expect(leg, "retire's floor leg").to.be.greaterThan(retire);
  expect(d.indexOf("}", retire), "inside retire's inner block, before any closing brace").to.be.greaterThan(leg);
  d[leg] = FULL_PROFILE;
  d.splice(retire, 1, ...RETIRE_AFTER);
  return d;
}

/** One function's statements, from its signature to the statement before the next function's. */
function body(statements: string[], signature: string, next: string): string[] {
  return statements.slice(only(statements, signature), only(statements, next));
}

describe("Generation-2 committed authority — the successor's derivation from the binding-lapse successor", function () {
  this.timeout(180_000);

  it("with comments stripped, the successor differs from the lapse kernel in exactly the declared statements", function () {
    expect(code(read(COMMITTED_SOURCE))).to.deep.equal(declaredSuccessor());
  });

  it("each commitment word has one writer and one eraser, and the eraser has one caller", function () {
    const s = code(read(COMMITTED_SOURCE));
    const writes = (word: string): string[] => s.filter((l) => new RegExp(`^${word}(\\[\\w+\\])?\\s*=[^=]`).test(l));
    expect(writes("exitCommitments")).to.have.length(1);
    expect(writes("recoveryCommitment")).to.have.length(1);
    expect(s.filter((l) => /^delete (exitCommitments|recoveryCommitment);$/.test(l))).to.deep.equal([
      "delete exitCommitments;",
      "delete recoveryCommitment;",
    ]);
    expect(
      s.filter((l) => l.includes("_voidCommitments(")),
      "the eraser's one call, in setVerifier, and its definition",
    ).to.deep.equal([ARMING_EDGE, "function _voidCommitments() internal {"]);
    // The writers stand in the two commit functions and nowhere else.
    const commitExit = body(
      s,
      "function commitExit(",
      "function _exitCommitmentOf(Destination calldata destination) internal pure returns (bytes32) {",
    );
    const commitRecovery = body(
      s,
      "function commitRecovery(",
      "function _recoveryCommitmentOf(address signer, bytes32 pqKeyHash, address verifier) internal pure returns (bytes32) {",
    );
    expect(commitExit).to.include(writes("exitCommitments")[0]);
    expect(commitRecovery).to.include(writes("recoveryCommitment")[0]);
  });

  it("nothing a commitment writes is read where a recovery executes, or anywhere but the two triggers it restricts", function () {
    const s = code(read(COMMITTED_SOURCE));
    const executeRecovery = body(
      s,
      "function executeRecovery(CredentialChange calldata c) external {",
      "function enterContainment(QuorumProof calldata proof, uint256 nonce, uint64 deadline) external {",
    );
    expect(executeRecovery.length, "POSITIVE CONTROL: executeRecovery's body was found").to.be.greaterThan(5);
    expect(executeRecovery.filter((l) => /Commitment/.test(l))).to.deep.equal([]);
    // Every statement that mentions either word, outside its declaration and its own section.
    const section = new Set(COMMITTED_OUTCOMES);
    const elsewhere = s.filter(
      (l) => /exitCommitments|recoveryCommitment|_exitAdmits|_recoveryCommitmentOf/.test(l) && !section.has(l),
    );
    expect(elsewhere).to.deep.equal([
      "bytes32[2] public exitCommitments;",
      "bytes32 public recoveryCommitment;",
      "recoveryCommitment != bytes32(0) &&",
      "_recoveryCommitmentOf(proposedSigner, proposedPqKeyHash, proposedVerifier) != recoveryCommitment",
      EXIT_GUARD,
    ]);
  });

  it("the full profile gains two call sites and the bare floor loses one: no path was moved down", function () {
    const count = (file: string, call: string): number => code(read(file)).filter((l) => l.includes(call)).length;
    expect(count(COMMITTED_SOURCE, "_authorise(") - count(LAPSE_SOURCE, "_authorise(")).to.equal(2);
    expect(count(LAPSE_SOURCE, "_floorAuthorises(") - count(COMMITTED_SOURCE, "_floorAuthorises(")).to.equal(1);
    expect(count(COMMITTED_SOURCE, "_requireQuorum(")).to.equal(count(LAPSE_SOURCE, "_requireQuorum("));
    expect(
      count(COMMITTED_SOURCE, "_requireIncomingPossession(") - count(LAPSE_SOURCE, "_requireIncomingPossession("),
    ).to.equal(1);
  });

  it("the ABI moves by the declared functions, one error and three events: retire is replaced, and every other inherited selector stands", function () {
    const base = lapseUnit();
    const next = committedUnit();
    const before = new Set(Object.keys(base.methodIdentifiers));
    const after = new Set(Object.keys(next.methodIdentifiers));
    expect([...before].filter((s) => !after.has(s))).to.deep.equal([
      "retire((address[],bool[],uint256[],bytes[]),uint256,uint64,bytes)",
    ]);
    expect([...after].filter((s) => !before.has(s)).sort()).to.deep.equal([
      "commitExit(uint256,(address,bytes32,uint64),uint256,uint64,bytes,bytes,bytes)",
      "commitRecovery((address,bytes32,bytes,bytes,bytes),address,uint256,uint64,bytes,bytes,bytes)",
      "exitCommitments(uint256)",
      "recoveryCommitment()",
      "retire((address[],bool[],uint256[],bytes[]),uint256,uint64,bytes,bytes,bytes)",
    ]);
    for (const selector of [...after].filter((s) => before.has(s))) {
      expect(next.methodIdentifiers[selector], selector).to.equal(base.methodIdentifiers[selector]);
    }
    const others = (abi: unknown[]): string[] =>
      (abi as { type: string; name?: string; inputs?: { type: string }[] }[])
        .filter((e) => e.type === "error" || e.type === "event")
        .map((e) => `${e.type} ${e.name}(${(e.inputs ?? []).map((i) => i.type).join(",")})`)
        .sort();
    const added = others(next.abi).filter((e) => !others(base.abi).includes(e));
    expect(added).to.deep.equal([
      "error CommitmentMismatch()",
      "event CommitmentsVoided()",
      "event ExitCommitted(uint256,address,bytes32,uint64)",
      "event RecoveryCommitted(address,bytes32,address)",
    ]);
    expect(others(base.abi).filter((e) => !others(next.abi).includes(e))).to.deep.equal([]);
  });

  it("the inherited storage layout does not move, and three words are appended after it", function () {
    type Slot = { slot: string; offset: number; label: string; type: string; bytes: string };
    const shape = (unit: { storage: Slot[] }): Slot[] =>
      unit.storage.map((s) => ({ ...s, type: s.type.split(LAPSE_KERNEL).join("K").split(COMMITTED_KERNEL).join("K") }));
    const base = shape(lapseUnit());
    const next = shape(committedUnit());
    expect(next.slice(0, base.length)).to.deep.equal(base);
    expect(next.slice(base.length).map((s) => [s.slot, s.offset, s.label, s.bytes])).to.deep.equal([
      ["16", 0, "exitCommitments", "64"],
      ["18", 0, "recoveryCommitment", "32"],
    ]);
  });

  it("the successor stays inside the candidate's byte ceiling, with the cost of the delta and what is left stated", function () {
    const size = (hex: string): number => (hex.length - 2) / 2;
    const base = size(lapseUnit().deployedBytecode);
    const next = size(committedUnit().deployedBytecode);
    expect(base, "the lapse kernel's recorded runtime, reproduced through this compiler path").to.equal(19_601);
    expect(next - base, "the runtime cost of the delta, in bytes").to.equal(1_716);
    expect(next, "GEN2_ADMISSION.md section 11's ceiling").to.be.lessThan(21_976);
    expect(21_976 - next, "what is left under that ceiling").to.equal(659);
    // The admission record's own stop line sits 600 bytes under the ceiling. This successor is inside it, barely:
    // any further delta of more than 59 bytes crosses it, which the candidate record reports as a finding.
    expect(21_376 - next, "what is left under the stop line").to.equal(59);
  });

  it("the source carries the NOT PRODUCTION label and no network address, and the tree holds nothing undeclared", function () {
    const text = read(COMMITTED_SOURCE);
    expect(text).to.match(/NOT PRODUCTION/);
    expect(text).to.match(/NOT ADMITTED/);
    expect(text).to.match(/THIS IS STRUCTURE, NOT POST-QUANTUM ENFORCEMENT/);
    expect(text.match(/0x[0-9a-fA-F]{40}\b/g) ?? []).to.deep.equal([]);
    const list = (dir: string): string[] =>
      fs
        .readdirSync(dir, { withFileTypes: true })
        .flatMap((e) => (e.isDirectory() ? list(path.join(dir, e.name)) : [path.join(dir, e.name)]));
    const files = list(COMMITTED_ROOT)
      .map((f) => path.relative(COMMITTED_ROOT, f).split(path.sep).join("/"))
      .sort();
    expect(files).to.deep.equal([
      "COMMITTED_AUTHORITY_CANDIDATE.md",
      "README.md",
      "compile.ts",
      "contracts/VaultKernelGen2CommittedPrototype.sol",
      "harness.ts",
      "model.ts",
      "test/Gen2CommittedAuthorityModel.test.ts",
      "test/Gen2CommittedAuthorityMutants.test.ts",
    ]);
  });
});

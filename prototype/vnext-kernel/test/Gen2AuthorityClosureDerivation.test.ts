/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION.
 *
 * THE AUTHORITY-CLOSURE SUCCESSOR IS THE COMMITTED-AUTHORITY SUCCESSOR WITH A DECLARED DELTA, ADDITIONS AND DELETIONS,
 * AND NOTHING ELSE. It lives in its own tree so the checkpoint it is derived from stays what it measured, which means
 * its relation to that kernel has to be enforced rather than remembered: this suite applies the declared edits to the
 * committed-authority kernel's statements and requires the successor's statements to be that sequence exactly. An
 * edit that is not listed, a moved statement, or a change to the checkpoint fails here.
 *
 * UNLIKE ITS TWO PREDECESSORS THIS DELTA REMOVES THINGS: two external functions, one internal one, three events, one
 * error, one constant and three statements. Each removal is listed below with the statements it removes, so a
 * reviewer can read what a vault of this profile no longer has without diffing two thousand lines.
 */
import { expect } from "chai";
import fs from "node:fs";
import path from "node:path";

import { COMMITTED_KERNEL, COMMITTED_SOURCE, committedUnit } from "../generation-2-committed-authority/compile.js";
import {
  CLOSURE_KERNEL,
  CLOSURE_ROOT,
  CLOSURE_SOURCE,
  closureUnit,
} from "../generation-2-authority-closure/compile.js";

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

/** Replaces the statements from `from` up to, and not including, `until`. Both are named by their only occurrence. */
function replaceRange(lines: string[], from: string, until: string, by: string[]): string[] {
  const start = only(lines, from);
  const end = only(lines, until);
  if (end <= start) throw new Error("range is empty or reversed: " + from);
  return lines.splice(start, end - start, ...by);
}

const EXECUTE_RECOVERY = "function executeRecovery(CredentialChange calldata c) external {";

/** What stands where the quorum's recovery and both cancellations stood: the backup's start, and W's withdrawal. */
const RECOVERY_AND_STAND_DOWN = [
  "function initiateRecovery(CredentialChange calldata c, address verifier, uint256 nonce, uint64 deadline) external {",
  "_requireRecoveryOpen();",
  "if (_recoveryIsLive()) revert BadState();",
  "if (block.timestamp < triggersClosedUntil) revert TooEarly();",
  "bytes32 commitment = _recoveryCommitmentOf(c.newSigner, c.newPqKeyHash, verifier);",
  "if (commitment != recoveryCommitment) revert CommitmentMismatch();",
  "_requireIncomingPossession(",
  "_digest(ACTION_RECOVER, credentialGeneration, commitment, DOMAIN_BACKUP, nonce, deadline),",
  "c.newSigner,",
  "c.newPqKeyHash,",
  "verifier,",
  "c",
  ");",
  "_consume(DOMAIN_BACKUP, nonce, deadline);",
  "recovery = RecoveryRequest({",
  "proposedSigner: c.newSigner,",
  "proposedPqKeyHash: c.newPqKeyHash,",
  "proposedVerifier: verifier,",
  "executableAt: uint64(block.timestamp) + RECOVERY_DELAY,",
  "expiresAt: uint64(block.timestamp) + RECOVERY_DELAY + RECOVERY_EXPIRY,",
  "boundGuardianGeneration: guardianGeneration,",
  "challengesUsed: 0,",
  "active: true",
  "});",
  "emit RecoveryInitiated(c.newSigner, recovery.executableAt, guardianGeneration);",
  "}",
  "function standDown(",
  "uint256 nonce,",
  "uint64 deadline,",
  "bytes calldata ecdsaSig,",
  "bytes calldata pqSig,",
  "bytes calldata pqKey",
  ") external {",
  "if (safeState == SafeState.RETIRED) revert BadState();",
  "_requireCommitmentAuthorised(",
  "ACTION_STAND_DOWN,",
  "keccak256(abi.encode(migration.boundAt, recovery.executableAt)),",
  "nonce,",
  "deadline,",
  "ecdsaSig,",
  "pqSig,",
  "pqKey",
  ");",
  "_consume(DOMAIN_CREDENTIAL, nonce, deadline);",
  "if (_bindingLive()) {",
  "SafeState back = block.timestamp < containedUntil ? SafeState.CONTAINED : SafeState.NORMAL;",
  "safeState = back;",
  "emit SafeStateChanged(SafeState.MIGRATION_ONLY, back);",
  "}",
  "migration.bound = false;",
  "recovery.active = false;",
  "triggersClosedUntil = uint64(block.timestamp) + TRIGGER_COOLDOWN;",
  "emit StoodDown(triggersClosedUntil);",
  "}",
];

const EXIT_ADMITS = "function _exitAdmits(Destination calldata destination) internal view returns (bool) {";
const EXIT_ADMITS_BODY = [
  EXIT_ADMITS,
  "bytes32 primary = exitCommitments[0];",
  "bytes32 secondary = exitCommitments[1];",
  "bytes32 commitment = _exitCommitmentOf(destination);",
  "if (commitment != primary && commitment != secondary) return false;",
  "bytes32 other = commitment == primary ? secondary : primary;",
  "if (other == bytes32(0) || other == commitment) return true;",
  "return",
  "!(migration.bound &&",
  "block.timestamp < migration.boundAt + 2 * (BIND_DELAY + BIND_EXPIRY) &&",
  "migration.destinationVault == destination.vault &&",
  "migration.destinationVaultCodeHash == destination.codeHash &&",
  "migration.destinationGeneration == destination.generation);",
  "}",
];

/** Everything the range from the quorum's `initiateRecovery` to `executeRecovery` held in the checkpoint. */
const REMOVED_WITH_THE_QUORUMS_RECOVERY = [
  "function cancelRecovery(uint256 nonce, uint64 deadline, bytes calldata ecdsaSig) external {",
  "if (recovery.challengesUsed >= CHALLENGE_LIMIT) revert ChallengeExhausted();",
  "function cancelRecoveryByQuorum(QuorumProof calldata proof, uint256 nonce, uint64 deadline) external {",
  "_requireAdmissibleVerifier(proposedVerifier);",
];

/** The declared delta, applied to the checkpoint's statements. Each step names its anchor by its only occurrence. */
function declaredSuccessor(): { statements: string[]; removed: string[] } {
  const d = code(read(COMMITTED_SOURCE));
  const removed: string[] = [];

  // 1. Its own name.
  d[only(d, `contract ${COMMITTED_KERNEL} {`)] = `contract ${CLOSURE_KERNEL} {`;

  // 2. A nonce domain of the backup's own, one word of state, one struct, one constant in place of another.
  d.splice(
    only(d, "uint8 internal constant DOMAIN_MIGRATION = 3;") + 1,
    0,
    "uint8 internal constant DOMAIN_BACKUP = 4;",
  );
  d.splice(only(d, "bytes32 public recoveryCommitment;") + 1, 0, "uint64 public triggersClosedUntil;");
  d.splice(
    only(d, "struct CredentialChange {"),
    0,
    "struct ProfileProof {",
    "bytes ecdsaSig;",
    "bytes pqSig;",
    "bytes pqKey;",
    "}",
  );
  d[only(d, "uint32 public constant CHALLENGE_LIMIT = 2;")] = "uint64 public constant TRIGGER_COOLDOWN = 7 days;";
  d.splice(
    only(d, 'bytes32 private constant ACTION_COMMIT_RECOVERY = keccak256("COMMIT_RECOVERY");') + 1,
    0,
    'bytes32 private constant ACTION_STAND_DOWN = keccak256("STAND_DOWN");',
  );

  // 3. One error and three events go; one event comes.
  removed.push(...d.splice(only(d, "error ChallengeExhausted();"), 1));
  removed.push(...d.splice(only(d, "event RecoveryCancelledByQuorum(uint32 challengesUsed);"), 1));
  removed.push(...d.splice(only(d, "event CommitmentsVoided();"), 1));
  removed.push(d[only(d, "event RecoveryCancelled(uint32 challengesUsed);")]!);
  d[only(d, "event RecoveryCancelled(uint32 challengesUsed);")] = "event StoodDown(uint64 closedUntil);";

  // 4. The constructor pins the two relations a withdrawal rests on. Constructor code is not runtime code.
  d.splice(
    only(d, "assert(BIND_DELAY + BIND_EXPIRY >= CONTAINMENT_MAX);") + 1,
    0,
    "assert(CONTAINMENT_BUDGET < BIND_DELAY);",
    "assert(CONTAINMENT_BUDGET < RECOVERY_DELAY);",
    "assert(CONTAINMENT_BUDGET < TRIGGER_COOLDOWN);",
  );

  // 5. initialize: born with the second factor mandatory.
  const born = only(d, "if (g.floor.requirePq && g.pqKeyHash == bytes32(0)) revert BadSignature();");
  d.splice(
    born,
    1,
    "if (!g.floor.requirePq) revert Downgrade();",
    "if (g.pqKeyHash == bytes32(0)) revert BadSignature();",
  );

  // 6. A recovery stays open while the vault is bound: the backup outranks the quorum.
  d[only(d, "if (s == SafeState.MIGRATION_ONLY || s == SafeState.RETIRED) revert BadState();")] =
    "if (s == SafeState.RETIRED) revert BadState();";

  // 7. setVerifier: the declaring edge cannot occur in a vault born armed, so its guard and its voiding go.
  const edge = only(d, "if (!securityFloor.requirePq && floor.requirePq && keccak256(pqKey) != pqPublicKeyHash) {");
  expect(d.slice(edge + 1, edge + 3), "the guard's body, whole").to.deep.equal(["revert BadSignature();", "}"]);
  removed.push(...d.splice(edge, 3));
  removed.push(...d.splice(only(d, "if (!securityFloor.requirePq && floor.requirePq) _voidCommitments();"), 1));

  // 8. setGuardians: the quorum AND the whole profile. The quorum's check keeps its place, and W's follows it.
  const setGuardians = only(d, "function setGuardians(");
  const lastParameter = d.indexOf("uint64 deadline", setGuardians);
  expect(d[lastParameter + 1], "setGuardians' parameter list ends there").to.equal(") external {");
  d.splice(lastParameter, 1, "uint64 deadline,", "ProfileProof calldata profile");
  const quorumCheck = d.indexOf("_requireQuorum(digest, proof);", setGuardians);
  expect(d.indexOf("}", setGuardians), "inside setGuardians").to.be.greaterThan(quorumCheck);
  d.splice(quorumCheck + 1, 0, "_authorise(digest, profile.ecdsaSig, profile.pqSig, profile.pqKey);");
  // ...and the act moves to the credential's nonce domain: both places the guardians' domain was named in it.
  const rosterDomain = d.indexOf("DOMAIN_GUARDIAN,", setGuardians);
  expect(rosterDomain, "the domain in setGuardians' digest").to.be.lessThan(quorumCheck);
  d[rosterDomain] = "DOMAIN_CREDENTIAL,";
  expect(d[quorumCheck + 2], "the nonce setGuardians consumes").to.equal("_consume(DOMAIN_GUARDIAN, nonce, deadline);");
  d[quorumCheck + 2] = "_consume(DOMAIN_CREDENTIAL, nonce, deadline);";

  // 9. Recovery: the quorum's start and both cancellations go, whole. The backup's start and W's withdrawal come.
  const gone = replaceRange(d, "function initiateRecovery(", EXECUTE_RECOVERY, RECOVERY_AND_STAND_DOWN);
  expect(gone, "POSITIVE CONTROL: the range held the functions it is said to remove").to.include.members(
    REMOVED_WITH_THE_QUORUMS_RECOVERY,
  );
  removed.push(...gone);

  // 10. The exit's rule: shut when empty, and a lapsed destination yields.
  removed.push(...replaceRange(d, EXIT_ADMITS, "function commitRecovery(", EXIT_ADMITS_BODY));

  // 11. commitRecovery is refused while a recovery is live.
  const commitRecovery = only(d, "function commitRecovery(");
  const normal = d.indexOf("_requireNormal();", commitRecovery);
  expect(d[normal + 1], "the statement after commitRecovery's state check").to.equal(
    "bytes32 commitment = _recoveryCommitmentOf(c.newSigner, c.newPqKeyHash, verifier);",
  );
  d.splice(normal + 1, 0, "if (_recoveryIsLive()) revert BadState();");

  // 12. The eraser goes with the edge that called it.
  removed.push(...replaceRange(d, "function _voidCommitments() internal {", "function bindMigration(", []));

  // 13. bindMigration: the quorum alone, shut for the cool-down.
  const bind = only(d, "function bindMigration(");
  const bindDeadline = d.indexOf("uint64 deadline,", bind);
  expect(d[bindDeadline + 1], "bindMigration's last parameter").to.equal("bytes calldata ecdsaSig");
  removed.push(...d.splice(bindDeadline + 1, 1));
  d[bindDeadline] = "uint64 deadline";
  d.splice(
    only(d, "if (_bindingLive()) revert AlreadyBound();") + 1,
    0,
    "if (block.timestamp < triggersClosedUntil) revert TooEarly();",
  );
  const floorLeg = d.indexOf("if (!_floorAuthorises(digest, ecdsaSig)) revert BadSignature();", bind);
  expect(floorLeg, "bindMigration's floor leg").to.be.greaterThan(bind);
  expect(d.indexOf("function retire(", bind), "before retire begins").to.be.greaterThan(floorLeg);
  removed.push(...d.splice(floorLeg, 1));

  return { statements: d, removed };
}

describe("Generation-2 authority closure — the successor's derivation from the committed-authority checkpoint", function () {
  this.timeout(180_000);

  it("with comments stripped, the successor differs from the checkpoint in exactly the declared statements", function () {
    expect(code(read(CLOSURE_SOURCE))).to.deep.equal(declaredSuccessor().statements);
  });

  it("what a vault of this profile no longer has: the guardian's recovery, both cancellations, the floor's part in binding, and the declaring edge", function () {
    const { removed } = declaredSuccessor();
    expect(removed).to.include.members([
      ...REMOVED_WITH_THE_QUORUMS_RECOVERY,
      "error ChallengeExhausted();",
      "event RecoveryCancelled(uint32 challengesUsed);",
      "event RecoveryCancelledByQuorum(uint32 challengesUsed);",
      "event CommitmentsVoided();",
      "if (!securityFloor.requirePq && floor.requirePq) _voidCommitments();",
      "function _voidCommitments() internal {",
      "if (primary == bytes32(0) && secondary == bytes32(0)) return true;",
      "bytes calldata ecdsaSig",
      "if (!_floorAuthorises(digest, ecdsaSig)) revert BadSignature();",
    ]);
    // None of it survives under another spelling.
    const s = code(read(CLOSURE_SOURCE)).join("\n");
    for (const gone of [
      "cancelRecovery",
      "CHALLENGE_LIMIT",
      "ChallengeExhausted",
      "_voidCommitments",
      "CommitmentsVoided",
    ]) {
      expect(s.includes(gone), gone).to.equal(false);
    }
  });

  it("F, the ECDSA key alone, authorises nothing: the floor check has one caller left, and it is the whole profile's", function () {
    const s = code(read(CLOSURE_SOURCE));
    expect(s.filter((l) => l.includes("_floorAuthorises("))).to.deep.equal([
      "function _floorAuthorises(bytes32 digest, bytes calldata ecdsaSig) internal view returns (bool) {",
      "if (!_floorAuthorises(digest, ecdsaSig)) revert BadSignature();",
    ]);
    const authorise = s.slice(
      only(s, "function _authorise("),
      only(s, "function _requireNoDowngrade(SecurityFloor memory next) internal view {"),
    );
    expect(authorise, "and that caller is _authorise").to.include(
      "if (!_floorAuthorises(digest, ecdsaSig)) revert BadSignature();",
    );
    // The quorum is asked in four places: the roster, containment, the exit trigger, and retirement.
    expect(s.filter((l) => l.includes("_requireQuorum(")).length - 1).to.equal(4);
  });

  it("`triggersClosedUntil` has one writer, standDown, and two readers, the two triggers", function () {
    const s = code(read(CLOSURE_SOURCE));
    expect(s.filter((l) => /^triggersClosedUntil\s*=[^=]/.test(l))).to.have.length(1);
    expect(s.filter((l) => l === "if (block.timestamp < triggersClosedUntil) revert TooEarly();")).to.have.length(2);
    expect(RECOVERY_AND_STAND_DOWN).to.include("triggersClosedUntil = uint64(block.timestamp) + TRIGGER_COOLDOWN;");
  });

  it("the ABI moves by the declared functions, and every selector not listed stands", function () {
    const base = committedUnit();
    const next = closureUnit();
    const before = new Set(Object.keys(base.methodIdentifiers));
    const after = new Set(Object.keys(next.methodIdentifiers));
    expect([...before].filter((s) => !after.has(s)).sort()).to.deep.equal([
      "CHALLENGE_LIMIT()",
      "bindMigration((address,bytes32,uint64),(address[],bool[],uint256[],bytes[]),uint256,uint64,bytes)",
      "cancelRecovery(uint256,uint64,bytes)",
      "cancelRecoveryByQuorum((address[],bool[],uint256[],bytes[]),uint256,uint64)",
      "initiateRecovery(address,bytes32,address,(address[],bool[],uint256[],bytes[]),uint256,uint64)",
      "setGuardians(uint64,address[],bool[],(address[],bool[],uint256[],bytes[]),uint256,uint64)",
    ]);
    expect([...after].filter((s) => !before.has(s)).sort()).to.deep.equal([
      "TRIGGER_COOLDOWN()",
      "bindMigration((address,bytes32,uint64),(address[],bool[],uint256[],bytes[]),uint256,uint64)",
      "initiateRecovery((address,bytes32,bytes,bytes,bytes),address,uint256,uint64)",
      "setGuardians(uint64,address[],bool[],(address[],bool[],uint256[],bytes[]),uint256,uint64,(bytes,bytes,bytes))",
      "standDown(uint256,uint64,bytes,bytes,bytes)",
      "triggersClosedUntil()",
    ]);
    for (const selector of [...after].filter((s) => before.has(s))) {
      expect(next.methodIdentifiers[selector], selector).to.equal(base.methodIdentifiers[selector]);
    }
    // The factory reaches the kernel through these two and no others, so it deploys this kernel unmodified.
    for (const kept of [
      "initialize((address,bytes32,address,uint64,address[],bool[],(bool,uint16,uint32,uint32)),bytes)",
    ]) {
      expect(after.has(kept), kept).to.equal(true);
    }
  });

  it("the inherited storage layout does not move, and one word is appended after it", function () {
    type Slot = { slot: string; offset: number; label: string; type: string; bytes: string };
    const shape = (unit: { storage: Slot[] }): Slot[] =>
      unit.storage.map((s) => ({
        ...s,
        type: s.type.split(COMMITTED_KERNEL).join("K").split(CLOSURE_KERNEL).join("K"),
      }));
    const base = shape(committedUnit());
    const next = shape(closureUnit());
    expect(next.slice(0, base.length)).to.deep.equal(base);
    expect(next.slice(base.length).map((s) => [s.slot, s.offset, s.label, s.bytes])).to.deep.equal([
      ["19", 0, "triggersClosedUntil", "8"],
    ]);
  });

  it("the successor is the checkpoint's size to the byte: what one profile per kernel gave back, the closure spent", function () {
    const size = (hex: string): number => (hex.length - 2) / 2;
    const base = size(committedUnit().deployedBytecode);
    const next = size(closureUnit().deployedBytecode);
    expect(base, "the checkpoint's recorded runtime, reproduced through this compiler path").to.equal(21_317);
    expect(base - next, "the difference from the checkpoint, in bytes").to.equal(BYTES_SAVED);
    expect(next, "GEN2_ADMISSION.md section 11's ceiling, unchanged").to.be.lessThan(21_976);
    expect(21_976 - next, "what is left under that ceiling").to.equal(BYTES_UNDER_CEILING);
    // THE SIZE POLICY IS THE ADMISSION RECORD'S, UNREVISED: the ceiling, and a stop line 600 bytes under it.
    expect(21_376 - next, "what is left under the stop line").to.equal(BYTES_UNDER_STOP_LINE);
    expect(next, "and EIP-170's deployment limit is further away still").to.be.lessThan(24_576);
  });

  it("the source carries the NOT PRODUCTION label and no network address, and the tree holds nothing undeclared", function () {
    const text = read(CLOSURE_SOURCE);
    expect(text).to.match(/NOT PRODUCTION/);
    expect(text).to.match(/NOT ADMITTED/);
    expect(text).to.match(/THIS IS STRUCTURE, NOT POST-QUANTUM ENFORCEMENT/);
    expect(text).to.match(/I-VETO-ORDER/);
    expect(text.match(/0x[0-9a-fA-F]{40}\b/g) ?? []).to.deep.equal([]);
    const list = (dir: string): string[] =>
      fs
        .readdirSync(dir, { withFileTypes: true })
        .flatMap((e) => (e.isDirectory() ? list(path.join(dir, e.name)) : [path.join(dir, e.name)]));
    const files = list(CLOSURE_ROOT)
      .map((f) => path.relative(CLOSURE_ROOT, f).split(path.sep).join("/"))
      .sort();
    expect(files).to.deep.equal([
      "AUTHORITY_CLOSURE_CANDIDATE.md",
      "README.md",
      "compile.ts",
      "contracts/VaultKernelGen2ClosurePrototype.sol",
      "harness.ts",
      "model.ts",
      "test/Gen2AuthorityClosureModel.test.ts",
      "test/Gen2AuthorityClosureMutants.test.ts",
    ]);
  });
});

/** Pinned from the compiler, and restated in the record: 21,317 - 21,317. */
const BYTES_SAVED = 0;
const BYTES_UNDER_CEILING = 659;
const BYTES_UNDER_STOP_LINE = 59;

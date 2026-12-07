/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION.
 *
 * THE BINDING-LAPSE SUCCESSOR IS THE GENERATION-2 CANDIDATE PLUS THE DECLARED DELTA, AND NOTHING ELSE. The successor
 * lives in its own tree so the candidate's merged record stays what it measured, which means its relation to that
 * candidate has to be enforced rather than remembered: this suite applies the declared edits to the candidate's
 * statements and requires the successor's statements to be that sequence exactly. An edit that is not listed, a moved
 * statement, or a change to the candidate fails here. It is the method test/Gen2CandidateDerivation.test.ts uses for
 * the candidate itself, one generation of delta later.
 */
import { expect } from "chai";
import fs from "node:fs";
import path from "node:path";

import { GEN2_CONTRACTS, GEN2_KERNEL, gen2Unit } from "../generation-2/compile.js";
import {
  BIND_DELAY_SECONDS,
  BIND_EXPIRY_SECONDS,
  BIND_LIFETIME_SECONDS,
  LAPSE_KERNEL,
  LAPSE_ROOT,
  LAPSE_SOURCE,
  lapseUnit,
} from "../generation-2-binding-lapse/compile.js";

const lf = (s: string): string => s.split("\r\n").join("\n");
const read = (p: string): string => lf(fs.readFileSync(p, "utf8"));

const CANDIDATE = path.join(GEN2_CONTRACTS, "VaultKernelGen2Prototype.sol");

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

const LIVE =
  "return migration.bound && (safeState == SafeState.RETIRED || block.timestamp < migration.boundAt + BIND_DELAY + BIND_EXPIRY);";

const RETIRE = [
  "function retire() external {",
  "if (!migration.bound) revert NotBound();",
  "if (block.timestamp < migration.boundAt + BIND_DELAY) revert TooEarly();",
  "SafeState previous = safeState;",
  "safeState = SafeState.RETIRED;",
  "emit SafeStateChanged(previous, SafeState.RETIRED);",
  "emit Retired();",
  "}",
];

/** What replaces it: the binding's own conjunction, after the delay, over this binding and no other. */
const RETIRE_SIGNED = [
  "function retire(QuorumProof calldata proof, uint256 nonce, uint64 deadline, bytes calldata ecdsaSig) external {",
  "MigrationBinding memory b = migration;",
  "if (!_bindingLive()) revert NotBound();",
  "if (safeState == SafeState.RETIRED) revert BadState();",
  "if (block.timestamp < b.boundAt + BIND_DELAY) revert TooEarly();",
  "if (b.destinationVault.codehash != b.destinationVaultCodeHash) revert DestinationMismatch();",
  "{",
  "bytes32 digest = _digest(",
  "ACTION_RETIRE_MIGRATION,",
  "guardianGeneration,",
  "keccak256(abi.encode(b.destinationVault, b.destinationVaultCodeHash, b.boundAt, credentialGeneration)),",
  "DOMAIN_MIGRATION,",
  "nonce,",
  "deadline",
  ");",
  "_requireQuorum(digest, proof);",
  "if (!_floorAuthorises(digest, ecdsaSig)) revert BadSignature();",
  "}",
  "_consume(DOMAIN_MIGRATION, nonce, deadline);",
  "safeState = SafeState.RETIRED;",
  "emit SafeStateChanged(SafeState.MIGRATION_ONLY, SafeState.RETIRED);",
  "emit Retired();",
  "}",
];

/** One function's statements, from its signature to the statement before the next function's. */
function body(statements: string[], signature: string, next: string): string[] {
  return statements.slice(only(statements, signature), only(statements, next));
}

/** The declared delta, applied to the candidate's statements. Each step names its anchor by its only occurrence. */
function declaredSuccessor(): string[] {
  const d = code(read(CANDIDATE));

  // 1. Its own name, and the candidate's plane interface by path instead of a copy.
  d[only(d, 'import "./interfaces/IKernelPlanes.sol";')] =
    'import "../../generation-2/contracts/interfaces/IKernelPlanes.sol";';
  d[only(d, "contract VaultKernelGen2Prototype {")] = "contract VaultKernelGen2LapsePrototype {";

  // 2. The lifetime, and the three relations it is unsound without.
  d.splice(
    only(d, "uint64 public constant BIND_DELAY = 7 days;") + 1,
    0,
    "uint64 public constant BIND_EXPIRY = 14 days;",
  );
  d.splice(
    only(d, "assert(CONTAINMENT_MAX < CONTAINMENT_WINDOW);") + 1,
    0,
    "assert(BIND_EXPIRY > 0);",
    "assert(BIND_EXPIRY == RECOVERY_EXPIRY);",
    "assert(BIND_DELAY + BIND_EXPIRY >= CONTAINMENT_MAX);",
  );

  // 3. The lapse, in the state interpretation, and the one predicate every binding decision consults.
  d.splice(
    only(d, "if (safeState == SafeState.CONTAINED && block.timestamp >= containedUntil) return SafeState.NORMAL;") + 1,
    0,
    "if (safeState == SafeState.MIGRATION_ONLY && !_bindingLive()) return SafeState.NORMAL;",
  );
  const endOfEffectiveState = only(d, "return safeState;") + 1;
  expect(d[endOfEffectiveState], "the statement after `return safeState;` closes _effectiveState").to.equal("}");
  d.splice(endOfEffectiveState + 1, 0, "function _bindingLive() internal view returns (bool) {", LIVE, "}");

  // 4. Binding: a lapsed binding blocks nothing, and the state published is the effective one, before the write.
  d[only(d, "if (migration.bound) revert AlreadyBound();")] = "if (_bindingLive()) revert AlreadyBound();";
  d.splice(only(d, "emit SafeStateChanged(safeState, SafeState.MIGRATION_ONLY);"), 1);
  d.splice(
    only(d, "_consume(DOMAIN_MIGRATION, nonce, deadline);") + 1,
    0,
    "emit SafeStateChanged(_effectiveState(), SafeState.MIGRATION_ONLY);",
  );

  // 5. Egress: refused once the binding is not live. Nothing else in it moves. Applied before step 6, whose text
  //    contains the same guard.
  d[only(d, "if (!b.bound) revert NotBound();")] = "if (!_bindingLive()) revert NotBound();";

  // 6. retire: the candidate's permissionless one out, the conjunction's in, and its action tag.
  const retire = only(d, RETIRE[0]!);
  expect(d.slice(retire, retire + RETIRE.length), "the candidate's retire(), whole").to.deep.equal(RETIRE);
  d.splice(retire, RETIRE.length, ...RETIRE_SIGNED);
  d.splice(
    only(d, 'bytes32 private constant ACTION_BIND_MIGRATION = keccak256("BIND_MIGRATION");') + 1,
    0,
    'bytes32 private constant ACTION_RETIRE_MIGRATION = keccak256("RETIRE_MIGRATION");',
  );
  return d;
}

describe("Generation-2 binding lapse — the successor's derivation from the admission candidate", function () {
  this.timeout(180_000);

  it("with comments stripped, the successor differs from the candidate in exactly the declared statements", function () {
    expect(code(read(LAPSE_SOURCE))).to.deep.equal(declaredSuccessor());
  });

  it("RETIRED is written in exactly one place and `boundAt` in exactly one, and no raw `bound` flag decides anything", function () {
    const statements = code(read(LAPSE_SOURCE));
    expect(statements.filter((l) => l === "safeState = SafeState.RETIRED;")).to.have.length(1);
    expect(statements.filter((l) => /boundAt\s*:/.test(l) || /boundAt\s*=[^=]/.test(l))).to.deep.equal([
      "boundAt: uint64(block.timestamp),",
    ]);
    // The flag is read by the predicate and written by the binding. Every other reader goes through the predicate.
    expect(statements.filter((l) => /\.bound\b/.test(l))).to.deep.equal([LIVE]);
  });

  it("egress writes no state: its statements are the candidate's but for the one liveness guard", function () {
    const egress = (file: string): string[] =>
      body(
        code(read(file)),
        "function egress(address asset) external {",
        "function _balanceOf(address asset) internal view returns (uint256) {",
      );
    const mine = egress(LAPSE_SOURCE);
    const theirs = egress(CANDIDATE);
    theirs[only(theirs, "if (!b.bound) revert NotBound();")] = "if (!_bindingLive()) revert NotBound();";
    expect(mine).to.deep.equal(theirs);
    const writes = (lines: string[]): string[] =>
      lines.filter((l) => /^(safeState|migration(\.\w+)?|nonces\[.*\])\s*=[^=]/.test(l) || /^delete\b/.test(l));
    expect(writes(mine), "no storage write in egress").to.deep.equal([]);
    // POSITIVE CONTROL: the same filter does find the writers this file has.
    expect(writes(code(read(LAPSE_SOURCE)))).to.include.members([
      "safeState = SafeState.RETIRED;",
      "safeState = SafeState.MIGRATION_ONLY;",
      "migration = MigrationBinding({",
    ]);
  });

  it("the ABI moves by the permissionless retire() out, the signed retire and one constant in: errors and events are the candidate's", function () {
    const base = gen2Unit(GEN2_KERNEL);
    const next = lapseUnit();
    const before = new Set(Object.keys(base.methodIdentifiers));
    const after = new Set(Object.keys(next.methodIdentifiers));
    expect([...before].filter((s) => !after.has(s))).to.deep.equal(["retire()"]);
    expect([...after].filter((s) => !before.has(s)).sort()).to.deep.equal([
      "BIND_EXPIRY()",
      "retire((address[],bool[],uint256[],bytes[]),uint256,uint64,bytes)",
    ]);
    for (const selector of [...after].filter((s) => before.has(s))) {
      expect(next.methodIdentifiers[selector], selector).to.equal(base.methodIdentifiers[selector]);
    }
    const others = (abi: unknown[]): string[] =>
      (abi as { type: string; name?: string; inputs?: { type: string }[] }[])
        .filter((e) => e.type === "error" || e.type === "event")
        .map((e) => `${e.type} ${e.name}(${(e.inputs ?? []).map((i) => i.type).join(",")})`)
        .sort();
    expect(others(next.abi)).to.deep.equal(others(base.abi));
  });

  it("the storage layout is the candidate's, slot for slot: the lapse adds no state", function () {
    const shape = (unit: { storage: { slot: string; offset: number; label: string; type: string; bytes: string }[] }) =>
      unit.storage.map((s) => ({ ...s, type: s.type.split(GEN2_KERNEL).join("K").split(LAPSE_KERNEL).join("K") }));
    expect(shape(lapseUnit())).to.deep.equal(shape(gen2Unit(GEN2_KERNEL)));
  });

  it("the successor stays inside the candidate's byte ceiling, with the cost of the delta stated", function () {
    const size = (hex: string): number => (hex.length - 2) / 2;
    const base = size(gen2Unit(GEN2_KERNEL).deployedBytecode);
    const next = size(lapseUnit().deployedBytecode);
    expect(base, "the candidate's recorded runtime, reproduced through this compiler path").to.equal(18_914);
    expect(next - base, "the runtime cost of the delta, in bytes").to.equal(687);
    expect(next, "GEN2_ADMISSION.md section 11's ceiling").to.be.lessThan(21_976);
    expect(21_976 - next, "what is left under that ceiling").to.equal(2_375);
  });

  it("the constants the suites mirror are the compiled ones, and the constructor pins the three relations", function () {
    const text = read(LAPSE_SOURCE);
    expect(text).to.match(/uint64 public constant BIND_DELAY = 7 days;/);
    expect(text).to.match(/uint64 public constant BIND_EXPIRY = 14 days;/);
    expect(BIND_DELAY_SECONDS).to.equal(7 * 86_400);
    expect(BIND_EXPIRY_SECONDS).to.equal(14 * 86_400);
    expect(BIND_LIFETIME_SECONDS, "the lapse, measured from boundAt").to.equal(21 * 86_400);
    expect(text).to.match(/uint64 public constant RECOVERY_DELAY = 7 days;/);
    expect(text).to.match(/uint64 public constant RECOVERY_EXPIRY = 14 days;/);
    expect(text).to.match(/uint64 public constant CONTAINMENT_MAX = 3 days;/);
  });

  it("the source carries the NOT PRODUCTION label and no network address, and the tree holds nothing undeclared", function () {
    const text = read(LAPSE_SOURCE);
    expect(text).to.match(/NOT PRODUCTION/);
    expect(text).to.match(/NOT ADMITTED/);
    expect(text.match(/0x[0-9a-fA-F]{40}\b/g) ?? []).to.deep.equal([]);
    const list = (dir: string): string[] =>
      fs
        .readdirSync(dir, { withFileTypes: true })
        .flatMap((e) => (e.isDirectory() ? list(path.join(dir, e.name)) : [path.join(dir, e.name)]));
    const files = list(LAPSE_ROOT)
      .map((f) => path.relative(LAPSE_ROOT, f).split(path.sep).join("/"))
      .sort();
    expect(files).to.deep.equal([
      "AUTHORITY_INVENTORY.md",
      "BINDING_LAPSE_CANDIDATE.md",
      "README.md",
      "compile.ts",
      "contracts/VaultKernelGen2LapsePrototype.sol",
      "test/Gen2BindingLapseCampaign.test.ts",
      "test/Gen2BindingLapseMutants.test.ts",
    ]);
  });
});

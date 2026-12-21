/**
 * SP1 host revisions (SECURITY-09; scripts/lib/sp1-host-revision.ts).
 *
 * A host revision records that one more subject builds an existing designation's program: only
 * zkvm/host/Cargo.lock differs, and the canonical procedure run from that subject reproduced the designation's ELF
 * and vkey on two hosts. Each test below changes exactly one thing about a supporting observation and names the rule
 * that refuses it; the positive control is the same observation unchanged. The committed revision is then checked as
 * the repository holds it: regenerated from its committed observation, and the subject HEAD is held to.
 */
import { expect } from "chai";
import { execFileSync, spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import {
  CANONICAL_BUILD_SCHEMA,
  CANONICAL_CHECKER_RELS,
  CANONICAL_DRIVER_REL,
  COMMON_MODE,
  type CanonicalBuild,
  type CanonicalBuildObservation,
} from "../scripts/lib/sp1-canonical-build";
import {
  heldSubjectOf,
  latestDesignation,
  readDesignations,
  subjectFreshnessErrors,
  validateDesignationsInRepo,
  type FileDigest,
  type ProgramDesignation,
} from "../scripts/lib/sp1-designation";
import {
  HOST_LOCK_PATH,
  HOST_REVISIONS_DIR,
  HOST_REVISION_MINIMUM_HOSTS,
  HOST_REVISION_SCHEMA,
  REVISABLE_PATHS,
  deriveHostRevision,
  designatedSourceManifest,
  hostRevisionErrors,
  hostRevisionObservationRel,
  latestHostRevisionOf,
  manifestDifferences,
  readHostRevisions,
  serializeHostRevision,
  type HostRevision,
} from "../scripts/lib/sp1-host-revision";
import { sourceManifestDigest } from "../scripts/lib/sp1-p1-stop-receipt";
import { LEGACY_ROOT } from "./helpers/sp1History";

const WITHDRAWAL = "mldsa65-withdrawal";
const ACVP = "mldsa65-acvp";
const REVISED_LOCK = "5e".repeat(32);
const REVISED_HOST_TREE = "7a".repeat(20);
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;

let d1: ProgramDesignation;
let designated: FileDigest[];

/** d1's manifest with only the host lockfile replaced: the one change a host revision may make. */
const revisedManifest = (): FileDigest[] =>
  designated.map((e) => (e.path === HOST_LOCK_PATH ? { ...e, sha256: REVISED_LOCK } : { ...e }));

function build(hostId: string, i: number, manifest: FileDigest[]): CanonicalBuild {
  const acvp = d1.doNotPin.find((x) => x.program === ACVP);
  const lock = d1.subject.guestCargoLockSha256;
  return {
    hostId,
    hostIdentity: `host_id=${hostId}\nrunner=r${i} runner_os=Linux\nrun=1.${i} sha=unset\nLinux 6.${i}.0 x86_64\nmodel name\t: cpu ${i}`,
    dockerInfo: `server=29.${i} kernel=6.${i}.0 os=Ubuntu ncpu=4`,
    driver: {
      scriptSha256: "d7".repeat(32),
      designation: `evidence/zk/sp1/designations/${d1.id}.json`,
      startedUtc: "2026-12-19T17:49:00Z",
      finishedUtc: `2026-12-19T18:0${i}:00Z`,
    },
    image: {
      reference: d1.procedure.image,
      id: `sha256:${"1f".repeat(32)}`,
      repoDigests: [d1.procedure.image],
      platform: d1.procedure.platform,
    },
    subject: {
      head: "c0".repeat(20),
      zkvmGuestTree: d1.subject.zkvmGuestTree,
      zkvmHostTree: REVISED_HOST_TREE,
      guestLockAtHead: lock,
      sourceManifest: manifest.map((e) => ({ ...e })),
    },
    entrypoint: { path: d1.procedure.entrypoint.path, sha256: d1.procedure.entrypoint.sha256 },
    containerExit: 0,
    buildSeconds: 700,
    guestLockBefore: lock,
    guestLockAfter: lock,
    programs: {
      [WITHDRAWAL]: { elfSha256: d1.elf.sha256, elfBytes: d1.elf.bytes, vkey: d1.programVKey },
      [ACVP]: { elfSha256: String(acvp?.elfSha256), elfBytes: 1, vkey: String(acvp?.vkey) },
    },
    hostBinarySha256: "b1".repeat(32),
  };
}

/** Two distinct hosts that rebuilt d1's program from the revised subject, with the outside recompute. */
function supporting(manifest: FileDigest[] = revisedManifest()): CanonicalBuildObservation {
  const acvp = d1.doNotPin.find((x) => x.program === ACVP);
  return {
    schema: CANONICAL_BUILD_SCHEMA,
    measuredAtUtc: "2026-12-19T18:05:00Z",
    designation: d1.id,
    tools: {
      driver: { script: CANONICAL_DRIVER_REL, scriptSha256: "d7".repeat(32) },
      checker: CANONICAL_CHECKER_RELS.map((script) => ({ script, scriptSha256: "c4".repeat(32) })),
    },
    builds: [build("github-ubuntu-22.04", 2, manifest), build("github-ubuntu-24.04", 4, manifest)],
    vkeyRecompute: {
      tool: "cargo-prove sp1 (test)",
      toolSha256: "cd".repeat(32),
      ranOn: "Linux test",
      results: [
        { program: ACVP, elfSha256: String(acvp?.elfSha256), vkey: String(acvp?.vkey) },
        { program: WITHDRAWAL, elfSha256: d1.elf.sha256, vkey: d1.programVKey },
      ],
    },
    commonMode: [...COMMON_MODE],
  };
}

const derive = (
  observation: CanonicalBuildObservation,
  extra: Partial<Parameters<typeof deriveHostRevision>[0]> = {},
): HostRevision =>
  deriveHostRevision({
    designation: d1,
    designatedManifest: designated,
    earlier: [],
    observation,
    observationRef: { path: hostRevisionObservationRel(`${d1.id}-h1`), sha256: "0b".repeat(32) },
    reason: "a test revision",
    ...extra,
  });

describe("SP1 host revisions — what an observation must show", function () {
  before(function () {
    d1 = readDesignations(LEGACY_ROOT)[0];
    designated = designatedSourceManifest(d1, LEGACY_ROOT);
  });

  it("the designation's own manifest is read from its two trees and is the manifest it names", function () {
    expect(sourceManifestDigest(designated)).to.equal(d1.subject.sourceManifestSha256);
    expect(designated.map((e) => e.path)).to.include.members([HOST_LOCK_PATH, "zkvm/guest/Cargo.lock"]);
    expect(designated.find((e) => e.path === "zkvm/guest/Cargo.lock")?.sha256).to.equal(
      d1.subject.guestCargoLockSha256,
    );
  });

  it("only the host lockfile may be revised", function () {
    expect(REVISABLE_PATHS).to.deep.equal(["zkvm/host/Cargo.lock"]);
    expect(HOST_REVISION_MINIMUM_HOSTS).to.equal(2);
  });

  it("a two-host rebuild that reproduces d1 from a subject differing only in the host lockfile is a revision (the positive control)", function () {
    const r = derive(supporting());
    expect(r.schema).to.equal(HOST_REVISION_SCHEMA);
    expect(r.id).to.equal("mldsa65-withdrawal-d1-h1");
    expect(r.sequence).to.equal(1);
    expect(r.predecessor).to.equal(null);
    expect(r.designation).to.deep.equal({ id: d1.id, identity: d1.identity });
    expect(r.subject).to.deep.equal({
      zkvmGuestTree: d1.subject.zkvmGuestTree,
      zkvmHostTree: REVISED_HOST_TREE,
      sourceManifestSha256: sourceManifestDigest(revisedManifest()),
      guestCargoLockSha256: d1.subject.guestCargoLockSha256,
      hostCargoLockSha256: REVISED_LOCK,
    });
    expect(r.changed).to.deep.equal([
      {
        path: HOST_LOCK_PATH,
        designated: designated.find((e) => e.path === HOST_LOCK_PATH)?.sha256,
        revised: REVISED_LOCK,
      },
    ]);
    // It designates nothing of its own: the program is d1's, as rebuilt.
    expect(r.program).to.deep.equal({ elfSha256: d1.elf.sha256, elfBytes: d1.elf.bytes, programVKey: d1.programVKey });
    expect(r).to.not.have.property("identity");
    expect(r.rebuild.verdict).to.equal("REPRODUCED");
    expect(r.rebuild.hosts).to.deep.equal(["github-ubuntu-22.04", "github-ubuntu-24.04"]);
    expect(r.rebuild.hostBinaries.map((h) => h.sha256)).to.deep.equal(["b1".repeat(32), "b1".repeat(32)]);
    expect(r.rebuild.vkeyRecomputed).to.include({ agreeing: 1, conflicting: 0 });
    expect(r.soundness).to.equal("NOT_ESTABLISHED_BY_DESIGNATION");
  });

  const refusals: [string, () => CanonicalBuildObservation, RegExp][] = [
    [
      "a changed guest tree (a program change is a designation's)",
      () => {
        const o = supporting();
        for (const b of o.builds) b.subject.zkvmGuestTree = "99".repeat(20);
        return o;
      },
      /the guest tree is 9999.*a guest change is a designation's/s,
    ],
    [
      "a changed guest lockfile",
      () =>
        supporting(
          revisedManifest().map((e) => (e.path === "zkvm/guest/Cargo.lock" ? { ...e, sha256: "aa".repeat(32) } : e)),
        ),
      /zkvm\/guest\/Cargo\.lock is not mldsa65-withdrawal-d1's/,
    ],
    [
      "a changed host source file beside the lockfile",
      () =>
        supporting(
          revisedManifest().map((e) => (e.path === "zkvm/host/src/main.rs" ? { ...e, sha256: "ab".repeat(32) } : e)),
        ),
      /may change only zkvm\/host\/Cargo\.lock; these also differ.*zkvm\/host\/src\/main\.rs/s,
    ],
    [
      "a changed host manifest (the SP1 pins live there)",
      () =>
        supporting(
          revisedManifest().map((e) => (e.path === "zkvm/host/Cargo.toml" ? { ...e, sha256: "ac".repeat(32) } : e)),
        ),
      /these also differ.*zkvm\/host\/Cargo\.toml/s,
    ],
    [
      "an added file",
      () => supporting([...revisedManifest(), { path: "zkvm/host/src/extra.rs", sha256: "ad".repeat(32) }]),
      /these also differ.*zkvm\/host\/src\/extra\.rs/s,
    ],
    [
      "a removed file",
      () => supporting(revisedManifest().filter((e) => e.path !== "zkvm/host/build.rs")),
      /these also differ.*zkvm\/host\/build\.rs/s,
    ],
    [
      "the designation's own subject (nothing was revised)",
      () => {
        const o = supporting(designated.map((e) => ({ ...e })));
        for (const b of o.builds) b.subject.zkvmHostTree = d1.subject.zkvmHostTree;
        return o;
      },
      /the subject is mldsa65-withdrawal-d1's own: nothing was revised/,
    ],
    [
      "one host only",
      () => {
        const o = supporting();
        o.builds = [o.builds[0]];
        return o;
      },
      /INSUFFICIENT_HOSTS, not REPRODUCED/,
    ],
    [
      "one machine under two names",
      () => {
        const o = supporting();
        o.builds[1].hostIdentity = o.builds[0].hostIdentity.replace(o.builds[0].hostId, o.builds[1].hostId);
        o.builds[1].dockerInfo = o.builds[0].dockerInfo;
        return o;
      },
      /INSUFFICIENT_HOSTS, not REPRODUCED/,
    ],
    [
      "another ELF (the revision changed the program)",
      () => {
        const o = supporting();
        for (const b of o.builds) b.programs[WITHDRAWAL].elfSha256 = "e1".repeat(32);
        return o;
      },
      /PROGRAM_IDENTITY_DRIFT, not REPRODUCED/,
    ],
    [
      "another in-build vkey",
      () => {
        const o = supporting();
        o.builds[0].programs[WITHDRAWAL].vkey = `0x${"00".repeat(31)}01`;
        return o;
      },
      /PROGRAM_IDENTITY_DRIFT, not REPRODUCED/,
    ],
    [
      "another ACVP program",
      () => {
        const o = supporting();
        for (const b of o.builds) b.programs[ACVP].elfSha256 = "e2".repeat(32);
        return o;
      },
      /PROGRAM_IDENTITY_DRIFT, not REPRODUCED/,
    ],
    [
      "no outside recompute of the designated ELF",
      () => {
        const o = supporting();
        o.vkeyRecompute.results = o.vkeyRecompute.results.filter((r) => r.program !== WITHDRAWAL);
        return o;
      },
      /INCOMPLETE, not REPRODUCED/,
    ],
    [
      "an outside recompute that gives the ELF another vkey",
      () => {
        const o = supporting();
        o.vkeyRecompute.results.push({
          program: WITHDRAWAL,
          elfSha256: d1.elf.sha256,
          vkey: `0x${"00".repeat(31)}02`,
        });
        return o;
      },
      /PROGRAM_IDENTITY_DRIFT, not REPRODUCED/,
    ],
    [
      "a build that did not complete",
      () => {
        const o = supporting();
        o.builds[1].containerExit = 101;
        return o;
      },
      /INCOMPLETE, not REPRODUCED/,
    ],
    [
      "another image than the designation's",
      () => {
        const o = supporting();
        o.builds[0].image.reference = "ghcr.io/succinctlabs/sp1:latest";
        return o;
      },
      /PROCEDURE_DRIFT, not REPRODUCED/,
    ],
    [
      "another entrypoint",
      () => {
        const o = supporting();
        o.builds[0].entrypoint.sha256 = "ee".repeat(32);
        return o;
      },
      /PROCEDURE_DRIFT, not REPRODUCED/,
    ],
    [
      "a guest lockfile the build changed",
      () => {
        const o = supporting();
        o.builds[0].guestLockAfter = "af".repeat(32);
        return o;
      },
      /PROCEDURE_DRIFT, not REPRODUCED/,
    ],
    [
      "hosts that built different subjects",
      () => {
        const o = supporting();
        o.builds[1].subject.zkvmHostTree = "7b".repeat(20);
        return o;
      },
      /the hosts built different subjects/,
    ],
    [
      "an observation of another designation",
      () => {
        const o = supporting();
        o.designation = "mldsa65-withdrawal-d2";
        return o;
      },
      /the observation is not of designation mldsa65-withdrawal-d1/,
    ],
    [
      "a build with no host binary digest",
      () => {
        const o = supporting();
        o.builds[0].hostBinarySha256 = null;
        return o;
      },
      /a build recorded no host binary digest/,
    ],
  ];
  for (const [label, make, rule] of refusals) {
    it(`refuses ${label}`, function () {
      expect(() => derive(make()), label).to.throw(rule);
    });
  }

  it("refuses a revision without a reason, an unnamed observation, and a manifest that is not the designation's", function () {
    expect(() => derive(supporting(), { reason: " " })).to.throw(/states the reason/);
    expect(() => derive(supporting(), { observationRef: { path: "x", sha256: "" } })).to.throw(/named by no sha256/);
    const other = designated.map((e, i) => (i === 0 ? { ...e, sha256: "0f".repeat(32) } : e));
    expect(() => derive(supporting(), { designatedManifest: other })).to.throw(/is not its subject's/);
  });

  it("a second revision follows the first, and a subject already recorded is refused", function () {
    const h1 = derive(supporting());
    expect(() => derive(supporting(), { earlier: [h1] })).to.throw(/already recorded as mldsa65-withdrawal-d1-h1/);
    const next = supporting(
      revisedManifest().map((e) => (e.path === HOST_LOCK_PATH ? { ...e, sha256: "6f".repeat(32) } : e)),
    );
    for (const b of next.builds) b.subject.zkvmHostTree = "8c".repeat(20);
    const h2 = derive(next, { earlier: [h1] });
    expect(h2.id).to.equal("mldsa65-withdrawal-d1-h2");
    expect(h2.predecessor).to.equal(h1.id);
    // Each revision is stated against the designation's subject, never against the revision before it.
    expect(h2.changed.map((c) => c.path)).to.deep.equal([HOST_LOCK_PATH]);
    expect(h2.changed[0].designated).to.equal(designated.find((e) => e.path === HOST_LOCK_PATH)?.sha256);
    expect(latestHostRevisionOf(d1.id, [h2, h1])?.id).to.equal(h2.id);
    expect(latestHostRevisionOf("mldsa65-withdrawal-d2", [h1, h2])).to.equal(null);
  });

  it("manifest differences name changed, added and removed files", function () {
    const a = [
      { path: "a", sha256: "1" },
      { path: "b", sha256: "2" },
      { path: "c", sha256: "3" },
    ];
    const b = [
      { path: "a", sha256: "1" },
      { path: "b", sha256: "9" },
      { path: "d", sha256: "4" },
    ];
    expect(manifestDifferences(a, b)).to.deep.equal([
      { path: "b", designated: "2", revised: "9" },
      { path: "c", designated: "3", revised: "absent" },
      { path: "d", designated: "absent", revised: "4" },
    ]);
  });
});

describe("SP1 host revisions — the subject HEAD is held to", function () {
  before(function () {
    d1 = readDesignations(LEGACY_ROOT)[0];
    designated = designatedSourceManifest(d1, LEGACY_ROOT);
  });

  it("without a revision the designation's own subject is held; with one, its host tree and manifest, never its guest", function () {
    expect(heldSubjectOf(d1, [])).to.deep.equal({ subject: d1.subject, revision: null });
    const h1 = derive(supporting());
    // A revision that names another guest is not followed there: the guest is always the designation's.
    const lying = clone(h1);
    lying.subject.zkvmGuestTree = "99".repeat(20);
    lying.subject.guestCargoLockSha256 = "aa".repeat(32);
    const held = heldSubjectOf(d1, [lying]);
    expect(held.revision?.id).to.equal(h1.id);
    expect(held.subject).to.deep.equal({
      zkvmGuestTree: d1.subject.zkvmGuestTree,
      zkvmHostTree: REVISED_HOST_TREE,
      sourceManifestSha256: h1.subject.sourceManifestSha256,
      guestCargoLockSha256: d1.subject.guestCargoLockSha256,
    });
  });

  it("the checkout is the committed revision's subject, and neither d1's own nor an unrecorded one", function () {
    const latest = latestDesignation(readDesignations(LEGACY_ROOT)) as ProgramDesignation;
    const committed = readHostRevisions(LEGACY_ROOT);
    const current = latestHostRevisionOf(latest.id, committed);
    expect(current, "a host revision is recorded").to.not.equal(null);
    expect(subjectFreshnessErrors(latest, LEGACY_ROOT)).to.deep.equal([]);
    // Held to d1's own subject, the checkout is stale: the host lockfile is the revision's.
    const asDesignated = subjectFreshnessErrors(latest, LEGACY_ROOT, []).join("\n");
    expect(asDesignated).to.match(/HEAD:zkvm\/host is [0-9a-f]{40}, not mldsa65-withdrawal-d1's /);
    expect(asDesignated).to.match(/needs a new designation/);
    // Held to another revision, it is stale too, and the message names the revision.
    const other = clone(current as HostRevision);
    other.subject.zkvmHostTree = "7c".repeat(20);
    other.subject.sourceManifestSha256 = "7d".repeat(32);
    const asOther = subjectFreshnessErrors(latest, LEGACY_ROOT, [other]).join("\n");
    expect(asOther).to.match(/not mldsa65-withdrawal-d1's host revision mldsa65-withdrawal-d1-h1's 7c7c/);
    expect(asOther).to.match(/the zkvm guest\/host sources on disk \([0-9a-f]{64}\) are not .* host revision/);
  });
});

describe("SP1 host revisions — the committed record", function () {
  this.timeout(180_000);
  let root: string;
  const git = (args: string[], cwd = LEGACY_ROOT) =>
    execFileSync("git", args, { cwd, stdio: ["ignore", "pipe", "ignore"] });

  before(function () {
    // A private checkout of HEAD: a committed record is edited there, never in the repository.
    root = mkdtempSync(join(tmpdir(), "vault-host-revision-"));
    git(["clone", "--quiet", "--shared", "--no-checkout", LEGACY_ROOT, root]);
    git(
      ["-c", "core.autocrlf=false", "checkout", "--quiet", "--detach", git(["rev-parse", "HEAD"]).toString().trim()],
      root,
    );
  });
  after(function () {
    rmSync(root, { recursive: true, force: true });
  });

  it("regenerates from its committed canonical rebuild, and the designations validate with it", function () {
    const set = readDesignations(LEGACY_ROOT);
    expect(hostRevisionErrors(LEGACY_ROOT, set)).to.deep.equal([]);
    expect(validateDesignationsInRepo(LEGACY_ROOT)).to.deep.equal([]);
    const [h1] = readHostRevisions(LEGACY_ROOT);
    expect(h1.id).to.equal("mldsa65-withdrawal-d1-h1");
    expect(h1.designation).to.deep.equal({ id: set[0].id, identity: set[0].identity });
    expect(h1.program).to.deep.equal({
      elfSha256: set[0].elf.sha256,
      elfBytes: set[0].elf.bytes,
      programVKey: set[0].programVKey,
    });
    expect(h1.changed.map((c) => c.path)).to.deep.equal([HOST_LOCK_PATH]);
    expect(h1.rebuild.hosts).to.have.length.of.at.least(2);
    expect(h1.rebuild.vkeyRecomputed.conflicting).to.equal(0);
    expect(h1.rebuild.vkeyRecomputed.agreeing).to.be.at.least(1);
    // d1 is still the latest designation: a revision is no successor.
    expect(latestDesignation(set)?.id).to.equal("mldsa65-withdrawal-d1");
    expect(set).to.have.length(1);
  });

  it("the private checkout validates as committed (the control for the edits below)", function () {
    expect(hostRevisionErrors(root, readDesignations(root))).to.deep.equal([]);
  });

  const recordPath = () => join(root, HOST_REVISIONS_DIR, "mldsa65-withdrawal-d1-h1.json");
  const observationPath = () => join(root, hostRevisionObservationRel("mldsa65-withdrawal-d1-h1"));
  /** Apply one edit in the private checkout, read the errors, and restore the file. */
  function withEdit(path: string, edit: (text: string) => string): string {
    const before = readFileSync(path, "utf8");
    writeFileSync(path, edit(before));
    try {
      return hostRevisionErrors(root, readDesignations(root)).join("\n");
    } finally {
      writeFileSync(path, before);
    }
  }
  const editRecord = (change: (r: HostRevision) => void) =>
    withEdit(recordPath(), (text) => {
      const r = JSON.parse(text) as HostRevision;
      change(r);
      return serializeHostRevision(r);
    });

  it("refuses an edited record: a revision is generated, never typed", function () {
    const edits: [string, (r: HostRevision) => void][] = [
      ["another host tree", (r) => (r.subject.zkvmHostTree = "7e".repeat(20))],
      ["another host lockfile digest", (r) => (r.subject.hostCargoLockSha256 = "7f".repeat(32))],
      ["another ELF", (r) => (r.program.elfSha256 = "e3".repeat(32))],
      ["another vkey", (r) => (r.program.programVKey = `0x${"00".repeat(31)}03`)],
      ["a host dropped", (r) => r.rebuild.hosts.pop()],
      ["another host binary", (r) => (r.rebuild.hostBinaries[0].sha256 = "b2".repeat(32))],
      ["a soundness claim", (r) => (r.soundness = "ESTABLISHED")],
      ["a wider scope", (r) => (r.scope = `${r.scope} It is a designation.`)],
      ["another observation digest", (r) => (r.evidence.observation.sha256 = "0c".repeat(32))],
      ["a changed file dropped", (r) => (r.changed = [])],
    ];
    for (const [label, change] of edits) {
      expect(editRecord(change), label).to.match(/is not what its observation derives: a host revision is generated/);
    }
    // The reason is authored, so it is part of the derivation's input: changing it is a consistent record.
    expect(editRecord((r) => (r.reason = "another reason"))).to.equal("");
  });

  it("refuses a record of another designation, and one whose file is not named after it", function () {
    expect(editRecord((r) => (r.designation.id = "mldsa65-withdrawal-d9"))).to.match(/d9 is no designation/);
    expect(editRecord((r) => (r.id = "mldsa65-withdrawal-d1-h7"))).to.match(/holds mldsa65-withdrawal-d1-h7/);
  });

  it("refuses an observation that is not what the committed raw records derive", function () {
    const errors = withEdit(observationPath(), (text) => {
      const o = JSON.parse(text) as CanonicalBuildObservation;
      o.builds[0].programs[WITHDRAWAL].elfSha256 = "e4".repeat(32);
      return `${JSON.stringify(o, null, 2)}\n`;
    });
    expect(errors).to.match(/is not what this tree's checker derives from the committed raw records/);
  });

  it("refuses a raw record that changed under the observation", function () {
    const [h1] = readHostRevisions(root);
    const hostId = h1.rebuild.hosts[0];
    const elf = join(
      root,
      hostRevisionObservationRel(h1.id).replace(/\.raw\.json$/, ""),
      "builds",
      hostId,
      "host",
      "elf-sha256.txt",
    );
    const errors = withEdit(elf, (text) => text.replace(h1.program.elfSha256, "e5".repeat(32)));
    expect(errors).to.match(/is not what this tree's checker derives from the committed raw records/);
  });

  it("refuses a missing observation", function () {
    const path = observationPath();
    const before = readFileSync(path, "utf8");
    rmSync(path);
    try {
      expect(hostRevisionErrors(root, readDesignations(root)).join("\n")).to.match(
        /its canonical rebuild observation .* is missing/,
      );
    } finally {
      writeFileSync(path, before);
    }
  });
});

describe("SP1 host revisions — the revision-aware canonical comparison (scripts/check-sp1-held-subject-build.ts)", function () {
  this.timeout(600_000);
  const H1 = "mldsa65-withdrawal-d1-h1";
  const records = resolve(LEGACY_ROOT, hostRevisionObservationRel(H1).replace(/\.raw\.json$/, ""));
  const hosts = ["github-ubuntu-22.04", "github-ubuntu-24.04"];
  let work: string;

  /** Run a comparison script on build directories (by default the committed records of h1's rebuild). */
  function compare(script: string, builds: Record<string, string> = {}) {
    const args = hosts.flatMap((h) => ["--build", `${h}=${builds[h] ?? join(records, "builds", h)}`]);
    for (const h of hosts) {
      args.push("--recompute", join(records, "vkey-recompute", `canonical-build-${h.replace("github-", "")}.txt`));
    }
    // The comparison reads the designations and revisions of the checkout it runs in: the first designation's, where
    // h1 is the subject HEAD is held to. The script and its toolchain are this tree's.
    const r = spawnSync(
      process.execPath,
      ["--import", import.meta.resolve("tsx"), resolve(script), ...args, "--min-hosts", "2"],
      { encoding: "utf8", cwd: LEGACY_ROOT },
    );
    return { status: r.status, text: `${r.stdout}\n${r.stderr}` };
  }
  /** One host's committed build records, copied and changed in one file. */
  function withChange(rel: string, change: (text: string) => string): Record<string, string> {
    const dir = mkdtempSync(join(work, "build-"));
    cpSync(join(records, "builds", hosts[0]), dir, { recursive: true });
    const path = join(dir, rel);
    writeFileSync(path, change(readFileSync(path, "utf8")));
    return { [hosts[0]]: dir };
  }
  const HELD = "scripts/check-sp1-held-subject-build.ts";

  before(function () {
    d1 = readDesignations(LEGACY_ROOT)[0];
    work = mkdtempSync(join(tmpdir(), "vault-held-compare-"));
  });
  after(function () {
    rmSync(work, { recursive: true, force: true });
  });

  it("reproduces on the recorded revision's rebuild, where the designation-only comparison reports another subject", function () {
    const held = compare(HELD);
    expect(held.status, held.text).to.equal(0);
    expect(held.text).to.include(
      `CANONICAL_BUILD_STATUS=REPRODUCED (github-ubuntu-22.04, github-ubuntu-24.04; designation ${d1.id} as host revision ${H1})`,
    );
    const designationOnly = compare("scripts/check-sp1-canonical-build.ts");
    expect(designationOnly.status).to.equal(1);
    expect(designationOnly.text).to.include("CANONICAL_BUILD_STATUS=PROCEDURE_DRIFT");
    expect(designationOnly.text).to.include(`built another subject than ${d1.id}'s`);
  });

  // Everything the designation-only comparison refused is still refused: the revision widens nothing but the one
  // subject it records. Each case changes one committed record of one host.
  const line = (n: number, value: string) => (text: string) =>
    text
      .split("\n")
      .map((l, i) => (i === n ? value : l))
      .join("\n");
  const refusals: [string, string, (text: string) => string, RegExp][] = [
    ["another guest tree", "src/git-ids.txt", line(1, "88".repeat(20)), /PROCEDURE_DRIFT[\s\S]*built another subject/],
    ["another host tree", "src/git-ids.txt", line(2, "99".repeat(20)), /PROCEDURE_DRIFT[\s\S]*built another subject/],
    [
      "the designation's own host tree (no longer the held subject)",
      "src/git-ids.txt",
      (text) => line(2, d1.subject.zkvmHostTree)(text),
      /PROCEDURE_DRIFT[\s\S]*built another subject/,
    ],
    [
      "a changed host source file",
      "host/source-sha256.txt",
      (text) => text.replace(/^[0-9a-f]{64}(\s+zkvm\/host\/src\/main\.rs)$/m, `${"ab".repeat(32)}$1`),
      /PROCEDURE_DRIFT[\s\S]*built another subject/,
    ],
    [
      "a changed guest source file",
      "host/source-sha256.txt",
      (text) => text.replace(/^[0-9a-f]{64}(\s+zkvm\/guest\/Cargo\.toml)$/m, `${"ac".repeat(32)}$1`),
      /PROCEDURE_DRIFT[\s\S]*built another subject/,
    ],
    [
      "another withdrawal ELF",
      "host/elf-sha256.txt",
      (text) => text.replace(d1.elf.sha256, "e1".repeat(32)),
      /STOP: PROGRAM_IDENTITY_DRIFT[\s\S]*produced ELF e1e1/,
    ],
    [
      "another in-build verification key",
      "host/vkey.stdout",
      (text) => text.replace(d1.programVKey, `0x${"00".repeat(31)}01`),
      /STOP: PROGRAM_IDENTITY_DRIFT[\s\S]*in-build vkey/,
    ],
    [
      "another ACVP program",
      "host/acvp-vkey.stdout",
      (text) => text.replace(/0x[0-9a-f]{64}/, `0x${"00".repeat(31)}02`),
      /STOP: PROGRAM_IDENTITY_DRIFT[\s\S]*ACVP program/,
    ],
    [
      "another entrypoint (the procedure)",
      "driver.txt",
      (text) => text.replace(/^entrypoint_sha256=.*$/m, `entrypoint_sha256=${"ee".repeat(32)}`),
      /PROCEDURE_DRIFT[\s\S]*ran another entrypoint/,
    ],
    [
      "an image by tag instead of the pinned digest (the procedure)",
      "driver.txt",
      (text) => text.replace(/^image=.*$/m, "image=ghcr.io/succinctlabs/sp1:latest"),
      /PROCEDURE_DRIFT[\s\S]*did not run the image pinned by digest/,
    ],
    [
      "a guest lockfile the build changed",
      "host/lock-after.txt",
      () => `${"af".repeat(32)}\n`,
      /PROCEDURE_DRIFT[\s\S]*guest lockfile must be the subject's/,
    ],
    [
      "a build that did not complete",
      "host/run.log",
      (text) => text.replace(/container_exit=0/, "container_exit=101"),
      /INCOMPLETE[\s\S]*did not complete/,
    ],
  ];
  for (const [label, rel, change, rule] of refusals) {
    it(`still refuses ${label}`, function () {
      const r = compare(HELD, withChange(rel, change));
      expect(r.status, label).to.equal(1);
      expect(r.text, label).to.match(rule);
      expect(r.text, label).to.not.include("CANONICAL_BUILD_STATUS=REPRODUCED");
    });
  }

  it("still requires two distinct hosts and an outside recompute", function () {
    const oneMachine = compare(HELD, { [hosts[1]]: join(records, "builds", hosts[0]) });
    expect(oneMachine.status).to.equal(1);
    expect(oneMachine.text).to.not.include("CANONICAL_BUILD_STATUS=REPRODUCED");
    const noRecompute = spawnSync(
      process.execPath,
      [
        "--import",
        "tsx",
        HELD,
        ...hosts.flatMap((h) => ["--build", `${h}=${join(records, "builds", h)}`]),
        "--min-hosts",
        "2",
      ],
      { encoding: "utf8" },
    );
    expect(noRecompute.status).to.equal(1);
    expect(`${noRecompute.stdout}${noRecompute.stderr}`).to.include("a recompute record is required");
  });
});

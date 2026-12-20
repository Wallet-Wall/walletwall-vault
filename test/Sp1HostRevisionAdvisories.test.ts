/**
 * The advisory record of the checkout's host subject: host revision mldsa65-withdrawal-d1-h1 (SECURITY-09;
 * scripts/lib/sp1-host-advisories.ts, docs/SP1_Host_Lockfile_Advisories.md).
 *
 * A host revision is another host lockfile, so it has its own observation, claims and record, and inherits nothing
 * from designation d1's assessment: not the deferral, not a claim it does not list, not an acceptance. These tests
 * read the live checkout. d1's own assessment is replayed, unchanged, in test/Sp1HostAdvisories.test.ts.
 */
import { expect } from "chai";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import { D1_SUBJECT_COMMIT } from "./helpers/sp1HistoricalD1";
import {
  ADVISORY_OBSERVATION_REL,
  CLAIMS,
  D1_ASSESSMENT,
  DRIFT_EXIT,
  DISPOSITION_OPEN_AFTER_REVISION,
  DISPOSITION_OPEN_GUEST,
  HOST_ADVISORIES_REL,
  LIVE_MEASURE_SCRIPT_REL,
  REMEDIATION_HOST_REVISED,
  advisoryStateFromRepo,
  assessmentProfileOf,
  currentAssessmentProfile,
  deriveHostAdvisoryRecord,
  evaluateHostAdvisories,
  hostAdvisoryVerdict,
  preciseTargetOf,
  rustsecDrift,
  serializeHostAdvisoryRecord,
  validationReport,
  yankedFixViaDependent,
  type AdvisoryObservation,
  type AdvisoryState,
  type Verdict,
} from "../scripts/lib/sp1-host-advisories";
import { readHostRevisions, type HostRevision } from "../scripts/lib/sp1-host-revision";
import { LEGACY_ROOT } from "./helpers/sp1History";

const H1 = "mldsa65-withdrawal-d1-h1";
const BIGINT = "RUSTSEC-2026-0387 crypto-bigint@0.5.5";
const RUZSTD = "RUSTSEC-2026-0344 ruzstd@0.8.3";
const CTUTILS = "RUSTSEC-2026-0385 ctutils@0.4.2";
const sha256 = (b: string | Buffer) => createHash("sha256").update(b).digest("hex");

let LIVE: AdvisoryState;
const fresh = (): AdvisoryState => structuredClone(LIVE);
const codes = (v: Verdict) => [...new Set(v.issues.map((i) => i.code))].sort();
const recordOf = (s: AdvisoryState) => JSON.parse(s.recordText as string);
const setRecord = (s: AdvisoryState, r: unknown) => {
  s.recordText = `${JSON.stringify(r, null, 2)}\n`;
};
/** The verdict after one edit of the committed record. */
const afterEdit = (edit: (r: any) => void): Verdict => {
  const s = fresh();
  const r = recordOf(s);
  edit(r);
  setRecord(s, r);
  return hostAdvisoryVerdict(s);
};

describe("SP1 host advisory record — the checkout's host revision", function () {
  before(function () {
    LIVE = advisoryStateFromRepo(LEGACY_ROOT);
  });

  it("the checkout calls for the revision's assessment, with its own record, observation and collector", function () {
    const p = currentAssessmentProfile(LEGACY_ROOT);
    expect(LIVE.profile).to.deep.equal(p);
    expect(p.id).to.equal(H1);
    expect(p.designation).to.equal("mldsa65-withdrawal-d1");
    expect(p.recordRel).to.equal(`evidence/zk/sp1-impl/host-revisions/${H1}/host-lockfile-advisories.json`);
    expect(p.observationRel).to.equal(
      `evidence/zk/sp1-impl/host-revisions/${H1}/host-advisories-developer-workstation.raw.json`,
    );
    expect(p.measureScriptRel).to.equal(LIVE_MEASURE_SCRIPT_REL);
    expect([p.recordRel, p.observationRel]).to.not.include.members([HOST_ADVISORIES_REL, ADVISORY_OBSERVATION_REL]);
    // Without a recorded revision the assessment is d1's own, unchanged.
    expect(assessmentProfileOf(null)).to.equal(D1_ASSESSMENT);
  });

  it("the committed record is ASSESSMENT_VALID and derived byte for byte; the dependency status is NOT_DEPENDENCY_SAFE", function () {
    const v = hostAdvisoryVerdict(fresh());
    expect(v.issues, JSON.stringify(v.issues, null, 2)).to.deep.equal([]);
    expect(v.assessment).to.equal("ASSESSMENT_VALID");
    expect(v.dependencyStatus).to.equal("NOT_DEPENDENCY_SAFE");
    expect(LIVE.recordText).to.equal(serializeHostAdvisoryRecord(deriveHostAdvisoryRecord(fresh())));
    const report = validationReport(v);
    expect(report.pass).to.equal(true);
    expect(report.lines[0]).to.match(
      /^ASSESSMENT_VALID: evidence\/zk\/sp1-impl\/host-revisions\/mldsa65-withdrawal-d1-h1\/host-lockfile-advisories\.json is what designation mldsa65-withdrawal-d1's zkvm\/host subject as host revision mldsa65-withdrawal-d1-h1 /,
    );
    expect(report.lines[1]).to.equal(
      "DEPENDENCY_STATUS: NOT_DEPENDENCY_SAFE: zkvm/host/Cargo.lock locks 2 RustSec vulnerabilities and 2 unsound crates (+0 yanked, 7 unmaintained); HOST_REVISION_APPLIED_REMAINING_FINDINGS_OPEN, this record patches nothing. A valid assessment is not a fix.",
    );
    expect(report.lines[2]).to.equal(
      "BUCKETS: MUST_FIX_BEFORE_REAL_PROVING 1 | SHOULD_FIX_BEFORE_PRODUCTION 0 | NOT_REACHABLE_OR_UPSTREAM_ONLY 10 (11 of 11 compiled)",
    );
  });

  it("records what remains in the revised lockfile: 2 vulnerabilities, 2 unsound and 7 unmaintained crates, none with a compatible fix", function () {
    const r = deriveHostAdvisoryRecord(fresh());
    expect(r.assessment.counts.byKind).to.deep.equal({
      vulnerability: 2,
      unsound: 2,
      yanked: 0,
      unmaintained: 7,
      notice: 0,
    });
    expect(r.findings.filter((f) => f.kind === "vulnerability").map((f) => f.key)).to.deep.equal([BIGINT, RUZSTD]);
    expect(r.findings.filter((f) => f.kind === "unsound").map((f) => f.crate)).to.deep.equal(["lru", "lru"]);
    expect(r.findings.map((f) => f.bucket)).to.not.include("UNASSESSED");
    // The revision took every compatible fix: nothing that remains can be fixed by the lockfile alone.
    expect(r.findings.filter((f) => f.fix.lockfileOnly)).to.deep.equal([]);
    expect(r.remediation.compatibleRefresh).to.deep.equal([]);
    expect(r.remediation.upstreamBlocked.map((u) => [u.crate, u.blockedBy])).to.deep.equal([
      ["crypto-bigint", 'elliptic-curve v0.13.8 requires crypto-bigint = "^0.5"'],
      ["ruzstd", 'object v0.37.3 requires ruzstd = "^0.8.1"'],
      ["lru", 'sp1-prover v6.3.1 requires lru = "^0.12.4"'],
    ]);
    expect(r.evidence.filter((e) => !e.holds)).to.deep.equal([]);
  });

  it("claims no absent precondition it did not measure: crypto-bigint is recorded as reachable, and MUST_FIX", function () {
    const r = deriveHostAdvisoryRecord(fresh());
    const bigint = r.findings.find((f) => f.key === BIGINT) as (typeof r.findings)[number];
    expect(bigint.compiled).to.equal(true);
    expect(bigint.reachability).to.equal("REACHABLE");
    expect(bigint.reachableInFrozenProvingPath).to.equal(true);
    expect(bigint.evidence).to.deep.equal([]);
    expect(bigint.bucket).to.equal("MUST_FIX_BEFORE_REAL_PROVING");
    expect(bigint.rationale).to.include("no measured fact that shows the precondition absent");
    expect(r.buckets.MUST_FIX_BEFORE_REAL_PROVING).to.deep.equal([BIGINT]);
    // ruzstd and lru rest on d1's claims, whose evidence was measured again for the revised lockfile.
    const ruzstd = r.findings.find((f) => f.key === RUZSTD) as (typeof r.findings)[number];
    expect(ruzstd.reachability).to.equal("PRECONDITION_ABSENT");
    expect(ruzstd.evidence).to.deep.equal(CLAIMS.find((c) => c.id === "RUSTSEC-2026-0344")?.requires);
    expect(r.assessment.observation.path).to.equal(LIVE.profile.observationRel);
    expect((LIVE.observation as AdvisoryObservation).lockfiles[0].sha256).to.equal(sha256(LIVE.locks.host as string));
  });

  it("binds the revision and the designation, and records no deferral and no acceptance", function () {
    const r = deriveHostAdvisoryRecord(fresh());
    const [h1] = readHostRevisions(LEGACY_ROOT) as HostRevision[];
    expect(r.subject.hostRevision).to.deep.equal({
      id: H1,
      path: `evidence/zk/sp1/host-revisions/${H1}.json`,
      zkvmHostTree: h1.subject.zkvmHostTree,
      hostCargoLockSha256: h1.subject.hostCargoLockSha256,
      sha256: sha256(readFileSync(`evidence/zk/sp1/host-revisions/${H1}.json`, "utf8").replace(/\r\n/g, "\n")),
    });
    expect(r.subject.designation.id).to.equal("mldsa65-withdrawal-d1");
    expect(r.subject.zkvmHostTree).to.equal(h1.subject.zkvmHostTree);
    expect(r.subject.lockfile.sha256).to.equal(h1.subject.hostCargoLockSha256);
    expect(r.ownerDecision.HOST_LOCKFILE_REMEDIATION).to.equal("HOST_REVISION_WITH_PROGRAM_IDENTITY_UNCHANGED");
    expect(r.ownerDecision.riskAcceptance).to.equal("NONE");
    expect(r.ownerDecision.replaces).to.deep.equal({
      HOST_LOCKFILE_REMEDIATION: "DEFER_TO_NEXT_PROGRAM_REBUILD",
      decidedOn: "2026-10-16",
    });
    expect(JSON.stringify(r)).to.not.include("DEFERRED_TO_NEXT_PROGRAM_REBUILD");
    expect(r.remediation.status).to.equal(REMEDIATION_HOST_REVISED);
    expect(r.remediation.dependencyUpdatedByThisRecord).to.equal(false);
    expect([...new Set(r.findings.map((f) => f.disposition))]).to.deep.equal([DISPOSITION_OPEN_AFTER_REVISION]);
    expect(LIVE.profile.premiseMustFix).to.equal(null);
  });

  it("the guest's findings stay open and need a program rebuild; the test harness is on no proving path", function () {
    const r = deriveHostAdvisoryRecord(fresh());
    const by = Object.fromEntries(r.companionLockfiles.map((c) => [c.id, c]));
    expect(by.guest.disposition).to.equal(DISPOSITION_OPEN_GUEST);
    expect(by.guest.vulnerabilities).to.equal(4);
    const guest = Object.fromEntries(by.guest.findings.map((f) => [f.key, f]));
    // Only ctutils is compiled into the ELF; serde_json is locked but compiled into neither guest program.
    expect(guest[CTUTILS]).to.include({
      compiled: true,
      reachability: "REACHABLE",
      reachableInFrozenProvingPath: true,
    });
    expect(guest[CTUTILS].bucket).to.equal("MUST_FIX_BEFORE_REAL_PROVING");
    expect(guest[CTUTILS].fix.lockfileOnly).to.equal(true);
    for (const id of ["RUSTSEC-2026-0649", "RUSTSEC-2026-0650", "RUSTSEC-2026-0659"]) {
      expect(guest[`${id} serde_json@1.0.150`], id).to.include({ compiled: false, reachability: "NOT_COMPILED" });
    }
    const harness = by["relation-tests"];
    expect(harness.vulnerabilities).to.equal(4);
    expect(harness.findings.every((f) => f.bucket === "NOT_REACHABLE_OR_UPSTREAM_ONLY")).to.equal(true);
    expect(harness.findings.every((f) => f.reachableInFrozenProvingPath === false)).to.equal(true);
    expect(harness.findings.find((f) => f.key === CTUTILS)?.reachability).to.equal("REACHABLE");
    expect(by["evidence-validator"].findings).to.deep.equal([]);
  });

  it("a yanked release that a dependent pins exactly is fixable only through the measured update of that dependent", function () {
    const r = deriveHostAdvisoryRecord(fresh());
    for (const id of ["guest", "relation-tests"]) {
      const c = r.companionLockfiles.find((x) => x.id === id) as (typeof r.companionLockfiles)[number];
      const find = (key: string) => c.findings.find((f) => f.key === key) as (typeof c.findings)[number];
      // Cargo refuses each on its own; serde's own probe moves the three together, and that probe is the measurement.
      const core = find("yanked serde_core@1.0.229");
      expect(core.fix, id).to.include({ lockfileOnly: true, compatibleVersion: "1.0.230", upstreamBlocked: false });
      expect(core.fix.alsoChanges, id).to.include("Updating serde v1.0.229 -> v1.0.230");
      const derive = find("yanked serde_derive@1.0.229");
      expect(derive.fix, id).to.include({ lockfileOnly: true, compatibleVersion: "1.0.230" });
      expect(derive.fix.alsoChanges, id).to.include.members([
        "Updating serde v1.0.229 -> v1.0.230",
        "Updating serde_core v1.0.229 -> v1.0.230",
      ]);
      expect(find("yanked serde@1.0.229").fix.lockfileOnly, id).to.equal(true);
    }
    // Without the dependent's probe nothing is measured, and the release is blocked by that dependent as before.
    const s = fresh();
    const guest = (s.observation as AdvisoryObservation).lockfiles[1];
    const serde = guest.updates.find((u) => u.spec === "serde@1.0.229") as (typeof guest.updates)[number];
    expect(yankedFixViaDependent(guest, { crate: "serde_derive", version: "1.0.229" })).to.deep.include({
      to: "1.0.230",
      via: "serde@1.0.229",
    });
    for (const output of [
      serde.output.replace(/^\s*Updating serde_core v1\.0\.229 -> .*\n/m, ""),
      serde.output.replace("warning: not updating lockfile due to dry run", ""),
      `${serde.output}error: failed to download\n`,
    ]) {
      const cut = structuredClone(guest);
      (cut.updates.find((u) => u.spec === "serde@1.0.229") as (typeof cut.updates)[number]).output = output;
      expect(yankedFixViaDependent(cut, { crate: "serde_core", version: "1.0.229" }), output).to.equal(null);
    }
    const unprobed = structuredClone(guest);
    unprobed.updates = unprobed.updates.filter((u) => u.spec !== "serde@1.0.229");
    expect(yankedFixViaDependent(unprobed, { crate: "serde_core", version: "1.0.229" })).to.equal(null);
    expect(yankedFixViaDependent(unprobed, { crate: "serde_derive", version: "1.0.229" })).to.equal(null);
    // A release that was never refused has no dependent to go through: its own probe is its measurement.
    expect(yankedFixViaDependent(guest, { crate: "serde", version: "1.0.229" })?.via).to.equal("serde@1.0.229");
  });

  it("a precise probe aims at the lowest patched release that is not yanked, and the plan is held to the index's releases", function () {
    const obs = LIVE.observation as AdvisoryObservation;
    const host = obs.lockfiles[0];
    const listed = host.patchedReleases?.find((p) => p.crate === "crypto-bigint");
    // RustSec's lower bound, 0.7.6, is yanked (as are 0.7.7 and 0.7.8): Cargo measures nothing through it.
    expect(listed?.releases.slice(0, 4)).to.deep.equal([
      { version: "0.7.6", yanked: true },
      { version: "0.7.7", yanked: true },
      { version: "0.7.8", yanked: true },
      { version: "0.7.9", yanked: false },
    ]);
    expect(host.precise.map((p) => `${p.spec} ${p.version}`)).to.include("crypto-bigint@0.5.5 0.7.9");
    const bigint = deriveHostAdvisoryRecord(fresh()).findings.find((f) => f.key === BIGINT);
    expect(bigint?.fix).to.include({
      lockfileOnly: false,
      upstreamBlocked: true,
      lowestPatched: "0.7.9",
      blockedBy: 'elliptic-curve v0.13.8 requires crypto-bigint = "^0.5"',
    });
    const advisory = { patched: [">= 0.7.6"] } as never;
    expect(preciseTargetOf({ crate: "crypto-bigint", advisory }, undefined)).to.equal("0.7.6");
    expect(preciseTargetOf({ crate: "crypto-bigint", advisory }, host.patchedReleases)).to.equal("0.7.9");
    // Every patched release yanked: the lower bound stays, and the probe reports that no fix could be measured.
    const allYanked = [{ crate: "crypto-bigint", releases: [{ version: "0.7.6", yanked: true }] }];
    expect(preciseTargetOf({ crate: "crypto-bigint", advisory }, allYanked)).to.equal("0.7.6");

    // The live collector's observation must carry the releases, and may not be edited to move a probe.
    const without = fresh();
    delete (without.observation as AdvisoryObservation).lockfiles[0].patchedReleases;
    expect(codes(hostAdvisoryVerdict(without))).to.include("OBSERVATION_MALFORMED");
    const unyanked = fresh();
    for (const r of (unyanked.observation as AdvisoryObservation).lockfiles[0].patchedReleases ?? []) {
      for (const x of r.releases) x.yanked = false;
    }
    const v = hostAdvisoryVerdict(unyanked);
    expect(v.issues.map((i) => i.message).join("\n")).to.include("the precise probes must be exactly");
    const reordered = fresh();
    (reordered.observation as AdvisoryObservation).lockfiles[0].patchedReleases?.[0].releases.reverse();
    expect(
      hostAdvisoryVerdict(reordered)
        .issues.map((i) => i.message)
        .join("\n"),
    ).to.include("are not ascending patched releases");
    const dropped = fresh();
    (dropped.observation as AdvisoryObservation).lockfiles[0].patchedReleases?.pop();
    expect(
      hostAdvisoryVerdict(dropped)
        .issues.map((i) => i.message)
        .join("\n"),
    ).to.include("the patched releases must be exactly those of");
  });

  it("against its own record the committed observation is a MATCH: every finding reconciled and every fix measured", function () {
    // The reporting job's comparison (scripts/check-rustsec-drift.ts). Every recorded finding is matched, nothing is
    // new, changed or gone, and Cargo measured whether a fix exists for each of them.
    const drift = rustsecDrift(recordOf(LIVE), LIVE.observation, LIVE.locks);
    expect(drift.known).to.equal(32);
    expect(drift.items).to.deep.equal([]);
    expect(drift.verdict).to.equal("MATCH");
    expect(DRIFT_EXIT[drift.verdict]).to.equal(0);
  });

  it("a fix that Cargo cannot measure is still FIX_MEASUREMENT_INCOMPLETE, never a MATCH", function () {
    // A probe aimed at a yanked candidate (what the collector measured before it read the index's releases).
    const yanked = structuredClone(LIVE.observation) as AdvisoryObservation;
    const probe = yanked.lockfiles[0].precise.find((p) => p.spec === "crypto-bigint@0.5.5");
    if (!probe) throw new Error("the observation has no precise crypto-bigint probe");
    probe.output = probe.output.replace(
      /^error: /m,
      `warning: selected package \`crypto-bigint@${probe.version}\` was yanked by the author\nerror: `,
    );
    const a = rustsecDrift(recordOf(LIVE), yanked, LIVE.locks);
    expect(a.items.map((i) => `${i.type} ${i.lockfile} ${i.key}`)).to.deep.equal([
      `FIX_MEASUREMENT_UNAVAILABLE host ${BIGINT}`,
    ]);
    expect(a.verdict).to.equal("FIX_MEASUREMENT_INCOMPLETE");
    // An exact-pinned yanked release whose dependent's probe no longer shows it moving.
    const pinned = structuredClone(LIVE.observation) as AdvisoryObservation;
    const serde = pinned.lockfiles[1].updates.find((u) => u.spec === "serde@1.0.229");
    if (!serde) throw new Error("the observation has no serde probe");
    serde.output = serde.output.replace(/^\s*Updating serde_derive v1\.0\.229 -> .*\n/m, "");
    const b = rustsecDrift(recordOf(LIVE), pinned, LIVE.locks);
    expect(b.items.map((i) => `${i.type} ${i.lockfile} ${i.key}`)).to.deep.equal([
      "FIX_MEASUREMENT_UNAVAILABLE guest yanked serde_derive@1.0.229",
    ]);
    expect(b.verdict).to.equal("FIX_MEASUREMENT_INCOMPLETE");
    expect(DRIFT_EXIT[b.verdict]).to.equal(4);
  });
});

describe("SP1 host advisory record — the revision's record refuses each rewrite on its own", function () {
  before(function () {
    LIVE = advisoryStateFromRepo(LEGACY_ROOT);
  });

  it("an acceptance, a fixed status, a dependency update or another disposition written into the record is refused", function () {
    const edits: [string, (r: any) => void][] = [
      ["a risk acceptance", (r) => (r.ownerDecision.riskAcceptance = "ACCEPTED_BY_OWNER")],
      ["the deferral restored", (r) => (r.ownerDecision.HOST_LOCKFILE_REMEDIATION = "DEFER_TO_NEXT_PROGRAM_REBUILD")],
      ["another decision date", (r) => (r.ownerDecision.decidedOn = "2026-12-20")],
      ["a fixed remediation status", (r) => (r.remediation.status = "FIXED")],
      ["a dependency update claimed", (r) => (r.remediation.dependencyUpdatedByThisRecord = true)],
    ];
    for (const [label, edit] of edits) {
      const v = afterEdit(edit);
      expect(codes(v), label).to.include("RECORD_DECISION_REWRITTEN");
      expect(v.assessment, label).to.equal("RECORD_INVALID");
    }
    const v = afterEdit((r) => (r.findings[0].disposition = "ACCEPTED"));
    expect(codes(v)).to.include("RECORD_DECISION_REWRITTEN");
    // d1's own code for its own guard is never used for a revision's record.
    expect(codes(v)).to.not.include("RECORD_DEFERRAL_REWRITTEN");
  });

  it("a finding deleted, reclassified, rebucketed or declared safe is refused", function () {
    expect(codes(afterEdit((r) => r.findings.shift()))).to.include("RECORD_FINDING_OMITTED");
    expect(
      codes(afterEdit((r) => (r.findings.find((f: any) => f.key === BIGINT).reachability = "PRECONDITION_ABSENT"))),
    ).to.include("RECORD_REACHABILITY_UNSUPPORTED");
    expect(
      codes(
        afterEdit((r) => (r.findings.find((f: any) => f.key === BIGINT).bucket = "NOT_REACHABLE_OR_UPSTREAM_ONLY")),
      ),
    ).to.include("RECORD_BUCKET_NOT_DERIVED");
    expect(codes(afterEdit((r) => (r.buckets.MUST_FIX_BEFORE_REAL_PROVING = [])))).to.include(
      "RECORD_BUCKET_NOT_DERIVED",
    );
    const safe = afterEdit((r) => (r.assessment.dependencyStatus = "DEPENDENCY_SAFE"));
    expect(codes(safe)).to.include("RECORD_DEPENDENCY_STATUS_NOT_DERIVED");
    expect(safe.dependencyStatus).to.equal("NOT_DEPENDENCY_SAFE");
    expect(
      codes(
        afterEdit((r) => {
          const guest = r.companionLockfiles.find((c: any) => c.id === "guest");
          guest.findings = guest.findings.filter((f: any) => f.key !== CTUTILS);
        }),
      ),
    ).to.include("RECORD_FINDING_OMITTED");
  });

  it("a vulnerability without a reviewed claim is UNASSESSED, never assessed by default", function () {
    const without = LIVE.profile.claims.filter((c) => c.id !== "RUSTSEC-2026-0387");
    const s = fresh();
    const v = evaluateHostAdvisories(s, without);
    expect(codes(v)).to.include("CLAIM_UNASSESSED");
    expect(v.issues.find((i) => i.code === "CLAIM_UNASSESSED")?.message).to.include(BIGINT);
    expect(v.assessment).to.equal("RECORD_INVALID");
  });

  it("d1's claims are not this revision's: what it fixed may not be kept as an allowance, and what is new is unassessed", function () {
    const v = evaluateHostAdvisories(fresh(), CLAIMS);
    expect(codes(v)).to.include.members(["CLAIM_WITHOUT_FINDING", "CLAIM_UNASSESSED"]);
    const stale = v.issues.filter((i) => i.code === "CLAIM_WITHOUT_FINDING").map((i) => i.message);
    expect(stale.some((m) => m.includes("RUSTSEC-2026-0285 rustls"))).to.equal(true);
    expect(stale.some((m) => m.includes("quinn-proto"))).to.equal(true);
  });

  it("a revision nobody reviewed has no claims, so its record cannot be valid", function () {
    const [h1] = readHostRevisions(LEGACY_ROOT);
    const unreviewed = assessmentProfileOf({ ...h1, id: "mldsa65-withdrawal-d1-h2", sequence: 2 });
    expect(unreviewed.claims).to.deep.equal([]);
    expect(unreviewed.ownerDecision.decidedOn).to.equal("NOT_REVIEWED");
    const s = fresh();
    s.profile = { ...unreviewed, hostRevision: s.profile.hostRevision };
    const v = hostAdvisoryVerdict(s);
    expect(codes(v)).to.include("CLAIM_UNASSESSED");
    expect(v.assessment).to.not.equal("ASSESSMENT_VALID");
  });

  it("a moved host tree, another lockfile, or an observation of another lockfile or collector requires reassessment", function () {
    const moved = fresh();
    moved.headHostTree = "0".repeat(40);
    expect(codes(hostAdvisoryVerdict(moved))).to.include("SUBJECT_TREE_CHANGED");
    expect(hostAdvisoryVerdict(moved).issues.find((i) => i.code === "SUBJECT_TREE_CHANGED")?.message).to.include(
      `not host revision ${H1}'s`,
    );
    const lock = fresh();
    lock.locks.host = `${lock.locks.host}\n`;
    const v = hostAdvisoryVerdict(lock);
    expect(codes(v)).to.include.members(["OBSERVATION_LOCKFILE_CHANGED", "SUBJECT_LOCKFILE_NOT_THE_REVISION"]);
    expect(v.assessment).to.equal("REASSESSMENT_REQUIRED");
    expect(v.dependencyStatus).to.equal("UNKNOWN");
    const script = fresh();
    script.measureScriptSha256 = "0".repeat(64);
    expect(codes(hostAdvisoryVerdict(script))).to.include("OBSERVATION_SCRIPT_CHANGED");
    const original = fresh();
    (original.observation as AdvisoryObservation).tool.script = "scripts/measure-sp1-host-advisories.ts";
    expect(codes(hostAdvisoryVerdict(original))).to.include("OBSERVATION_SCRIPT_CHANGED");
    const gone = fresh();
    gone.hostRevisionSha256 = null;
    expect(codes(hostAdvisoryVerdict(gone))).to.include("SUBJECT_REVISION_UNREADABLE");
  });

  it("another revision record than the one the assessment bound is drift", function () {
    const s = fresh();
    s.hostRevisionSha256 = "0".repeat(64);
    expect(codes(hostAdvisoryVerdict(s))).to.include("RECORD_DRIFT");
  });
});

describe("SP1 host advisory record — d1's own assessment is kept as it was", function () {
  it("d1's record and observation are byte for byte what main held before the revision", function () {
    const at = (rel: string) =>
      execFileSync("git", ["cat-file", "blob", `${D1_SUBJECT_COMMIT}:${rel}`], { maxBuffer: 64 * 1024 * 1024 });
    for (const rel of [HOST_ADVISORIES_REL, ADVISORY_OBSERVATION_REL, "scripts/measure-sp1-host-advisories.ts"]) {
      const now = readFileSync(rel, "utf8").replace(/\r\n/g, "\n");
      expect(sha256(now), rel).to.equal(sha256(at(rel).toString("utf8").replace(/\r\n/g, "\n")));
    }
    expect(D1_ASSESSMENT.claims).to.equal(CLAIMS);
    expect(D1_ASSESSMENT.ownerDecision.HOST_LOCKFILE_REMEDIATION).to.equal("DEFER_TO_NEXT_PROGRAM_REBUILD");
    expect(D1_ASSESSMENT.premiseMustFix).to.equal(0);
  });
});

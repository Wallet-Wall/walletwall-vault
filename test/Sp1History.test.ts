/**
 * History under a successor designation (SECURITY-11; scripts/lib/sp1-history.ts, scripts/lib/sp1-history-replay.ts).
 *
 * The first designation's evidence is judged where it was true: at the commit that held its subject, by the gates'
 * own validators, unchanged. This suite holds the rule itself: the subjects are what the history holds, the replay is
 * a real one, the live checkout must carry the historical evidence byte for byte, and (once a successor holds HEAD)
 * the live checkout is never judged valid by its predecessor's evidence.
 */
import { assert, expect } from "chai";
import { globalOptions } from "hardhat";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { productionAnchor } from "../scripts/lib/sp1-circuit-tooling";
import { latestDesignation, readDesignations } from "../scripts/lib/sp1-designation";
import {
  HISTORICAL_SUBJECTS,
  firstDesignation,
  historicalCheckout,
  historicalSubject,
  historicalSubjectErrors,
  legacyEvidenceRoot,
  supersessionOf,
  unchangedSinceErrors,
} from "../scripts/lib/sp1-history";
import {
  HISTORICAL_EVIDENCE_ROOTS,
  LEGACY_GATES,
  gateErrorsAt,
  legacyEvidenceErrors,
  refuseGenerationUnderSuccessor,
  replayGate,
  supersededGateReport,
} from "../scripts/lib/sp1-history-replay";
import { PROVING_AVAILABILITY_REL, provingAvailabilityErrors } from "../scripts/lib/sp1-proving-availability";
import {
  TD1_RECEIPT_REL,
  readDecisionContext,
  validateCommittedDecisionReceipt,
} from "../scripts/lib/sp1-td1-decision";

const D1 = "mldsa65-withdrawal-d1";
const H1 = "mldsa65-withdrawal-d1-h1";
const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", ["-c", "core.autocrlf=false", ...args], { cwd, stdio: ["ignore", "pipe", "pipe"] })
    .toString()
    .trim();

describe("SP1 history — the recorded subjects", function () {
  this.timeout(120_000);

  it("each subject is a commit of this history that held exactly that subject", function () {
    expect(HISTORICAL_SUBJECTS.map((s) => s.id)).to.deep.equal([D1, H1]);
    for (const s of HISTORICAL_SUBJECTS) {
      expect(historicalSubjectErrors(".", s), s.id).to.deep.equal([]);
      expect(s.designation).to.equal(D1);
    }
    expect(historicalSubject(H1).hostRevision).to.equal(H1);
    expect(historicalSubject(D1).hostRevision).to.equal(null);
    assert.throws(() => historicalSubject("mldsa65-withdrawal-d9"), /no recorded historical subject/);
  });

  it("refuses a commit that is not in the history, and one that held another subject", function () {
    const h1 = historicalSubject(H1);
    expect(historicalSubjectErrors(".", { ...h1, commit: "0".repeat(40) }).join("\n")).to.match(
      /not an ancestor of HEAD, or the history is unavailable/,
    );
    expect(historicalSubjectErrors(".", { ...h1, commit: "8c3441e3" }).join("\n")).to.match(/not a full commit id/);
    // The first designation's own commit held another host tree than its revision's, and no revision record at all.
    expect(historicalSubjectErrors(".", { ...h1, commit: historicalSubject(D1).commit }).join("\n")).to.match(
      /holds no host revision/,
    );
    // The revision's commit does not hold the first designation's own host tree.
    expect(historicalSubjectErrors(".", { ...historicalSubject(D1), commit: h1.commit }).join("\n")).to.match(
      /zkvm\/host is [0-9a-f]{40}, not the subject's [0-9a-f]{40}/,
    );
  });

  it("the checkout of a subject is that commit, detached, one per process, with origin/main as this repository has it", function () {
    const h1 = historicalSubject(H1);
    const dir = historicalCheckout(".", h1.commit);
    expect(historicalCheckout(".", h1.commit)).to.equal(dir);
    expect(git(dir, "rev-parse", "HEAD")).to.equal(h1.commit);
    expect(git(dir, "status", "--porcelain", "--", "evidence", "scripts", "zkvm")).to.equal("");
    expect(git(dir, "rev-parse", "refs/remotes/origin/main")).to.equal(
      git(".", "rev-parse", "refs/remotes/origin/main"),
    );
    // The designations it holds are the ones of its day: the first, and no successor.
    expect(readDesignations(dir).map((d) => d.id)).to.deep.equal([D1]);
    assert.throws(() => historicalCheckout(".", "0".repeat(40)), /not an ancestor of HEAD/);
  });
});

describe("SP1 history — the replay is the gates' own validators, at the commit", function () {
  this.timeout(600_000);

  it("every gate of the first designation replays as valid under its host revision", async function () {
    const h1 = historicalSubject(H1);
    for (const gate of LEGACY_GATES) {
      // The receipt is derived from a plain compile of the wrapper. Under coverage the compiled wrapper is the
      // instrumented one, so the receipt is not replayed there (test/helpers/instrumented.ts); the CI validators
      // replay it after a plain compile, before the coverage step.
      if (gate === "impl-receipt" && globalOptions.coverage) continue;
      expect(await replayGate(".", gate, h1), gate).to.deep.equal([]);
    }
  });

  it("the first designation's own assessment replays at its own commit, and not at its revision's", async function () {
    expect(await replayGate(".", "host-advisories", historicalSubject(D1))).to.deep.equal([]);
    // At the revision's commit the checkout's assessment is the revision's: each record is judged where it was live.
    const dir = historicalCheckout(".", historicalSubject(H1).commit);
    expect(await gateErrorsAt(dir, "host-advisories")).to.deep.equal([]);
  });

  it("a replay fails when the history it reads is not valid: an edited copy of the commit is refused by the same gates", async function () {
    const h1 = historicalSubject(H1);
    const copy = mkdtempSync(join(tmpdir(), "vault-sp1-history-edit-"));
    try {
      git(".", "clone", "--quiet", "--shared", "--no-checkout", ".", copy);
      git(copy, "checkout", "--quiet", "--detach", h1.commit);
      git(copy, "update-ref", "refs/remotes/origin/main", git(".", "rev-parse", "refs/remotes/origin/main"));
      expect(await gateErrorsAt(copy, "proving-availability")).to.deep.equal([]);
      const rel = PROVING_AVAILABILITY_REL;
      const record = JSON.parse(readFileSync(join(copy, rel), "utf8"));
      record.status = "OWNER_DOWNLOAD_REQUIRED";
      writeFileSync(join(copy, rel), `${JSON.stringify(record, null, 2)}\n`);
      expect((await gateErrorsAt(copy, "proving-availability")).join("\n")).to.match(
        /is not what the evidence derives/,
      );
      expect((await gateErrorsAt(copy, "td1-receipt")).join("\n")).to.equal("");
      const receipt = JSON.parse(readFileSync(join(copy, TD1_RECEIPT_REL), "utf8"));
      receipt.lane = "SP1-TD9";
      writeFileSync(join(copy, TD1_RECEIPT_REL), `${JSON.stringify(receipt, null, 2)}\n`);
      expect((await gateErrorsAt(copy, "td1-receipt")).length).to.be.greaterThan(0);
    } finally {
      rmSync(copy, { recursive: true, force: true });
    }
  });
});

describe("SP1 history — the live checkout carries it unchanged", function () {
  this.timeout(300_000);
  let copy: string;
  const h1 = historicalSubject(H1);

  before(function () {
    // A private checkout of HEAD: history is edited there, never in the repository.
    copy = mkdtempSync(join(tmpdir(), "vault-sp1-history-live-"));
    git(".", "clone", "--quiet", "--shared", "--no-checkout", ".", copy);
    git(copy, "checkout", "--quiet", "--detach", git(".", "rev-parse", "HEAD"));
    git(copy, "config", "user.email", "test@example.invalid");
    git(copy, "config", "user.name", "test");
    git(copy, "config", "commit.gpgsign", "false");
  });
  after(function () {
    rmSync(copy, { recursive: true, force: true });
  });
  const restore = () => {
    git(copy, "reset", "--quiet", "--hard", git(".", "rev-parse", "HEAD"));
    git(copy, "clean", "--quiet", "-fd", "--", ...HISTORICAL_EVIDENCE_ROOTS);
  };

  it("HEAD and the working tree hold every historical file as the commit holds it (the control)", function () {
    expect(legacyEvidenceErrors(".", h1.commit)).to.deep.equal([]);
    expect(legacyEvidenceErrors(copy, h1.commit)).to.deep.equal([]);
    expect(unchangedSinceErrors(".", h1.commit, [PROVING_AVAILABILITY_REL, TD1_RECEIPT_REL])).to.deep.equal([]);
    expect(unchangedSinceErrors(".", h1.commit, ["evidence/zk/sp1-impl/no-such-record.json"]).join("\n")).to.match(
      /does not exist at/,
    );
  });

  const edits: [string, (dir: string) => void, RegExp][] = [
    [
      "a historical record edited and committed",
      (dir) => {
        const p = join(dir, PROVING_AVAILABILITY_REL);
        writeFileSync(p, readFileSync(p, "utf8").replace("SELF_HOSTED_PATH_EXERCISED", "OWNER_DOWNLOAD_REQUIRED"));
        git(dir, "commit", "--quiet", "-am", "edit history");
      },
      /historical evidence changed since [0-9a-f]{40}: M evidence\/zk\/sp1-impl\/proving-availability\.json/,
    ],
    [
      "a historical record removed and committed",
      (dir) => {
        git(dir, "rm", "--quiet", "evidence/zk/sp1-impl/pa3d-exercise-record.json");
        git(dir, "commit", "--quiet", "-m", "remove history");
      },
      /historical evidence changed since [0-9a-f]{40}: D evidence\/zk\/sp1-impl\/pa3d-exercise-record\.json/,
    ],
    [
      "a record added among the first designation's proof exercises",
      (dir) => {
        const rel = "evidence/zk/sp1-impl/proof-exercises/another.json";
        writeFileSync(join(dir, rel), "{}\n");
        git(dir, "add", rel);
        git(dir, "commit", "--quiet", "-m", "add to history");
      },
      /proof-exercises\/another\.json was added among the historical evidence since [0-9a-f]{40}, outside every successor's own path/,
    ],
    [
      "a historical observation edited on disk and not committed",
      (dir) => {
        const p = join(dir, "evidence/zk/sp1-impl/observations/chain-execution.raw.json");
        writeFileSync(p, `${readFileSync(p, "utf8")}\n`);
      },
      /historical evidence is not as committed: M evidence\/zk\/sp1-impl\/observations\/chain-execution\.raw\.json/,
    ],
    [
      "an untracked file dropped among the historical evidence",
      (dir) => {
        mkdirSync(join(dir, "evidence/zk/sp1-impl/proving-archives"), { recursive: true });
        writeFileSync(join(dir, "evidence/zk/sp1-impl/proving-archives/v9.9.9-groth16.json"), "{}\n");
      },
      /historical evidence is not as committed: \?\? evidence\/zk\/sp1-impl\/proving-archives\/v9\.9\.9-groth16\.json/,
    ],
  ];
  for (const [label, change, refusal] of edits) {
    it(`refuses ${label}`, function () {
      try {
        change(copy);
        expect(legacyEvidenceErrors(copy, h1.commit).join("\n")).to.match(refusal);
      } finally {
        restore();
      }
      expect(legacyEvidenceErrors(copy, h1.commit)).to.deep.equal([]);
    });
  }

  it("a successor's own record may be added, and only under a successor's own path", function () {
    try {
      const rel = "evidence/zk/sp1-impl/successors/mldsa65-withdrawal-d9/status.json";
      mkdirSync(join(copy, "evidence/zk/sp1-impl/successors/mldsa65-withdrawal-d9"), { recursive: true });
      writeFileSync(join(copy, rel), "{}\n");
      git(copy, "add", rel);
      git(copy, "commit", "--quiet", "-m", "a successor's record");
      expect(legacyEvidenceErrors(copy, h1.commit)).to.deep.equal([]);
    } finally {
      restore();
    }
  });
});

describe("SP1 history — a successor is never judged by its predecessor's evidence", function () {
  this.timeout(600_000);
  const s = supersessionOf(".");

  it("names what holds HEAD: the first designation while it is the latest, else the successor and the history to replay", function () {
    const set = readDesignations(".");
    const first = firstDesignation(set);
    expect(first?.id).to.equal(D1);
    if (s === null) {
      expect(latestDesignation(set)?.id).to.equal(D1);
      expect(legacyEvidenceRoot(".")).to.equal(".");
      return;
    }
    expect(s.first.id).to.equal(D1);
    expect(s.latest.id).to.equal(latestDesignation(set)?.id);
    expect(s.latest.predecessor?.id).to.equal(D1);
    expect(s.history.id).to.equal(H1);
    expect(legacyEvidenceRoot(".")).to.equal(historicalCheckout(".", s.history.commit));
  });

  it("the predecessor's validators refuse the successor's checkout, so nothing of the predecessor's passes as the successor's", function () {
    if (s === null) this.skip();
    // The production anchor serves no designation: the installer and the archive-only prove gate read it and refuse.
    assert.throws(() => productionAnchor("."), /do not name one circuit and verifying key/);
    // The first designation's availability record does not derive for this checkout.
    expect(provingAvailabilityErrors(".").length).to.be.greaterThan(0);
    // SP1-TD1 decided for another subject: in place it is a moved subject, refused.
    const td1 = validateCommittedDecisionReceipt(
      JSON.parse(readFileSync(TD1_RECEIPT_REL, "utf8")),
      readDecisionContext("."),
    ).join("\n");
    expect(td1).to.match(/stale: HEAD:zkvm\/guest is [0-9a-f]{40}, not the subject's /);
  });

  it("a superseded gate passes only as history replayed plus the successor's own status, and says which is which", async function () {
    if (s === null) {
      expect(await supersededGateReport(".", "proving-availability")).to.equal(null);
      refuseGenerationUnderSuccessor(".", PROVING_AVAILABILITY_REL);
      return;
    }
    const report = await supersededGateReport(".", "proving-availability");
    expect(report?.errors, report?.errors.join("\n")).to.deep.equal([]);
    const text = (report?.lines ?? []).join("\n");
    expect(text).to.include(`HISTORY: proving-availability of ${H1} is valid as replayed at ${s.history.commit}`);
    expect(text).to.include(`${s.latest.id}: `);
    expect(text).to.include("REAL_PROVING = BLOCKED");
    assert.throws(
      () => refuseGenerationUnderSuccessor(".", PROVING_AVAILABILITY_REL),
      /is history \(replayed at [0-9a-f]{40}\) and is never regenerated/,
    );
  });
});

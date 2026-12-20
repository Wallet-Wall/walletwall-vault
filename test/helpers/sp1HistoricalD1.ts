/**
 * Designation d1's own host subject, as main held it before the first host revision (SECURITY-09).
 *
 * d1's advisory record, its observation and its claims are unchanged in this tree, but the checkout's
 * zkvm/host/Cargo.lock is now a recorded host revision's, so d1's assessment can no longer be read from the working
 * tree. The suites that mutate d1's record one field at a time replay it from the exact commit below instead: a
 * detached checkout of that commit in a temporary directory, read by this tree's library. The snapshot is never
 * substituted in a live gate: the live checkout has its own tests, against its own record.
 */
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { advisoryStateFromRepo, type AdvisoryState } from "../../scripts/lib/sp1-host-advisories";

/** main after PR 255: the last commit whose HEAD:zkvm/host is d1's own host tree (30f72596). */
export const D1_SUBJECT_COMMIT = "4e6dcf7e03d5e3001722817121634cdc840c9d4d";

/** Run `read` in a detached checkout of D1_SUBJECT_COMMIT; the checkout is removed afterwards. */
export function withD1SubjectCheckout<T>(read: (repoRoot: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), "vault-d1-subject-"));
  try {
    // The commit must be in this repository's history (a shallow clone fails here, closed).
    execFileSync("git", ["merge-base", "--is-ancestor", D1_SUBJECT_COMMIT, "HEAD"], { stdio: "ignore" });
    execFileSync("git", ["clone", "--quiet", "--shared", "--no-checkout", ".", dir], { stdio: "ignore" });
    execFileSync(
      "git",
      ["-C", dir, "-c", "core.autocrlf=false", "checkout", "--quiet", "--detach", D1_SUBJECT_COMMIT],
      {
        stdio: "ignore",
      },
    );
    return read(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** d1's advisory state at D1_SUBJECT_COMMIT: its record, observation, lockfiles and subject, as committed then. */
export function historicalD1AdvisoryState(): AdvisoryState {
  return withD1SubjectCheckout((dir) => advisoryStateFromRepo(dir));
}

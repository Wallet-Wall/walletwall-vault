// Read the exact post-#255 snapshot for d1 mutation tests. Never substitute it in a live gate.
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { advisoryStateFromRepo } from "../../scripts/lib/sp1-host-advisories";

const snapshot = "4e6dcf7e03d5e3001722817121634cdc840c9d4d";
export function historicalD1State() {
  const dir = mkdtempSync(join(tmpdir(), "vault-d1-"));
  try {
    execFileSync("git", ["merge-base", "--is-ancestor", snapshot, "HEAD"]);
    execFileSync("git", ["clone", "--quiet", "--shared", "--no-checkout", ".", dir]);
    execFileSync("git", ["-C", dir, "checkout", "--quiet", "--detach", snapshot]);
    return advisoryStateFromRepo(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

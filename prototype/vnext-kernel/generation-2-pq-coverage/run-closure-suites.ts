/**
 * Runs the isolated suites of the EXPERIMENTAL post-quantum closures, one after another, and fails if any fails.
 *
 *   npx tsx prototype/vnext-kernel/generation-2-pq-coverage/run-closure-suites.ts
 *
 * WHAT A GREEN RUN IS. Regression coverage of research prototypes: the mechanisms still behave as their suites
 * say. It is not review, not assurance and not admission evidence, and no admission row reads it. Generation 2
 * stays GEN2_NOT_ADMITTED whatever this prints.
 *
 * WHY ONE ENTRY POINT. Each closure has its own Hardhat config, outside the prototype's compilation unit, so the
 * prototype suite does not run it. The list is the coverage matrix's own (CLOSURES): a closure entered in the
 * matrix is run here without another edit, and one that is not in the matrix is not run.
 *
 * The verifier spike's suite runs first: every closure calls that pinned verifier, and nothing else runs it.
 *
 * Each closure suite compares its committed MEASUREMENTS.json with a fresh measurement and writes the file only when
 * it is absent. So after the run, each closure's directory must be exactly as committed: a record that was deleted,
 * and silently written again, fails here.
 */
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { CLOSURES, closureDirectory } from "./coverage.js";

export const PREREQUISITE_SUITES: readonly string[] = ["prototype/vnext-kernel/pq-verifier-spike"];

/** The directories whose isolated suites are run, in order. */
export function suiteDirectories(): string[] {
  return [...PREREQUISITE_SUITES, ...CLOSURES.map(closureDirectory)];
}

function main(): void {
  const failed: string[] = [];
  for (const directory of suiteDirectories()) {
    console.log(`\n=== ${directory} ===`);
    // Fixed strings only: nothing here comes from the environment or from input.
    const test = spawnSync(`npx hardhat --config ${directory}/hardhat.config.ts test`, { stdio: "inherit", shell: true });
    if (test.status !== 0) {
      failed.push(`${directory}: the suite exited ${test.status}`);
      continue;
    }
    const status = spawnSync("git", ["status", "--porcelain", "--", directory], { encoding: "utf8" });
    if (status.status !== 0) failed.push(`${directory}: git status exited ${status.status}`);
    else if (status.stdout.trim() !== "")
      failed.push(`${directory}: the run changed committed files:\n${status.stdout.trimEnd()}`);
  }
  console.log(`\n${suiteDirectories().length} isolated suites run; ${failed.length} failed.`);
  console.log("Experimental prototypes: a green run is regression coverage, not review, assurance or admission evidence.");
  if (failed.length > 0) {
    for (const f of failed) console.error(`FAILED  ${f}`);
    process.exit(1);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) main();

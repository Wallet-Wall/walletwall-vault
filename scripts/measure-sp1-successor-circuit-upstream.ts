/**
 * Measures, read-only and offline, what the SP1 crates the checkout's host lockfile pins do with the circuit
 * directory, the gnark image and the prover mode, and every environment variable they read, for a SUCCESSOR
 * designation, into that designation's own directory (SECURITY-12; scripts/lib/sp1-successor-circuit.ts).
 *
 *   npx tsx scripts/measure-sp1-successor-circuit-upstream.ts --designation <id> --cargo-home <dir> [--check]
 *
 * The measurement is the first designation's, unchanged (measureUpstream: each .crate read from the cargo cache and
 * held to the lockfile's checksum). The first designation's observation is bound to its own script by sha256 and is
 * never overwritten, so a successor is measured by this script into its own file, only while HEAD holds that
 * successor's subject. With --check it re-measures and compares instead of writing. Nothing is downloaded or run.
 */
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { measureUpstream } from "./lib/sp1-circuit-tooling";
import { latestDesignation, readDesignations, subjectFreshnessErrors } from "./lib/sp1-designation";
import { runScript } from "./lib/run-script";
import { SUCCESSOR_UPSTREAM_SCRIPT_REL, successorUpstreamObservationRel } from "./lib/sp1-successor-circuit";

const REPO = fileURLToPath(new URL("..", import.meta.url));

function arg(name: string): string {
  const i = process.argv.indexOf(name);
  const value = i === -1 ? undefined : process.argv[i + 1];
  if (!value || value.startsWith("--")) throw new Error(`${name} is required`);
  return value;
}

runScript(async () => {
  const id = arg("--designation");
  const set = readDesignations(REPO);
  const d = set.find((x) => x.id === id);
  if (!d) throw new Error(`${id} is not a committed designation`);
  if (d.predecessor === null) throw new Error(`${id} is the first designation: it is measured by its own script`);
  if (latestDesignation(set)?.id !== id) throw new Error(`${id} is not the latest designation: HEAD is not held to it`);
  const stale = subjectFreshnessErrors(d, REPO);
  if (stale.length > 0) {
    throw new Error(
      `the checkout does not hold ${id}'s subject, so nothing measured here is its:\n - ${stale.join("\n - ")}`,
    );
  }
  const obs = measureUpstream({
    repoRoot: REPO,
    cargoHome: arg("--cargo-home"),
    host: "developer-workstation",
    measuredAtUtc: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    tool: {
      script: SUCCESSOR_UPSTREAM_SCRIPT_REL,
      scriptSha256: createHash("sha256")
        .update(readFileSync(resolve(REPO, SUCCESSOR_UPSTREAM_SCRIPT_REL)))
        .digest("hex"),
    },
  });
  const rel = successorUpstreamObservationRel(id);
  if (process.argv.includes("--check")) {
    const committed = JSON.parse(readFileSync(resolve(REPO, rel), "utf8"));
    const same = JSON.stringify({ ...obs, measuredAtUtc: "" }) === JSON.stringify({ ...committed, measuredAtUtc: "" });
    if (!same) throw new Error(`MISMATCH: re-measuring does not reproduce ${rel}`);
    console.log(`MATCH: ${rel} re-derives from the pinned crates (${obs.crates.length} crates).`);
    return;
  }
  mkdirSync(dirname(resolve(REPO, rel)), { recursive: true });
  writeFileSync(resolve(REPO, rel), `${JSON.stringify(obs, null, 2)}\n`);
  console.log(
    `${rel}: ${obs.crates.length} crates, ${Object.keys(obs.environment).length} environment variables, ` +
      `circuit ${obs.facts.circuitVersion}, ${obs.nonLiteralEnvironmentReads.length} non-literal reads`,
  );
});

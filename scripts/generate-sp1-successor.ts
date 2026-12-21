/**
 * A successor designation's own availability record and gate status (SECURITY-11; scripts/lib/sp1-successor.ts).
 *
 *   npm run sp1:successor                 # (re)derive successors/<latest designation>/proving-availability.json,
 *                                         # circuit-tooling.json and status.json from that designation's committed
 *                                         # measurements
 *   npm run validate:sp1-successor        # both must be what the evidence derives, and no gate may be INVALID;
 *                                         # passes with nothing to check while the first designation is the latest
 *
 * The order for a new successor: measure its proving artifacts (scripts/measure-sp1-successor-proving-artifacts.ts),
 * run this (the availability record), measure and derive its advisory record (scripts/measure-rustsec-live.ts,
 * npm run sp1:host-advisories), then run this again (the status). Nothing here measures, downloads or proves.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { runScript } from "./lib/run-script";
import {
  deriveSuccessorStatus,
  latestSuccessor,
  serializeSuccessorStatus,
  successorAvailabilityFromRepo,
  successorStatusErrors,
  successorSummary,
} from "./lib/sp1-successor";
import { serializeProvingAvailability } from "./lib/sp1-proving-availability";
import { successorAvailabilityRel, successorStatusRel } from "./lib/sp1-successor-scope";
import {
  serializeSuccessorTooling,
  successorToolingErrors,
  successorToolingRecord,
  successorToolingRel,
} from "./lib/sp1-successor-circuit";

const REPO = fileURLToPath(new URL("..", import.meta.url));

runScript(async () => {
  const d = latestSuccessor(REPO);
  if (d === null) {
    console.log("OK: the latest designation is the first one; there is no successor to derive a status for.");
    return;
  }
  if (process.argv.includes("--validate")) {
    // The status (synchronous), and the full re-derivation of the tooling contract, self-test included.
    const errors = [...successorStatusErrors(REPO, d.id), ...(await successorToolingErrors(REPO, d.id))];
    if (errors.length > 0) throw new Error(`${d.id}'s evidence does not stand:\n - ${errors.join("\n - ")}`);
    console.log(
      [
        `OK: ${successorStatusRel(d.id)} is what ${d.id}'s own evidence derives.`,
        ...successorSummary(deriveSuccessorStatus(REPO, d.id)),
      ].join("\n"),
    );
    return;
  }
  const write = (rel: string, text: string) => {
    mkdirSync(dirname(resolve(REPO, rel)), { recursive: true });
    writeFileSync(resolve(REPO, rel), text);
  };
  const availability = successorAvailabilityFromRepo(REPO, d.id);
  write(successorAvailabilityRel(d.id), serializeProvingAvailability(availability));
  console.log(`${successorAvailabilityRel(d.id)}: ${availability.status}`);
  // The tooling contract needs the availability record above (its anchor reads it), and the status needs both.
  const tooling = await successorToolingRecord(REPO, d.id);
  write(successorToolingRel(d.id), serializeSuccessorTooling(tooling));
  console.log(`${successorToolingRel(d.id)}: ${String(tooling.state)}`);
  const status = deriveSuccessorStatus(REPO, d.id);
  write(successorStatusRel(d.id), serializeSuccessorStatus(status));
  console.log([`${successorStatusRel(d.id)} written.`, ...successorSummary(status)].join("\n"));
  const invalid = status.gates.filter((g) => g.state === "INVALID");
  if (invalid.length > 0) {
    console.log(
      `It does not validate yet:\n - ${invalid.flatMap((g) => g.blockers.map((b) => `${g.gate}: ${b}`)).join("\n - ")}`,
    );
    process.exitCode = 1;
  }
});

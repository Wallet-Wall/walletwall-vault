/**
 * The proof-exercise check, whoever holds HEAD (SECURITY-11).
 *
 *   npm run validate:sp1-proof-exercise-record
 *
 * While the first designation is the latest this runs its own command, scripts/generate-sp1-proof-exercise-record.ts
 * --validate, unchanged (that file is one of the tools SP1-PA3D's manifest binds by digest, so it is never edited).
 * Once a successor designation holds HEAD that command refuses, rightly: it reads the production anchor, which serves
 * no designation then. The exercises are the first designation's history, so they are replayed where they were true,
 * and the successor's own status says it has none (scripts/lib/sp1-history-replay.ts).
 */
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { runScript } from "./lib/run-script";
import { checkSupersededGate } from "./lib/sp1-history-replay";
import { PROOF_EXERCISES_DIR } from "./lib/sp1-proof-exercise";

const REPO = fileURLToPath(new URL("..", import.meta.url));

runScript(async () => {
  if (await checkSupersededGate(REPO, "proof-exercise", `the proof-exercise evidence in ${PROOF_EXERCISES_DIR}`))
    return;
  const r = spawnSync(
    process.execPath,
    ["--import", "tsx", join(REPO, "scripts", "generate-sp1-proof-exercise-record.ts"), "--validate"],
    { cwd: REPO, stdio: "inherit" },
  );
  process.exitCode = r.status ?? 1;
});

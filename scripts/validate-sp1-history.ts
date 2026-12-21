/**
 * Replays the first designation's gates against the commits that held its subjects (SECURITY-11;
 * scripts/lib/sp1-history.ts).
 *
 *   npm run validate:sp1-history
 *
 * For every recorded historical subject it checks that the subject is what the repository's history holds and runs
 * the gates' own validators, unchanged, in a detached checkout of that commit. For the newest one, while a successor
 * designation holds HEAD, it also holds the live checkout to carrying the historical evidence byte for byte. Read-only:
 * nothing is generated, in history or here. A shallow clone fails (closed).
 */
import { fileURLToPath } from "node:url";

import { runScript } from "./lib/run-script";
import { HISTORICAL_SUBJECTS, historicalSubjectErrors, supersessionOf } from "./lib/sp1-history";
import { LEGACY_GATES, legacyEvidenceErrors, replayGate, type LegacyGate } from "./lib/sp1-history-replay";

const REPO = fileURLToPath(new URL("..", import.meta.url));

/**
 * At the first designation's own commit only its advisory assessment was that subject's alone: every other record it
 * held is held, unchanged, by its host revision's commit, and is replayed there.
 */
const GATES_OF: Record<string, readonly LegacyGate[]> = {
  "mldsa65-withdrawal-d1": ["host-advisories"],
};

runScript(async () => {
  const errors: string[] = [];
  const lines: string[] = [];
  const s = supersessionOf(REPO);
  for (const subject of HISTORICAL_SUBJECTS) {
    const bad = historicalSubjectErrors(REPO, subject);
    if (bad.length > 0) {
      errors.push(...bad);
      continue;
    }
    const gates = GATES_OF[subject.id] ?? LEGACY_GATES;
    const failed: string[] = [];
    for (const gate of gates) {
      const e = await replayGate(REPO, gate, subject);
      if (e.length > 0) failed.push(...e.map((x) => `${gate}: ${x}`));
    }
    errors.push(...failed);
    if (failed.length === 0) lines.push(`${subject.id} at ${subject.commit}: ${gates.join(", ")} replay as valid.`);
  }
  if (s !== null) {
    const changed = legacyEvidenceErrors(REPO, s.history.commit);
    errors.push(...changed);
    if (changed.length === 0) {
      lines.push(
        `${s.latest.id} supersedes ${s.first.id}: the historical evidence at HEAD and on disk is byte for byte what ${s.history.commit} holds.`,
      );
    }
  } else {
    lines.push(
      "The first designation is the latest: its evidence is live and is also judged in place by its own gates.",
    );
  }
  if (errors.length > 0) throw new Error(`the SP1 history does not replay:\n - ${errors.join("\n - ")}`);
  console.log(["OK: the SP1 history replays.", ...lines.map((l) => ` - ${l}`)].join("\n"));
});

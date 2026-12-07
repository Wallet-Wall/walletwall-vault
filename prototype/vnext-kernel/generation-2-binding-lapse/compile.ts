/**
 * EXPERIMENTAL PROTOTYPE TOOLING — NOT PRODUCTION.
 *
 * Compiles the BINDING-LAPSE SUCCESSOR CANDIDATE through the Generation-2 candidate's own compiler path
 * (generation-2/compile.ts: the pinned solc, the same settings, in memory), and never writes artifacts.
 *
 * WHY THE SUCCESSOR IS NOT UNDER generation-2/. That tree is the measured input of the Generation-2 admission
 * receipts: any file added there moves the evidence subject of a record that is merged and that this lane does not
 * re-run. The successor therefore has its own tree, exactly as the candidate had its own beside what PR #237
 * measured. Its relation to the candidate is enforced, not remembered: test/Gen2BindingLapseDerivation.test.ts.
 *
 * NOTHING IS COPIED BUT THE KERNEL. The successor imports the candidate's plane interface by path, and it is
 * deployed behind the candidate's own factory, unmodified: the factory is generic in its implementation address and
 * the two kernels share `genesisSalt` and `initialize`.
 */
import fs from "node:fs";

import type { CompiledUnit } from "../erc20-spend-plane/compile.js";
import { compileGen2 } from "../generation-2/compile.js";

export const LAPSE_ROOT = "prototype/vnext-kernel/generation-2-binding-lapse";
export const LAPSE_SOURCE = `${LAPSE_ROOT}/contracts/VaultKernelGen2LapsePrototype.sol`;
export const LAPSE_KERNEL = "VaultKernelGen2LapsePrototype";

/** The kernel's own constants, mirrored for the suites. A test compares each with the compiled getter. */
export const BIND_DELAY_SECONDS = 7 * 86_400;
/** The executable window, measured from the end of the delay, as RECOVERY_EXPIRY is. */
export const BIND_EXPIRY_SECONDS = 14 * 86_400;
/** `boundAt + BIND_LIFETIME_SECONDS` is the lapse: the first second at which the binding is no longer live. */
export const BIND_LIFETIME_SECONDS = BIND_DELAY_SECONDS + BIND_EXPIRY_SECONDS;

const lf = (s: string): string => s.split("\r\n").join("\n");

export function lapseSource(): string {
  return lf(fs.readFileSync(LAPSE_SOURCE, "utf8"));
}

function compile(text: string): CompiledUnit {
  const unit = compileGen2({ extraSources: { [LAPSE_SOURCE]: text }, only: [LAPSE_KERNEL] }).units.get(LAPSE_KERNEL);
  if (!unit) throw new Error("the successor did not compile to " + LAPSE_KERNEL);
  return unit;
}

let cached: CompiledUnit | undefined;

/** The successor, compiled once per process. */
export function lapseUnit(): CompiledUnit {
  if (!cached) cached = compile(lapseSource());
  return cached;
}

/**
 * One exact-once textual edit of the successor, compiled in memory. An anchor that is missing or that occurs twice
 * throws: a mutant that silently edits the wrong statement, or none, proves nothing.
 */
export function compileMutatedLapse(from: string, to: string): CompiledUnit {
  const original = lapseSource();
  const at = original.indexOf(from);
  if (at < 0 || original.indexOf(from, at + 1) >= 0) throw new Error("not exactly one occurrence: " + from);
  return compile(original.slice(0, at) + to + original.slice(at + from.length));
}

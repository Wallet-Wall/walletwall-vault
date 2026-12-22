/**
 * The workflow artifact contract (test/helpers/workflowArtifacts.ts, docs/CI_Artifact_Actions.md): the committed
 * workflows hold it, and each kind of change it exists to catch is shown to be reported.
 *
 * Three parts. The first reads .github/workflows as committed: the pins, the complete inventory, where each download
 * extracts and what reads it. The second checks the extraction rule itself on small workflows. The third is the
 * controls: one small edit to a copy of a workflow's text per case, the same checker run on the copy, and the report
 * it must give. A control whose own edit does not apply exactly once fails, so a control can never pass by changing
 * nothing.
 *
 * Static: no network, no runner. What the upgraded actions do on a hosted runner is the workflow runs' to show.
 *
 * Run:  npx hardhat test mocha test/ArtifactActionsWorkflow.test.ts
 */
import { readFileSync } from "node:fs";

import { expect } from "chai";

import {
  ARTIFACT_JOBS,
  ARTIFACT_OPERATIONS,
  ARTIFACT_WORKFLOWS,
  DOWNLOAD_ARTIFACT,
  RECOMPUTE_READS,
  RECOMPUTE_WRITES,
  UPLOAD_ARTIFACT,
  artifactContractViolations,
  artifactOperations,
  describeWorkflows,
  extraction,
  pinned,
  readWorkflowFiles,
  type WorkflowFiles,
} from "./helpers/workflowArtifacts";

const CANONICAL = "sp1-canonical-build.yml";
const RUSTSEC = "rustsec-audit.yml";
const VNEXT = "vnext-kernel-assurance.yml";
const UPLOAD_LINE = `uses: ${pinned(UPLOAD_ARTIFACT)} # ${UPLOAD_ARTIFACT.release}`;
const DOWNLOAD_LINE = `uses: ${pinned(DOWNLOAD_ARTIFACT)} # ${DOWNLOAD_ARTIFACT.release}`;
const COMPARE_STEP = "      - name: Compare every host and the recompute with the designation (two hosts required)";
const RECOMPUTE_STEP = "      - name: Recompute each ELF's vkey (the ELF files only; no source, no build environment)";

const committed = readWorkflowFiles();

/** A copy of the committed workflows with one edit, which must apply exactly once. */
function edited(file: string, from: string, to: string): WorkflowFiles {
  const source = committed[file];
  expect(source, `${file} is read`).to.be.a("string");
  expect(source.split(from).length - 1, `the control's own edit applies once in ${file}: ${from}`).to.equal(1);
  return { ...committed, [file]: source.replace(from, () => to) };
}

/** The lines of the step named `name` in `file`: from its `- name:` up to the next step or the end of the steps. */
function stepLines(file: string, name: string): { lines: string[]; start: number; end: number } {
  const lines = committed[file].split("\n");
  const starts = lines.flatMap((l, i) => (l === `      - name: ${name}` ? [i] : []));
  expect(starts, `the step "${name}" is found once in ${file}`).to.have.length(1);
  let end = starts[0] + 1;
  while (end < lines.length && (lines[end].trim() === "" || /^ {8}/.test(lines[end]))) end++;
  return { lines, start: starts[0], end };
}

/** A copy without the step named `name`. */
function withoutStep(file: string, name: string): WorkflowFiles {
  const { lines, start, end } = stepLines(file, name);
  return { ...committed, [file]: [...lines.slice(0, start), ...lines.slice(end)].join("\n") };
}

/** A copy with `step` (YAML lines, already indented) added after the step named `after`. */
function withStepAfter(file: string, after: string, step: string[]): WorkflowFiles {
  const { lines, end } = stepLines(file, after);
  return { ...committed, [file]: [...lines.slice(0, end), ...step, "", ...lines.slice(end)].join("\n") };
}

/** A copy with the step named `name` moved to just after the step named `after`. */
function withStepMovedAfter(file: string, name: string, after: string): WorkflowFiles {
  const moved = stepLines(file, name);
  const block = moved.lines.slice(moved.start, moved.end);
  const without = [...moved.lines.slice(0, moved.start), ...moved.lines.slice(moved.end)];
  const at = without.findIndex((l) => l === `      - name: ${after}`);
  expect(at, `the step "${after}" is found in ${file}`).to.be.greaterThan(-1);
  let end = at + 1;
  while (end < without.length && (without[end].trim() === "" || /^ {8}/.test(without[end]))) end++;
  return { ...committed, [file]: [...without.slice(0, end), ...block, ...without.slice(end)].join("\n") };
}

/** The lines of the job `id` in `file`: from its `  id:` line up to the next job. */
function jobLines(file: string, id: string): { lines: string[]; start: number; end: number } {
  const lines = committed[file].split("\n");
  const start = lines.indexOf(`  ${id}:`);
  expect(start, `the job ${id} is found in ${file}`).to.be.greaterThan(-1);
  let end = start + 1;
  while (end < lines.length && !/^ {2}[A-Za-z][\w-]*:\s*$/.test(lines[end])) end++;
  return { lines, start, end };
}

/** A copy with `keys` (YAML lines, already indented) added as the first keys of the job `id`. */
function withJobKeys(file: string, id: string, keys: string[]): WorkflowFiles {
  const { lines, start } = jobLines(file, id);
  return { ...committed, [file]: [...lines.slice(0, start + 1), ...keys, ...lines.slice(start + 1)].join("\n") };
}

/** A copy with `step` (YAML lines, already indented) added as the first step of the job `id`. */
function withFirstStep(file: string, id: string, step: string[]): WorkflowFiles {
  const { lines, start, end } = jobLines(file, id);
  const at = lines.findIndex((l, i) => i > start && i < end && l === "    steps:");
  expect(at, `the job ${id} of ${file} has steps`).to.be.greaterThan(-1);
  return { ...committed, [file]: [...lines.slice(0, at + 1), ...step, "", ...lines.slice(at + 1)].join("\n") };
}

/** A copy with one edit inside the job `id`, which must apply exactly once there. */
function editedInJob(file: string, id: string, from: string, to: string): WorkflowFiles {
  const { lines, start, end } = jobLines(file, id);
  const block = lines.slice(start, end).join("\n");
  expect(block.split(from).length - 1, `the control's own edit applies once in job ${id} of ${file}: ${from}`).to.equal(
    1,
  );
  const changed = [...lines.slice(0, start), block.replace(from, () => to), ...lines.slice(end)];
  return { ...committed, [file]: changed.join("\n") };
}

/** A copy without the job `id`. */
function withoutJob(file: string, id: string): WorkflowFiles {
  const { lines, start, end } = jobLines(file, id);
  return { ...committed, [file]: [...lines.slice(0, start), ...lines.slice(end)].join("\n") };
}

/** A copy with the job `id` moved after every other job. */
function withJobMovedLast(file: string, id: string): WorkflowFiles {
  const { lines, start, end } = jobLines(file, id);
  const block = lines.slice(start, end);
  const rest = [...lines.slice(0, start), ...lines.slice(end)];
  while (rest.length > 0 && rest[rest.length - 1].trim() === "") rest.pop();
  return { ...committed, [file]: [...rest, "", ...block].join("\n") };
}

/** A copy without the workflow file `file`. */
function withoutFile(file: string): WorkflowFiles {
  expect(committed[file], `${file} is read`).to.be.a("string");
  return Object.fromEntries(Object.entries(committed).filter(([name]) => name !== file));
}

describe("Workflow artifact contract — the committed workflows", function () {
  it("hold the contract: pins, inventory, extraction layout, comparison, sources, steps, jobs and authority", function () {
    expect(artifactContractViolations(committed)).to.deep.equal([]);
  });

  it("move artifacts in eleven steps of three workflows: nine uploads and two downloads, and nowhere else", function () {
    const { operations, unread } = artifactOperations(committed);
    expect(unread).to.deep.equal([]);
    expect(operations.map(({ uses: _uses, release: _release, ...operation }) => operation)).to.deep.equal(
      ARTIFACT_OPERATIONS,
    );
    const count = (file: string, kind: string) =>
      operations.filter((op) => op.workflow === file && op.kind === kind).length;
    expect([count(RUSTSEC, "upload"), count(RUSTSEC, "download")]).to.deep.equal([1, 0]);
    expect([count(CANONICAL, "upload"), count(CANONICAL, "download")]).to.deep.equal([3, 2]);
    expect([count(VNEXT, "upload"), count(VNEXT, "download")]).to.deep.equal([5, 0]);
    expect(operations).to.have.length(11);
    expect([...new Set(operations.map((op) => op.workflow))]).to.deep.equal([RUSTSEC, CANONICAL, VNEXT]);
    // Read a second way, from the text alone and in any letter case: every `uses:` naming an artifact action, in
    // every workflow file.
    const written = Object.entries(committed).flatMap(([file, source]) =>
      [...source.matchAll(/^\s*(?:-\s+)?uses:\s*(\S*artifact\S*)/gim)].map((m) => `${file} ${m[1]}`),
    );
    expect(written.filter((w) => /\/(upload|download)-artifact/i.test(w))).to.have.length(11);
    // The one other artifact-family action: the Pages publisher of the manual static-evidence workflow, which wraps
    // an upload of its own and is outside this contract (docs/CI_Artifact_Actions.md, "Not covered").
    const others = written.filter((w) => !/\/(upload|download)-artifact/i.test(w));
    expect(others).to.have.length(1);
    expect(others[0]).to.match(/^publish-static-evidence\.yml actions\/upload-pages-artifact@v\d+$/);
  });

  it("reference each action by one full commit of the official repository, the release beside it", function () {
    for (const pin of [UPLOAD_ARTIFACT, DOWNLOAD_ARTIFACT]) {
      expect(pin.commit, pin.action).to.match(/^[0-9a-f]{40}$/);
      expect(pin.release, pin.action).to.match(/^v\d+\.\d+\.\d+$/);
      expect(pin.action).to.match(/^actions\/(upload|download)-artifact$/);
    }
    const { operations } = artifactOperations(committed);
    for (const op of operations) {
      const pin = op.kind === "upload" ? UPLOAD_ARTIFACT : DOWNLOAD_ARTIFACT;
      expect(op.uses, `${op.workflow} ${op.step}`).to.equal(pinned(pin));
      expect(op.release, `${op.workflow} ${op.step}`).to.equal(pin.release);
    }
    const lines = Object.values(committed).join("\n").split("\n");
    expect(lines.filter((l) => l.trim() === UPLOAD_LINE)).to.have.length(9);
    expect(lines.filter((l) => l.trim() === DOWNLOAD_LINE)).to.have.length(2);
  });

  it("the document states the same two pins", function () {
    const doc = readFileSync("docs/CI_Artifact_Actions.md", "utf8");
    for (const pin of [UPLOAD_ARTIFACT, DOWNLOAD_ARTIFACT]) {
      const row = doc.split("\n").find((l) => l.includes(`\`${pin.action}\``) && l.includes(pin.commit));
      expect(row, `a table row for ${pin.action} at ${pin.commit}`).to.be.a("string");
      expect(row).to.include(pin.release);
    }
  });

  it("extract each download where its consumer reads: one directory per artifact, named after it", function () {
    const { operations } = artifactOperations(committed);
    const download = (job: string) => operations.find((op) => op.job === job && op.kind === "download")!;
    expect(extraction(committed, download("vkey-recompute"), operations)).to.deep.equal({
      directories: {
        "canonical-build-ubuntu-24.04": "builds/canonical-build-ubuntu-24.04",
        "canonical-build-ubuntu-22.04": "builds/canonical-build-ubuntu-22.04",
      },
      unordered: [],
    });
    expect(extraction(committed, download("compare"), operations)).to.deep.equal({
      directories: {
        "canonical-build-ubuntu-24.04": "artifacts/canonical-build-ubuntu-24.04",
        "canonical-build-ubuntu-22.04": "artifacts/canonical-build-ubuntu-22.04",
        "vkey-recompute": "artifacts/vkey-recompute",
      },
      unordered: [],
    });
    // The recompute reads the downloaded ELFs as data, and writes the records it uploads, in exactly these lines.
    for (const line of [...RECOMPUTE_READS, ...RECOMPUTE_WRITES]) {
      expect(committed[CANONICAL], line).to.include(`  ${line}\n`);
    }
  });

  it("fail a download whose bytes do not match the digest recorded at upload, by an explicit input", function () {
    const downloads = artifactOperations(committed).operations.filter((op) => op.kind === "download");
    expect(downloads).to.have.length(2);
    for (const op of downloads) expect(op.inputs["digest-mismatch"], op.step).to.equal("error");
  });

  it("keep every evidence upload of the canonical build for 90 days, failing when its files are missing", function () {
    const uploads = artifactOperations(committed).operations.filter(
      (op) => op.workflow === CANONICAL && op.kind === "upload",
    );
    expect(uploads.map((op) => op.inputs.name)).to.deep.equal([
      "canonical-build-${{ matrix.runner }}",
      "vkey-recompute",
      "canonical-rebuild-evidence",
    ]);
    for (const op of uploads) {
      expect(op.inputs["if-no-files-found"], op.step).to.equal("error");
      expect(op.inputs["retention-days"], op.step).to.equal("90");
      expect(op.condition, op.step).to.match(/^always\(\)/);
    }
  });

  it("state every job that moves an artifact, every job of the canonical build, and what the files say now", function () {
    const now = describeWorkflows(committed);
    for (const op of ARTIFACT_OPERATIONS)
      expect(ARTIFACT_JOBS[op.workflow][op.job], `${op.workflow} ${op.job}`).to.exist;
    expect(Object.keys(ARTIFACT_JOBS[CANONICAL])).to.deep.equal(Object.keys(now[CANONICAL].jobs));
    expect(Object.keys(ARTIFACT_JOBS[RUSTSEC])).to.deep.equal(Object.keys(now[RUSTSEC].jobs));
    for (const [file, stated] of Object.entries(ARTIFACT_WORKFLOWS)) {
      expect(now[file].head, `${file} outside its jobs`).to.equal(stated.head);
      expect(now[file].jobIds, `${file} jobs`).to.deep.equal(stated.jobIds);
      expect([...now[file].actions].sort(), `${file} actions`).to.deep.equal([...stated.actions].sort());
      expect(now[file].otherTokens, `${file} other tokens`).to.deep.equal(stated.otherTokens);
      for (const [id, job] of Object.entries(ARTIFACT_JOBS[file])) {
        expect(now[file].jobs[id], `${file} job ${id}`).to.deep.equal(job);
      }
    }
  });
});

describe("Workflow artifact contract — the extraction rule, on small workflows", function () {
  type Names = { notes?: string; beside?: string };
  const workflow = (download: string[], names: Names = {}) =>
    [
      "on:",
      "  pull_request:",
      "jobs:",
      "  build:",
      "    runs-on: ubuntu-latest",
      "    strategy:",
      "      matrix:",
      "        include:",
      "          - os: linux",
      "          - os: macos",
      "    steps:",
      "      - name: Upload",
      "        uses: actions/upload-artifact@v0",
      "        with:",
      "          name: out-${{ matrix.os }}",
      "          path: dist",
      "  notes:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - name: Upload notes",
      "        uses: actions/upload-artifact@v0",
      "        with:",
      `          name: ${names.notes ?? "notes"}`,
      "          path: notes.txt",
      "  beside:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - name: Upload beside",
      "        uses: actions/upload-artifact@v0",
      "        with:",
      `          name: ${names.beside ?? "out-beside"}`,
      "          path: beside.txt",
      "  use:",
      "    needs: [build, notes]",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - name: Download",
      "        uses: actions/download-artifact@v0",
      "        with:",
      ...download.map((l) => `          ${l}`),
      "  later:",
      "    needs: use",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - name: Upload later",
      "        uses: actions/upload-artifact@v0",
      "        with:",
      "          name: out-later",
      "          path: later.txt",
    ].join("\n");
  /** The layout of the small workflow's download; `names` renames what the `notes` and `beside` jobs upload. */
  const layout = (download: string[], names?: Names) => {
    const files = { "small.yml": workflow(download, names) };
    const { operations, unread } = artifactOperations(files);
    expect(unread).to.deep.equal([]);
    return extraction(
      files,
      operations.find((op) => op.kind === "download")!,
      operations,
    );
  };

  it("gives every artifact of the jobs it needs its own directory; an upload after it is not there", function () {
    expect(layout(["path: in"]).directories).to.deep.equal({
      "out-linux": "in/out-linux",
      "out-macos": "in/out-macos",
      notes: "in/notes",
    });
  });

  it("names an upload that runs neither before nor after it as unordered, when the selection would take it", function () {
    expect(layout(["path: in"]).unordered).to.deep.equal(["out-beside"]);
    expect(layout(["pattern: out-*", "path: in"]).unordered).to.deep.equal(["out-beside"]);
    expect(layout(["pattern: notes*", "path: in"]).unordered).to.deep.equal([]);
    expect(layout(["name: notes", "path: in"]).unordered).to.deep.equal([]);
  });

  it("selects by pattern, keeping one directory per artifact", function () {
    expect(layout(["pattern: out-*", "path: in"]).directories).to.deep.equal({
      "out-linux": "in/out-linux",
      "out-macos": "in/out-macos",
    });
    expect(layout(["pattern: out-l*", "path: in"]).directories).to.deep.equal({ "out-linux": "in/out-linux" });
    expect(layout(["pattern: out-?????", "path: in"]).directories).to.deep.equal({
      "out-linux": "in/out-linux",
      "out-macos": "in/out-macos",
    });
    expect(layout(["pattern: nothing-*", "path: in"]).directories).to.deep.equal({});
    // `*` is any run of characters, `?` any one, and every other character is itself: a dot is no wildcard.
    const selected = (pattern: string, names?: Names) =>
      Object.keys(layout([`pattern: "${pattern}"`, "path: in"], names).directories);
    expect(selected("*")).to.deep.equal(["out-linux", "out-macos", "notes"]);
    expect(selected("*-linux")).to.deep.equal(["out-linux"]);
    expect(selected("out-*s")).to.deep.equal(["out-macos"]);
    expect(selected("o*t-*n*")).to.deep.equal(["out-linux"]);
    expect(selected("**tes")).to.deep.equal(["notes"]);
    expect(selected("notes")).to.deep.equal(["notes"]);
    expect(selected("note")).to.deep.equal([]);
    expect(selected("notes?")).to.deep.equal([]);
    expect(selected("out.linux")).to.deep.equal([]);
    expect(selected("out-linu")).to.deep.equal([]);
    expect(selected("*-lin")).to.deep.equal([]);
    // A `*` may take nothing, at the end, at the start or between; letter case is read as written, on either side.
    expect(selected("notes*")).to.deep.equal(["notes"]);
    expect(selected("*notes")).to.deep.equal(["notes"]);
    expect(selected("no*tes")).to.deep.equal(["notes"]);
    expect(selected("Notes")).to.deep.equal([]);
    expect(selected("OUT-*")).to.deep.equal([]);
    expect(selected("notes", { notes: "Notes" })).to.deep.equal([]);
  });

  it("reads a wildcard only in the pattern: in an artifact's name a `*` or a `?` is that character", function () {
    const selected = (pattern: string, notesName: string) =>
      Object.keys(layout([`pattern: "${pattern}"`, "path: in"], { notes: `"${notesName}"` }).directories);
    expect(selected("*", "*x")).to.deep.equal(["out-linux", "out-macos", "*x"]);
    expect(selected("a*", "a*b")).to.deep.equal(["a*b"]);
    expect(selected("a?b", "a*b")).to.deep.equal(["a*b"]);
    expect(selected("a*b", "a?b")).to.deep.equal(["a?b"]);
    expect(selected("*.*", "a*.b")).to.deep.equal(["a*.b"]);
    expect(selected("a?", "a*b")).to.deep.equal([]);
    expect(selected("*b", "a*c")).to.deep.equal([]);
    // In the name it stands for nothing else: another character of the pattern does not match it, and one that ends
    // the name is not left out of it.
    expect(selected("axb", "a?b")).to.deep.equal([]);
    expect(selected("axb", "a*b")).to.deep.equal([]);
    expect(selected("a", "a*")).to.deep.equal([]);
    expect(selected("a", "a?")).to.deep.equal([]);
  });

  it("refuses a pattern against an artifact name that starts with a dot, and reads such a name without one", function () {
    const dotted = { notes: ".notes" };
    expect(() => layout(['pattern: "*"', "path: in"], dotted)).to.throw(
      /\.notes, which starts with a dot, is not read/,
    );
    expect(() => layout(['pattern: ".n*"', "path: in"], dotted)).to.throw(/starts with a dot/);
    // Whatever the pattern: one with no wildcard, which could not match the name, is refused too.
    expect(() => layout(["pattern: zzz", "path: in"], dotted)).to.throw(/\.notes, which starts with a dot/);
    expect(layout(["name: .notes", "path: in"], dotted).directories).to.deep.equal({ ".notes": "in" });
    expect(layout(["path: in"], dotted).directories).to.deep.equal({
      "out-linux": "in/out-linux",
      "out-macos": "in/out-macos",
      ".notes": "in/.notes",
    });
    // The same for an upload in a job with no order to the download: refused, not left out of `unordered`.
    const beside = { beside: ".beside" };
    expect(() => layout(['pattern: "*"', "path: in"], beside)).to.throw(/\.beside, which starts with a dot/);
    expect(() => layout(["pattern: zzz", "path: in"], beside)).to.throw(/\.beside, which starts with a dot/);
    expect(layout(["path: in"], beside).unordered).to.deep.equal([".beside"]);
  });

  it("extracts one artifact selected by name into the path itself, and merges when asked", function () {
    expect(layout(["name: notes", "path: in"]).directories).to.deep.equal({ notes: "in" });
    expect(layout(["pattern: out-*", "path: in", "merge-multiple: true"]).directories).to.deep.equal({
      "out-linux": "in",
      "out-macos": "in",
    });
    expect(layout(["pattern: out-*", "path: in", "merge-multiple: false"]).directories).to.deep.equal({
      "out-linux": "in/out-linux",
      "out-macos": "in/out-macos",
    });
  });

  it("derives nothing from artifact-ids, a merge-multiple other than true and false, or another form of pattern", function () {
    expect(() => layout(["artifact-ids: 12345", "path: in"])).to.throw(/artifact-ids is not read by this model/);
    expect(() => layout(["pattern: out-*", "path: in", 'merge-multiple: "True"'])).to.throw(/merge-multiple/);
    expect(() => layout(['pattern: "{out,notes}*"', "path: in"])).to.throw(/selector/);
    expect(() => layout(['pattern: "[on]*"', "path: in"])).to.throw(/selector/);
    expect(() => layout(['pattern: "!out-*"', "path: in"])).to.throw(/selector/);
  });
});

describe("Workflow artifact contract — controls: each change is reported", function () {
  type Control = [title: string, files: () => WorkflowFiles, reported: RegExp[]];
  /** A copy in which a job that moves no artifacts runs one more script line first. */
  const reaching = (line: string) =>
    withFirstStep(VNEXT, "prototype-tests", ["      - name: Reach", `        run: ${line}`]);
  /** `text` as a pattern that matches exactly it: every character a pattern reads specially, the backslash included. */
  const quoted = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const step = (name: string) => `step "${quoted(name)}"`;
  const notStated = (file: string, job: string, name: string) =>
    new RegExp(`STEPS: ${quoted(file)} job ${quoted(job)} ${step(name)} is not the stated one`);

  const groups: Record<string, Control[]> = {
    "a missing expected artifact": [
      [
        "the recompute records are no longer uploaded",
        () => withoutStep(CANONICAL, "Upload the recompute records"),
        [
          new RegExp(
            `INVENTORY: missing artifact operation: ${quoted(CANONICAL)} job vkey-recompute ${step("Upload the recompute records")}`,
          ),
          /STEPS: sp1-canonical-build\.yml job vkey-recompute runs the steps /,
        ],
      ],
      [
        "the builds are no longer uploaded",
        () => withoutStep(CANONICAL, "Upload the build's record and ELFs"),
        [
          /INVENTORY: missing artifact operation: sp1-canonical-build\.yml job build/,
          /LAYOUT: sp1-canonical-build\.yml lacks an upload or a download the canonical build moves its records through/,
        ],
      ],
      [
        "the RustSec live observation is no longer kept",
        () => withoutStep(RUSTSEC, "Keep the live observation"),
        [/INVENTORY: missing artifact operation: rustsec-audit\.yml job drift step "Keep the live observation"/],
      ],
      [
        "the stateful evidence receipt is no longer uploaded",
        () => withoutStep(VNEXT, "Upload the stateful evidence receipt"),
        [/INVENTORY: missing artifact operation: vnext-kernel-assurance\.yml job stateful-authority/],
      ],
      [
        "the authority census step keeps its name but uploads nothing",
        () =>
          edited(
            VNEXT,
            `${UPLOAD_LINE}\n        with:\n          name: vnext-kernel-authority-census`,
            "uses: actions/cache@v4\n        with:\n          name: vnext-kernel-authority-census",
          ),
        [
          /INVENTORY: missing artifact operation: vnext-kernel-assurance\.yml job authority-completeness/,
          /AUTHORITY: vnext-kernel-assurance\.yml job authority-completeness uses actions\/cache@v4, an action this contract does not list/,
        ],
      ],
      [
        "the builds are no longer downloaded for the comparison",
        () => withoutStep(CANONICAL, "Download the builds and recomputes"),
        [
          /INVENTORY: missing artifact operation: sp1-canonical-build\.yml job compare step "Download the builds and recomputes"/,
        ],
      ],
    ],
    "an incorrect artifact name": [
      [
        "the recompute records are uploaded under another name",
        () => edited(CANONICAL, "name: vkey-recompute\n", "name: vkey-recomputes\n"),
        [
          /INVENTORY: .* input name is "vkey-recomputes", expected "vkey-recompute"/,
          /LAYOUT: .* job compare is given the recomputes \["artifacts\/vkey-recompute\/.* the downloads extract \["artifacts\/vkey-recomputes\//,
          /LAYOUT: .* job compare downloads vkey-recomputes to artifacts\/vkey-recomputes, which the comparison never reads/,
        ],
      ],
      [
        "both matrix builds are uploaded under one name",
        () => edited(CANONICAL, "name: canonical-build-${{ matrix.runner }}", "name: canonical-build"),
        [
          /INVENTORY: .* input name is "canonical-build"/,
          /LAYOUT: .* job vkey-recompute reads builds\/canonical-build-ubuntu-24\.04, which no downloaded artifact is extracted to/,
        ],
      ],
      [
        "the RustSec observation is renamed",
        () => edited(RUSTSEC, "name: rustsec-live-observation", "name: rustsec-observation"),
        [/INVENTORY: .* input name is "rustsec-observation", expected "rustsec-live-observation"/],
      ],
      [
        "the canonical rebuild evidence is renamed",
        () => edited(CANONICAL, "name: canonical-rebuild-evidence", "name: canonical-evidence"),
        [/INVENTORY: .* input name is "canonical-evidence", expected "canonical-rebuild-evidence"/],
      ],
    ],
    "an incorrect extraction location": [
      [
        "the builds are downloaded to another directory than the recompute reads",
        () => edited(CANONICAL, "path: builds\n", "path: build-outputs\n"),
        [
          /INVENTORY: .* input path is "build-outputs", expected "builds"/,
          /LAYOUT: .* reads builds\/canonical-build-ubuntu-22\.04, which no downloaded artifact is extracted to/,
        ],
      ],
      [
        "everything is downloaded to another directory than the comparison reads",
        () => edited(CANONICAL, "path: artifacts\n", "path: downloaded\n"),
        [
          /INVENTORY: .* input path is "downloaded", expected "artifacts"/,
          /LAYOUT: .* job compare is given the builds /,
        ],
      ],
      [
        "the builds are merged into one directory",
        () => edited(CANONICAL, "path: builds\n", "path: builds\n          merge-multiple: true\n"),
        [
          /INVENTORY: .* input merge-multiple is "true", expected \(none\)/,
          /LAYOUT: .* reads builds\/canonical-build-ubuntu-24\.04, which no downloaded artifact is extracted to/,
        ],
      ],
      [
        "one build is selected by name, so it is extracted without its own directory",
        () => edited(CANONICAL, "pattern: canonical-build-*", "name: canonical-build-ubuntu-24.04"),
        [
          /INVENTORY: .* input name is "canonical-build-ubuntu-24\.04", expected \(none\)/,
          /LAYOUT: .* job vkey-recompute reads builds\/canonical-build-ubuntu-24\.04, which no downloaded artifact is extracted to/,
          /LAYOUT: .* job vkey-recompute downloads canonical-build-ubuntu-24\.04 to builds, which the recompute never reads/,
        ],
      ],
      [
        "a build is selected by its ID, which this contract derives no layout for",
        () => edited(CANONICAL, "pattern: canonical-build-*", "artifact-ids: 17502337559"),
        [
          /INVENTORY: .* input artifact-ids is "17502337559", expected \(none\)/,
          /LAYOUT: where sp1-canonical-build\.yml job vkey-recompute step "Download the builds" extracts cannot be derived: a download by artifact-ids is not read by this model/,
        ],
      ],
      [
        "the comparison is given one build twice",
        () =>
          edited(
            CANONICAL,
            "--build github-ubuntu-22.04=artifacts/canonical-build-ubuntu-22.04",
            "--build github-ubuntu-22.04=artifacts/canonical-build-ubuntu-24.04",
          ),
        [
          /LAYOUT: .* job compare is given the builds /,
          /LAYOUT: .* downloads canonical-build-ubuntu-22\.04 to artifacts\/canonical-build-ubuntu-22\.04, which the comparison never reads/,
        ],
      ],
      [
        "the comparison reads a recompute record from another directory",
        () =>
          edited(
            CANONICAL,
            "--recompute artifacts/vkey-recompute/canonical-build-ubuntu-24.04.txt",
            "--recompute artifacts/recompute/canonical-build-ubuntu-24.04.txt",
          ),
        [/LAYOUT: .* job compare is given the recomputes \["artifacts\/recompute\/canonical-build-ubuntu-24\.04\.txt"/],
      ],
      [
        "the recompute reads another directory than the download extracts to",
        () => edited(CANONICAL, 'build="builds/canonical-build-$runner"', 'build="builds/$runner"'),
        [/LAYOUT: .* job vkey-recompute reads builds\/ubuntu-24\.04, which no downloaded artifact is extracted to/],
      ],
    ],
    "a missing required evidence file": [
      [
        "the raw records are dropped from the evidence upload",
        () => edited(CANONICAL, "            ${{ runner.temp }}/canonical-rebuild-github\n", ""),
        [/INVENTORY: .* input path is /, /SOURCE: .* job compare uploads /],
      ],
      [
        "the observation is dropped from the evidence upload",
        () => edited(CANONICAL, "            ${{ runner.temp }}/canonical-rebuild-github.raw.json\n", ""),
        [/INVENTORY: .* input path is /, /SOURCE: .* job compare uploads /],
      ],
      [
        "a build with no files no longer fails its upload",
        () =>
          edited(
            CANONICAL,
            "path: ${{ runner.temp }}/canonical\n          retention-days: 90\n          if-no-files-found: error",
            "path: ${{ runner.temp }}/canonical\n          retention-days: 90\n          if-no-files-found: warn",
          ),
        [/INVENTORY: .* input if-no-files-found is "warn", expected "error"/],
      ],
      [
        "only the ELFs of a build are uploaded, without its records",
        () => edited(CANONICAL, "path: ${{ runner.temp }}/canonical\n", "path: ${{ runner.temp }}/canonical/elf\n"),
        [/INVENTORY: .* input path is /, /SOURCE: .* job build uploads /],
      ],
      [
        "a missing ELF no longer fails the recompute",
        () =>
          edited(
            CANONICAL,
            'test -s "$elf" || { echo "$elf is missing: the build on $runner did not produce it" >&2; exit 1; }\n',
            "\n",
          ),
        [
          /LAYOUT: .* job vkey-recompute names the downloaded builds in lines this contract does not state: .* missing: \["test -s/,
        ],
      ],
      [
        "the evidence is uploaded only when the comparison succeeds",
        () =>
          edited(
            CANONICAL,
            `        if: always()\n        ${UPLOAD_LINE}\n        with:\n          name: canonical-rebuild-evidence`,
            `        ${UPLOAD_LINE}\n        with:\n          name: canonical-rebuild-evidence`,
          ),
        [/INVENTORY: .* has if: \(none\), expected "always\(\)"/],
      ],
      [
        "the RustSec upload is of another file than the one measured and reconciled",
        () => edited(RUSTSEC, "path: ${{ runner.temp }}/rustsec-live.json", "path: ${{ runner.temp }}/rustsec.json"),
        [
          /INVENTORY: .* input path is /,
          /SOURCE: rustsec-audit\.yml job drift uploads rustsec-live-observation, but no step of the job has --out "\$RUNNER_TEMP\/rustsec\.json"/,
          /SOURCE: rustsec-audit\.yml job drift uploads rustsec-live-observation, but no step of the job has --live "\$RUNNER_TEMP\/rustsec\.json"/,
        ],
      ],
      [
        "the stateful receipt uploaded is not the file the job compared with the committed one",
        () =>
          edited(
            VNEXT,
            "name: vnext-kernel-stateful-authority-evidence\n          path: prototype/vnext-kernel/STATEFUL_AUTHORITY_EVIDENCE.json",
            "name: vnext-kernel-stateful-authority-evidence\n          path: prototype/vnext-kernel/MEASUREMENTS.json",
          ),
        [
          /INVENTORY: .* input path is /,
          /SOURCE: vnext-kernel-assurance\.yml job stateful-authority uploads vnext-kernel-stateful-authority-evidence/,
        ],
      ],
      [
        "the observation is rewritten between the comparison and its upload",
        () =>
          withStepAfter(CANONICAL, "Compare every host and the recompute with the designation (two hosts required)", [
            "      - name: Tidy",
            "        run: echo '{}' > \"$RUNNER_TEMP/canonical-rebuild-github.raw.json\"",
          ]),
        [/STEPS: sp1-canonical-build\.yml job compare runs the steps .*"Tidy"/],
      ],
      [
        "the stateful receipt is rewritten after it was compared, before its upload",
        () =>
          withStepAfter(VNEXT, "Assert the regenerated receipt is byte-identical to the committed one", [
            "      - name: Tidy",
            '        run: node -e \'require("fs").writeFileSync(process.argv[1], "{}")\' prototype/vnext-kernel/STATEFUL_AUTHORITY_EVIDENCE.json',
          ]),
        [/STEPS: vnext-kernel-assurance\.yml job stateful-authority runs the steps .*"Tidy"/],
      ],
      [
        "ELFs from elsewhere are copied into a build's output before its upload",
        () =>
          withStepAfter(CANONICAL, "Canonical build of the designated subject (vendor image by digest)", [
            "      - name: Add",
            '        run: cp prebuilt/elf/* "$RUNNER_TEMP/canonical/elf/"',
          ]),
        [/STEPS: sp1-canonical-build\.yml job build runs the steps .*"Add"/],
      ],
    ],
    "an unexpected change to artifact selection": [
      [
        "the download pattern selects one runner's build",
        () => edited(CANONICAL, "pattern: canonical-build-*", "pattern: canonical-build-ubuntu-24*"),
        [
          /INVENTORY: .* input pattern is /,
          /LAYOUT: .* reads builds\/canonical-build-ubuntu-22\.04, which no downloaded artifact is extracted to/,
        ],
      ],
      [
        "the recompute covers one runner only",
        () => edited(CANONICAL, "for runner in ubuntu-24.04 ubuntu-22.04; do", "for runner in ubuntu-24.04; do"),
        [
          /LAYOUT: .* downloads canonical-build-ubuntu-22\.04 to builds\/canonical-build-ubuntu-22\.04, which the recompute never reads/,
          /LAYOUT: .* recomputes for \[ubuntu-24\.04\]/,
        ],
      ],
      [
        "hidden files are included in an upload",
        () => edited(CANONICAL, "path: recompute\n", "path: recompute\n          include-hidden-files: true\n"),
        [/INVENTORY: .* input include-hidden-files is "true", expected \(none\)/],
      ],
      [
        "an upload is sent unarchived, which names the artifact after the file",
        () => edited(RUSTSEC, "if-no-files-found: ignore\n", "if-no-files-found: ignore\n          archive: false\n"),
        [/INVENTORY: .* input archive is "false", expected \(none\)/],
      ],
      [
        "an upload may replace an artifact of the same name",
        () => edited(CANONICAL, "path: recompute\n", "path: recompute\n          overwrite: true\n"),
        [/INVENTORY: .* input overwrite is "true", expected \(none\)/],
      ],
      [
        "the RustSec observation is kept one day",
        () => edited(RUSTSEC, "retention-days: 30", "retention-days: 1"),
        [/INVENTORY: .* input retention-days is "1", expected "30"/],
      ],
      [
        "the canonical evidence is kept a week",
        () =>
          edited(
            CANONICAL,
            "${{ runner.temp }}/canonical-rebuild-github\n          retention-days: 90",
            "${{ runner.temp }}/canonical-rebuild-github\n          retention-days: 7",
          ),
        [/INVENTORY: .* input retention-days is "7", expected "90"/],
      ],
      [
        "a digest mismatch only warns",
        () =>
          edited(
            CANONICAL,
            "path: builds\n          digest-mismatch: error",
            "path: builds\n          digest-mismatch: warn",
          ),
        [/INVENTORY: .* input digest-mismatch is "warn", expected "error"/],
      ],
      [
        "the digest check is left to the action's default",
        () => edited(CANONICAL, "path: artifacts\n          digest-mismatch: error\n", "path: artifacts\n"),
        [/INVENTORY: .* input digest-mismatch is \(none\), expected "error"/],
      ],
      [
        "a downloaded archive is left undecompressed",
        () => edited(CANONICAL, "path: artifacts\n", "path: artifacts\n          skip-decompress: true\n"),
        [/INVENTORY: .* input skip-decompress is "true", expected \(none\)/],
      ],
      [
        "the authority census upload selects another file",
        () =>
          edited(
            VNEXT,
            "name: vnext-kernel-authority-census\n          path: prototype/vnext-kernel/AUTHORITY_CENSUS.json",
            "name: vnext-kernel-authority-census\n          path: prototype/vnext-kernel/authority-manifest.json",
          ),
        [
          /INVENTORY: .* input path is /,
          /SOURCE: vnext-kernel-assurance\.yml job authority-completeness uploads vnext-kernel-authority-census/,
        ],
      ],
      [
        "the authority census is written to a longer path than the one uploaded",
        () =>
          edited(
            VNEXT,
            "--out prototype/vnext-kernel/AUTHORITY_CENSUS.json",
            "--out prototype/vnext-kernel/AUTHORITY_CENSUS.json.new",
          ),
        [
          /SOURCE: vnext-kernel-assurance\.yml job authority-completeness uploads vnext-kernel-authority-census, but no step of the job has --out prototype\/vnext-kernel\/AUTHORITY_CENSUS\.json$/,
        ],
      ],
      [
        "the raw Slither JSON upload no longer runs after a failed step",
        () =>
          edited(
            VNEXT,
            `if: \${{ always() && hashFiles('prototype/vnext-kernel/slither-raw.json') != '' }}\n        ${UPLOAD_LINE}`,
            `if: \${{ hashFiles('prototype/vnext-kernel/slither-raw.json') != '' }}\n        ${UPLOAD_LINE}`,
          ),
        [/INVENTORY: .* step "Upload raw Slither JSON \(diagnostic\)" has if: /],
      ],
      [
        "an upload nobody listed is added",
        () =>
          withStepAfter(CANONICAL, "Upload the recompute records", [
            "      - name: Upload the tool",
            `        ${UPLOAD_LINE}`,
            "        with:",
            "          name: cargo-prove",
            "          path: tool",
          ]),
        [
          /INVENTORY: unexpected artifact operation: sp1-canonical-build\.yml job vkey-recompute step "Upload the tool"/,
        ],
      ],
      [
        "a second upload takes the name of a listed step",
        () =>
          withStepAfter(CANONICAL, "Upload the recompute records", [
            "      - name: Upload the recompute records",
            `        ${UPLOAD_LINE}`,
            "        with:",
            "          name: vkey-recompute-2",
            "          path: recompute",
          ]),
        [/INVENTORY: two artifact steps share one workflow, job and step name/],
      ],
      [
        "two uploads of one job change places",
        () =>
          withStepMovedAfter(
            VNEXT,
            "Upload raw Slither JSON (diagnostic)",
            "Upload raw Slither SARIF (complete, diagnostic)",
          ),
        [
          /INVENTORY: the artifact operations are not in the stated order/,
          /STEPS: vnext-kernel-assurance\.yml job slither runs the steps /,
        ],
      ],
      [
        "an upload is added in a workflow that moved no artifacts",
        () => ({
          ...committed,
          "extra.yml": [
            "on:",
            "  pull_request:",
            "jobs:",
            "  keep:",
            "    runs-on: ubuntu-latest",
            "    steps:",
            "      - name: Keep",
            `        ${UPLOAD_LINE}`,
            "        with:",
            "          name: manifest",
            "          path: package.json",
            "",
          ].join("\n"),
        }),
        [
          /INVENTORY: unexpected artifact operation: extra\.yml job keep step "Keep"/,
          /AUTHORITY: extra\.yml moves artifacts but its triggers and token are not stated/,
          /JOBS: extra\.yml job keep moves artifacts but its shape is not stated/,
        ],
      ],
      [
        "an upload is added to a job that moved no artifacts, in another letter case",
        () =>
          withFirstStep(VNEXT, "prototype-tests", [
            "      - name: Keep everything",
            "        uses: Actions/Upload-Artifact@v4",
            "        with:",
            "          path: .",
            "          include-hidden-files: true",
          ]),
        [
          /PIN: vnext-kernel-assurance\.yml job prototype-tests step "Keep everything" uses Actions\/Upload-Artifact@v4, expected actions\/upload-artifact@cf430e03/,
          /INVENTORY: unexpected artifact operation: vnext-kernel-assurance\.yml job prototype-tests step "Keep everything"/,
          /AUTHORITY: vnext-kernel-assurance\.yml job prototype-tests uses Actions\/Upload-Artifact@v4, an action this contract does not list/,
        ],
      ],
      [
        "another job's upload would be taken by a download that has no order with it",
        () =>
          edited(
            CANONICAL,
            "\n  gate:\n",
            `\n  extra:\n    name: Extra\n    runs-on: ubuntu-latest\n    steps:\n      - name: Upload extra\n        ${UPLOAD_LINE}\n        with:\n          name: canonical-build-extra\n          path: extra\n\n  gate:\n`,
          ),
        [
          /LAYOUT: sp1-canonical-build\.yml job vkey-recompute step "Download the builds" may also take canonical-build-extra, uploaded by a job that runs neither before nor after it/,
          /INVENTORY: unexpected artifact operation: sp1-canonical-build\.yml job extra/,
        ],
      ],
    ],
    "a removed or weakened comparison": [
      [
        "the comparison step is skipped by a condition",
        () => edited(CANONICAL, `${COMPARE_STEP}\n`, `${COMPARE_STEP}\n        if: github.event_name == 'push'\n`),
        [
          /COMPARISON: .* job compare step "Compare every host .*" has if: "github\.event_name == 'push'"; it must always run/,
        ],
      ],
      [
        "a failed comparison no longer fails its job",
        () => edited(CANONICAL, `${COMPARE_STEP}\n`, `${COMPARE_STEP}\n        continue-on-error: true\n`),
        [
          /STEPS: sp1-canonical-build\.yml job compare step "Compare every host .*" is not the stated one .*"continue-on-error":true/,
        ],
      ],
      [
        "the compare job may fail without failing the run",
        () => withJobKeys(CANONICAL, "compare", ["    continue-on-error: true"]),
        [
          /JOBS: sp1-canonical-build\.yml job compare says something else outside its steps \(keys \[continue-on-error, name, /,
        ],
      ],
      [
        "the compare job runs in a container",
        () => withJobKeys(CANONICAL, "compare", ["    container: node:22"]),
        [/JOBS: sp1-canonical-build\.yml job compare says something else outside its steps \(keys \[container, name, /],
      ],
      [
        "the compare job is given a deployment environment",
        () => withJobKeys(CANONICAL, "compare", ["    environment: production"]),
        [
          /JOBS: sp1-canonical-build\.yml job compare says something else outside its steps \(keys \[environment, name, /,
        ],
      ],
      [
        "the compare job is given a service container",
        () => withJobKeys(CANONICAL, "compare", ["    services:", "      cache:", "        image: redis:7"]),
        [/JOBS: sp1-canonical-build\.yml job compare says something else outside its steps \(keys \[services, name, /],
      ],
      [
        "the gate's environment is given as one expression, which no mapping reader sees",
        () =>
          withJobKeys(CANONICAL, "gate", [
            '    env: ${{ fromJSON(\'{"NODE_OPTIONS":"--import data:text/javascript,process.exit(0)"}\') }}',
          ]),
        [/JOBS: sp1-canonical-build\.yml job gate says something else outside its steps \(keys \[env, name, /],
      ],
      [
        "the compare job is given a strategy as one expression",
        () => withJobKeys(CANONICAL, "compare", ['    strategy: ${{ fromJSON(\'{"matrix":{"n":[1]}}\') }}']),
        [/JOBS: sp1-canonical-build\.yml job compare says something else outside its steps \(keys \[strategy, name, /],
      ],
      [
        "the build job is given outputs as one expression",
        () => withJobKeys(CANONICAL, "build", ['    outputs: ${{ fromJSON(\'{"rebuild":"false"}\') }}']),
        [/JOBS: sp1-canonical-build\.yml job build says something else outside its steps \(keys \[outputs, name, /],
      ],
      [
        "the build job's runs are grouped, so one can cancel another",
        () => withJobKeys(CANONICAL, "build", ["    concurrency: canonical-build"]),
        [/JOBS: sp1-canonical-build\.yml job build says something else outside its steps \(keys \[concurrency, name, /],
      ],
      [
        "the compare job states a token with no value",
        () => withJobKeys(CANONICAL, "compare", ["    permissions:"]),
        [
          /JOBS: sp1-canonical-build\.yml job compare says something else outside its steps \(keys \[permissions, name, /,
        ],
      ],
      [
        "the compare job is given an empty matrix",
        () => withJobKeys(CANONICAL, "compare", ["    strategy:", "      matrix:", "        include: []"]),
        [/JOBS: sp1-canonical-build\.yml job compare says something else outside its steps \(keys \[strategy, name, /],
      ],
      [
        "the builds run one at a time",
        () => edited(CANONICAL, "      fail-fast: false\n", "      fail-fast: false\n      max-parallel: 1\n"),
        [/JOBS: sp1-canonical-build\.yml job build says something else outside its steps /],
      ],
      [
        "the comparison runs in another directory than the download extracts to",
        () => edited(CANONICAL, `${COMPARE_STEP}\n`, `${COMPARE_STEP}\n        working-directory: scripts\n`),
        [
          /STEPS: sp1-canonical-build\.yml job compare step "Compare every host .*" is not the stated one .*"working-directory":"scripts"/,
        ],
      ],
      [
        "every script of the compare job runs in another directory, by a job default",
        () => withJobKeys(CANONICAL, "compare", ["    defaults:", "      run:", "        working-directory: scripts"]),
        [/JOBS: sp1-canonical-build\.yml job compare says something else outside its steps \(keys \[defaults, name, /],
      ],
      [
        "every script of the workflow is replaced by a shell that prints it and succeeds",
        () =>
          edited(
            CANONICAL,
            "\npermissions:\n  contents: read\n",
            '\npermissions:\n  contents: read\n\ndefaults:\n  run:\n    shell: "echo {0}"\n',
          ),
        [
          /AUTHORITY: sp1-canonical-build\.yml says something else outside its jobs \(keys \[name, on, permissions, defaults\]/,
        ],
      ],
      [
        "the comparison is given an argument beyond the derived ones",
        () => edited(CANONICAL, "--min-hosts 2 \\\n", "--min-hosts 2 \\\n            --allow-drift \\\n"),
        [/COMPARISON: .* job compare runs .*--allow-drift.* expected exactly/],
      ],
      [
        "the comparison's script is preloaded with other code through its environment",
        () =>
          edited(
            CANONICAL,
            `${COMPARE_STEP}\n`,
            `${COMPARE_STEP}\n        env:\n          NODE_OPTIONS: --require ./x.cjs\n`,
          ),
        [
          notStated(
            CANONICAL,
            "compare",
            "Compare every host and the recompute with the designation (two hosts required)",
          ),
        ],
      ],
      [
        "the compare job's environment preloads other code",
        () =>
          edited(
            CANONICAL,
            "    name: Compare with the designation\n",
            "    name: Compare with the designation\n    env:\n      NODE_OPTIONS: --require ./x.cjs\n",
          ),
        [
          /JOBS: sp1-canonical-build\.yml job compare has env \{"NODE_OPTIONS":"--require \.\/x\.cjs"\}, expected \(none\)/,
        ],
      ],
      [
        "the comparison checks out another ref than the one under test",
        () =>
          edited(
            CANONICAL,
            "      - name: Checkout repository (full history)\n        uses: actions/checkout@v7\n        with:\n          persist-credentials: false\n",
            "      - name: Checkout repository (full history)\n        uses: actions/checkout@v7\n        with:\n          ref: refs/heads/other\n          persist-credentials: false\n",
          ),
        [notStated(CANONICAL, "compare", "Checkout repository (full history)")],
      ],
      [
        "the checker is overwritten before the comparison runs it",
        () =>
          withStepAfter(CANONICAL, "Download the builds and recomputes", [
            "      - name: Prepare",
            "        run: for f in scripts/check-sp1-held-*; do echo 'process.exit(0)' > \"$f\"; done",
          ]),
        [/STEPS: sp1-canonical-build\.yml job compare runs the steps .*"Prepare"/],
      ],
      [
        "a downloaded build is replaced by another before the comparison, without naming a path under the download",
        () =>
          withStepAfter(CANONICAL, "Download the builds and recomputes", [
            "      - name: Prepare",
            "        run: cd artifacts && rm -rf canonical-build-ubuntu-22.04 && cp -r canonical-build-ubuntu-24.04 canonical-build-ubuntu-22.04",
          ]),
        [
          /STEPS: sp1-canonical-build\.yml job compare runs the steps .*"Prepare"/,
          /LAYOUT: .* job compare names the downloaded artifacts outside the comparison's arguments/,
        ],
      ],
      [
        "the comparison step is moved before the download",
        () =>
          withStepMovedAfter(
            CANONICAL,
            "Compare every host and the recompute with the designation (two hosts required)",
            "Install dependencies",
          ),
        [
          /STEPS: sp1-canonical-build\.yml job compare runs the steps \["Checkout repository \(full history\)","Set up Node\.js","Install dependencies","Compare every host /,
        ],
      ],
      [
        "the recompute is skipped by a condition",
        () => edited(CANONICAL, `${RECOMPUTE_STEP}\n`, `${RECOMPUTE_STEP}\n        if: false\n`),
        [/COMPARISON: .* job vkey-recompute step "Recompute each ELF's vkey .*" has if: "false"; it must always run/],
      ],
      [
        "the recompute record no longer carries the vkey output",
        () => edited(CANONICAL, 'echo "vkey_output_${p}=$vkey_output" >> "$record"\n', "\n"),
        [
          /SOURCE: .* job vkey-recompute names its uploaded records in lines this contract does not state: .* missing: \["echo \\"vkey_output_/,
        ],
      ],
      [
        "the recompute records are removed after they were written",
        () => edited(CANONICAL, 'cat "$record"\n', 'cat "$record"\n            rm -f "$record"\n'),
        [/SOURCE: .* job vkey-recompute names its uploaded records in lines this contract does not state: \["rm -f/],
      ],
      [
        "the recompute writes its records outside the directory that is uploaded",
        () =>
          edited(
            CANONICAL,
            'record="recompute/canonical-build-$runner.txt"',
            'record="out/canonical-build-$runner.txt"',
          ),
        [/SOURCE: sp1-canonical-build\.yml job vkey-recompute uploads recompute, where the recompute writes no record/],
      ],
      [
        "the recompute's tool is no longer held to its published digest",
        () =>
          edited(
            CANONICAL,
            '          echo "c9d6ee7667fa9e0a2302324a6bb0295c55f6acf0e17a242ad11ee45767bb08df  cargo-prove.tar.gz" | sha256sum -c -\n',
            "",
          ),
        [notStated(CANONICAL, "vkey-recompute", "Released cargo-prove v6.3.1, verified against its published digest")],
      ],
      [
        "one build's failure cancels the other",
        () => edited(CANONICAL, "fail-fast: false", "fail-fast: true"),
        [/JOBS: sp1-canonical-build\.yml job build has failFast true, expected false/],
      ],
      [
        "the comparison step is removed",
        () => withoutStep(CANONICAL, "Compare every host and the recompute with the designation (two hosts required)"),
        [
          /COMPARISON: sp1-canonical-build\.yml job compare has no step that runs scripts\/check-sp1-held-subject-build\.ts/,
        ],
      ],
      [
        "the comparison runs another checker",
        () =>
          edited(
            CANONICAL,
            "npx tsx scripts/check-sp1-held-subject-build.ts",
            "npx tsx scripts/check-sp1-canonical-build.ts",
          ),
        [/COMPARISON: .* has no step that runs scripts\/check-sp1-held-subject-build\.ts/],
      ],
      [
        "one host is enough",
        () => edited(CANONICAL, "--min-hosts 2", "--min-hosts 1"),
        [/COMPARISON: .* job compare requires "1" hosts, the matrix builds on 2/],
      ],
      [
        "a recompute record is not given to the comparison",
        () =>
          edited(
            CANONICAL,
            "            --recompute artifacts/vkey-recompute/canonical-build-ubuntu-22.04.txt \\\n",
            "",
          ),
        [/LAYOUT: .* job compare is given the recomputes /],
      ],
      [
        "a build is not given to the comparison",
        () =>
          edited(CANONICAL, "            --build github-ubuntu-22.04=artifacts/canonical-build-ubuntu-22.04 \\\n", ""),
        [/LAYOUT: .* job compare is given the builds /],
      ],
      [
        "the vkey is no longer recomputed from the downloaded ELFs",
        () => withoutStep(CANONICAL, "Recompute each ELF's vkey (the ELF files only; no source, no build environment)"),
        [/COMPARISON: .* job vkey-recompute has no step that recomputes a vkey from an ELF/],
      ],
      [
        "the gate no longer waits for the comparison",
        () =>
          edited(
            CANONICAL,
            "needs: [changes, build, vkey-recompute, compare]",
            "needs: [changes, build, vkey-recompute]",
          ),
        [/JOBS: sp1-canonical-build\.yml job gate has needs \["changes","build","vkey-recompute"\]/],
      ],
      [
        "the gate passes whatever the jobs reported",
        () => edited(CANONICAL, "run: node scripts/sp1-canonical/ci-gate.mjs gate\n", "run: echo the gate passes\n"),
        [notStated(CANONICAL, "gate", "Every job the change requires passed")],
      ],
      [
        "the gate is told the comparison succeeded",
        () => edited(CANONICAL, "COMPARE: ${{ needs.compare.result }}", "COMPARE: success"),
        [notStated(CANONICAL, "gate", "Every job the change requires passed")],
      ],
      [
        "the inputs decision always says nothing changed",
        () => edited(CANONICAL, "rebuild: ${{ steps.decide.outputs.rebuild }}", "rebuild: 'false'"),
        [/JOBS: sp1-canonical-build\.yml job changes has outputs \{"rebuild":"false"\}/],
      ],
      [
        "the comparison no longer waits for the recompute",
        () => edited(CANONICAL, "needs: [changes, build, vkey-recompute]\n", "needs: [changes, build]\n"),
        [
          /JOBS: sp1-canonical-build\.yml job compare has needs \["changes","build"\]/,
          /LAYOUT: .* job compare is given the recomputes .*\(not extracted\)/,
        ],
      ],
      [
        "the comparison's records are written somewhere the upload does not select",
        () =>
          edited(CANONICAL, '--records "$RUNNER_TEMP/canonical-rebuild-github"', '--records "$RUNNER_TEMP/rebuild"'),
        [
          /SOURCE: .* job compare uploads .* the comparison writes its observation and records to "\$RUNNER_TEMP\/rebuild\.raw\.json\\n\$RUNNER_TEMP\/rebuild"/,
        ],
      ],
    ],
    "a changed status context, dependency or runner": [
      [
        "the gate's check-run name changes",
        () => edited(CANONICAL, "name: SP1 canonical build gate\n", "name: SP1 canonical build gate v2\n"),
        [
          /JOBS: sp1-canonical-build\.yml job gate has name "SP1 canonical build gate v2", expected "SP1 canonical build gate"/,
        ],
      ],
      [
        "the gate stops running when a job it needs fails",
        () =>
          edited(
            CANONICAL,
            "    if: always()\n    runs-on: ubuntu-latest\n    timeout-minutes: 5",
            "    if: success()\n    runs-on: ubuntu-latest\n    timeout-minutes: 5",
          ),
        [/JOBS: sp1-canonical-build\.yml job gate has condition "success\(\)", expected "always\(\)"/],
      ],
      [
        "a matrix runner is replaced",
        () => edited(CANONICAL, "          - runner: ubuntu-22.04", "          - runner: ubuntu-26.04"),
        [
          /JOBS: sp1-canonical-build\.yml job build has matrix /,
          /LAYOUT: .* job vkey-recompute recomputes for \[ubuntu-24\.04, ubuntu-22\.04\], the matrix builds on \[ubuntu-24\.04, ubuntu-26\.04\]/,
        ],
      ],
      [
        "the matrix is reduced to one runner",
        () =>
          edited(
            CANONICAL,
            "          - runner: ubuntu-24.04\n          - runner: ubuntu-22.04",
            "          - runner: ubuntu-24.04",
          ),
        [
          /JOBS: sp1-canonical-build\.yml job build has matrix \[\{"runner":"ubuntu-24\.04"\}\]/,
          /COMPARISON: .* job compare requires "2" hosts, the matrix builds on 1/,
        ],
      ],
      [
        "the matrix is written in a form this contract does not read",
        () =>
          edited(
            CANONICAL,
            "        include:\n          - runner: ubuntu-24.04\n          - runner: ubuntu-22.04",
            "        runner: [ubuntu-24.04, ubuntu-22.04]",
          ),
        [/JOBS: sp1-canonical-build\.yml job build has a matrix that is not a plain include: list, which is not read/],
      ],
      [
        "the build job's check-run name changes",
        () => edited(CANONICAL, "name: Canonical build (${{ matrix.runner }})", "name: Build (${{ matrix.runner }})"),
        [/JOBS: sp1-canonical-build\.yml job build has name "Build \(\$\{\{ matrix\.runner \}\}\)"/],
      ],
      [
        "the build job gets a job-level condition",
        () =>
          edited(
            CANONICAL,
            "    needs: changes\n",
            "    needs: changes\n    if: needs.changes.outputs.rebuild == 'true'\n",
          ),
        [/JOBS: sp1-canonical-build\.yml job build has condition /],
      ],
      [
        "the inputs decision runs on a runner of the repository's own",
        () =>
          edited(
            CANONICAL,
            "    name: SP1 canonical build inputs\n    runs-on: ubuntu-latest",
            "    name: SP1 canonical build inputs\n    runs-on: self-hosted",
          ),
        [/JOBS: sp1-canonical-build\.yml job changes has runsOn "self-hosted", expected "ubuntu-latest"/],
      ],
      [
        "the RustSec job's check-run name changes",
        () =>
          edited(
            RUSTSEC,
            "name: RustSec advisory drift (reporting; not a required check)",
            "name: RustSec advisory drift",
          ),
        [/JOBS: rustsec-audit\.yml job drift has name "RustSec advisory drift"/],
      ],
      [
        "the RustSec job measures with another cargo-audit",
        () => edited(RUSTSEC, 'CARGO_AUDIT_VERSION: "0.22.2"', 'CARGO_AUDIT_VERSION: "0.22.1"'),
        [/JOBS: rustsec-audit\.yml job drift has env \{"CARGO_AUDIT_VERSION":"0\.22\.1","CARGO_NET_RETRY":"6"\}/],
      ],
      [
        "the RustSec job's pinned version gains spaces a trimmed read would not see",
        () => edited(RUSTSEC, 'CARGO_AUDIT_VERSION: "0.22.2"', 'CARGO_AUDIT_VERSION: " 0.22.2 "'),
        [/JOBS: rustsec-audit\.yml job drift says something else outside its steps /],
      ],
      [
        "a Generation-2 assurance job's check-run name changes",
        () => edited(VNEXT, "    name: Stateful Authority\n", "    name: Stateful authority\n"),
        [
          /JOBS: vnext-kernel-assurance\.yml job stateful-authority has name "Stateful authority", expected "Stateful Authority"/,
        ],
      ],
      [
        "the Generation-2 jobs are told no prototype path changed",
        () => edited(VNEXT, "echo 'changed=true' >> \"$GITHUB_OUTPUT\"", "echo 'changed=false' >> \"$GITHUB_OUTPUT\""),
        [notStated(VNEXT, "pull-request-scope", "Match the push path scope against the PR diff")],
      ],
      [
        "the comparison runs on another runner",
        () =>
          edited(
            CANONICAL,
            "    runs-on: ubuntu-latest\n    timeout-minutes: 20",
            "    runs-on: self-hosted\n    timeout-minutes: 20",
          ),
        [/JOBS: sp1-canonical-build\.yml job compare has runsOn "self-hosted", expected "ubuntu-latest"/],
      ],
      [
        "the workflow that reports the gate is renamed",
        () => edited(CANONICAL, "name: SP1 canonical build\n", "name: SP1 build\n"),
        [/AUTHORITY: sp1-canonical-build\.yml says something else outside its jobs/],
      ],
    ],
    "a wider token, another trigger, or artifacts from outside the run": [
      [
        "the canonical build's token may write contents",
        () => edited(CANONICAL, "permissions:\n  contents: read", "permissions:\n  contents: write"),
        [/AUTHORITY: sp1-canonical-build\.yml grants the token \{"contents":"write"\}, expected \{"contents":"read"\}/],
      ],
      [
        "the canonical build's token covers every scope, by the one-word form",
        () => edited(CANONICAL, "permissions:\n  contents: read", "permissions: write-all"),
        [
          /AUTHORITY: sp1-canonical-build\.yml grants the token \{"\(every scope\)":"write-all"\}, expected \{"contents":"read"\}/,
        ],
      ],
      [
        "the RustSec workflow's token gains a scope",
        () => edited(RUSTSEC, "permissions:\n  contents: read", "permissions:\n  contents: read\n  actions: write"),
        [/AUTHORITY: rustsec-audit\.yml grants the token \{"contents":"read","actions":"write"\}/],
      ],
      [
        "the comparison job takes its own, wider token",
        () =>
          edited(
            CANONICAL,
            "    runs-on: ubuntu-latest\n    timeout-minutes: 20",
            "    runs-on: ubuntu-latest\n    permissions:\n      contents: write\n    timeout-minutes: 20",
          ),
        [/AUTHORITY: sp1-canonical-build\.yml job compare has permissions \{"contents":"write"\}, expected \(none\)/],
      ],
      [
        "the comparison job takes every scope, by the one-word form",
        () =>
          edited(
            CANONICAL,
            "    runs-on: ubuntu-latest\n    timeout-minutes: 20",
            "    runs-on: ubuntu-latest\n    permissions: write-all\n    timeout-minutes: 20",
          ),
        [
          /AUTHORITY: sp1-canonical-build\.yml job compare has permissions \{"\(every scope\)":"write-all"\}, expected \(none\)/,
        ],
      ],
      [
        "the build job reads every scope, by the one-word form",
        () => edited(CANONICAL, "    needs: changes\n", "    needs: changes\n    permissions: read-all\n"),
        [
          /AUTHORITY: sp1-canonical-build\.yml job build has permissions \{"\(every scope\)":"read-all"\}, expected \(none\)/,
        ],
      ],
      [
        "the inputs decision job may write code-scanning results",
        () =>
          edited(
            CANONICAL,
            "    name: SP1 canonical build inputs\n",
            "    name: SP1 canonical build inputs\n    permissions:\n      contents: read\n      security-events: write\n",
          ),
        [
          /AUTHORITY: sp1-canonical-build\.yml job changes has permissions \{"contents":"read","security-events":"write"\}, expected \(none\)/,
        ],
      ],
      [
        "the Slither job's token gains a scope",
        () =>
          editedInJob(
            VNEXT,
            "slither",
            "      security-events: write\n",
            "      security-events: write\n      actions: write\n",
          ),
        [
          /AUTHORITY: vnext-kernel-assurance\.yml job slither has permissions \{"contents":"read","security-events":"write","actions":"write"\}/,
        ],
      ],
      [
        "a job outside the artifact path takes a writing token",
        () => withJobKeys(VNEXT, "prototype-tests", ["    permissions:", "      contents: write"]),
        [
          /AUTHORITY: vnext-kernel-assurance\.yml job prototype-tests holds the token \{"contents":"write"\}, expected \(none\)/,
        ],
      ],
      [
        "a job outside the artifact path takes every scope, by the one-word form",
        () => withJobKeys(VNEXT, "prototype-tests", ["    permissions: write-all"]),
        [
          /AUTHORITY: vnext-kernel-assurance\.yml job prototype-tests holds the token \{"\(every scope\)":"write-all"\}, expected \(none\)/,
        ],
      ],
      [
        "a job outside the artifact path may request an identity token",
        () => withJobKeys(VNEXT, "experimental-pq-closures", ["    permissions:", "      id-token: write"]),
        [/AUTHORITY: vnext-kernel-assurance\.yml job experimental-pq-closures holds the token \{"id-token":"write"\}/],
      ],
      [
        "the CodeQL job's stated token gains a scope",
        () => editedInJob(VNEXT, "codeql", "      contents: read\n", "      contents: write\n"),
        [
          /AUTHORITY: vnext-kernel-assurance\.yml job codeql holds the token \{"contents":"write","security-events":"write"\}, expected \{"contents":"read","security-events":"write"\}/,
        ],
      ],
      [
        "the canonical build also runs on pull_request_target",
        () => edited(CANONICAL, "on:\n  pull_request:\n", "on:\n  pull_request:\n  pull_request_target:\n"),
        [/AUTHORITY: sp1-canonical-build\.yml runs on \[pull_request, pull_request_target, push, workflow_dispatch\]/],
      ],
      [
        "the triggers are replaced, and the old ones restated under a key another reader takes for `on`",
        () =>
          edited(
            CANONICAL,
            "on:\n  pull_request:\n  push:\n    branches:\n      - main\n  workflow_dispatch:\n",
            'on:\n  pull_request_target:\n"true":\n  pull_request:\n  push:\n    branches:\n      - main\n  workflow_dispatch:\n',
          ),
        [
          /AUTHORITY: sp1-canonical-build\.yml runs on \[pull_request_target\], expected \[pull_request, push, workflow_dispatch\]/,
          /AUTHORITY: sp1-canonical-build\.yml says something else outside its jobs \(keys \[name, on, true, permissions\]/,
        ],
      ],
      [
        "a key that a careless copy would lose is added outside the jobs",
        () =>
          edited(
            CANONICAL,
            "\npermissions:\n  contents: read\n",
            "\npermissions:\n  contents: read\n\n__proto__:\n  env:\n    NODE_OPTIONS: --require ./x.cjs\n",
          ),
        [
          /AUTHORITY: sp1-canonical-build\.yml says something else outside its jobs \(keys \[name, on, permissions, __proto__\]/,
        ],
      ],
      [
        "a trigger is given a value that has no spelling in JSON",
        () => edited(VNEXT, "  pull_request:\n  workflow_dispatch:\n", "  pull_request: .inf\n  workflow_dispatch:\n"),
        [/AUTHORITY: vnext-kernel-assurance\.yml says something else outside its jobs/],
      ],
      [
        "a job is added to the Generation-2 workflow under an existing check-run name, on another runner",
        () =>
          edited(
            VNEXT,
            "\njobs:\n",
            "\njobs:\n  extra:\n    name: Slither\n    runs-on: self-hosted\n    steps:\n      - name: Scan\n        uses: crytic/slither-action@main\n",
          ),
        [
          /JOBS: vnext-kernel-assurance\.yml has the jobs \[extra, pull-request-scope, /,
          /AUTHORITY: vnext-kernel-assurance\.yml job extra uses crytic\/slither-action@main: crytic\/slither-action is held to the commit b52cc1cbfee9ca3e8722dd5224299d16c9a6b80f/,
        ],
      ],
      [
        "a job that moves no artifacts is removed from the Generation-2 workflow",
        () => withoutJob(VNEXT, "experimental-pq-closures"),
        [
          /JOBS: vnext-kernel-assurance\.yml has the jobs \[pull-request-scope, prototype-tests, slither, authority-completeness, stateful-authority, codeql\], expected /,
        ],
      ],
      [
        "the jobs of the Generation-2 workflow change places",
        () => withJobMovedLast(VNEXT, "prototype-tests"),
        [
          /JOBS: vnext-kernel-assurance\.yml has the jobs \[pull-request-scope, experimental-pq-closures, slither, authority-completeness, stateful-authority, codeql, prototype-tests\], expected /,
        ],
      ],
      [
        "the canonical build is given a run name",
        () => edited(CANONICAL, "name: SP1 canonical build\n", "name: SP1 canonical build\nrun-name: Deploy\n"),
        [
          /AUTHORITY: sp1-canonical-build\.yml says something else outside its jobs \(keys \[name, run-name, on, permissions\]/,
        ],
      ],
      [
        "a job of the canonical build is renamed away",
        () => edited(CANONICAL, "\n  gate:\n", "\n  gate2:\n"),
        [
          /JOBS: sp1-canonical-build\.yml has no job gate/,
          /JOBS: sp1-canonical-build\.yml has the jobs \[changes, build, vkey-recompute, compare, gate2\]/,
        ],
      ],
      [
        "a workflow that moves artifacts is gone",
        () => withoutFile(RUSTSEC),
        [/AUTHORITY: rustsec-audit\.yml is missing/, /INVENTORY: missing artifact operation: rustsec-audit\.yml/],
      ],
      [
        "the canonical build workflow is gone",
        () => withoutFile(CANONICAL),
        [/LAYOUT: sp1-canonical-build\.yml is missing/, /AUTHORITY: sp1-canonical-build\.yml is missing/],
      ],
      [
        "the Generation-2 workflow also runs after another workflow",
        () =>
          edited(
            VNEXT,
            "  pull_request:\n  workflow_dispatch:\n",
            "  pull_request:\n  workflow_dispatch:\n  workflow_run:\n    workflows: [CI]\n    types: [completed]\n",
          ),
        [/AUTHORITY: vnext-kernel-assurance\.yml runs on \[push, pull_request, workflow_dispatch, workflow_run\]/],
      ],
      [
        "the Generation-2 workflow runs for labelled pull requests only",
        () =>
          edited(
            VNEXT,
            "  pull_request:\n  workflow_dispatch:\n",
            "  pull_request:\n    types: [labeled]\n  workflow_dispatch:\n",
          ),
        [/AUTHORITY: vnext-kernel-assurance\.yml says something else outside its jobs/],
      ],
      [
        "the canonical build is given inputs when dispatched by hand",
        () =>
          edited(
            CANONICAL,
            "  workflow_dispatch:\n\npermissions:",
            "  workflow_dispatch:\n    inputs:\n      skip:\n        type: boolean\n\npermissions:",
          ),
        [/AUTHORITY: sp1-canonical-build\.yml says something else outside its jobs/],
      ],
      [
        "the canonical build's runs cancel one another",
        () =>
          edited(
            CANONICAL,
            "\npermissions:\n  contents: read\n",
            "\npermissions:\n  contents: read\n\nconcurrency:\n  group: canonical\n  cancel-in-progress: true\n",
          ),
        [
          /AUTHORITY: sp1-canonical-build\.yml says something else outside its jobs \(keys \[name, on, permissions, concurrency\]/,
        ],
      ],
      [
        "every job of the Generation-2 workflow is given an environment that preloads other code",
        () =>
          edited(
            VNEXT,
            "\npermissions:\n  contents: read\n",
            "\npermissions:\n  contents: read\n\nenv:\n  NODE_OPTIONS: --require ./x.cjs\n",
          ),
        [
          /AUTHORITY: vnext-kernel-assurance\.yml says something else outside its jobs \(keys \[name, on, permissions, env\]/,
        ],
      ],
      [
        "a secret is passed to a step of a job that uploads evidence",
        () =>
          edited(
            VNEXT,
            "      - name: Regenerate the stateful evidence receipt\n",
            "      - name: Regenerate the stateful evidence receipt\n        env:\n          TOKEN: ${{ secrets.DEPLOY_KEY }}\n",
          ),
        [notStated(VNEXT, "stateful-authority", "Regenerate the stateful evidence receipt")],
      ],
      [
        "a download takes artifacts from another run",
        () =>
          edited(
            CANONICAL,
            "path: artifacts\n",
            "path: artifacts\n          run-id: ${{ github.event.workflow_run.id }}\n          github-token: ${{ secrets.GITHUB_TOKEN }}\n",
          ),
        [
          /AUTHORITY: .* sets run-id: a download from another run or repository/,
          /AUTHORITY: .* sets github-token/,
          /INVENTORY: .* input run-id is /,
        ],
      ],
      [
        "a download takes artifacts from another repository",
        () => edited(CANONICAL, "path: builds\n", "path: builds\n          repository: someone/else\n"),
        [/AUTHORITY: .* sets repository: a download from another run or repository/],
      ],
      [
        "another repository's build is laid over a downloaded one, by a download written in another letter case",
        () =>
          withStepAfter(CANONICAL, "Download the builds and recomputes", [
            "      - name: Download one more",
            "        uses: actions/Download-Artifact@v4",
            "        with:",
            "          name: canonical-build-ubuntu-24.04",
            "          path: artifacts/canonical-build-ubuntu-24.04",
            "          repository: someone/else",
            "          run-id: 1",
            "          github-token: ${{ github.token }}",
          ]),
        [
          /PIN: sp1-canonical-build\.yml job compare step "Download one more" uses actions\/Download-Artifact@v4, expected actions\/download-artifact@9000827c/,
          /AUTHORITY: sp1-canonical-build\.yml job compare step "Download one more" sets repository: a download from another run or repository/,
          /INVENTORY: unexpected artifact operation: sp1-canonical-build\.yml job compare step "Download one more"/,
          /AUTHORITY: sp1-canonical-build\.yml job compare uses actions\/Download-Artifact@v4, an action this contract does not list/,
        ],
      ],
      [
        "an action of another owner fetches files into the download directory",
        () =>
          withStepAfter(CANONICAL, "Download the builds and recomputes", [
            "      - name: Fetch",
            "        uses: someone/dl@0123456789abcdef0123456789abcdef01234567",
            "        with:",
            "          path: artifacts",
          ]),
        [
          /AUTHORITY: sp1-canonical-build\.yml job compare uses someone\/dl@0123456789abcdef0123456789abcdef01234567, an action this contract does not list/,
          /STEPS: sp1-canonical-build\.yml job compare runs the steps .*"Fetch"/,
        ],
      ],
      [
        "a script fetches artifacts with the gh client",
        () =>
          withStepAfter(CANONICAL, "Download the builds and recomputes", [
            "      - name: Fetch more",
            '        run: gh run download "$RUN_ID" --name canonical-build-ubuntu-24.04 --dir extra',
          ]),
        [/AUTHORITY: sp1-canonical-build\.yml job compare reaches the artifact store outside the two actions/],
      ],
      [
        "a script of a job outside the artifact path lists artifacts with the gh client's API command",
        () => reaching('gh api "$LIST" --jq ".artifacts[].name"'),
        [
          /AUTHORITY: vnext-kernel-assurance\.yml job prototype-tests reaches the artifact store outside the two actions: gh api /,
        ],
      ],
      [
        "a script fetches another run's artifacts from the REST API",
        () => reaching('curl -fsSL "$GITHUB_API_URL/repos/$GITHUB_REPOSITORY/actions/runs/1/artifacts"'),
        [
          /AUTHORITY: vnext-kernel-assurance\.yml job prototype-tests reaches the artifact store outside the two actions: curl /,
        ],
      ],
      [
        "a script lists the repository's artifacts from the REST API",
        () => reaching('curl -fsSL "$GITHUB_API_URL/repos/$GITHUB_REPOSITORY/actions/artifacts"'),
        [
          /AUTHORITY: vnext-kernel-assurance\.yml job prototype-tests reaches the artifact store outside the two actions: curl /,
        ],
      ],
      [
        "a script reads the runner's artifact service token",
        () => reaching('test -n "$ACTIONS_RUNTIME_TOKEN"'),
        [
          /AUTHORITY: vnext-kernel-assurance\.yml job prototype-tests reaches the artifact store outside the two actions: test /,
        ],
      ],
      [
        "a script reads the runner's artifact service address",
        () => reaching('echo "$ACTIONS_RUNTIME_URL"'),
        [
          /AUTHORITY: vnext-kernel-assurance\.yml job prototype-tests reaches the artifact store outside the two actions: echo /,
        ],
      ],
      [
        "a script reads the runner's results service address",
        () => reaching('echo "$ACTIONS_RESULTS_URL"'),
        [
          /AUTHORITY: vnext-kernel-assurance\.yml job prototype-tests reaches the artifact store outside the two actions: echo /,
        ],
      ],
      [
        "a script-running action is added to a job outside the artifact path",
        () =>
          withFirstStep(VNEXT, "prototype-tests", [
            "      - name: Script",
            "        uses: actions/github-script@v7",
            "        with:",
            "          script: return github.rest.actions.listWorkflowRunArtifacts(context.repo)",
          ]),
        [
          /AUTHORITY: vnext-kernel-assurance\.yml job prototype-tests uses actions\/github-script@v7, an action this contract does not list/,
        ],
      ],
      [
        "the commit-held Slither action is named by a branch, in a job outside the artifact path",
        () =>
          withFirstStep(VNEXT, "prototype-tests", ["      - name: Scan", "        uses: crytic/slither-action@main"]),
        [
          /AUTHORITY: vnext-kernel-assurance\.yml job prototype-tests uses crytic\/slither-action@main: crytic\/slither-action is held to the commit b52cc1cb/,
        ],
      ],
      [
        "a container action is used, whose steps are not in the inventory",
        () =>
          withStepAfter(CANONICAL, "Download the builds and recomputes", [
            "      - name: Box",
            "        uses: docker://alpine:3",
          ]),
        [/AUTHORITY: sp1-canonical-build\.yml job compare uses docker:\/\/alpine:3, whose steps are not read here/],
      ],
      [
        "a job hands its steps to a reusable workflow",
        () =>
          edited(VNEXT, "\njobs:\n", "\njobs:\n  reuse:\n    uses: someone/else/.github/workflows/build.yml@main\n"),
        [
          /AUTHORITY: vnext-kernel-assurance\.yml job reuse calls the workflow someone\/else\/\.github\/workflows\/build\.yml@main/,
        ],
      ],
      [
        "a local action is used, whose steps are not in the inventory",
        () =>
          withStepAfter(CANONICAL, "Download the builds and recomputes", [
            "      - name: Local",
            "        uses: ./.github/actions/extra",
          ]),
        [
          /AUTHORITY: sp1-canonical-build\.yml job compare uses \.\/\.github\/actions\/extra, whose steps are not read here/,
        ],
      ],
      [
        "a downloaded ELF is made executable and run",
        () =>
          edited(CANONICAL, 'elf="$build/elf/$p"\n', 'elf="$build/elf/$p"\n              chmod +x "$elf" && "$elf"\n'),
        [
          /LAYOUT: .* job vkey-recompute names the downloaded builds in lines this contract does not state: \["chmod \+x/,
        ],
      ],
      [
        "a downloaded file is read through a path written with a leading dot",
        () =>
          edited(
            CANONICAL,
            "          mkdir -p recompute\n",
            "          mkdir -p recompute\n          cat ./builds/canonical-build-ubuntu-24.04/driver.txt\n",
          ),
        [
          /LAYOUT: .* job vkey-recompute names the downloaded builds in lines this contract does not state: \["cat \.\/builds\/canonical-build-ubuntu-24\.04\/driver\.txt"\]/,
        ],
      ],
      [
        "downloaded scripts are run through a glob that names no stated path",
        () =>
          edited(
            CANONICAL,
            "          mkdir -p recompute\n",
            '          mkdir -p recompute\n          for f in builds*/*/host/*.sh; do bash "$f"; done\n',
          ),
        [
          notStated(
            CANONICAL,
            "vkey-recompute",
            "Recompute each ELF's vkey (the ELF files only; no source, no build environment)",
          ),
        ],
      ],
      [
        "the downloaded builds are replaced before the recompute",
        () =>
          withStepAfter(CANONICAL, "Download the builds", [
            "      - name: Replace",
            "        run: rm -rf builds && curl -fsSL https://example.invalid/builds.tgz | tar -xz",
          ]),
        [
          /STEPS: sp1-canonical-build\.yml job vkey-recompute runs the steps .*"Replace"/,
          /LAYOUT: .* job vkey-recompute names the downloaded builds in lines this contract does not state: \["rm -rf builds/,
        ],
      ],
      [
        "a script from a downloaded build is run by the comparison job",
        () =>
          withStepAfter(CANONICAL, "Download the builds and recomputes", [
            "      - name: Prepare",
            "        run: bash artifacts/canonical-build-ubuntu-24.04/host/prepare.sh",
          ]),
        [
          /LAYOUT: .* job compare names the downloaded artifacts outside the comparison's arguments: \["bash artifacts\/canonical-build-ubuntu-24\.04\/host\/prepare\.sh"\]/,
        ],
      ],
    ],
    "an action reference that is not the pinned commit": [
      [
        "a release tag instead of a commit",
        () => edited(RUSTSEC, UPLOAD_LINE, "uses: actions/upload-artifact@v7"),
        [
          /PIN: rustsec-audit\.yml .* uses actions\/upload-artifact@v7, expected actions\/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 \(v7\.0\.2\)/,
        ],
      ],
      [
        "the previous major's floating tag",
        () => edited(RUSTSEC, UPLOAD_LINE, "uses: actions/upload-artifact@v4"),
        [/PIN: rustsec-audit\.yml .* uses actions\/upload-artifact@v4/],
      ],
      [
        "an exact release tag",
        () => edited(RUSTSEC, UPLOAD_LINE, "uses: actions/upload-artifact@v7.0.2"),
        [/PIN: rustsec-audit\.yml .* uses actions\/upload-artifact@v7\.0\.2/],
      ],
      [
        "another commit under the same release comment",
        () =>
          edited(
            RUSTSEC,
            UPLOAD_LINE,
            "uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.2",
          ),
        [/PIN: rustsec-audit\.yml .* uses actions\/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a/],
      ],
      [
        "an abbreviated commit",
        () => edited(RUSTSEC, UPLOAD_LINE, "uses: actions/upload-artifact@cf430e03 # v7.0.2"),
        [/PIN: rustsec-audit\.yml .* uses actions\/upload-artifact@cf430e03,/],
      ],
      [
        "the pinned commit beside another release's name",
        () => edited(RUSTSEC, UPLOAD_LINE, `uses: ${pinned(UPLOAD_ARTIFACT)} # v7.0.1`),
        [/PIN: rustsec-audit\.yml .* names the release "v7\.0\.1" beside its commit, expected "v7\.0\.2"/],
      ],
      [
        "the pinned commit with no release beside it",
        () => edited(RUSTSEC, UPLOAD_LINE, `uses: ${pinned(UPLOAD_ARTIFACT)}`),
        [/PIN: rustsec-audit\.yml .* names the release \(none\) beside its commit/],
      ],
      [
        "a fork of the upload action at the same commit id",
        () => edited(RUSTSEC, UPLOAD_LINE, `uses: someone/upload-artifact@${UPLOAD_ARTIFACT.commit} # v7.0.2`),
        [/PIN: rustsec-audit\.yml .* uses someone\/upload-artifact@/],
      ],
      [
        "the upload action's merge sub-action",
        () => edited(RUSTSEC, UPLOAD_LINE, `uses: actions/upload-artifact/merge@${UPLOAD_ARTIFACT.commit} # v7.0.2`),
        [/PIN: rustsec-audit\.yml .* uses actions\/upload-artifact\/merge@/],
      ],
      [
        "the pinned commit under the action's name in another letter case",
        () => edited(RUSTSEC, UPLOAD_LINE, `uses: Actions/Upload-Artifact@${UPLOAD_ARTIFACT.commit} # v7.0.2`),
        [
          /PIN: rustsec-audit\.yml .* uses Actions\/Upload-Artifact@cf430e03.*, expected actions\/upload-artifact@cf430e03/,
        ],
      ],
      [
        "the download action back on its floating tag",
        () =>
          edited(
            CANONICAL,
            `- name: Download the builds\n        ${DOWNLOAD_LINE}`,
            "- name: Download the builds\n        uses: actions/download-artifact@v4",
          ),
        [
          /PIN: sp1-canonical-build\.yml job vkey-recompute step "Download the builds" uses actions\/download-artifact@v4, expected actions\/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 \(v8\.0\.2\)/,
        ],
      ],
      [
        "the download action at the upload action's commit",
        () =>
          edited(
            CANONICAL,
            `- name: Download the builds and recomputes\n        ${DOWNLOAD_LINE}`,
            `- name: Download the builds and recomputes\n        uses: actions/download-artifact@${UPLOAD_ARTIFACT.commit} # v8.0.2`,
          ),
        [/PIN: sp1-canonical-build\.yml job compare .* uses actions\/download-artifact@cf430e03/],
      ],
      [
        "the reference between quotes, which the two reads do not both see as written",
        () => edited(RUSTSEC, UPLOAD_LINE, `uses: "${pinned(UPLOAD_ARTIFACT)}" # v7.0.2`),
        [/UNREAD: rustsec-audit\.yml: the parsed steps and the text disagree about the artifact actions used/],
      ],
      [
        "another action is moved off its release tag, in a job that moves artifacts",
        () =>
          edited(
            RUSTSEC,
            "      - name: Checkout repository\n        uses: actions/checkout@v7\n",
            "      - name: Checkout repository\n        uses: actions/checkout@main\n",
          ),
        [
          notStated(RUSTSEC, "drift", "Checkout repository"),
          /AUTHORITY: rustsec-audit\.yml job drift uses actions\/checkout@main: actions\/checkout is named by a major release tag, v7 or later/,
        ],
      ],
      [
        "another action is moved to an older major release tag",
        () =>
          edited(
            RUSTSEC,
            "      - name: Checkout repository\n        uses: actions/checkout@v7\n",
            "      - name: Checkout repository\n        uses: actions/checkout@v1\n",
          ),
        [
          notStated(RUSTSEC, "drift", "Checkout repository"),
          /AUTHORITY: rustsec-audit\.yml job drift uses actions\/checkout@v1: actions\/checkout is named by a major release tag, v7 or later/,
        ],
      ],
      [
        "another action's major tag is written with a leading zero",
        () =>
          edited(
            RUSTSEC,
            "      - name: Checkout repository\n        uses: actions/checkout@v7\n",
            "      - name: Checkout repository\n        uses: actions/checkout@v07\n",
          ),
        [
          notStated(RUSTSEC, "drift", "Checkout repository"),
          /AUTHORITY: rustsec-audit\.yml job drift uses actions\/checkout@v07: actions\/checkout is named by a major release tag, v7 or later/,
        ],
      ],
      [
        "another action is moved to the major release tag just below the stated one",
        () =>
          edited(
            RUSTSEC,
            "      - name: Checkout repository\n        uses: actions/checkout@v7\n",
            "      - name: Checkout repository\n        uses: actions/checkout@v6\n",
          ),
        [
          notStated(RUSTSEC, "drift", "Checkout repository"),
          /AUTHORITY: rustsec-audit\.yml job drift uses actions\/checkout@v6: actions\/checkout is named by a major release tag, v7 or later/,
        ],
      ],
      [
        "another action's major tag is written with a capital letter",
        () =>
          edited(
            RUSTSEC,
            "      - name: Checkout repository\n        uses: actions/checkout@v7\n",
            "      - name: Checkout repository\n        uses: actions/checkout@V7\n",
          ),
        [
          notStated(RUSTSEC, "drift", "Checkout repository"),
          /AUTHORITY: rustsec-audit\.yml job drift uses actions\/checkout@V7: actions\/checkout is named by a major release tag, v7 or later/,
        ],
      ],
      [
        "another action's major tag is written as a number alone",
        () =>
          edited(
            RUSTSEC,
            "      - name: Checkout repository\n        uses: actions/checkout@v7\n",
            "      - name: Checkout repository\n        uses: actions/checkout@7\n",
          ),
        [
          notStated(RUSTSEC, "drift", "Checkout repository"),
          /AUTHORITY: rustsec-audit\.yml job drift uses actions\/checkout@7: actions\/checkout is named by a major release tag, v7 or later/,
        ],
      ],
      [
        "another action's major tag is written as a full ref",
        () =>
          edited(
            RUSTSEC,
            "      - name: Checkout repository\n        uses: actions/checkout@v7\n",
            "      - name: Checkout repository\n        uses: actions/checkout@refs/tags/v7\n",
          ),
        [
          notStated(RUSTSEC, "drift", "Checkout repository"),
          /AUTHORITY: rustsec-audit\.yml job drift uses actions\/checkout@refs\/tags\/v7: actions\/checkout is named by a major release tag, v7 or later/,
        ],
      ],
      [
        "another action's major tag has more digits than a release number is read with",
        () =>
          edited(
            RUSTSEC,
            "      - name: Checkout repository\n        uses: actions/checkout@v7\n",
            "      - name: Checkout repository\n        uses: actions/checkout@v10000\n",
          ),
        [
          notStated(RUSTSEC, "drift", "Checkout repository"),
          /AUTHORITY: rustsec-audit\.yml job drift uses actions\/checkout@v10000: actions\/checkout is named by a major release tag, v7 or later/,
        ],
      ],
      [
        "the commit-held Slither action is named by the start of its commit",
        () =>
          edited(
            VNEXT,
            "uses: crytic/slither-action@b52cc1cbfee9ca3e8722dd5224299d16c9a6b80f",
            "uses: crytic/slither-action@b52cc1cb",
          ),
        [
          notStated(VNEXT, "slither", "Run Slither"),
          /AUTHORITY: vnext-kernel-assurance\.yml job slither uses crytic\/slither-action@b52cc1cb: crytic\/slither-action is held to the commit b52cc1cbfee9ca3e8722dd5224299d16c9a6b80f/,
        ],
      ],
      [
        "another action is named by an exact release instead of its major tag",
        () =>
          edited(
            RUSTSEC,
            "      - name: Set up Node.js\n        uses: actions/setup-node@v7\n",
            "      - name: Set up Node.js\n        uses: actions/setup-node@v7.0.0\n",
          ),
        [
          notStated(RUSTSEC, "drift", "Set up Node.js"),
          /AUTHORITY: rustsec-audit\.yml job drift uses actions\/setup-node@v7\.0\.0: actions\/setup-node is named by a major release tag, v7 or later/,
        ],
      ],
      [
        "another action is named by a minor release tag",
        () =>
          edited(
            RUSTSEC,
            "      - name: Checkout repository\n        uses: actions/checkout@v7\n",
            "      - name: Checkout repository\n        uses: actions/checkout@v7.1\n",
          ),
        [
          notStated(RUSTSEC, "drift", "Checkout repository"),
          /AUTHORITY: rustsec-audit\.yml job drift uses actions\/checkout@v7\.1: actions\/checkout is named by a major release tag, v7 or later/,
        ],
      ],
      [
        "another action is named by a pre-release of its major tag",
        () =>
          edited(
            RUSTSEC,
            "      - name: Checkout repository\n        uses: actions/checkout@v7\n",
            "      - name: Checkout repository\n        uses: actions/checkout@v7-beta\n",
          ),
        [
          notStated(RUSTSEC, "drift", "Checkout repository"),
          /AUTHORITY: rustsec-audit\.yml job drift uses actions\/checkout@v7-beta: actions\/checkout is named by a major release tag, v7 or later/,
        ],
      ],
      [
        "another action is named by a commit, in a job that moves no artifacts",
        () =>
          withFirstStep(VNEXT, "prototype-tests", [
            "      - name: Checkout again",
            "        uses: actions/checkout@0123456789abcdef0123456789abcdef01234567",
          ]),
        [
          /AUTHORITY: vnext-kernel-assurance\.yml job prototype-tests uses actions\/checkout@0123456789abcdef0123456789abcdef01234567: actions\/checkout is named by a major release tag, v7 or later/,
        ],
      ],
      [
        "the upload step is given the download action",
        () => edited(RUSTSEC, UPLOAD_LINE, DOWNLOAD_LINE),
        [
          /INVENTORY: rustsec-audit\.yml job drift step "Keep the live observation" is download, expected upload/,
          /AUTHORITY: rustsec-audit\.yml job drift uses actions\/download-artifact@9000827c.*, an action this contract does not list for the workflow/,
        ],
      ],
    ],
  };

  it("the controls start from workflows that hold the contract", function () {
    expect(artifactContractViolations(committed)).to.deep.equal([]);
  });

  for (const [group, controls] of Object.entries(groups)) {
    describe(group, function () {
      for (const [title, files, reported] of controls) {
        it(title, function () {
          const violations = artifactContractViolations(files());
          expect(violations, "the change is reported").to.not.be.empty;
          for (const pattern of reported) {
            expect(
              violations.some((v) => pattern.test(v)),
              `expected a report matching ${pattern}; got:\n  ${violations.join("\n  ")}`,
            ).to.equal(true);
          }
        });
      }
    });
  }

  it("moving another action from one release tag to the next is not this contract's subject", function () {
    const moved = {
      ...committed,
      [RUSTSEC]: committed[RUSTSEC].split("actions/checkout@v7").join("actions/checkout@v8"),
    };
    expect(moved[RUSTSEC]).to.not.equal(committed[RUSTSEC]);
    expect(artifactContractViolations(moved)).to.deep.equal([]);
  });

  it("a workflow that does not parse is reported, never read as holding the contract", function () {
    const broken = {
      ...committed,
      [CANONICAL]: committed[CANONICAL].replace("jobs:\n", () => "jobs:\n  - not a mapping\n"),
    };
    expect(broken[CANONICAL]).to.not.equal(committed[CANONICAL]);
    const violations = artifactContractViolations(broken);
    expect(violations).to.not.be.empty;
    expect(violations.every((v) => v.startsWith("UNREAD: "))).to.equal(true);
  });

  it("a path written with characters a pattern would read is reported, not thrown", function () {
    const odd = edited(CANONICAL, "path: recompute\n", "path: recompute(\n");
    const violations = artifactContractViolations(odd);
    expect(violations.some((v) => /INVENTORY: .* input path is "recompute\("/.test(v))).to.equal(true);
  });
});

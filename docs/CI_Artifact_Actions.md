# CI artifact actions

Research prototype. Not audited. Testnet/local only. Do not use real funds.

Three workflows pass files between jobs, or keep them after a run, through the GitHub Actions artifact store. This
page states which steps do that, which upstream releases they run, what changed against the releases used before, and
what the repository checks about it. The check is [`test/ArtifactActionsWorkflow.test.ts`](../test/ArtifactActionsWorkflow.test.ts),
which reads the contract in [`test/helpers/workflowArtifacts.ts`](../test/helpers/workflowArtifacts.ts).

## The pins

| Action                      | Release | Commit                                     |
| --------------------------- | ------- | ------------------------------------------ |
| `actions/upload-artifact`   | v7.0.2  | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` |
| `actions/download-artifact` | v8.0.2  | `9000827ccba6bdab643e8b6fd33ac0654aef8333` |

Each workflow writes the commit after `uses:` and the release in a comment beside it. Both commits were read with
`git ls-remote` from the official repositories on 2026-12-22 (UTC): each was then the release tag's target and the
tip of that repository's `main` branch.

A commit, not a tag, because neither repository publishes immutable releases: a tag can be moved to other code, and
a workflow that names the tag would run it. Of the other actions in these workflows, `actions/checkout`,
`actions/setup-node` and `github/codeql-action` are still named by their major release tag, and
`crytic/slither-action` by a commit. Pinning the first three is a separate change.

## Every artifact operation

| Workflow                     | Job                      | Artifact                                   | Operation | Files                                                         | Kept    | No files |
| ---------------------------- | ------------------------ | ------------------------------------------ | --------- | ------------------------------------------------------------- | ------- | -------- |
| `rustsec-audit.yml`          | `drift`                  | `rustsec-live-observation`                 | upload    | the live measurement, `rustsec-live.json`                     | 30 days | ignored  |
| `sp1-canonical-build.yml`    | `build` (two runners)    | `canonical-build-<runner>`                 | upload    | the driver's output directory: records, logs and the two ELFs | 90 days | fails    |
| `sp1-canonical-build.yml`    | `vkey-recompute`         | `canonical-build-*`                        | download  | into `builds/`                                                |         |          |
| `sp1-canonical-build.yml`    | `vkey-recompute`         | `vkey-recompute`                           | upload    | one recompute record per runner                               | 90 days | fails    |
| `sp1-canonical-build.yml`    | `compare`                | every artifact of the run so far           | download  | into `artifacts/`                                             |         |          |
| `sp1-canonical-build.yml`    | `compare`                | `canonical-rebuild-evidence`               | upload    | the observation and its raw records                           | 90 days | fails    |
| `vnext-kernel-assurance.yml` | `slither`                | `vnext-kernel-slither-raw`                 | upload    | the raw Slither JSON                                          | default | warns    |
| `vnext-kernel-assurance.yml` | `slither`                | `vnext-kernel-slither-sarif-raw`           | upload    | the raw Slither SARIF                                         | default | warns    |
| `vnext-kernel-assurance.yml` | `slither`                | `vnext-kernel-slither-sarif-projection`    | upload    | the projection report and the projected SARIF                 | default | warns    |
| `vnext-kernel-assurance.yml` | `authority-completeness` | `vnext-kernel-authority-census`            | upload    | `AUTHORITY_CENSUS.json`                                       | default | ignored  |
| `vnext-kernel-assurance.yml` | `stateful-authority`     | `vnext-kernel-stateful-authority-evidence` | upload    | `STATEFUL_AUTHORITY_EVIDENCE.json`                            | default | ignored  |

Eleven steps: nine uploads and two downloads. "default" is the repository's artifact retention setting. No other step
of any workflow uses either action, and no script calls the artifact API or the `gh` client for it. One other workflow
publishes through a different action that wraps an upload of its own: see "Not covered".

## Where a download puts the files

Only the canonical build downloads. Both downloads select more than one artifact without `merge-multiple`, so the
action gives each artifact a directory named after it under `path`:

```text
vkey-recompute job, path: builds, pattern: canonical-build-*
  builds/canonical-build-ubuntu-24.04/...        builds/canonical-build-ubuntu-22.04/...

compare job, path: artifacts, no name or pattern (every artifact the earlier jobs uploaded)
  artifacts/canonical-build-ubuntu-24.04/...     artifacts/canonical-build-ubuntu-22.04/...
  artifacts/vkey-recompute/canonical-build-ubuntu-24.04.txt
  artifacts/vkey-recompute/canonical-build-ubuntu-22.04.txt
```

The recompute reads `builds/canonical-build-$runner/elf/<program>`; the comparison is given
`artifacts/canonical-build-<runner>` for each build and `artifacts/vkey-recompute/canonical-build-<runner>.txt` for
each recompute record. The test derives the directories from the upload names, the matrix and the download inputs,
and fails when a consuming step reads a directory no artifact is extracted to, or when a downloaded artifact is read
by nothing.

The rule it derives them by is the upstream README's, restated for `name`, `pattern` with `*` and `?`, `path` and
`merge-multiple`. It derives nothing from `artifact-ids`, from a pattern of another form, or from a pattern set against
an artifact name that starts with a dot. It does not look at the other inputs: the inventory states every input of
every artifact step, and a changed one is reported there. It adds one assumption the README does not state: the
artifacts that exist when a download runs are those of the jobs its own job needs. An upload in a job with no order to
the download is reported, not counted in or out.

## What changed against the releases used before

The workflows named the floating tags `actions/upload-artifact@v4` (which resolved to v4.6.2) and
`actions/download-artifact@v4` (v4.3.0). Read from the upstream release notes and each release's `action.yml`:

| Subject                         | Before (v4)                                                                                              | Now (upload v7.0.2, download v8.0.2)                                                                                               | Effect here                                                                                                                              |
| ------------------------------- | -------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| Runtime                         | declared Node 20; the hosted runner already ran it on Node 24 and warned of the deprecation on every run | declares Node 24 (upload since v6, download since v7); needs Actions Runner 2.327.1 or later                                       | the warning goes; GitHub-hosted runners only, no self-hosted runner is used                                                              |
| Module format                   | CommonJS                                                                                                 | ESM (upload v7, download v8)                                                                                                       | none for a caller                                                                                                                        |
| Downloaded bytes against digest | a mismatch with the digest recorded at upload logged a warning                                           | a mismatch fails the step by default (download v8, `digest-mismatch: error`)                                                       | stricter. Both downloads also set `digest-mismatch: error` themselves, so the behaviour does not depend on the action's default          |
| Unarchived uploads              | every upload is a zip                                                                                    | `archive: false` uploads one file as it is, named after the file (upload v7); the download unzips only what is a zip (download v8) | not used: no step sets `archive`, so every artifact is still a zip and is extracted as before. The test fails if one is added            |
| One artifact selected by ID     | extracted into a directory named after it                                                                | extracted into `path` itself (download v5)                                                                                         | not used: no step sets `artifact-ids`                                                                                                    |
| Rate limiting                   |                                                                                                          | downloads retry on HTTP 429 and honour `Retry-After` (upload v7.0.2, download v8.0.2)                                              | fewer transient failures                                                                                                                 |
| Hidden files                    | excluded unless `include-hidden-files: true` (since v4.4.0)                                              | the same                                                                                                                           | none                                                                                                                                     |
| A name already used             | the upload fails if an artifact of that name exists, unless `overwrite: true`; an artifact is immutable  | the same                                                                                                                           | none. Re-running a single job of a finished run was not exercised                                                                        |
| File modes                      | not kept by a zip                                                                                        | the same for a zip                                                                                                                 | none: the recompute reads the ELFs as data                                                                                               |
| Inputs and outputs              | `artifact-id`, `artifact-url`, `artifact-digest`; `download-path`                                        | the same, plus the inputs `archive` (upload), `skip-decompress` and `digest-mismatch` (download)                                   | no step reads an output of either action                                                                                                 |
| Token                           | the run's own token; the runs before this change worked with `contents: read` alone                      | the release notes add no requirement                                                                                               | every workflow keeps `contents: read`; a download takes no `github-token`, `repository` or `run-id`, so it reads its own run's artifacts |

The digest is of the artifact's container, the zip the action builds. It identifies one upload, not a file inside it.
The files' identities are checked by what reads them: the recompute hashes each ELF, the comparison holds every build
and recompute record to the designation, and committed evidence is hashed file by file by its own validators. Nothing
committed names an artifact's digest, ID or URL, and no committed evidence was regenerated for this change.

## What the test holds

- **Pins.** Both actions at the pinned commit with its release beside it, in all eleven steps. A tag, another commit,
  a fork, a sub-action, or the same name in another letter case is read as an artifact action and refused.
- **Inventory.** The table above, input by input: names, selected paths, download patterns and directories,
  retention, missing-file behaviour, step conditions, and the absence of every other input.
- **Layout.** The extraction directories against what the consuming steps read.
- **Comparison.** The compare step is present, unconditional, and runs exactly the command derived from the matrix
  and the extraction directories: every build, every recompute record, as many hosts required as the matrix builds
  on, and no other argument.
- **Sources.** Each uploaded path is named by the step of its own job that writes or checks it.
- **Steps.** Every step of every job the artifacts move through, in order, by a fingerprint of what the step says:
  its action, inputs, condition, environment and the text of its script. An added, removed, moved or changed step is
  reported whatever it does. This, and not a reading of what each script does, is what holds that nothing else
  touches the files between the step that makes them and the step that uploads, downloads or compares them.
- **Jobs.** Those jobs, the two that decide whether they run, and the canonical build's gate: everything each says
  outside its steps, by fingerprint, so a key such as `continue-on-error`, `defaults` or `container`, or a value
  written in another form, is a difference. The check-run name, dependencies, condition, runner, matrix, time limit,
  token, environment and outputs are also read out, so the report says which of them changed. And the list of job ids
  of each of the three workflows.
- **Authority.** Everything each of the three workflows says outside its jobs (name, triggers with their filters,
  token, concurrency), by fingerprint; the token of every job, the one-word forms included; the actions each
  workflow may use, in any of its jobs, and how each is referenced (the two artifact actions and
  `crytic/slither-action` at one commit, the others by a major release tag no older than the one in use); that no
  download reaches outside its own run; and that no job hands its steps to a reusable workflow, a local action or a
  container action, whose artifact operations could not be listed.

A fingerprint is the first 32 hexadecimal characters of a SHA-256 over the parsed value. A step's fingerprint leaves
one thing out on purpose: which major release tag one of GitHub's own actions is named by, as long as it is no older
than the one in use, so that moving `actions/checkout` to a later major does not fail this test. An older tag, an
exact release, a commit or a branch is part of what the step says.

Not held by this contract: the steps and the shape of the Generation-2 workflow's jobs that move no artifacts (its
prototype tests, closure suites and CodeQL job; their ids, tokens and actions are held), and workflows that move
none. In those other workflows only an artifact action by name, and the known script forms of reaching the artifact
store, would be seen.

The controls in the same file make one edit each to a copy of a workflow and require the report: for every kind of
change above, at least one. They show the checker reports a change; they are not a list of every change it reports.

It reads the workflow files. It does not show what a runner did: that an upload succeeded, that a download returned
the same bytes, or that a comparison passed is shown by the workflow run that did it.

## Changing one of these workflows

A change to a job the artifacts move through fails the test until the contract states it. Print what the files say
now with `describeWorkflows(readWorkflowFiles())` from the helper, compare it with the constants there, and restate
the ones the change is meant to move. The difference between the two is what a reviewer reads.

## Moving a pin

1. Read the upstream release notes of every release between the pinned one and the new one, and the new release's
   `action.yml`, for changed defaults.
2. `git ls-remote https://github.com/actions/upload-artifact` (or `download-artifact`): take the commit the new
   release tag names.
3. Change the commit and the release in `test/helpers/workflowArtifacts.ts`, the `uses:` lines and their comments,
   the fingerprints of the eleven steps, and the table above.
4. `npx hardhat test mocha test/ArtifactActionsWorkflow.test.ts test/RustsecAuditWorkflow.test.ts`.
5. Read the hosted runs of the pull request: the canonical build rebuilds whenever its workflow file changes, so both
   actions run there before a merge.

Dependabot proposes these changes; it rewrites the commit and the comment, not the test, so its pull request fails
the test until step 3 is done by hand.

## Not covered

`publish-static-evidence.yml`, which runs only when dispatched by hand, uses `actions/upload-pages-artifact` and
`actions/deploy-pages`. The Pages action wraps an upload of its own and names its own version of it. It is a different
action family with its own release line, and is outside this contract.

The parser this test reads the workflows with, `js-yaml`, is in the tree through other packages and is not one of the
repository's own declared dependencies, as in `test/Sp1ImplCanonicalBuildWorkflow.test.ts`. If it left the tree, both
tests would fail to load rather than pass.

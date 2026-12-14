# AGENTS.md

Use feature branches and draft pull requests. Do not commit directly to main or merge your own PRs; obtain maintainer approval and satisfy required checks.

## Evidence and merge provenance (PROVENANCE-01)

Preserve the relationship between reviewed source, evidence-producing commits, sealed artifacts and published results. Reproducibility takes precedence over linear Git history.

- **Merge commit required:** sealed research or experiments, cryptographic implementations and verifier changes, Vault security and admission assurance, protocol specifications and canonical vectors, and evidence-producing infrastructure. Apply the stricter classification to mixed changes, including dependency changes that affect sealed evidence.
- **Rebase or squash permitted:** ordinary application, UI, documentation and dependency maintenance that do not affect those categories or pinned evidence, subject to existing repository rules.
- Preserve original producing commits, reviewed source/tree identities, SHA-512 evidence commitments, reproduction instructions, dependency pins, review dispositions and superseded evidence relationships. Do not rewrite sealed evidence-bearing history.
- Before merging an evidence-bearing PR, confirm the exact reviewed remote head, passing required checks, evidence identity and producing commit, resolved blockers, compatibility with current main and the provenance-preserving merge method.
- After merging, confirm the producing commit is an ancestor of main, compare the relevant merged content with the reviewed tree (accounting for concurrent changes), revalidate sealed identities and record the merge and verification outcome.
- Previously rebased or squashed evidence is not automatically invalid. Assess content equivalence, artifact integrity and producer recoverability; do not rewrite historical main or reseal valid evidence solely to comply retrospectively.
- Identify the classification before publication. Exceptions require explicit owner approval and documented rationale. Agents must not merge evidence-bearing changes without authorization; existing stricter branch and review rules remain in force.
- This policy is governance guidance, not a claim that repository settings or CI enforce it. Do not add dependencies, workflows or paid services solely for this policy without owner direction.

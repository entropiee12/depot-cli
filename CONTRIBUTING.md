# Contributing

Contributions are welcome. By participating you agree to the Code of Conduct.

## Workflow

1. Open an issue describing the change for anything beyond a trivial fix.
2. Create a branch: `feat/…`, `fix/…`, `docs/…`, `ci/…`, `refactor/…`.
3. Keep changes focused. Add tests. Update docs in the same change.
4. Run the local checks (see README or docs) and ensure they pass.
5. Open a pull request using the template. Fill in every section.

## Rules

- No direct pushes to the default branch; everything goes through review.
- Do not weaken CI, lint, or security policy in a feature PR.
- Do not vendor new dependencies without justification in the PR description.
- Do not commit secrets, signing material, or local environment files.
- Security-sensitive areas (crypto, archive parsing, signature verification,
  repository trust, dependency resolution) require explicit maintainer review.

## Commit style

[Conventional Commits](https://www.conventionalcommits.org/), e.g.
`feat(manifest): validate dependency version ranges`.

# AGENTS.md — depot-cli

- CLI is a thin frontend. No parsing, validation or crypto logic here; that lives in libdepot.
- Do not add dependencies without justification in the PR.
- CLI UX changes require human usability review before merge.
- Exit codes must be stable and non-zero on failure; output must not claim success when it did not happen.

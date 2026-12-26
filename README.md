# depot-cli

`depot` — command-line frontend for Depot package management.

Provides repository management, package discovery, installation, upgrades,
removal, holds, recovery, cache cleanup, shell completions, and verification
backed by [`libdepot`](https://github.com/entropiee12/libdepot).

## Related repositories

- [`depot`](https://github.com/entropiee12/depot) — Android application (`GPL-3.0-or-later`)
- [`libdepot`](https://github.com/entropiee12/libdepot) — Core package-management engine (`GPL-3.0-or-later`)
- [`depot-cli`](https://github.com/entropiee12/depot-cli) — Command-line frontend (`GPL-3.0-or-later`)
- [`depot-sdk`](https://github.com/entropiee12/depot-sdk) — Package and repository authoring tooling (`Apache-2.0`)
- [`depot-format`](https://github.com/entropiee12/depot-format) — Shared archive, manifest, and format library (`Apache-2.0`)
- [`depot-spec`](https://github.com/entropiee12/depot-spec) — Public specifications (`CC BY-SA 4.0`)

## Build and test

```sh
cargo build
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
```

## Usage

All operations accept `--root <PATH>` (or `DEPOT_ROOT`) to target an explicit
isolated root/data directory, and `--json` for machine-readable output where
supported.

```sh
depot --root ./depot-root repo add official https://example.org/depot --priority 10 --trusted-root 1.root.json
depot --root ./depot-root repo list
depot --root ./depot-root update
depot --root ./depot-root search example
depot --root ./depot-root info example
depot --root ./depot-root install example --dry-run
depot --root ./depot-root install example
depot --root ./depot-root hold example --reason "pinned"
depot --root ./depot-root unhold example
depot --root ./depot-root upgrade --dry-run
depot --root ./depot-root upgrade
depot --root ./depot-root remove example --dry-run
depot --root ./depot-root remove example
depot --root ./depot-root clean
depot --root ./depot-root recover
depot --root ./depot-root list
depot --root ./depot-root verify
depot completions bash
```

## License

- Source code: [GNU General Public License v3.0 or later](LICENSE) (`SPDX-License-Identifier: GPL-3.0-or-later`)
- Documentation: [Creative Commons Attribution-ShareAlike 4.0 International](https://creativecommons.org/licenses/by-sa/4.0/) (`CC-BY-SA-4.0`)

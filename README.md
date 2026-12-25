# depot-cli

`depot` — command-line frontend for Depot package management.

Status: **early scaffold**. Commands currently print placeholders; libdepot integration
is pending. Do not use for real package operations.

## Planned commands

```
depot package inspect|validate|build
depot repo init|add|remove|validate|build|sign|serve
depot doctor
```

The final CLI surface is subject to human review.

## Development

```sh
cargo test
cargo clippy --all-targets -- -D warnings
```

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

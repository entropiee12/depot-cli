# Architecture

clap-based binary. All real work delegates to libdepot. No Android bindings here.
Subcommands map 1:1 to libdepot operations; no logic duplication permitted.

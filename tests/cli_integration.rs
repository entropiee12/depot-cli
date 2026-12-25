// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs::{self, File};
use std::path::Path;
use std::process::Command;

use depot_core::archive::{build_from_entries, ArchiveEntry, DEFAULT_ZSTD_LEVEL};
use depot_core::digest::sha256_file;
use tempfile::tempdir;
use url::Url;

fn write_test_dpk(out_path: &Path, version: &str, bin_body: &[u8], cfg_body: &[u8]) -> String {
    let manifest = format!(
        r#"schema = 1

[package]
id = "org.example.tool"
name = "Example Tool"
version = "{version}"
description = "Test package for depot-cli"
license = "Apache-2.0"
category = "utilities"
tags = ["cli", "test"]

[compatibility]
architectures = ["arm64", "x86_64"]

[[config_files]]
path = "etc/tool.conf"
preserve = true
"#
    );
    let entries = vec![
        ArchiveEntry::file("depot.toml", manifest.into_bytes(), false),
        ArchiveEntry::file("bin/tool", bin_body.to_vec(), true),
        ArchiveEntry::file("etc/tool.conf", cfg_body.to_vec(), false),
    ];
    let file = File::create(out_path).unwrap();
    build_from_entries(&entries, file, DEFAULT_ZSTD_LEVEL).unwrap();
    sha256_file(out_path).unwrap()
}

fn depot(root: &Path, args: &[&str]) -> std::process::Output {
    let bin = env!("CARGO_BIN_EXE_depot");
    Command::new(bin)
        .arg("--root")
        .arg(root)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn full_cli_lifecycle_against_isolated_root_and_local_repo() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("root");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();

    // Build v1.0.0 in local repo
    let dpk_v1 = repo_dir.join("org.example.tool-1.0.0.dpk");
    let sha_v1 = write_test_dpk(&dpk_v1, "1.0.0", b"v1-binary", b"default=1\n");
    let size_v1 = fs::metadata(&dpk_v1).unwrap().len();
    let index_v1 = serde_json::json!({
        "schema": 1,
        "packages": [{
            "id": "org.example.tool",
            "name": "Example Tool",
            "version": "1.0.0",
            "description": "Test package for depot-cli",
            "filename": "org.example.tool-1.0.0.dpk",
            "sha256": sha_v1,
            "size_bytes": size_v1,
            "category": "utilities",
            "tags": ["cli", "test"]
        }]
    });
    fs::write(
        repo_dir.join("index.json"),
        serde_json::to_string_pretty(&index_v1).unwrap(),
    )
    .unwrap();

    let repo_url = Url::from_directory_path(&repo_dir).unwrap();

    // repo add & list
    let out = depot(
        &root,
        &[
            "repo",
            "add",
            "local-test",
            repo_url.as_str(),
            "--priority",
            "10",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = depot(&root, &["repo", "list"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("local-test"));

    // update
    let out = depot(&root, &["update"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // search
    let out = depot(&root, &["search", "utilities"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("org.example.tool"));

    // info
    let out = depot(&root, &["--json", "info", "org.example.tool"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("1.0.0"));

    // install
    let out = depot(&root, &["install", "org.example.tool"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(root.join("bin/tool")).unwrap(), b"v1-binary");

    // list
    let out = depot(&root, &["list"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("org.example.tool 1.0.0"));

    // verify
    let out = depot(&root, &["verify"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Modify user config, publish v1.1.0, update, upgrade -> config preserved!
    fs::write(root.join("etc/tool.conf"), b"user=custom\n").unwrap();
    let dpk_v2 = repo_dir.join("org.example.tool-1.1.0.dpk");
    let sha_v2 = write_test_dpk(&dpk_v2, "1.1.0", b"v2-binary", b"default=2\n");
    let size_v2 = fs::metadata(&dpk_v2).unwrap().len();
    let index_v2 = serde_json::json!({
        "schema": 1,
        "packages": [{
            "id": "org.example.tool",
            "name": "Example Tool",
            "version": "1.1.0",
            "description": "Test package for depot-cli",
            "filename": "org.example.tool-1.1.0.dpk",
            "sha256": sha_v2,
            "size_bytes": size_v2,
            "category": "utilities",
            "tags": ["cli", "test"]
        }]
    });
    fs::write(
        repo_dir.join("index.json"),
        serde_json::to_string_pretty(&index_v2).unwrap(),
    )
    .unwrap();

    let out = depot(&root, &["update"]);
    assert!(out.status.success());

    let out = depot(&root, &["upgrade"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(root.join("bin/tool")).unwrap(), b"v2-binary");
    assert_eq!(
        fs::read(root.join("etc/tool.conf")).unwrap(),
        b"user=custom\n"
    );

    // remove (default preserve config)
    let out = depot(&root, &["remove", "org.example.tool"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!root.join("bin/tool").exists());
    assert!(root.join("etc/tool.conf").exists());

    // repo remove
    let out = depot(&root, &["repo", "remove", "local-test"]);
    assert!(out.status.success());
}

#[test]
fn missing_package_info_returns_nonzero() {
    let tmp = tempdir().unwrap();
    let out = depot(tmp.path(), &["--json", "info", "org.missing.pkg"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not found"));
}

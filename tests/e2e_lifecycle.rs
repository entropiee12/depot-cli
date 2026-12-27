// SPDX-License-Identifier: GPL-3.0-or-later

//! End-to-end lifecycle tests integrating:
//!   depot-sdk (Apache-2.0) -> depot-format (Apache-2.0) -> libdepot (GPL-3.0-or-later) -> depot-cli (GPL-3.0-or-later)

use std::fs;
use std::path::Path;
use std::process::Command;

use chrono::{Duration, Utc};
use depot_core::manifest::Architecture;
use depot_engine::abi::Arch;
use depot_engine::db::{TransactionKind, TransactionRecord, TransactionState};
use depot_engine::ffi::EngineHandle;
use depot_engine::resolver::{resolve, DependencySpec, PackageCandidate, ResolveOptions};
use depot_engine::trust::VerifiedRepository;
use depot_engine::tx::{JournalAction, PackageFileEntry, PackagePayload, TransactionManager};
use depot_sdk::tuf::{sign_repository, SignRepoOptions, SigningKeyFile};
use depot_sdk::{
    generate_repo_index, init_package, pack_package_default, IndexOptions, InitOptions,
};
use semver::{Version, VersionReq};
use tempfile::tempdir;
use url::Url;

fn depot_cmd(root: &Path, args: &[&str]) -> std::process::Output {
    let bin = env!("CARGO_BIN_EXE_depot");
    Command::new(bin)
        .arg("--root")
        .arg(root)
        .args(args)
        .output()
        .unwrap()
}

fn build_signed_repo(
    repo_dir: &Path,
    version: &str,
    bin_bytes: &[u8],
    cfg_bytes: &[u8],
    key: &SigningKeyFile,
    meta_version: u64,
    expires_days: i64,
) -> (String, std::path::PathBuf) {
    let build_tmp = tempdir().unwrap();
    let pkg_dir = build_tmp.path().join("app");
    init_package(
        &pkg_dir,
        &InitOptions {
            id: "org.example.app".to_string(),
            name: "Example App".to_string(),
            version: version.to_string(),
            description: "End-to-end test app".to_string(),
            license: Some("Apache-2.0".to_string()),
            category: Some("utilities".to_string()),
            tags: vec!["e2e".to_string()],
            architectures: vec![Architecture::Arm64, Architecture::X86_64],
            android_min: Some(34),
            abi: None,
            optional_deps: Vec::new(),
            config_files: vec!["etc/app.conf".to_string()],
        },
    )
    .unwrap();
    fs::create_dir_all(pkg_dir.join("bin")).unwrap();
    fs::write(pkg_dir.join("bin/app"), bin_bytes).unwrap();
    fs::write(pkg_dir.join("etc/app.conf"), cfg_bytes).unwrap();

    fs::create_dir_all(repo_dir).unwrap();
    let filename = format!("org.example.app-{version}.dpk");
    let dpk_path = repo_dir.join(&filename);
    let pack1 = pack_package_default(&pkg_dir, &dpk_path).unwrap();

    // Determinism check: second pack in separate dir yields identical SHA-256.
    let dpk_check = build_tmp.path().join("rebuild.dpk");
    let pack2 = pack_package_default(&pkg_dir, &dpk_check).unwrap();
    assert_eq!(pack1.sha256, pack2.sha256, "pack must be deterministic");

    // Generate index.json matching the repository contents.
    let index = generate_repo_index(repo_dir, &IndexOptions::default()).unwrap();
    fs::write(repo_dir.join("index.json"), index.to_json_pretty().unwrap()).unwrap();

    // Sign TUF 1.0 metadata via depot-sdk.
    let meta_dir = repo_dir.join("metadata");
    let mut opts = SignRepoOptions::with_expiry_days(&meta_dir, meta_version, expires_days);
    opts.expires_at = Utc::now() + Duration::days(expires_days);
    sign_repository(&index, key, &opts).unwrap();

    (pack1.sha256, dpk_path)
}

#[test]
fn full_13_step_e2e_lifecycle_with_tuf_and_recovery() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("isolated-root");
    let repo_dir = tmp.path().join("repo");
    let key = SigningKeyFile::generate();

    // Steps 1-3: init -> deterministic pack -> index -> TUF sign (v1.0.0)
    let (_sha_v1, _dpk_v1) = build_signed_repo(
        &repo_dir,
        "1.0.0",
        b"app-v1",
        b"mode=default\n",
        &key,
        1,
        30,
    );
    let repo_url = Url::from_directory_path(&repo_dir).unwrap();
    let trusted_root = repo_dir.join("metadata/1.root.json");

    // Step 4-5: add repo with trusted TUF root, sync via tough 0.24, verify metadata
    let out = depot_cmd(
        &root,
        &[
            "repo",
            "add",
            "official",
            repo_url.as_str(),
            "--priority",
            "10",
            "--trusted-root",
            trusted_root.to_str().unwrap(),
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = depot_cmd(&root, &["sync"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Step 6: PubGrub resolve check
    let candidates = vec![
        PackageCandidate {
            id: "org.example.app".to_string(),
            version: Version::parse("1.0.0").unwrap(),
            repo_id: "official".to_string(),
            repo_priority: 10,
            provides: Vec::new(),
            replaces: Vec::new(),
            conflicts: Vec::new(),
            dependencies: vec![DependencySpec {
                package_id: "org.example.lib".to_string(),
                version_req: VersionReq::parse("^1.0").unwrap(),
                optional: false,
            }],
            architectures: Vec::new(),
            abi_requires: Vec::new(),
        },
        PackageCandidate {
            id: "org.example.lib".to_string(),
            version: Version::parse("1.2.0").unwrap(),
            repo_id: "official".to_string(),
            repo_priority: 10,
            provides: Vec::new(),
            replaces: Vec::new(),
            conflicts: Vec::new(),
            dependencies: Vec::new(),
            architectures: Vec::new(),
            abi_requires: Vec::new(),
        },
    ];
    let resolved = resolve(
        &candidates,
        &[(
            "org.example.app".to_string(),
            VersionReq::parse("^1.0").unwrap(),
        )],
        &ResolveOptions::default(),
    )
    .unwrap();
    assert_eq!(resolved.len(), 2);

    // Step 7-8: install into isolated root & verify files + ownership + SQLite integrity
    let out = depot_cmd(&root, &["install", "org.example.app"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(root.join("bin/app")).unwrap(), b"app-v1");

    let out = depot_cmd(&root, &["verify"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Steps 9-10: modify user config, publish signed v1.1.0, test hold/unhold, upgrade & preserve config
    fs::write(root.join("etc/app.conf"), b"mode=user-custom\n").unwrap();
    fs::remove_file(repo_dir.join("org.example.app-1.0.0.dpk")).unwrap();
    build_signed_repo(
        &repo_dir,
        "1.1.0",
        b"app-v2",
        b"mode=v2-default\n",
        &key,
        2,
        30,
    );

    // Hold prevents upgrade
    let out = depot_cmd(&root, &["hold", "org.example.app", "--reason", "pin"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = depot_cmd(&root, &["sync"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = depot_cmd(&root, &["upgrade", "org.example.app"]);
    assert!(!out.status.success(), "held package upgrade must fail");

    // Unhold and upgrade -> config preserved
    let out = depot_cmd(&root, &["unhold", "org.example.app"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = depot_cmd(&root, &["upgrade", "org.example.app"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(root.join("bin/app")).unwrap(), b"app-v2");
    assert_eq!(
        fs::read(root.join("etc/app.conf")).unwrap(),
        b"mode=user-custom\n"
    );

    // Steps 11-12: simulate interrupted transaction and recover via `depot recover`
    let tx_id = "sim-interrupted-1".to_string();
    {
        let mgr = TransactionManager::open(&root).unwrap();
        let backup_file = root.join(".depot/backup").join(&tx_id).join("bin/app");
        fs::create_dir_all(backup_file.parent().unwrap()).unwrap();
        fs::write(&backup_file, b"app-v2").unwrap();
        fs::write(root.join("bin/app"), b"partial-corrupt").unwrap();
        let journal = serde_json::to_string(&vec![JournalAction {
            rel_path: "bin/app".to_string(),
            had_backup: true,
        }])
        .unwrap();
        let now = Utc::now().to_rfc3339();
        let staging_dir = root.join(".depot/staging").join(&tx_id);
        let backup_dir = root.join(".depot/backup").join(&tx_id);
        mgr.db()
            .insert_transaction(&TransactionRecord {
                id: tx_id.clone(),
                kind: TransactionKind::Upgrade,
                package_id: "org.example.app".to_string(),
                from_version: Some("1.1.0".to_string()),
                to_version: Some("1.2.0".to_string()),
                state: TransactionState::Applying,
                staging_dir: staging_dir.display().to_string(),
                backup_dir: backup_dir.display().to_string(),
                journal_json: journal,
                started_at: now.clone(),
                updated_at: now,
            })
            .unwrap();
    }
    let out = depot_cmd(&root, &["recover"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(root.join("bin/app")).unwrap(), b"app-v2");

    // Step 13: remove package (config preserved by default)
    let out = depot_cmd(&root, &["remove", "org.example.app"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!root.join("bin/app").exists());
    assert!(root.join("etc/app.conf").exists());

    // Final SQLite integrity check
    let engine = EngineHandle::open(&root, Arch::X86_64).unwrap();
    engine.integrity_check().unwrap();
}

#[test]
fn negative_tampered_tuf_signature_rejected() {
    let tmp = tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    let root = tmp.path().join("root");
    let key = SigningKeyFile::generate();

    build_signed_repo(&repo_dir, "1.0.0", b"ok", b"cfg\n", &key, 1, 30);

    // Tamper with targets.json after signing
    let targets_path = repo_dir.join("metadata/targets.json");
    let mut raw = fs::read_to_string(&targets_path).unwrap();
    raw = raw.replace("1.0.0", "9.9.9");
    fs::write(&targets_path, raw).unwrap();

    let repo_url = Url::from_directory_path(&repo_dir).unwrap();
    let trusted_root = repo_dir.join("metadata/1.root.json");
    let out = depot_cmd(
        &root,
        &[
            "repo",
            "add",
            "tampered",
            repo_url.as_str(),
            "--trusted-root",
            trusted_root.to_str().unwrap(),
        ],
    );
    assert!(out.status.success());

    let out = depot_cmd(&root, &["update"]);
    assert!(!out.status.success(), "tampered TUF metadata must fail");
    assert!(String::from_utf8_lossy(&out.stderr).contains("TUF verification failed"));
}

#[test]
fn negative_expired_tuf_metadata_rejected() {
    let tmp = tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    let key = SigningKeyFile::generate();

    // Expired yesterday
    build_signed_repo(&repo_dir, "1.0.0", b"ok", b"cfg\n", &key, 1, -1);

    let repo_url = Url::from_directory_path(&repo_dir).unwrap();
    let metadata_url = Url::parse(&format!(
        "{}/metadata/",
        repo_url.as_str().trim_end_matches('/')
    ))
    .unwrap();
    let targets_url = Url::parse(&format!("{}/", repo_url.as_str().trim_end_matches('/'))).unwrap();
    let trusted_root = fs::read(repo_dir.join("metadata/1.root.json")).unwrap();
    let ds = tmp.path().join("ds");
    let err =
        VerifiedRepository::load_blocking("expired", metadata_url, targets_url, &trusted_root, &ds)
            .unwrap_err();
    assert!(!err.to_string().is_empty());
}

#[test]
fn negative_http_downgrade_rejected() {
    let tmp = tempdir().unwrap();
    let out = depot_cmd(
        tmp.path(),
        &["repo", "add", "insecure", "http://example.org/depot"],
    );
    assert!(!out.status.success(), "http:// repo URL must be rejected");
}

#[test]
fn negative_corrupt_dpk_and_ownership_conflict_rejected() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("root");

    // Corrupt .dpk archive
    let bad_dpk = tmp.path().join("bad.dpk");
    fs::write(&bad_dpk, b"not-a-valid-zstd-tar-archive").unwrap();
    let out = depot_cmd(&root, &["install", bad_dpk.to_str().unwrap()]);
    assert!(!out.status.success());

    // Ownership conflict between two packages
    let mut mgr = TransactionManager::open(&root).unwrap();
    let pkg_a = PackagePayload {
        id: "org.example.a".to_string(),
        name: "A".to_string(),
        version: "1.0.0".to_string(),
        primary_category: "utilities".to_string(),
        tags: Vec::new(),
        repo_id: "local".to_string(),
        abi_name: None,
        abi_version: None,
        files: vec![PackageFileEntry {
            rel_path: "bin/shared".to_string(),
            contents: b"from-a".to_vec(),
            is_config: false,
            config_policy: None,
        }],
    };
    let pkg_b = PackagePayload {
        id: "org.example.b".to_string(),
        name: "B".to_string(),
        version: "1.0.0".to_string(),
        primary_category: "utilities".to_string(),
        tags: Vec::new(),
        repo_id: "local".to_string(),
        abi_name: None,
        abi_version: None,
        files: vec![PackageFileEntry {
            rel_path: "bin/shared".to_string(),
            contents: b"from-b".to_vec(),
            is_config: false,
            config_policy: None,
        }],
    };
    mgr.install(&pkg_a).unwrap();
    let err = mgr.install(&pkg_b).unwrap_err();
    assert!(
        err.to_string().to_lowercase().contains("ownership") || err.to_string().contains("owned")
    );

    // Incompatible dependency resolution
    let incompatible = vec![PackageCandidate {
        id: "org.example.app".to_string(),
        version: Version::parse("1.0.0").unwrap(),
        repo_id: "local".to_string(),
        repo_priority: 0,
        provides: Vec::new(),
        replaces: Vec::new(),
        conflicts: Vec::new(),
        dependencies: vec![DependencySpec {
            package_id: "org.example.missing".to_string(),
            version_req: VersionReq::parse("^9.0").unwrap(),
            optional: false,
        }],
        architectures: Vec::new(),
        abi_requires: Vec::new(),
    }];
    let res = resolve(
        &incompatible,
        &[(
            "org.example.app".to_string(),
            VersionReq::parse("^1.0").unwrap(),
        )],
        &ResolveOptions::default(),
    );
    assert!(res.is_err());
}

#[test]
fn phase6_root_key_rotation_e2e() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("root");
    let repo_dir = tmp.path().join("repo");
    let key1 = SigningKeyFile::generate();
    let key2 = SigningKeyFile::generate();

    // Publish v1 signed with key1 and sync using 1.root.json
    build_signed_repo(&repo_dir, "1.0.0", b"v1", b"cfg=1\n", &key1, 1, 30);
    let repo_url = Url::from_directory_path(&repo_dir).unwrap();
    let trusted_root = repo_dir.join("metadata/1.root.json");
    let out = depot_cmd(
        &root,
        &[
            "repo",
            "add",
            "rot",
            repo_url.as_str(),
            "--trusted-root",
            trusted_root.to_str().unwrap(),
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = depot_cmd(&root, &["update"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Rotate to key2: 2.root.json signed by BOTH key1 (previous) and key2 (new)
    fs::remove_file(repo_dir.join("org.example.app-1.0.0.dpk")).unwrap();
    let build_tmp = tempdir().unwrap();
    let pkg_dir = build_tmp.path().join("app");
    init_package(
        &pkg_dir,
        &InitOptions {
            id: "org.example.app".to_string(),
            name: "Example App".to_string(),
            version: "1.1.0".to_string(),
            description: "Rotated root test".to_string(),
            license: Some("Apache-2.0".to_string()),
            category: Some("utilities".to_string()),
            tags: vec!["rotation".to_string()],
            architectures: vec![Architecture::Arm64, Architecture::X86_64],
            android_min: Some(34),
            abi: None,
            optional_deps: Vec::new(),
            config_files: Vec::new(),
        },
    )
    .unwrap();
    let dpk_v2 = repo_dir.join("org.example.app-1.1.0.dpk");
    pack_package_default(&pkg_dir, &dpk_v2).unwrap();
    let index = generate_repo_index(&repo_dir, &IndexOptions::default()).unwrap();
    fs::write(repo_dir.join("index.json"), index.to_json_pretty().unwrap()).unwrap();

    let mut opts = SignRepoOptions::with_expiry_days(repo_dir.join("metadata"), 2, 30);
    opts.previous_root_keys = vec![key1];
    sign_repository(&index, &key2, &opts).unwrap();

    // Client still pinned to 1.root.json must verify rotation chain to 2.root.json and update!
    let out = depot_cmd(&root, &["update"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = depot_cmd(&root, &["--json", "info", "org.example.app"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("1.1.0"));
}

#[test]
fn phase6_multi_repo_priority_override() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("root");
    let repo_low = tmp.path().join("repo-low");
    let repo_high = tmp.path().join("repo-high");
    let key_low = SigningKeyFile::generate();
    let key_high = SigningKeyFile::generate();

    // Lower priority repo offers HIGHER version 2.0.0; higher priority repo offers 1.0.0.
    build_signed_repo(&repo_low, "2.0.0", b"from-low", b"c\n", &key_low, 1, 30);
    build_signed_repo(&repo_high, "1.0.0", b"from-high", b"c\n", &key_high, 1, 30);

    let out = depot_cmd(
        &root,
        &[
            "repo",
            "add",
            "low",
            Url::from_directory_path(&repo_low).unwrap().as_str(),
            "--priority",
            "10",
            "--trusted-root",
            repo_low.join("metadata/1.root.json").to_str().unwrap(),
        ],
    );
    assert!(out.status.success());
    let out = depot_cmd(
        &root,
        &[
            "repo",
            "add",
            "high",
            Url::from_directory_path(&repo_high).unwrap().as_str(),
            "--priority",
            "50",
            "--trusted-root",
            repo_high.join("metadata/1.root.json").to_str().unwrap(),
        ],
    );
    assert!(out.status.success());

    let out = depot_cmd(&root, &["update"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Higher explicit repository priority MUST win (1.0.0 from 'high' over 2.0.0 from 'low').
    let out = depot_cmd(&root, &["--json", "info", "org.example.app"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"repo_id\": \"high\""), "got: {stdout}");
    assert!(stdout.contains("\"version\": \"1.0.0\""), "got: {stdout}");
}

#[test]
fn phase6_virtual_provider_resolution_and_conflict() {
    use depot_engine::resolver::ConflictSpec;

    let candidates = vec![
        PackageCandidate {
            id: "org.example.app".to_string(),
            version: Version::parse("1.0.0").unwrap(),
            repo_id: "official".to_string(),
            repo_priority: 10,
            provides: Vec::new(),
            replaces: Vec::new(),
            conflicts: Vec::new(),
            dependencies: vec![DependencySpec {
                package_id: "org.example.http-client".to_string(),
                version_req: VersionReq::STAR,
                optional: false,
            }],
            architectures: Vec::new(),
            abi_requires: Vec::new(),
        },
        PackageCandidate {
            id: "org.example.curl".to_string(),
            version: Version::parse("1.0.0").unwrap(),
            repo_id: "official".to_string(),
            repo_priority: 10,
            provides: vec!["org.example.http-client".to_string()],
            replaces: Vec::new(),
            conflicts: vec![ConflictSpec {
                package_id: "org.example.wget".to_string(),
                version_req: VersionReq::STAR,
            }],
            dependencies: Vec::new(),
            architectures: Vec::new(),
            abi_requires: Vec::new(),
        },
        PackageCandidate {
            id: "org.example.wget".to_string(),
            version: Version::parse("1.0.0").unwrap(),
            repo_id: "official".to_string(),
            repo_priority: 10,
            provides: vec!["org.example.http-client".to_string()],
            replaces: Vec::new(),
            conflicts: Vec::new(),
            dependencies: Vec::new(),
            architectures: Vec::new(),
            abi_requires: Vec::new(),
        },
    ];

    let curl_only = vec![
        candidates[0].clone(),
        PackageCandidate {
            conflicts: Vec::new(),
            ..candidates[1].clone()
        },
    ];
    // Virtual provider satisfies dependency
    let resolved = resolve(
        &curl_only,
        &[(
            "org.example.app".to_string(),
            VersionReq::parse("^1.0").unwrap(),
        )],
        &ResolveOptions::default(),
    )
    .unwrap();
    assert!(resolved.iter().any(|p| p.id == "org.example.app"));
    assert!(resolved.iter().any(|p| p.id == "org.example.curl"));

    // Explicit conflict between curl and wget must fail
    let conflict = resolve(
        &candidates,
        &[
            ("org.example.curl".to_string(), VersionReq::STAR),
            ("org.example.wget".to_string(), VersionReq::STAR),
        ],
        &ResolveOptions::default(),
    );
    assert!(conflict.is_err());
}

#[test]
fn phase6_repeated_verify_and_recover_idempotency() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("root");
    let repo_dir = tmp.path().join("repo");
    let key = SigningKeyFile::generate();

    build_signed_repo(&repo_dir, "1.0.0", b"stable", b"k=v\n", &key, 1, 30);
    let out = depot_cmd(
        &root,
        &[
            "repo",
            "add",
            "r",
            Url::from_directory_path(&repo_dir).unwrap().as_str(),
            "--trusted-root",
            repo_dir.join("metadata/1.root.json").to_str().unwrap(),
        ],
    );
    assert!(out.status.success());
    assert!(depot_cmd(&root, &["update"]).status.success());
    assert!(depot_cmd(&root, &["install", "org.example.app"])
        .status
        .success());

    for _ in 0..3 {
        let rec = depot_cmd(&root, &["--json", "recover"]);
        assert!(
            rec.status.success(),
            "{}",
            String::from_utf8_lossy(&rec.stderr)
        );
        assert!(String::from_utf8_lossy(&rec.stdout).contains("[]"));

        let ver = depot_cmd(&root, &["--json", "verify"]);
        assert!(
            ver.status.success(),
            "{}",
            String::from_utf8_lossy(&ver.stderr)
        );
        assert!(String::from_utf8_lossy(&ver.stdout).contains("\"ok\":true"));
    }
}

#[test]
fn integration_multi_repo_tiebreak_and_plan_upgrade_all() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("root");
    let repo_alpha = tmp.path().join("repo-alpha");
    let repo_beta = tmp.path().join("repo-beta");
    let key_alpha = SigningKeyFile::generate();
    let key_beta = SigningKeyFile::generate();

    // Equal priority (20) and equal version (1.0.0): lexicographically smaller repo_id ("alpha") MUST win.
    build_signed_repo(&repo_alpha, "1.0.0", b"alpha", b"c\n", &key_alpha, 1, 30);
    build_signed_repo(&repo_beta, "1.0.0", b"beta", b"c\n", &key_beta, 1, 30);

    assert!(depot_cmd(
        &root,
        &[
            "repo",
            "add",
            "beta",
            Url::from_directory_path(&repo_beta).unwrap().as_str(),
            "--priority",
            "20",
            "--trusted-root",
            repo_beta.join("metadata/1.root.json").to_str().unwrap(),
        ],
    )
    .status
    .success());
    assert!(depot_cmd(
        &root,
        &[
            "repo",
            "add",
            "alpha",
            Url::from_directory_path(&repo_alpha).unwrap().as_str(),
            "--priority",
            "20",
            "--trusted-root",
            repo_alpha.join("metadata/1.root.json").to_str().unwrap(),
        ],
    )
    .status
    .success());

    let out = depot_cmd(&root, &["update"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let info = depot_cmd(&root, &["--json", "info", "org.example.app"]);
    assert!(info.status.success());
    let stdout = String::from_utf8_lossy(&info.stdout);
    assert!(
        stdout.contains("\"repo_id\": \"alpha\""),
        "expected deterministic tie-break winner 'alpha', got: {stdout}"
    );

    // Install v1.0.0, hold it, publish v2.0.0 -> `depot upgrade` (all) skips held package cleanly.
    assert!(depot_cmd(&root, &["install", "org.example.app"])
        .status
        .success());
    assert!(depot_cmd(
        &root,
        &["hold", "org.example.app", "--reason", "stay-on-v1"]
    )
    .status
    .success());
    fs::remove_file(repo_alpha.join("org.example.app-1.0.0.dpk")).unwrap();
    fs::remove_file(repo_beta.join("org.example.app-1.0.0.dpk")).unwrap();
    build_signed_repo(&repo_alpha, "2.0.0", b"alpha-v2", b"c\n", &key_alpha, 2, 30);
    build_signed_repo(&repo_beta, "2.0.0", b"beta-v2", b"c\n", &key_beta, 2, 30);
    assert!(depot_cmd(&root, &["update"]).status.success());

    let up_held = depot_cmd(&root, &["--json", "upgrade"]);
    assert!(
        up_held.status.success(),
        "{}",
        String::from_utf8_lossy(&up_held.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&up_held.stdout).trim(), "[]");
    assert_eq!(fs::read(root.join("bin/app")).unwrap(), b"alpha");

    // Unhold -> `depot upgrade` (all) upgrades to 2.0.0 from 'alpha'.
    assert!(depot_cmd(&root, &["unhold", "org.example.app"])
        .status
        .success());
    let up = depot_cmd(&root, &["--json", "upgrade"]);
    assert!(
        up.status.success(),
        "{}",
        String::from_utf8_lossy(&up.stderr)
    );
    assert!(String::from_utf8_lossy(&up.stdout).contains("\"to\": \"2.0.0\""));
    assert_eq!(fs::read(root.join("bin/app")).unwrap(), b"alpha-v2");
}

#[test]
fn integration_plan_upgrade_all_skips_incompatible_arch_and_abi() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("root");
    let repo_dir = tmp.path().join("repo");
    let key = SigningKeyFile::generate();

    build_signed_repo(&repo_dir, "1.0.0", b"v1", b"c\n", &key, 1, 30);
    assert!(depot_cmd(
        &root,
        &[
            "repo",
            "add",
            "r",
            Url::from_directory_path(&repo_dir).unwrap().as_str(),
            "--priority",
            "10",
            "--trusted-root",
            repo_dir.join("metadata/1.root.json").to_str().unwrap(),
        ],
    )
    .status
    .success());
    assert!(depot_cmd(&root, &["update"]).status.success());
    assert!(depot_cmd(&root, &["install", "org.example.app"])
        .status
        .success());

    // Publish a v2.0.0 index entry whose architecture does NOT match the host AND requires an unavailable ABI.
    let wrong_arch = if cfg!(target_arch = "aarch64") {
        "x86_64"
    } else {
        "arm64"
    };
    let idx = serde_json::json!({
        "schema": 1,
        "packages": [{
            "id": "org.example.app",
            "name": "Example App",
            "version": "2.0.0",
            "description": "Incompatible arch + ABI",
            "filename": "org.example.app-2.0.0.dpk",
            "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
            "size_bytes": 1,
            "architectures": [wrong_arch],
            "abi": "org.depot.missing",
            "abi_version": "^9.0.0"
        }]
    });
    fs::write(
        repo_dir.join("index.json"),
        serde_json::to_string_pretty(&idx).unwrap(),
    )
    .unwrap();
    assert!(depot_cmd(&root, &["update"]).status.success());

    let up = depot_cmd(&root, &["--json", "upgrade"]);
    assert!(
        up.status.success(),
        "{}",
        String::from_utf8_lossy(&up.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&up.stdout).trim(), "[]");
    assert_eq!(fs::read(root.join("bin/app")).unwrap(), b"v1");
}

#[test]
fn wave1_dry_run_clean_completions_and_malformed_abi_rejection() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("root");
    let repo_dir = tmp.path().join("repo");
    let key = SigningKeyFile::generate();

    build_signed_repo(&repo_dir, "1.0.0", b"v1", b"c\n", &key, 1, 30);
    assert!(depot_cmd(
        &root,
        &[
            "repo",
            "add",
            "r",
            Url::from_directory_path(&repo_dir).unwrap().as_str(),
            "--trusted-root",
            repo_dir.join("metadata/1.root.json").to_str().unwrap(),
        ],
    )
    .status
    .success());
    assert!(depot_cmd(&root, &["update"]).status.success());

    // 1. install --dry-run does not mutate files or SQLite state.
    let dry_install = depot_cmd(
        &root,
        &["--json", "install", "org.example.app", "--dry-run"],
    );
    assert!(
        dry_install.status.success(),
        "{}",
        String::from_utf8_lossy(&dry_install.stderr)
    );
    assert!(String::from_utf8_lossy(&dry_install.stdout).contains("\"dry_run\":true"));
    assert!(!root.join("bin/app").exists());

    // Real install, then publish v2.0.0 and test upgrade --dry-run.
    assert!(depot_cmd(&root, &["install", "org.example.app"])
        .status
        .success());
    fs::remove_file(repo_dir.join("org.example.app-1.0.0.dpk")).unwrap();
    build_signed_repo(&repo_dir, "2.0.0", b"v2", b"c\n", &key, 2, 30);
    assert!(depot_cmd(&root, &["update"]).status.success());

    let dry_upgrade = depot_cmd(&root, &["--json", "upgrade", "--dry-run"]);
    assert!(
        dry_upgrade.status.success(),
        "{}",
        String::from_utf8_lossy(&dry_upgrade.stderr)
    );
    assert!(String::from_utf8_lossy(&dry_upgrade.stdout).contains("\"to\": \"2.0.0\""));
    assert_eq!(fs::read(root.join("bin/app")).unwrap(), b"v1");

    // 2. remove --dry-run does not remove installed files.
    let dry_remove = depot_cmd(&root, &["--json", "remove", "org.example.app", "--dry-run"]);
    assert!(
        dry_remove.status.success(),
        "{}",
        String::from_utf8_lossy(&dry_remove.stderr)
    );
    assert!(String::from_utf8_lossy(&dry_remove.stdout).contains("\"action\":\"remove\""));
    assert!(root.join("bin/app").exists());

    // 3. clean removes <root>/.depot/cache and reports bytes reclaimed.
    let cache_dir = root.join(".depot/cache");
    assert!(cache_dir.exists());
    let clean_out = depot_cmd(&root, &["--json", "clean"]);
    assert!(
        clean_out.status.success(),
        "{}",
        String::from_utf8_lossy(&clean_out.stderr)
    );
    assert!(String::from_utf8_lossy(&clean_out.stdout).contains("\"cleaned\":true"));
    assert!(!cache_dir.join("catalog.json").exists());

    // 4. completions generates non-empty bash/zsh/fish output.
    for shell in ["bash", "zsh", "fish"] {
        let comp = depot_cmd(&root, &["completions", shell]);
        assert!(
            comp.status.success(),
            "completions {shell} failed: {}",
            String::from_utf8_lossy(&comp.stderr)
        );
        assert!(!comp.stdout.is_empty(), "empty completions for {shell}");
    }

    // 5. malformed abi_version fails explicitly instead of falling back to VersionReq::STAR.
    let bad_repo = tmp.path().join("bad-repo");
    fs::create_dir_all(&bad_repo).unwrap();
    let bad_idx = serde_json::json!({
        "schema": 1,
        "packages": [{
            "id": "org.example.badabi",
            "name": "Bad ABI",
            "version": "1.0.0",
            "description": "Invalid abi_version requirement",
            "filename": "org.example.badabi-1.0.0.dpk",
            "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
            "size_bytes": 1,
            "abi": "org.depot.libdepot",
            "abi_version": "not-a-valid-semver-req"
        }]
    });
    fs::write(
        bad_repo.join("index.json"),
        serde_json::to_string_pretty(&bad_idx).unwrap(),
    )
    .unwrap();
    let bad_root = tmp.path().join("bad-root");
    assert!(depot_cmd(
        &bad_root,
        &[
            "repo",
            "add",
            "bad",
            Url::from_directory_path(&bad_repo).unwrap().as_str(),
        ],
    )
    .status
    .success());
    let bad_update = depot_cmd(&bad_root, &["update"]);
    assert!(!bad_update.status.success());
    assert!(
        String::from_utf8_lossy(&bad_update.stderr).contains("invalid abi_version"),
        "stderr: {}",
        String::from_utf8_lossy(&bad_update.stderr)
    );
}

#[test]
fn wave2_autoremove_skips_explicit_and_held_and_removes_orphans() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("root");

    let mk_pkg = |id: &str, file: &str| PackagePayload {
        id: id.to_string(),
        name: id.to_string(),
        version: "1.0.0".to_string(),
        primary_category: "libraries".to_string(),
        tags: Vec::new(),
        repo_id: "local".to_string(),
        abi_name: None,
        abi_version: None,
        files: vec![PackageFileEntry {
            rel_path: file.to_string(),
            contents: b"data".to_vec(),
            is_config: false,
            config_policy: None,
        }],
    };

    {
        let mut mgr = TransactionManager::open(&root).unwrap();
        mgr.install(&mk_pkg("org.example.explicit", "bin/explicit"))
            .unwrap();
        mgr.install(&mk_pkg("org.example.held-orphan", "bin/held-orphan"))
            .unwrap();
        mgr.install(&mk_pkg("org.example.orphan", "bin/orphan"))
            .unwrap();
        // Mark held-orphan and orphan as auto-installed (explicit = false); keep explicit = true.
        mgr.db().set_explicit("org.example.explicit", true).unwrap();
        mgr.db()
            .set_explicit("org.example.held-orphan", false)
            .unwrap();
        mgr.db().set_explicit("org.example.orphan", false).unwrap();
        mgr.db()
            .hold_package("org.example.held-orphan", Some("pinned"))
            .unwrap();
    }

    // 1. autoremove --dry-run reports only org.example.orphan without removing anything.
    let dry = depot_cmd(&root, &["--json", "autoremove", "--dry-run"]);
    assert!(
        dry.status.success(),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_out = String::from_utf8_lossy(&dry.stdout);
    assert!(dry_out.contains("org.example.orphan"), "got: {dry_out}");
    assert!(!dry_out.contains("org.example.explicit"), "got: {dry_out}");
    assert!(
        !dry_out.contains("org.example.held-orphan"),
        "got: {dry_out}"
    );
    assert!(root.join("bin/orphan").exists());

    // 2. autoremove removes ONLY org.example.orphan.
    let run = depot_cmd(&root, &["--json", "autoremove"]);
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(!root.join("bin/orphan").exists());
    assert!(root.join("bin/explicit").exists());
    assert!(root.join("bin/held-orphan").exists());
}

#[test]
fn wave4_info_displays_rich_metadata_and_helpful_errors() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("root");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();

    let idx = serde_json::json!({
        "schema": 1,
        "packages": [{
            "id": "org.example.rich",
            "name": "Rich App",
            "version": "1.2.3",
            "description": "App with rich metadata",
            "filename": "org.example.rich-1.2.3.dpk",
            "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
            "size_bytes": 123,
            "license": "Apache-2.0",
            "category": "productivity",
            "tags": ["notes", "fast"],
            "authors": ["Example Author"],
            "homepage": "https://example.org/rich",
            "icon": "https://example.org/rich/icon.png",
            "screenshots": ["https://example.org/rich/shot1.png"],
            "changelog": "1.2.3: Faster search."
        }]
    });
    fs::write(
        repo_dir.join("index.json"),
        serde_json::to_string_pretty(&idx).unwrap(),
    )
    .unwrap();
    assert!(depot_cmd(
        &root,
        &[
            "repo",
            "add",
            "rich",
            Url::from_directory_path(&repo_dir).unwrap().as_str(),
        ],
    )
    .status
    .success());
    assert!(depot_cmd(&root, &["update"]).status.success());

    let info = depot_cmd(&root, &["info", "org.example.rich"]);
    assert!(
        info.status.success(),
        "{}",
        String::from_utf8_lossy(&info.stderr)
    );
    let out = String::from_utf8_lossy(&info.stdout);
    for expected in [
        "License: Apache-2.0",
        "Category: productivity",
        "Tags: notes, fast",
        "Authors: Example Author",
        "Homepage: https://example.org/rich",
        "Icon: https://example.org/rich/icon.png",
        "Screenshots: https://example.org/rich/shot1.png",
        "Changelog: 1.2.3: Faster search.",
    ] {
        assert!(out.contains(expected), "missing '{expected}' in:\n{out}");
    }

    let missing_info = depot_cmd(&root, &["info", "org.example.nope"]);
    assert!(!missing_info.status.success());
    assert!(String::from_utf8_lossy(&missing_info.stderr).contains("depot search"));

    let missing_install = depot_cmd(&root, &["install", "org.example.nope"]);
    assert!(!missing_install.status.success());
    assert!(String::from_utf8_lossy(&missing_install.stderr).contains("depot update"));
}

#[test]
fn wave5_history_files_owns_depends_and_version_commands() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("root");

    let mk_pkg = |id: &str, file: &str| PackagePayload {
        id: id.to_string(),
        name: id.to_string(),
        version: "1.0.0".to_string(),
        primary_category: "utilities".to_string(),
        tags: Vec::new(),
        repo_id: "local".to_string(),
        abi_name: None,
        abi_version: None,
        files: vec![PackageFileEntry {
            rel_path: file.to_string(),
            contents: b"ok".to_vec(),
            is_config: false,
            config_policy: None,
        }],
    };

    {
        let mut mgr = TransactionManager::open(&root).unwrap();
        mgr.install(&mk_pkg("org.example.lib", "lib/libx.so"))
            .unwrap();
        mgr.install(&mk_pkg("org.example.app", "bin/app")).unwrap();
        let mut db = depot_engine::db::PackageDb::open(&root.join(".depot/state.db")).unwrap();
        db.record_dependencies("org.example.app", &["org.example.lib".to_string()])
            .unwrap();
    }

    // 1. history
    let hist = depot_cmd(&root, &["--json", "history"]);
    assert!(
        hist.status.success(),
        "{}",
        String::from_utf8_lossy(&hist.stderr)
    );
    let hist_out = String::from_utf8_lossy(&hist.stdout);
    assert!(hist_out.contains("org.example.app"), "got: {hist_out}");

    // 2. files
    let files = depot_cmd(&root, &["--json", "files", "org.example.app"]);
    assert!(
        files.status.success(),
        "{}",
        String::from_utf8_lossy(&files.stderr)
    );
    assert!(String::from_utf8_lossy(&files.stdout).contains("bin/app"));

    // 3. owns (owned -> 0, unowned -> non-zero)
    let owns = depot_cmd(&root, &["--json", "owns", "bin/app"]);
    assert!(
        owns.status.success(),
        "{}",
        String::from_utf8_lossy(&owns.stderr)
    );
    assert!(String::from_utf8_lossy(&owns.stdout).contains("org.example.app"));
    let unowned = depot_cmd(&root, &["owns", "bin/nope"]);
    assert!(!unowned.status.success());

    // 4. depends
    let deps = depot_cmd(&root, &["--json", "depends", "org.example.app"]);
    assert!(
        deps.status.success(),
        "{}",
        String::from_utf8_lossy(&deps.stderr)
    );
    assert!(String::from_utf8_lossy(&deps.stdout).contains("org.example.lib"));

    // 5. version
    let ver = depot_cmd(&root, &["--json", "version"]);
    assert!(
        ver.status.success(),
        "{}",
        String::from_utf8_lossy(&ver.stderr)
    );
    let ver_out = String::from_utf8_lossy(&ver.stdout);
    assert!(ver_out.contains("depot_cli"), "got: {ver_out}");
    assert!(ver_out.contains("libdepot_abi"), "got: {ver_out}");
}

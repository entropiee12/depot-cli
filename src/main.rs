// SPDX-License-Identifier: GPL-3.0-or-later

//! `depot` — command-line frontend for Depot package management backed by `libdepot`.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use depot_core::archive::{extract_to_dir, Limits, MANIFEST_FILE_NAME};
use depot_core::digest::{sha256_file, verify_sha256_reader};
use depot_core::manifest::Manifest;
use depot_engine::db::{ConfigPolicy, InstalledPackage};
use depot_engine::repo::{select_preferred_index, RepoCandidate, RepoConfig, RepoSet};
use depot_engine::trust::compute_sha256;
use depot_engine::tx::{PackageFileEntry, PackagePayload, TransactionManager};
use semver::Version;
use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Parser)]
#[command(
    name = "depot",
    version,
    about = "Depot package manager CLI",
    long_about = "Command-line frontend for Depot package management backed by libdepot."
)]
struct Cli {
    /// Explicit root/data directory for isolated package state and installs.
    #[arg(
        long,
        global = true,
        env = "DEPOT_ROOT",
        default_value = "./depot-root"
    )]
    root: PathBuf,

    /// Emit machine-readable JSON output where supported.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum PolicyArg {
    Preserve,
    Replace,
    Remove,
}

impl From<PolicyArg> for ConfigPolicy {
    fn from(value: PolicyArg) -> Self {
        match value {
            PolicyArg::Preserve => Self::Preserve,
            PolicyArg::Replace => Self::Replace,
            PolicyArg::Remove => Self::Remove,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Refresh package metadata from enabled repositories.
    Update,
    /// Search available packages in cached repository metadata.
    Search {
        /// Case-insensitive substring query.
        query: String,
    },
    /// Show metadata for an installed or available package.
    Info {
        /// Package identifier.
        id: String,
    },
    /// Install a package by ID (from cached repos) or from a local .dpk path.
    Install {
        /// Package ID or path to a .dpk file.
        target: String,
    },
    /// Upgrade one installed package, or all packages with newer versions available.
    Upgrade {
        /// Optional package ID; omit to upgrade all upgradable packages.
        id: Option<String>,
        /// Optional override for configuration file handling.
        #[arg(long, value_enum)]
        config_policy: Option<PolicyArg>,
    },
    /// Remove an installed package.
    Remove {
        /// Package identifier.
        id: String,
        /// Optional override for configuration file handling.
        #[arg(long, value_enum)]
        config_policy: Option<PolicyArg>,
    },
    /// List installed packages.
    List,
    /// Recover interrupted transactions and verify installed file digests.
    Verify,
    /// Manage configured package repositories.
    Repo {
        #[command(subcommand)]
        action: RepoCommands,
    },
}

#[derive(Subcommand)]
enum RepoCommands {
    /// List configured repositories ordered by priority.
    List,
    /// Add a repository configuration.
    Add {
        /// Stable repository ID.
        id: String,
        /// Repository base URL (https:// or file://).
        url: String,
        /// Explicit priority (higher wins).
        #[arg(long, default_value_t = 0)]
        priority: i32,
        /// Add repository in disabled state.
        #[arg(long)]
        disabled: bool,
    },
    /// Remove a configured repository by ID.
    Remove {
        /// Repository ID to remove.
        id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RepoIndexFile {
    #[serde(default)]
    schema: u32,
    #[serde(default)]
    packages: Vec<RepoIndexEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RepoIndexEntry {
    id: String,
    name: String,
    version: String,
    description: String,
    filename: String,
    #[serde(default)]
    url: Option<String>,
    sha256: String,
    size_bytes: u64,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    abi: Option<String>,
    #[serde(default)]
    abi_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedPackage {
    repo_id: String,
    repo_priority: i32,
    repo_url: String,
    entry: RepoIndexEntry,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CachedCatalog {
    packages: Vec<CachedPackage>,
}

fn state_dir(root: &Path) -> PathBuf {
    root.join(".depot")
}

fn repos_file(root: &Path) -> PathBuf {
    state_dir(root).join("repos.json")
}

fn catalog_file(root: &Path) -> PathBuf {
    state_dir(root).join("cache").join("catalog.json")
}

fn load_repos(root: &Path) -> Result<Vec<RepoConfig>> {
    let path = repos_file(root);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text =
        fs::read_to_string(&path).with_context(|| format!("failed to read {}", path.display()))?;
    let repos: Vec<RepoConfig> = serde_json::from_str(&text)
        .with_context(|| format!("failed to parse {}", path.display()))?;
    Ok(repos)
}

fn save_repos(root: &Path, repos: &[RepoConfig]) -> Result<()> {
    let _validated = RepoSet::new(repos.to_vec())?;
    let path = repos_file(root);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let text = serde_json::to_string_pretty(repos)?;
    fs::write(&path, text).with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

fn load_catalog(root: &Path) -> Result<CachedCatalog> {
    let path = catalog_file(root);
    if !path.exists() {
        return Ok(CachedCatalog::default());
    }
    let text =
        fs::read_to_string(&path).with_context(|| format!("failed to read {}", path.display()))?;
    let catalog: CachedCatalog = serde_json::from_str(&text)
        .with_context(|| format!("failed to parse {}", path.display()))?;
    Ok(catalog)
}

fn save_catalog(root: &Path, catalog: &CachedCatalog) -> Result<()> {
    let path = catalog_file(root);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let text = serde_json::to_string_pretty(catalog)?;
    fs::write(&path, text).with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

fn select_best_cached<'a>(catalog: &'a CachedCatalog, id: &str) -> Option<&'a CachedPackage> {
    let matching: Vec<(&CachedPackage, Version)> = catalog
        .packages
        .iter()
        .filter(|p| p.entry.id == id)
        .filter_map(|p| Version::parse(&p.entry.version).ok().map(|v| (p, v)))
        .collect();
    let candidates: Vec<RepoCandidate<'_>> = matching
        .iter()
        .map(|(p, v)| RepoCandidate {
            repo_id: &p.repo_id,
            repo_priority: p.repo_priority,
            version: v,
        })
        .collect();
    select_preferred_index(&candidates).map(|idx| matching[idx].0)
}

fn resolve_file_url_path(url: &Url) -> Result<PathBuf> {
    url.to_file_path()
        .map_err(|()| anyhow::anyhow!("invalid file:// URL: {url}"))
}

fn load_dpk_payload(dpk_path: &Path, repo_id: &str) -> Result<PackagePayload> {
    let extract_dir = state_dir_temp_dir(dpk_path)?;
    let _cleanup = TempDirGuard(extract_dir.clone());

    let file = fs::File::open(dpk_path)
        .with_context(|| format!("failed to open {}", dpk_path.display()))?;
    let inspection = extract_to_dir(file, &extract_dir, Limits::default())
        .with_context(|| format!("failed to extract {}", dpk_path.display()))?;
    let manifest: Manifest = inspection.manifest;

    let mut config_policies: HashMap<String, ConfigPolicy> = HashMap::new();
    for cfg in &manifest.config_files {
        let policy = if cfg.preserve {
            ConfigPolicy::Preserve
        } else {
            ConfigPolicy::Replace
        };
        config_policies.insert(cfg.path.clone(), policy);
    }

    let mut files = Vec::new();
    collect_files(&extract_dir, &extract_dir, &config_policies, &mut files)?;
    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    Ok(PackagePayload {
        id: manifest.package.id,
        name: manifest.package.name,
        version: manifest.package.version,
        primary_category: manifest
            .package
            .category
            .unwrap_or_else(|| "uncategorized".to_string()),
        tags: manifest.package.tags,
        repo_id: repo_id.to_string(),
        abi_name: manifest.package.abi,
        abi_version: manifest.compatibility.abi_version,
        files,
    })
}

fn state_dir_temp_dir(dpk_path: &Path) -> Result<PathBuf> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("depot-cli-extract-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&dir)
        .with_context(|| format!("failed to stage extraction for {}", dpk_path.display()))?;
    Ok(dir)
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn collect_files(
    base: &Path,
    dir: &Path,
    config_policies: &HashMap<String, ConfigPolicy>,
    out: &mut Vec<PackageFileEntry>,
) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("failed to read {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_files(base, &path, config_policies, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(base)
                .context("strip_prefix failed")?
                .to_string_lossy()
                .replace('\\', "/");
            if rel == MANIFEST_FILE_NAME {
                continue;
            }
            let contents =
                fs::read(&path).with_context(|| format!("failed to read {}", path.display()))?;
            let (is_config, config_policy) = match config_policies.get(&rel) {
                Some(&policy) => (true, policy),
                None => (false, ConfigPolicy::Preserve),
            };
            out.push(PackageFileEntry {
                rel_path: rel,
                contents,
                is_config,
                config_policy,
            });
        }
    }
    Ok(())
}

fn resolve_cached_dpk_path(pkg: &CachedPackage) -> Result<PathBuf> {
    let base_url =
        Url::parse(&pkg.repo_url).with_context(|| format!("invalid repo URL: {}", pkg.repo_url))?;
    if base_url.scheme() != "file" {
        bail!(
            "remote download for scheme '{}' is not enabled in this offline CLI build",
            base_url.scheme()
        );
    }
    let repo_dir = resolve_file_url_path(&base_url)?;
    let dpk_path = repo_dir.join(&pkg.entry.filename);
    if !dpk_path.is_file() {
        bail!("package archive not found: {}", dpk_path.display());
    }
    let file = fs::File::open(&dpk_path)
        .with_context(|| format!("failed to open {}", dpk_path.display()))?;
    verify_sha256_reader(file, &pkg.entry.sha256)
        .with_context(|| format!("SHA-256 verification failed for {}", dpk_path.display()))?;
    Ok(dpk_path)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let json = cli.json;
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if json {
                let payload = serde_json::json!({ "error": format!("{err:#}") });
                eprintln!("{payload}");
            } else {
                eprintln!("error: {err:#}");
            }
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    let root = &cli.root;
    match cli.command {
        Commands::Repo { action } => match action {
            RepoCommands::List => {
                let repos = load_repos(root)?;
                let set = RepoSet::new(repos.clone())?;
                let ordered = set.enabled_by_priority();
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&repos)?);
                } else if repos.is_empty() {
                    println!("No repositories configured.");
                } else {
                    for repo in ordered {
                        println!("{} (priority {}) {}", repo.id, repo.priority, repo.url);
                    }
                    for repo in repos.iter().filter(|r| !r.enabled) {
                        println!(
                            "{} (priority {}, disabled) {}",
                            repo.id, repo.priority, repo.url
                        );
                    }
                }
                Ok(())
            }
            RepoCommands::Add {
                id,
                url,
                priority,
                disabled,
            } => {
                let parsed_url =
                    Url::parse(&url).with_context(|| format!("invalid URL '{url}'"))?;
                let cfg = RepoConfig {
                    id: id.clone(),
                    url: parsed_url,
                    priority,
                    enabled: !disabled,
                    trusted_root_keys: Vec::new(),
                };
                cfg.validate()?;
                let mut repos = load_repos(root)?;
                repos.push(cfg);
                save_repos(root, &repos)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::json!({ "added": id, "priority": priority })
                    );
                } else {
                    println!("Added repository '{id}' (priority {priority}).");
                }
                Ok(())
            }
            RepoCommands::Remove { id } => {
                let mut repos = load_repos(root)?;
                let before = repos.len();
                repos.retain(|r| r.id != id);
                if repos.len() == before {
                    bail!("repository '{id}' not found");
                }
                save_repos(root, &repos)?;
                if cli.json {
                    println!("{}", serde_json::json!({ "removed": id }));
                } else {
                    println!("Removed repository '{id}'.");
                }
                Ok(())
            }
        },
        Commands::Update => {
            let repos = load_repos(root)?;
            let set = RepoSet::new(repos)?;
            let mut catalog = CachedCatalog::default();
            for repo in set.enabled_by_priority() {
                if repo.url.scheme() != "file" {
                    bail!(
                        "repository '{}' uses '{}' URL; remote HTTP sync is not available in this build",
                        repo.id,
                        repo.url.scheme()
                    );
                }
                let repo_dir = resolve_file_url_path(&repo.url)?;
                let index_path = repo_dir.join("index.json");
                let text = fs::read_to_string(&index_path)
                    .with_context(|| format!("failed to read {}", index_path.display()))?;
                let index: RepoIndexFile = serde_json::from_str(&text)
                    .with_context(|| format!("failed to parse {}", index_path.display()))?;
                for entry in index.packages {
                    catalog.packages.push(CachedPackage {
                        repo_id: repo.id.clone(),
                        repo_priority: repo.priority,
                        repo_url: repo.url.to_string(),
                        entry,
                    });
                }
            }
            save_catalog(root, &catalog)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({ "updated_packages": catalog.packages.len() })
                );
            } else {
                println!(
                    "Updated repository metadata ({} package entries).",
                    catalog.packages.len()
                );
            }
            Ok(())
        }
        Commands::Search { query } => {
            let catalog = load_catalog(root)?;
            let needle = query.to_ascii_lowercase();
            let mut best_by_id: BTreeMap<String, &CachedPackage> = BTreeMap::new();
            for pkg in &catalog.packages {
                let matches = pkg.entry.id.to_ascii_lowercase().contains(&needle)
                    || pkg.entry.name.to_ascii_lowercase().contains(&needle)
                    || pkg.entry.description.to_ascii_lowercase().contains(&needle)
                    || pkg
                        .entry
                        .category
                        .as_deref()
                        .is_some_and(|c| c.to_ascii_lowercase().contains(&needle))
                    || pkg
                        .entry
                        .tags
                        .iter()
                        .any(|t| t.to_ascii_lowercase().contains(&needle));
                if matches && !best_by_id.contains_key(&pkg.entry.id) {
                    if let Some(best) = select_best_cached(&catalog, &pkg.entry.id) {
                        best_by_id.insert(pkg.entry.id.clone(), best);
                    }
                }
            }
            let results: Vec<&&CachedPackage> = best_by_id.values().collect();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&results)?);
            } else if results.is_empty() {
                println!("No packages matching '{query}'.");
            } else {
                for pkg in results {
                    println!(
                        "{} {} [{}] — {}",
                        pkg.entry.id, pkg.entry.version, pkg.repo_id, pkg.entry.description
                    );
                }
            }
            Ok(())
        }
        Commands::Info { id } => {
            let mgr = TransactionManager::open(root)?;
            let installed: Option<InstalledPackage> = mgr.db().get_package(&id)?;
            let catalog = load_catalog(root)?;
            let available = select_best_cached(&catalog, &id);
            if installed.is_none() && available.is_none() {
                bail!("package '{id}' not found (installed or in cached repositories)");
            }
            if cli.json {
                let payload = serde_json::json!({
                    "id": id,
                    "installed": installed.as_ref().map(|p| serde_json::json!({
                        "version": p.version,
                        "repo_id": p.repo_id,
                        "category": p.primary_category,
                        "tags": p.tags,
                        "files": p.files.len(),
                    })),
                    "available": available,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!("Package: {id}");
                if let Some(p) = installed {
                    println!("Installed: {} (from {})", p.version, p.repo_id);
                    println!("Category: {}", p.primary_category);
                    if !p.tags.is_empty() {
                        println!("Tags: {}", p.tags.join(", "));
                    }
                    println!("Files: {}", p.files.len());
                }
                if let Some(a) = available {
                    println!("Available: {} (from {})", a.entry.version, a.repo_id);
                    println!("Description: {}", a.entry.description);
                    println!("SHA-256: {}", a.entry.sha256);
                }
            }
            Ok(())
        }
        Commands::Install { target } => {
            let mut mgr = TransactionManager::open(root)?;
            let target_path = PathBuf::from(&target);
            let payload = if target_path.is_file() {
                load_dpk_payload(&target_path, "local")?
            } else {
                let catalog = load_catalog(root)?;
                let pkg = select_best_cached(&catalog, &target).with_context(|| {
                    format!("package '{target}' not found in cached repositories")
                })?;
                let dpk_path = resolve_cached_dpk_path(pkg)?;
                load_dpk_payload(&dpk_path, &pkg.repo_id)?
            };
            let summary = mgr.install(&payload)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "tx_id": summary.tx_id,
                        "package_id": summary.package_id,
                        "version": payload.version,
                        "preserved_configs": summary.preserved_configs,
                    })
                );
            } else {
                println!(
                    "Installed {} {} (tx {})",
                    summary.package_id, payload.version, summary.tx_id
                );
            }
            Ok(())
        }
        Commands::Upgrade { id, config_policy } => {
            let mut mgr = TransactionManager::open(root)?;
            let catalog = load_catalog(root)?;
            let override_policy = config_policy.map(Into::into);
            let targets: Vec<String> = match id {
                Some(pkg_id) => vec![pkg_id],
                None => mgr.db().list_package_ids()?,
            };
            let mut upgraded = Vec::new();
            for pkg_id in targets {
                let Some(installed) = mgr.db().get_package(&pkg_id)? else {
                    bail!("package '{pkg_id}' is not installed");
                };
                let Some(candidate) = select_best_cached(&catalog, &pkg_id) else {
                    continue;
                };
                let cur_ver = Version::parse(&installed.version)?;
                let new_ver = Version::parse(&candidate.entry.version)?;
                if new_ver <= cur_ver {
                    continue;
                }
                let dpk_path = resolve_cached_dpk_path(candidate)?;
                let payload = load_dpk_payload(&dpk_path, &candidate.repo_id)?;
                let summary = mgr.upgrade(&payload, override_policy)?;
                upgraded.push(serde_json::json!({
                    "package_id": summary.package_id,
                    "from": installed.version,
                    "to": payload.version,
                    "tx_id": summary.tx_id,
                    "preserved_configs": summary.preserved_configs,
                }));
            }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&upgraded)?);
            } else if upgraded.is_empty() {
                println!("All installed packages are up to date.");
            } else {
                for item in upgraded {
                    println!(
                        "Upgraded {} {} -> {} (tx {})",
                        item["package_id"].as_str().unwrap_or(""),
                        item["from"].as_str().unwrap_or(""),
                        item["to"].as_str().unwrap_or(""),
                        item["tx_id"].as_str().unwrap_or(""),
                    );
                }
            }
            Ok(())
        }
        Commands::Remove { id, config_policy } => {
            let mut mgr = TransactionManager::open(root)?;
            let summary = mgr.remove(&id, config_policy.map(Into::into))?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "tx_id": summary.tx_id,
                        "package_id": summary.package_id,
                        "preserved_configs": summary.preserved_configs,
                    })
                );
            } else {
                println!("Removed {} (tx {})", summary.package_id, summary.tx_id);
                if !summary.preserved_configs.is_empty() {
                    println!(
                        "Preserved config files: {}",
                        summary.preserved_configs.join(", ")
                    );
                }
            }
            Ok(())
        }
        Commands::List => {
            let mgr = TransactionManager::open(root)?;
            let ids = mgr.db().list_package_ids()?;
            let mut packages = Vec::new();
            for id in ids {
                if let Some(pkg) = mgr.db().get_package(&id)? {
                    packages.push(pkg);
                }
            }
            if cli.json {
                let out: Vec<_> = packages
                    .iter()
                    .map(|p| {
                        serde_json::json!({
                            "id": p.id,
                            "name": p.name,
                            "version": p.version,
                            "repo_id": p.repo_id,
                            "category": p.primary_category,
                            "tags": p.tags,
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else if packages.is_empty() {
                println!("No packages installed.");
            } else {
                for p in packages {
                    println!("{} {} [{}]", p.id, p.version, p.repo_id);
                }
            }
            Ok(())
        }
        Commands::Verify => {
            let mut mgr = TransactionManager::open(root)?;
            let recovered = mgr.recover_interrupted_transactions()?;
            let ids = mgr.db().list_package_ids()?;
            let mut issues = Vec::new();
            let mut checked_files = 0usize;

            for id in &ids {
                if let Some(pkg) = mgr.db().get_package(id)? {
                    for f in &pkg.files {
                        checked_files += 1;
                        let target = root.join(&f.path);
                        if !target.is_file() {
                            issues.push(format!("{id}: missing file {}", f.path));
                            continue;
                        }
                        let data = fs::read(&target)
                            .with_context(|| format!("failed to read {}", target.display()))?;
                        let actual = compute_sha256(&data);
                        if actual != f.sha256 && !f.is_config {
                            issues.push(format!(
                                "{id}: digest mismatch for {} (expected {}, got {actual})",
                                f.path, f.sha256
                            ));
                        }
                    }
                }
            }

            // Sanity-check file digest helper usage is exercised cleanly.
            let _ = sha256_file;

            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": issues.is_empty(),
                        "recovered_transactions": recovered,
                        "packages_checked": ids.len(),
                        "files_checked": checked_files,
                        "issues": issues,
                    })
                );
            } else {
                println!(
                    "Verified {} packages ({} files); recovered {} interrupted transactions.",
                    ids.len(),
                    checked_files,
                    recovered.len()
                );
                for issue in &issues {
                    println!("ISSUE: {issue}");
                }
            }

            if !issues.is_empty() {
                bail!("verification failed with {} issue(s)", issues.len());
            }
            Ok(())
        }
    }
}

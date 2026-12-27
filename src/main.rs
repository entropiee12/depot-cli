// SPDX-License-Identifier: GPL-3.0-or-later

//! `depot` — command-line frontend for Depot package management backed by `libdepot`.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::{generate, Shell};
use depot_core::archive::{extract_to_dir, Limits, MANIFEST_FILE_NAME};
use depot_core::digest::verify_sha256_reader;
use depot_core::manifest::Manifest;
use depot_engine::abi::{AbiProvider, AbiRequirement, Arch};
use depot_engine::db::{ConfigPolicy, InstalledPackage};
use depot_engine::ffi::{EngineHandle, LIBDEPOT_ABI_VERSION};
use depot_engine::repo::{
    merge_indexes_by_priority, select_preferred_index, RepoCandidate, RepoConfig,
    RepoIndex as EngineRepoIndex, RepoIndexEntry as EngineRepoIndexEntry, RepoSet,
};
use depot_engine::resolver::PackageCandidate;
use depot_engine::trust::{compute_sha256, validate_repo_url, VerifiedRepository};
use depot_engine::tx::{PackageFileEntry, PackagePayload, TransactionManager};
use rusqlite::{params, Connection, OpenFlags};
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
    /// Refresh package metadata from enabled repositories (TUF-verified when root is configured).
    #[command(alias = "sync")]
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
        /// Show the planned installation without modifying state or files.
        #[arg(long)]
        dry_run: bool,
    },
    /// Upgrade one installed package, or all packages with newer versions available.
    Upgrade {
        /// Optional package ID; omit to upgrade all upgradable packages.
        id: Option<String>,
        /// Optional override for configuration file handling.
        #[arg(long, value_enum)]
        config_policy: Option<PolicyArg>,
        /// Show planned upgrades without modifying state or files.
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove an installed package.
    Remove {
        /// Package identifier.
        id: String,
        /// Optional override for configuration file handling.
        #[arg(long, value_enum)]
        config_policy: Option<PolicyArg>,
        /// Show the planned removal without modifying state or files.
        #[arg(long)]
        dry_run: bool,
    },
    /// Clear cached repository metadata and temporary files inside --root.
    Clean,
    /// Remove orphaned auto-installed packages no longer required by explicit or held packages.
    Autoremove {
        /// Optional override for configuration file handling.
        #[arg(long, value_enum)]
        config_policy: Option<PolicyArg>,
        /// Show planned removals without modifying state or files.
        #[arg(long)]
        dry_run: bool,
    },
    /// Show transaction journal history from SQLite.
    History,
    /// List files exclusively owned by an installed package.
    Files {
        /// Installed package identifier.
        id: String,
    },
    /// Print the installed package that owns a relative file path.
    Owns {
        /// Relative file path inside --root (e.g. bin/tool).
        path: String,
    },
    /// List recorded dependencies for an installed package.
    Depends {
        /// Installed package identifier.
        id: String,
    },
    /// Print depot-cli and libdepot ABI versions.
    Version,
    /// Generate shell completion scripts for bash, zsh, or fish.
    Completions {
        /// Target shell.
        #[arg(value_enum)]
        shell: Shell,
    },
    /// Pin an installed package at its current version to prevent upgrades.
    Hold {
        /// Package identifier.
        id: String,
        /// Optional human-readable reason for the hold.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Release a hold on an installed package.
    Unhold {
        /// Package identifier.
        id: String,
    },
    /// Recover any interrupted filesystem transactions.
    Recover,
    /// List installed packages.
    List,
    /// Recover interrupted transactions, run SQLite integrity check, and verify file digests.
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
        /// Optional path to a trusted TUF root.json file for this repository.
        #[arg(long)]
        trusted_root: Option<PathBuf>,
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
    license: Option<String>,
    #[serde(default)]
    homepage: Option<String>,
    #[serde(default)]
    authors: Vec<String>,
    #[serde(default)]
    icon: Option<String>,
    #[serde(default)]
    screenshots: Vec<String>,
    #[serde(default)]
    changelog: Option<String>,
    #[serde(default)]
    abi: Option<String>,
    #[serde(default)]
    abi_version: Option<String>,
    #[serde(default)]
    architectures: Vec<String>,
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

fn host_arch() -> Arch {
    if cfg!(target_arch = "aarch64") {
        Arch::Arm64
    } else {
        Arch::X86_64
    }
}

fn state_dir(root: &Path) -> PathBuf {
    root.join(".depot")
}

fn repos_file(root: &Path) -> PathBuf {
    state_dir(root).join("repos.json")
}

fn trusted_roots_dir(root: &Path) -> PathBuf {
    state_dir(root).join("trusted-roots")
}

fn trusted_root_path(root: &Path, repo_id: &str) -> PathBuf {
    trusted_roots_dir(root).join(format!("{repo_id}.root.json"))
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

    let mut config_policies: HashMap<String, Option<ConfigPolicy>> = HashMap::new();
    for cfg in &manifest.config_files {
        let policy = if cfg.preserve {
            Some(ConfigPolicy::Preserve)
        } else {
            Some(ConfigPolicy::Replace)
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
    config_policies: &HashMap<String, Option<ConfigPolicy>>,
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
                None => (false, None),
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
    validate_repo_url(&pkg.repo_id, &base_url)?;
    if base_url.scheme() != "file" {
        bail!(
            "remote download for scheme '{}' requires TUF verified transport",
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
                trusted_root,
            } => {
                let parsed_url =
                    Url::parse(&url).with_context(|| format!("invalid URL '{url}'"))?;
                validate_repo_url(&id, &parsed_url)?;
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
                if let Some(root_src) = trusted_root {
                    let dest = trusted_root_path(root, &id);
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::copy(&root_src, &dest).with_context(|| {
                        format!(
                            "failed to copy trusted root {} to {}",
                            root_src.display(),
                            dest.display()
                        )
                    })?;
                }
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
                let root_file = trusted_root_path(root, &id);
                if root_file.exists() {
                    let _ = fs::remove_file(root_file);
                }
                if cli.json {
                    println!("{}", serde_json::json!({ "removed": id }));
                } else {
                    println!("Removed repository '{id}'.");
                }
                Ok(())
            }
        },
        Commands::Update => {
            let engine = EngineHandle::open(root, host_arch())?;
            let repos = load_repos(root)?;
            let set = RepoSet::new(repos)?;
            let mut repo_indexes: Vec<(i32, EngineRepoIndex)> = Vec::new();
            let mut raw_entries: HashMap<(String, String, String), CachedPackage> = HashMap::new();
            for repo in set.enabled_by_priority() {
                validate_repo_url(&repo.id, &repo.url)?;
                let root_file = trusted_root_path(root, &repo.id);
                if root_file.is_file() {
                    let trusted_root = fs::read(&root_file).with_context(|| {
                        format!("failed to read trusted root {}", root_file.display())
                    })?;
                    let base = repo.url.as_str().trim_end_matches('/');
                    let metadata_url = Url::parse(&format!("{base}/metadata/"))?;
                    let targets_url = Url::parse(&format!("{base}/"))?;
                    let datastore = engine.repo_datastore_dir(&repo.id);
                    let _verified = VerifiedRepository::load_blocking(
                        &repo.id,
                        metadata_url,
                        targets_url,
                        &trusted_root,
                        &datastore,
                    )
                    .with_context(|| format!("TUF verification failed for '{}'", repo.id))?;
                }
                if repo.url.scheme() != "file" {
                    bail!(
                        "repository '{}' uses '{}'; remote index sync requires file:// or configured TUF index",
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
                let mut eng_entries = Vec::with_capacity(index.packages.len());
                for entry in index.packages {
                    let parsed_ver = Version::parse(&entry.version).with_context(|| {
                        format!(
                            "invalid SemVer '{}' for package '{}' in repo '{}'",
                            entry.version, entry.id, repo.id
                        )
                    })?;
                    let arches: Vec<Arch> = entry
                        .architectures
                        .iter()
                        .filter_map(|s| Arch::parse(s).ok())
                        .collect();
                    let abi_requires = match entry.abi_version.as_deref() {
                        Some(ver) => {
                            let req = semver::VersionReq::parse(ver).with_context(|| {
                                format!(
                                    "invalid abi_version requirement '{}' for package '{}' in repo '{}'",
                                    ver, entry.id, repo.id
                                )
                            })?;
                            vec![AbiRequirement {
                                name: entry.abi.clone().unwrap_or_else(|| "libdepot".to_string()),
                                version_req: req,
                                arch: Some(host_arch()),
                            }]
                        }
                        None => Vec::new(),
                    };
                    eng_entries.push(EngineRepoIndexEntry {
                        id: entry.id.clone(),
                        name: entry.name.clone(),
                        version: parsed_ver,
                        primary_category: entry
                            .category
                            .clone()
                            .unwrap_or_else(|| "uncategorized".to_string()),
                        tags: entry.tags.clone(),
                        target_path: entry.filename.clone(),
                        sha256: Some(entry.sha256.clone()),
                        architectures: arches,
                        abi_requires,
                        description: Some(entry.description.clone()),
                        author: (!entry.authors.is_empty()).then(|| entry.authors.join(", ")),
                        license: entry.license.clone(),
                        homepage: entry.homepage.clone(),
                        source_code: None,
                        icon: entry.icon.clone(),
                        screenshots: entry.screenshots.clone(),
                        changelog: entry.changelog.clone(),
                        added_ms: None,
                        last_updated_ms: None,
                        min_sdk_version: None,
                    });
                    raw_entries.insert(
                        (repo.id.clone(), entry.id.clone(), entry.version.clone()),
                        CachedPackage {
                            repo_id: repo.id.clone(),
                            repo_priority: repo.priority,
                            repo_url: repo.url.to_string(),
                            entry,
                        },
                    );
                }
                repo_indexes.push((
                    repo.priority,
                    EngineRepoIndex {
                        schema: if index.schema == 0 { 1 } else { index.schema },
                        repo_id: repo.id.clone(),
                        packages: eng_entries,
                    },
                ));
            }
            let merged = merge_indexes_by_priority(&repo_indexes);
            let mut catalog = CachedCatalog::default();
            for winner in merged {
                let key = (
                    winner.repo_id,
                    winner.entry.id,
                    winner.entry.version.to_string(),
                );
                if let Some(pkg) = raw_entries.remove(&key) {
                    catalog.packages.push(pkg);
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
            let engine = EngineHandle::open(root, host_arch())?;
            let installed: Option<InstalledPackage> = engine.get_installed(&id)?;
            let holds = engine.list_holds()?;
            let is_held = holds.iter().any(|h| h.package_id == id);
            let catalog = load_catalog(root)?;
            let available = select_best_cached(&catalog, &id);
            if installed.is_none() && available.is_none() {
                bail!(
                    "package '{id}' not found (installed or in cached repositories). \
                     Try 'depot update' to refresh metadata or 'depot search {id}'."
                );
            }
            if cli.json {
                let payload = serde_json::json!({
                    "id": id,
                    "held": is_held,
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
                    let hold_suffix = if is_held { " [HELD]" } else { "" };
                    println!("Installed: {} (from {}){hold_suffix}", p.version, p.repo_id);
                    println!("Category: {}", p.primary_category);
                    if !p.tags.is_empty() {
                        println!("Tags: {}", p.tags.join(", "));
                    }
                    println!("Files: {}", p.files.len());
                }
                if let Some(a) = available {
                    println!("Available: {} (from {})", a.entry.version, a.repo_id);
                    println!("Description: {}", a.entry.description);
                    if let Some(license) = &a.entry.license {
                        println!("License: {license}");
                    }
                    if let Some(cat) = &a.entry.category {
                        println!("Category: {cat}");
                    }
                    if !a.entry.tags.is_empty() {
                        println!("Tags: {}", a.entry.tags.join(", "));
                    }
                    if !a.entry.authors.is_empty() {
                        println!("Authors: {}", a.entry.authors.join(", "));
                    }
                    if let Some(homepage) = &a.entry.homepage {
                        println!("Homepage: {homepage}");
                    }
                    if let Some(icon) = &a.entry.icon {
                        println!("Icon: {icon}");
                    }
                    if !a.entry.screenshots.is_empty() {
                        println!("Screenshots: {}", a.entry.screenshots.join(", "));
                    }
                    if let Some(changelog) = &a.entry.changelog {
                        println!("Changelog: {changelog}");
                    }
                    println!("SHA-256: {}", a.entry.sha256);
                }
            }
            Ok(())
        }
        Commands::Install { target, dry_run } => {
            let mut engine = EngineHandle::open(root, host_arch())?;
            let target_path = PathBuf::from(&target);
            let payload = if target_path.is_file() {
                load_dpk_payload(&target_path, "local")?
            } else {
                let catalog = load_catalog(root)?;
                let pkg = select_best_cached(&catalog, &target).with_context(|| {
                    format!(
                        "package '{target}' not found in cached repositories. \
                         Try 'depot repo list' or 'depot update' first."
                    )
                })?;
                let dpk_path = resolve_cached_dpk_path(pkg)?;
                load_dpk_payload(&dpk_path, &pkg.repo_id)?
            };
            if dry_run {
                if cli.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "dry_run": true,
                            "action": "install",
                            "package_id": payload.id,
                            "version": payload.version,
                            "repo_id": payload.repo_id,
                            "files": payload.files.len(),
                        })
                    );
                } else {
                    println!(
                        "Would install {} {} from {} ({} files)",
                        payload.id,
                        payload.version,
                        payload.repo_id,
                        payload.files.len()
                    );
                }
                return Ok(());
            }
            let summary = engine.install(&payload)?;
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
        Commands::Upgrade {
            id,
            config_policy,
            dry_run,
        } => {
            let mut engine = EngineHandle::open(root, host_arch())?;
            let catalog = load_catalog(root)?;
            let override_policy = config_policy.map(Into::into);
            let mut upgraded = Vec::new();
            let planned_targets: Vec<String> = match id {
                Some(pkg_id) => vec![pkg_id],
                None => {
                    let summaries = engine.list_installed()?;
                    let mut installed_pkgs = Vec::with_capacity(summaries.len());
                    let mut available_abis = Vec::new();
                    for s in &summaries {
                        if let Some(pkg) = engine.get_installed(&s.id)? {
                            if let (Some(name), Some(ver_str)) = (&pkg.abi_name, &pkg.abi_version) {
                                if let Ok(version) = Version::parse(ver_str) {
                                    available_abis.push(AbiProvider {
                                        name: name.clone(),
                                        version,
                                        arch: host_arch(),
                                    });
                                }
                            }
                            installed_pkgs.push(pkg);
                        }
                    }
                    let mut candidates = Vec::with_capacity(catalog.packages.len());
                    for p in &catalog.packages {
                        let version = Version::parse(&p.entry.version).with_context(|| {
                            format!(
                                "invalid SemVer '{}' for package '{}'",
                                p.entry.version, p.entry.id
                            )
                        })?;
                        let architectures = p
                            .entry
                            .architectures
                            .iter()
                            .filter_map(|s| Arch::parse(s).ok())
                            .collect();
                        let abi_requires = match p.entry.abi_version.as_deref() {
                            Some(ver) => {
                                let req = semver::VersionReq::parse(ver).with_context(|| {
                                    format!(
                                        "invalid abi_version requirement '{}' for package '{}'",
                                        ver, p.entry.id
                                    )
                                })?;
                                vec![AbiRequirement {
                                    name: p
                                        .entry
                                        .abi
                                        .clone()
                                        .unwrap_or_else(|| "libdepot".to_string()),
                                    version_req: req,
                                    arch: Some(host_arch()),
                                }]
                            }
                            None => Vec::new(),
                        };
                        candidates.push(PackageCandidate {
                            id: p.entry.id.clone(),
                            version,
                            repo_id: p.repo_id.clone(),
                            repo_priority: p.repo_priority,
                            architectures,
                            abi_requires,
                            provides: Vec::new(),
                            replaces: Vec::new(),
                            dependencies: Vec::new(),
                            conflicts: Vec::new(),
                        });
                    }
                    engine
                        .plan_upgrade_all(&installed_pkgs, &candidates, &available_abis)?
                        .into_iter()
                        .map(|u| u.package_id)
                        .collect()
                }
            };
            for pkg_id in planned_targets {
                let Some(installed) = engine.get_installed(&pkg_id)? else {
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
                if dry_run {
                    upgraded.push(serde_json::json!({
                        "dry_run": true,
                        "package_id": pkg_id,
                        "from": installed.version,
                        "to": candidate.entry.version,
                        "repo_id": candidate.repo_id,
                    }));
                    continue;
                }
                let dpk_path = resolve_cached_dpk_path(candidate)?;
                let payload = load_dpk_payload(&dpk_path, &candidate.repo_id)?;
                let summary = engine.upgrade(&payload, override_policy)?;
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
                    if dry_run {
                        println!(
                            "Would upgrade {} {} -> {} [{}]",
                            item["package_id"].as_str().unwrap_or(""),
                            item["from"].as_str().unwrap_or(""),
                            item["to"].as_str().unwrap_or(""),
                            item["repo_id"].as_str().unwrap_or(""),
                        );
                    } else {
                        println!(
                            "Upgraded {} {} -> {} (tx {})",
                            item["package_id"].as_str().unwrap_or(""),
                            item["from"].as_str().unwrap_or(""),
                            item["to"].as_str().unwrap_or(""),
                            item["tx_id"].as_str().unwrap_or(""),
                        );
                    }
                }
            }
            Ok(())
        }
        Commands::Remove {
            id,
            config_policy,
            dry_run,
        } => {
            let mut engine = EngineHandle::open(root, host_arch())?;
            if dry_run {
                let Some(pkg) = engine.get_installed(&id)? else {
                    bail!("package '{id}' is not installed");
                };
                if cli.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "dry_run": true,
                            "action": "remove",
                            "package_id": pkg.id,
                            "version": pkg.version,
                            "files": pkg.files.len(),
                        })
                    );
                } else {
                    println!(
                        "Would remove {} {} ({} files)",
                        pkg.id,
                        pkg.version,
                        pkg.files.len()
                    );
                }
                return Ok(());
            }
            let summary = engine.remove(&id, config_policy.map(Into::into))?;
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
        Commands::Clean => {
            let engine = EngineHandle::open(root, host_arch())?;
            let bytes_reclaimed = engine.clean_cache()?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "cleaned": true,
                        "bytes_reclaimed": bytes_reclaimed,
                    })
                );
            } else {
                println!("Cleaned cache ({bytes_reclaimed} bytes reclaimed).");
            }
            Ok(())
        }
        Commands::Autoremove {
            config_policy,
            dry_run,
        } => {
            let mut engine = EngineHandle::open(root, host_arch())?;
            let orphans = engine.plan_autoremove()?;
            if dry_run {
                if cli.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "dry_run": true,
                            "action": "autoremove",
                            "packages": orphans,
                        })
                    );
                } else if orphans.is_empty() {
                    println!("No orphaned packages to autoremove.");
                } else {
                    for pkg_id in &orphans {
                        println!("Would autoremove {pkg_id}");
                    }
                }
                return Ok(());
            }
            let override_policy = config_policy.map(Into::into);
            let mut removed = Vec::new();
            for pkg_id in orphans {
                let summary = engine.remove(&pkg_id, override_policy)?;
                removed.push(serde_json::json!({
                    "package_id": summary.package_id,
                    "tx_id": summary.tx_id,
                    "preserved_configs": summary.preserved_configs,
                }));
            }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&removed)?);
            } else if removed.is_empty() {
                println!("No orphaned packages to autoremove.");
            } else {
                for item in &removed {
                    println!(
                        "Autoremoved {} (tx {})",
                        item["package_id"].as_str().unwrap_or(""),
                        item["tx_id"].as_str().unwrap_or(""),
                    );
                }
            }
            Ok(())
        }
        Commands::History => {
            let _engine = EngineHandle::open(root, host_arch())?;
            let db_path = state_dir(root).join("state.db");
            let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
                .with_context(|| format!("failed to open {}", db_path.display()))?;
            let mut stmt = conn.prepare(
                "SELECT id, kind, package_id, from_version, to_version, state, started_at, updated_at
                 FROM transactions ORDER BY started_at DESC, id DESC",
            )?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(serde_json::json!({
                        "id": row.get::<_, String>(0)?,
                        "kind": row.get::<_, String>(1)?,
                        "package_id": row.get::<_, String>(2)?,
                        "from_version": row.get::<_, Option<String>>(3)?,
                        "to_version": row.get::<_, Option<String>>(4)?,
                        "state": row.get::<_, String>(5)?,
                        "started_at": row.get::<_, String>(6)?,
                        "updated_at": row.get::<_, String>(7)?,
                    }))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else if rows.is_empty() {
                println!("No transactions recorded.");
            } else {
                for r in &rows {
                    println!(
                        "{} {} {} [{}] {}",
                        r["started_at"].as_str().unwrap_or(""),
                        r["kind"].as_str().unwrap_or(""),
                        r["package_id"].as_str().unwrap_or(""),
                        r["state"].as_str().unwrap_or(""),
                        r["id"].as_str().unwrap_or(""),
                    );
                }
            }
            Ok(())
        }
        Commands::Files { id } => {
            let engine = EngineHandle::open(root, host_arch())?;
            let Some(pkg) = engine.get_installed(&id)? else {
                bail!("package '{id}' is not installed. Try 'depot list'.");
            };
            let paths: Vec<&str> = pkg.files.iter().map(|f| f.path.as_str()).collect();
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "package_id": pkg.id,
                        "version": pkg.version,
                        "files": paths,
                    }))?
                );
            } else {
                for p in paths {
                    println!("{p}");
                }
            }
            Ok(())
        }
        Commands::Owns { path } => {
            let rel = path.trim_start_matches('/').replace('\\', "/");
            let mgr = TransactionManager::open(root)?;
            let Some(owner) = mgr.db().file_owner(&rel)? else {
                bail!("no installed package owns '{rel}'");
            };
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "path": rel,
                        "owner": owner,
                    })
                );
            } else {
                println!("{rel} is owned by {owner}");
            }
            Ok(())
        }
        Commands::Depends { id } => {
            let engine = EngineHandle::open(root, host_arch())?;
            if engine.get_installed(&id)?.is_none() {
                bail!("package '{id}' is not installed. Try 'depot list'.");
            }
            let db_path = state_dir(root).join("state.db");
            let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
                .with_context(|| format!("failed to open {}", db_path.display()))?;
            let mut stmt = conn.prepare(
                "SELECT depends_on_id FROM package_dependencies WHERE package_id = ?1 ORDER BY depends_on_id",
            )?;
            let deps = stmt
                .query_map(params![id], |row| row.get::<_, String>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "package_id": id,
                        "dependencies": deps,
                    }))?
                );
            } else if deps.is_empty() {
                println!("{id} has no recorded dependencies.");
            } else {
                for d in deps {
                    println!("{d}");
                }
            }
            Ok(())
        }
        Commands::Version => {
            let cli_ver = env!("CARGO_PKG_VERSION");
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "depot_cli": cli_ver,
                        "libdepot_abi": LIBDEPOT_ABI_VERSION,
                    })
                );
            } else {
                println!("depot-cli {cli_ver}");
                println!("libdepot ABI {LIBDEPOT_ABI_VERSION}");
            }
            Ok(())
        }
        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            generate(shell, &mut cmd, "depot", &mut std::io::stdout());
            Ok(())
        }
        Commands::Hold { id, reason } => {
            let engine = EngineHandle::open(root, host_arch())?;
            engine.hold(&id, reason.as_deref())?;
            if cli.json {
                println!("{}", serde_json::json!({ "held": id, "reason": reason }));
            } else {
                println!("Placed hold on '{id}'.");
            }
            Ok(())
        }
        Commands::Unhold { id } => {
            let engine = EngineHandle::open(root, host_arch())?;
            let removed = engine.unhold(&id)?;
            if !removed {
                bail!("package '{id}' is not held");
            }
            if cli.json {
                println!("{}", serde_json::json!({ "unheld": id }));
            } else {
                println!("Removed hold on '{id}'.");
            }
            Ok(())
        }
        Commands::Recover => {
            let mut engine = EngineHandle::open(root, host_arch())?;
            let recovered = engine.recover()?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({ "recovered_transactions": recovered })
                );
            } else {
                println!("Recovered {} interrupted transaction(s).", recovered.len());
                for tx_id in recovered {
                    println!("  rolled back {tx_id}");
                }
            }
            Ok(())
        }
        Commands::List => {
            let engine = EngineHandle::open(root, host_arch())?;
            let packages = engine.list_installed()?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&packages)?);
            } else if packages.is_empty() {
                println!("No packages installed.");
            } else {
                for p in packages {
                    let hold = if p.held { " [HELD]" } else { "" };
                    println!("{} {} [{}]{hold}", p.id, p.version, p.repo_id);
                }
            }
            Ok(())
        }
        Commands::Verify => {
            let mut engine = EngineHandle::open(root, host_arch())?;
            let recovered = engine.recover()?;
            engine.integrity_check()?;
            let summaries = engine.list_installed()?;
            let mut issues = Vec::new();
            let mut checked_files = 0usize;

            for summary in &summaries {
                if let Some(pkg) = engine.get_installed(&summary.id)? {
                    for f in &pkg.files {
                        checked_files += 1;
                        let target = root.join(&f.path);
                        if !target.is_file() {
                            issues.push(format!("{}: missing file {}", summary.id, f.path));
                            continue;
                        }
                        let data = fs::read(&target)
                            .with_context(|| format!("failed to read {}", target.display()))?;
                        let actual = compute_sha256(&data);
                        if actual != f.sha256 && !f.is_config {
                            issues.push(format!(
                                "{}: digest mismatch for {} (expected {}, got {actual})",
                                summary.id, f.path, f.sha256
                            ));
                        }
                    }
                }
            }

            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": issues.is_empty(),
                        "integrity_check": "ok",
                        "recovered_transactions": recovered,
                        "packages_checked": summaries.len(),
                        "files_checked": checked_files,
                        "issues": issues,
                    })
                );
            } else {
                println!(
                    "Verified {} packages ({} files); SQLite integrity ok; recovered {} interrupted transactions.",
                    summaries.len(),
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

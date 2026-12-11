//! Names the build a Heimdall server or app is made from, so a bug report
//! says exactly which one it was. Called from a build script:
//!
//! ```text
//! // build.rs
//! fn main() {
//!     heimdall_build::stamp();
//! }
//! ```
//!
//! which gives the crate these, for `env!`:
//!
//! | name | such as |
//! |---|---|
//! | `HEIMDALL_VERSION` | `0.1.0` for a release, `0.1.1-dev.57` otherwise |
//! | `HEIMDALL_BUILD` | `57`: the number of commits leading to this one |
//! | `HEIMDALL_COMMIT` | `b3861fa1c2d3`, or `unknown` |
//! | `HEIMDALL_COMMIT_DATE` | `2026-12-10`, or empty |
//! | `HEIMDALL_MODIFIED` | `true` when tracked files had changes on top (not a PKGBUILD, which makepkg rewrites) |
//! | `HEIMDALL_PROTOCOL_COMMIT` | the protocol submodule's commit, or empty |
//! | `HEIMDALL_BUILD_INFO` | all of it on one line, for reports and logs |
//!
//! The build number rises with every commit, so it needs no numbering by
//! hand. A release is made by merging dev into main, so it has more commits
//! than any dev build it contains. Builds are dev builds unless
//! `HEIMDALL_RELEASE=1`, as the release workflow sets: a dev build is named
//! for the next patch version once the version in Cargo.toml has its
//! release tag, so one made after 0.1.0 is `0.1.1-dev.N`, not a 0.1.0 one.
//!
//! Only what is the same for anyone building the same commit goes in, so
//! builds can be reproduced: never the time of the build. Without git (a
//! source archive), the values come from the `BUILD-INFO` file that
//! `scripts/source-archive.sh` puts in the archive; `HEIMDALL_BUILD_NUMBER`
//! overrides the build number either way.

use std::path::{Path, PathBuf};
use std::process::Command;

use vergen_gitcl::{Emitter, GitclBuilder};

/// What git says about the commit being built.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Commit {
    pub sha: Option<String>,
    pub date: Option<String>,
    pub count: Option<u64>,
    pub modified: bool,
    pub protocol: Option<String>,
}

/// Emits the build's names to Cargo. See the crate's documentation.
pub fn stamp() {
    for var in ["HEIMDALL_RELEASE", "HEIMDALL_BUILD_NUMBER"] {
        println!("cargo:rerun-if-env-changed={var}");
    }
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("run by Cargo"));
    let base = std::env::var("CARGO_PKG_VERSION").expect("run by Cargo");
    let release = std::env::var("HEIMDALL_RELEASE").is_ok_and(|v| v == "1" || v == "true");

    let mut commit = from_git().unwrap_or_else(|| from_file(&manifest).unwrap_or_default());
    if let Some(n) = std::env::var("HEIMDALL_BUILD_NUMBER")
        .ok()
        .and_then(|n| n.trim().parse().ok())
    {
        commit.count = Some(n);
    }
    let released = !release && git(&["tag", "--list", &format!("v{base}")]).is_some();
    let version = version_name(&base, release, released, commit.count.unwrap_or(0));

    let env = [
        ("HEIMDALL_VERSION", version.clone()),
        ("HEIMDALL_BUILD", commit.count.unwrap_or(0).to_string()),
        ("HEIMDALL_COMMIT", short(commit.sha.as_deref())),
        (
            "HEIMDALL_COMMIT_DATE",
            commit.date.clone().unwrap_or_default(),
        ),
        ("HEIMDALL_MODIFIED", commit.modified.to_string()),
        (
            "HEIMDALL_PROTOCOL_COMMIT",
            commit
                .protocol
                .as_deref()
                .map(|p| short(Some(p)))
                .unwrap_or_default(),
        ),
        ("HEIMDALL_BUILD_INFO", info_line(&version, &commit)),
    ];
    for (name, value) in env {
        println!("cargo:rustc-env={name}={value}");
    }
}

/// The version a build is named: `base` for a release; otherwise a dev
/// build of it, or of the next patch version once `base` is released.
pub fn version_name(base: &str, release: bool, released: bool, build: u64) -> String {
    if release {
        return base.to_string();
    }
    let base = if released {
        next_patch(base)
    } else {
        base.to_string()
    };
    format!("{base}-dev.{build}")
}

fn next_patch(version: &str) -> String {
    let mut parts: Vec<String> = version.split('.').map(str::to_string).collect();
    if let Some(last) = parts.last_mut()
        && let Ok(n) = last.parse::<u64>()
    {
        *last = (n + 1).to_string();
    }
    parts.join(".")
}

/// The commit, shortened as people quote it.
fn short(sha: Option<&str>) -> String {
    match sha {
        Some(sha) if !sha.is_empty() => sha.chars().take(12).collect(),
        _ => "unknown".into(),
    }
}

/// One line for reports and logs, such as
/// `0.1.1-dev.57, commit b3861fa1c2d3 (2026-12-10), protocol 3793542abcde`.
pub fn info_line(version: &str, commit: &Commit) -> String {
    let mut line = format!("{version}, commit {}", short(commit.sha.as_deref()));
    if commit.modified {
        line.push_str(" with changes");
    }
    if let Some(date) = commit.date.as_deref().filter(|d| !d.is_empty()) {
        line.push_str(&format!(" ({date})"));
    }
    if let Some(protocol) = commit.protocol.as_deref() {
        line.push_str(&format!(", protocol {}", short(Some(protocol))));
    }
    line
}

/// The commit from git, telling Cargo when to look again; `None` outside
/// a repository.
fn from_git() -> Option<Commit> {
    let gitcl = GitclBuilder::default()
        .sha(false)
        .commit_date(true)
        .commit_count(true)
        .build()
        .ok()?;
    let mut out = Vec::new();
    Emitter::default()
        .quiet()
        .add_instructions(&gitcl)
        .ok()?
        .emit_to(&mut out)
        .ok()?;
    let out = String::from_utf8_lossy(&out);
    let value = |name: &str| {
        out.lines()
            .find_map(|l| l.strip_prefix(&format!("cargo:rustc-env={name}=")))
            .filter(|v| !v.is_empty() && !v.starts_with("VERGEN_"))
            .map(str::to_string)
    };
    let sha = value("VERGEN_GIT_SHA")?;
    // Its rerun lines, so a new commit stamps again; also a change staged.
    for line in out.lines().filter(|l| l.starts_with("cargo:rerun-if")) {
        println!("{line}");
    }
    if let Some(index) = git(&["rev-parse", "--path-format=absolute", "--git-path", "index"]) {
        println!("cargo:rerun-if-changed={index}");
    }
    Some(Commit {
        sha: Some(sha),
        date: value("VERGEN_GIT_COMMIT_DATE"),
        count: value("VERGEN_GIT_COMMIT_COUNT").and_then(|c| c.parse().ok()),
        modified: modified(),
        // The commit the submodule is pinned at, where there is one.
        protocol: git(&["rev-parse", "HEAD:protocol"]),
    })
}

/// Whether tracked files have changes on top of the commit that could
/// change the program. Not a PKGBUILD: makepkg writes the package version
/// into its own PKGBUILD as it builds, which would otherwise mark every
/// package as changed.
fn modified() -> bool {
    git(&[
        "status",
        "--porcelain",
        "--untracked-files=no",
        "--",
        ":(top)",
        ":(top,exclude,glob)**/PKGBUILD",
    ])
    .is_some()
}

/// The commit from a source archive's `BUILD-INFO`, found beside the crate
/// or above it.
fn from_file(manifest: &Path) -> Option<Commit> {
    let file = manifest
        .ancestors()
        .map(|d| d.join("BUILD-INFO"))
        .find(|f| f.is_file())?;
    println!("cargo:rerun-if-changed={}", file.display());
    let text = std::fs::read_to_string(file).ok()?;
    Some(parse_build_info(&text))
}

/// `name=value` lines: commit, date, count and protocol.
pub fn parse_build_info(text: &str) -> Commit {
    let mut commit = Commit::default();
    for line in text.lines() {
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().to_string();
        match name.trim() {
            "commit" => commit.sha = Some(value),
            "date" => commit.date = Some(value),
            "count" => commit.count = value.parse().ok(),
            "protocol" if !value.is_empty() => commit.protocol = Some(value),
            _ => {}
        }
    }
    commit
}

/// A git command's output, trimmed; `None` if it fails or says nothing.
fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !text.is_empty()).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_release_is_named_for_its_version() {
        assert_eq!(version_name("0.1.0", true, false, 80), "0.1.0");
        assert_eq!(version_name("0.1.0", true, true, 80), "0.1.0");
    }

    #[test]
    fn a_dev_build_is_named_for_the_version_to_come() {
        assert_eq!(version_name("0.1.0", false, false, 57), "0.1.0-dev.57");
        // Once 0.1.0 is out, the next ones are 0.1.1's.
        assert_eq!(version_name("0.1.0", false, true, 81), "0.1.1-dev.81");
        assert_eq!(version_name("1.9.9", false, true, 3), "1.9.10-dev.3");
    }

    #[test]
    fn the_line_says_what_is_known() {
        let commit = Commit {
            sha: Some("b3861fa1c2d3e4f5".into()),
            date: Some("2026-12-10".into()),
            count: Some(57),
            modified: false,
            protocol: Some("3793542abcdef012".into()),
        };
        assert_eq!(
            info_line("0.1.1-dev.57", &commit),
            "0.1.1-dev.57, commit b3861fa1c2d3 (2026-12-10), protocol 3793542abcde"
        );
        let changed = Commit {
            modified: true,
            protocol: None,
            ..commit
        };
        assert_eq!(
            info_line("0.1.0", &changed),
            "0.1.0, commit b3861fa1c2d3 with changes (2026-12-10)"
        );
        assert_eq!(
            info_line("0.1.0-dev.0", &Commit::default()),
            "0.1.0-dev.0, commit unknown"
        );
    }

    #[test]
    fn a_source_archive_says_its_commit() {
        let commit =
            parse_build_info("commit=b3861fa1c2d3e4f5\ndate=2026-12-10\ncount=57\nprotocol=\n");
        assert_eq!(commit.sha.as_deref(), Some("b3861fa1c2d3e4f5"));
        assert_eq!(commit.date.as_deref(), Some("2026-12-10"));
        assert_eq!(commit.count, Some(57));
        assert_eq!(commit.protocol, None);
        assert!(!commit.modified);
    }
}

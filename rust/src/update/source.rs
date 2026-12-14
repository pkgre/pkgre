//! Credential-free, inert archive-to-Git source correspondence.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map};
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;
use serde::{Deserialize, Serialize};
use tracing::debug;

use crate::artifact::sha256_bytes;

use super::{
    ApiVersionEvidence, ArchiveAnalysis, ArchiveFile, ArchiveLineEndings, DecisionReason,
    SourceEvidence,
};

const MAX_COMMAND_ERROR_BYTES: usize = 16 * 1024;
const MAX_GIT_METADATA_BYTES: usize = 64 * 1024;
const MAX_GIT_BLOB_BYTES: usize = 64 * 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_GIT_TREE_BYTES: usize = 32 * 1024 * 1024;
const MAX_GIT_FETCH_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const GIT_COMMAND_TIMEOUT: Duration = Duration::from_secs(300);
const COMMAND_CLEANUP_GRACE: Duration = Duration::from_secs(5);
const GITHUB_PREFIX: &str = "https://github.com/";
/// Symbolic links and submodules one path may be redirected through.
const MAX_PATH_REDIRECTS: usize = 16;
/// Submodule commits one comparison may fetch.
const MAX_SUBMODULES: usize = 8;
/// Bytes one fetched repository may occupy on disk.
const MAX_REPOSITORY_BYTES: u64 = 256 * 1024 * 1024;
/// Files one fetched repository may hold.
const MAX_REPOSITORY_ENTRIES: usize = 100_000;
/// Wall-clock budget of one archive-to-tree comparison.
const MAX_COMPARISON_DURATION: Duration = Duration::from_secs(900);
/// The unavailable reason of a comparison that ran out of its budget.
const DEADLINE_REASON: &str = "source-comparison-exceeded-its-deadline";
/// Archive names Cargo generates in the package root, which no copied file may take.
const RESERVED_PACKAGE_NAMES: [&str; 5] = [
    "Cargo.toml.orig",
    "Cargo.toml",
    "Cargo.lock",
    ".cargo_vcs_info.json",
    ".cargo-ok",
];
/// `Cargo.toml` files one package-directory search may read.
const MAX_TREE_MANIFESTS: usize = 512;
/// Ancestor directories one `workspace = true` package field may be resolved through.
const MAX_WORKSPACE_ANCESTORS: usize = 32;
/// Bytes one symbolic link's own text may hold and still be a plausible path.
const MAX_LINK_TEXT_BYTES: usize = 4096;
/// The unavailable reason of a symbolic link that escapes the repository.
const SYMLINK_ESCAPE_REASON: &str = "repository-symlink-escapes-repository";
/// The unavailable reason of a chain of symbolic links that loops or is too long.
const REDIRECT_LOOP_REASON: &str = "repository-path-redirect-loop";
/// Members one planning log line names.
const MAX_REPORTED_MEMBERS: usize = 20;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// One archive-to-tree comparison: the compact evidence the plan promotes and, when a comparison
/// ran, the per-file report behind it.
#[derive(Clone, Debug)]
pub struct SourceCorrespondence {
    /// Compact source evidence for the admission plan.
    pub(crate) evidence: SourceEvidence,
    /// Per-file comparison result, absent when no comparison ran.
    pub(crate) comparison: Option<ComparisonReport>,
}

impl SourceCorrespondence {
    fn unavailable(reason: &str) -> Self {
        Self {
            evidence: SourceEvidence::Unavailable {
                reason: reason.to_owned(),
            },
            comparison: None,
        }
    }

    fn mismatch(reason: &str) -> Self {
        Self {
            evidence: SourceEvidence::Mismatch {
                comparison_sha256: sha256_bytes(reason.as_bytes()),
            },
            comparison: None,
        }
    }

    /// The review reasons the promoted comparison's own findings call for: the members that differ
    /// from the tree only in their line endings, those that differ only in their executable bit,
    /// and a packaged manifest that disagrees with the `Cargo.toml.orig` it was packaged with.
    ///
    /// The first two are findings of a comparison that otherwise matched: a comparison that also
    /// found an unexplained difference is a mismatch, so they are evidence for the reviewer rather
    /// than reasons of their own. A manifest disagreement is a fact about the archive either way,
    /// and it is never a block of its own.
    pub(crate) fn finding_reasons(&self) -> Vec<DecisionReason> {
        let Some(comparison) = self.comparison.as_ref() else {
            return Vec::new();
        };
        let mut reasons = Vec::new();
        if !comparison.manifest_findings.is_empty() {
            reasons.push(DecisionReason::ManifestDisagreement);
        }
        if !comparison.matched() {
            return reasons;
        }
        if comparison.has_line_endings() {
            reasons.push(DecisionReason::SourceLineEndings);
        }
        if comparison.has_file_mode() {
            reasons.push(DecisionReason::SourceFileMode);
        }
        reasons
    }
}

/// Attempts promoted mechanical correspondence between one inert crate analysis and an exact public Git commit.
///
/// `line_endings` holds each archive member's digest once every CRLF becomes LF: the analysis keeps
/// only the members' own digests, so without it the comparison cannot tell a member that differs
/// only in its line endings from one that differs in bytes. `original_manifest` and
/// `packaged_manifest` are the archive's root `Cargo.toml.orig` and the `Cargo.toml` Cargo wrote
/// beside it, which the comparison also holds against each other: a field that decides a build and
/// still disagrees is a review finding of its own. Missing/unsupported anchors and public fetch
/// failures produce `Unavailable`; an anchor disagreement or unexplained archive-to-tree difference
/// produces `Mismatch`. Candidate code, hooks, checkouts, submodules, and build tools are never
/// executed.
///
/// # Errors
///
/// Returns an error only when deterministic local evidence construction fails.
pub fn verify_source_correspondence(
    archive: &ArchiveAnalysis,
    line_endings: &ArchiveLineEndings,
    original_manifest: Option<&[u8]>,
    packaged_manifest: Option<&[u8]>,
    api: Option<&ApiVersionEvidence>,
) -> Result<SourceCorrespondence> {
    let Some(api) = api else {
        return Ok(SourceCorrespondence::unavailable(
            "crates-io-api-evidence-unavailable",
        ));
    };
    let (repository, commit, path_in_vcs, attestation) =
        if let Some(trusted) = &api.trusted_publishing {
            let Ok(repository) = normalize_public_repository(&trusted.repository) else {
                return Ok(SourceCorrespondence::unavailable(
                    "trusted-publishing-repository-is-unsupported",
                ));
            };
            if let Some(api_repository) = api.repository.as_deref() {
                let Ok(api_repository) = normalize_public_repository(api_repository) else {
                    return Ok(SourceCorrespondence::mismatch("source-anchor-disagreement"));
                };
                if !public_repositories_agree(&api_repository, &repository) {
                    return Ok(SourceCorrespondence::mismatch("source-anchor-disagreement"));
                }
            }
            if archive
                .vcs
                .as_ref()
                .is_some_and(|vcs| vcs.commit != trusted.commit)
            {
                return Ok(SourceCorrespondence::mismatch("source-anchor-disagreement"));
            }
            (
                repository,
                trusted.commit.as_str(),
                archive
                    .vcs
                    .as_ref()
                    .and_then(|vcs| vcs.path_in_vcs.as_deref()),
                Some(trusted.evidence_sha256.as_str()),
            )
        } else {
            let Some(vcs) = &archive.vcs else {
                return Ok(SourceCorrespondence::unavailable(
                    "archive-has-no-vcs-commit",
                ));
            };
            let Some(repository_value) = api.repository.as_deref() else {
                return Ok(SourceCorrespondence::unavailable(
                    "version-has-no-supported-repository",
                ));
            };
            let Ok(repository) = normalize_public_repository(repository_value) else {
                return Ok(SourceCorrespondence::unavailable(
                    "version-repository-is-unsupported",
                ));
            };
            (
                repository,
                vcs.commit.as_str(),
                vcs.path_in_vcs.as_deref(),
                None,
            )
        };
    let checkout = match GitRepository::fetch(&repository, commit) {
        Ok(value) => value,
        Err(error) => {
            debug!(%repository, %commit, error = %format_args!("{error:#}"), "public Git source fetch unavailable");
            return Ok(SourceCorrespondence::unavailable("public-git-fetch-failed"));
        }
    };
    let anchor = SourceAnchor {
        repository,
        commit,
        path_in_vcs,
        attestation_sha256: attestation,
    };
    promote_source(
        &anchor,
        archive,
        line_endings,
        original_manifest,
        packaged_manifest,
        &checkout,
        &Deadline::new(MAX_COMPARISON_DURATION),
    )
}

/// One resolved source anchor for a package archive.
struct SourceAnchor<'a> {
    /// Credential-free repository URL.
    repository: String,
    /// Exact embedded or attested commit.
    commit: &'a str,
    /// The archive's embedded package path, absent when the archive carries none.
    path_in_vcs: Option<&'a str>,
    /// Hash of the registry's Trusted Publishing evidence, when that anchor applies.
    attestation_sha256: Option<&'a str>,
}

/// Compares one archive with one already-fetched tree and promotes the result.
fn promote_source(
    anchor: &SourceAnchor<'_>,
    archive: &ArchiveAnalysis,
    line_endings: &ArchiveLineEndings,
    original_manifest: Option<&[u8]>,
    packaged_manifest: Option<&[u8]>,
    tree: &dyn GitTree,
    deadline: &Deadline,
) -> Result<SourceCorrespondence> {
    let comparison = match compare_archive_to_tree(
        archive,
        line_endings,
        original_manifest,
        packaged_manifest,
        anchor.path_in_vcs,
        tree,
        deadline,
    ) {
        Ok(comparison) => comparison,
        Err(error) => return unavailable_correspondence(error),
    };
    let evidence = if comparison.matches {
        match anchor.attestation_sha256 {
            Some(attestation_sha256) => SourceEvidence::RegistryContextAttested {
                repository: anchor.repository.clone(),
                commit: anchor.commit.to_owned(),
                path: anchor.path_in_vcs.unwrap_or("").to_owned(),
                comparison_sha256: comparison.sha256.clone(),
                attestation_sha256: attestation_sha256.to_owned(),
            },
            None => SourceEvidence::PublisherAsserted {
                repository: anchor.repository.clone(),
                commit: anchor.commit.to_owned(),
                path: anchor.path_in_vcs.unwrap_or("").to_owned(),
                comparison_sha256: comparison.sha256.clone(),
            },
        }
    } else {
        SourceEvidence::Mismatch {
            comparison_sha256: comparison.sha256.clone(),
        }
    };
    Ok(SourceCorrespondence {
        evidence,
        comparison: Some(comparison.report),
    })
}

/// Evidence that could not be produced, with its public reason.
#[derive(Debug)]
struct Unavailable {
    reason: &'static str,
}

impl std::fmt::Display for Unavailable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.reason)
    }
}

impl std::error::Error for Unavailable {}

fn unavailable_error(reason: &'static str) -> anyhow::Error {
    anyhow::Error::new(Unavailable { reason })
}

#[cfg(test)]
pub(crate) use tests::{promote_for_tests, vcs_claim};

/// Whether one comparison error is an exhausted budget.
fn is_deadline_error(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<Unavailable>()
        .is_some_and(|unavailable| unavailable.reason == DEADLINE_REASON)
}

/// Maps one unavailable-evidence error to `Unavailable` evidence, and propagates any other error.
fn unavailable_correspondence(error: anyhow::Error) -> Result<SourceCorrespondence> {
    match error.downcast::<Unavailable>() {
        Ok(unavailable) => Ok(SourceCorrespondence::unavailable(unavailable.reason)),
        Err(error) => Err(error),
    }
}

/// Reduces one publisher-declared repository URL to a fetchable public repository identity.
///
/// A GitHub URL may carry one trailing `/` and may name a path inside the repository through
/// `/tree/<ref>/…` or `/blob/<ref>/…`; both spell the repository itself. Other hosts are taken as
/// declared.
fn normalize_public_repository(value: &str) -> Result<String> {
    ensure!(
        value == value.trim() && value.is_ascii(),
        "repository URL is noncanonical"
    );
    ensure!(
        !value.bytes().any(|byte| byte.is_ascii_whitespace()),
        "repository URL contains whitespace"
    );
    let rest = value
        .strip_prefix("https://")
        .context("repository does not use HTTPS")?;
    ensure!(
        !rest.contains(['?', '#', '@', '\\']),
        "repository URL contains unsupported syntax"
    );
    let (host, raw_path) = rest.split_once('/').context("repository URL has no path")?;
    ensure!(
        matches!(host, "github.com" | "gitlab.com"),
        "repository host is unsupported"
    );
    let raw_path = raw_path.strip_suffix('/').unwrap_or(raw_path);
    let raw_path = raw_path.strip_suffix(".git").unwrap_or(raw_path);
    let mut components = raw_path.split('/').collect::<Vec<_>>();
    ensure!(
        components.len() >= 2,
        "repository URL has no owner and repository"
    );
    if host == "github.com" && matches!(components.get(2), Some(&"tree" | &"blob")) {
        components.truncate(2);
    }
    ensure!(
        components.iter().all(|component| {
            !component.is_empty()
                && *component != "."
                && *component != ".."
                && component
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        }),
        "repository identity is unsafe or noncanonical"
    );
    Ok(format!("https://{host}/{}", components.join("/")))
}

/// Returns whether two public repository identities name the same repository.
///
/// A GitHub owner and repository name compare without regard to case, because GitHub resolves them
/// that way; every other host compares exactly.
pub(crate) fn public_repositories_agree(left: &str, right: &str) -> bool {
    let canonical =
        |value: &str| normalize_public_repository(value).unwrap_or_else(|_| value.to_owned());
    let (left, right) = (canonical(left), canonical(right));
    left == right
        || (left.starts_with(GITHUB_PREFIX)
            && right.starts_with(GITHUB_PREFIX)
            && left.eq_ignore_ascii_case(&right))
}

/// Per-file result of one archive-to-tree comparison.
///
/// The report names paths and dispositions only; archive contents are never copied into it.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct ComparisonReport {
    /// The repository-relative package directory compared; empty for the repository root.
    pub(crate) path_in_vcs: String,
    /// Whether `path-in-vcs` was located by matching the archive's `Cargo.toml.orig`, the archive
    /// carrying no `path_in_vcs`.
    pub(crate) located_path: bool,
    /// Every archive member, in archive order.
    pub(crate) files: Vec<FileComparison>,
    /// Every finding the packaged `Cargo.toml` and the `Cargo.toml.orig` beside it produced: a
    /// field that disagrees, something the archive does not hold, a shape Cargo would reject, or a
    /// value the comparison cannot normalize. Absent from the report when there are none, so an
    /// agreeing comparison keeps its bytes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) manifest_findings: Vec<super::ManifestFinding>,
}

impl ComparisonReport {
    /// Whether every member agrees with the tree, up to a line-ending or file-mode finding.
    ///
    /// A member that is `different` or `missing` is the only thing that makes a comparison a
    /// mismatch: a member that differs only in its line endings or in its executable bit is a
    /// finding the decision hands to review.
    pub(crate) fn matched(&self) -> bool {
        !self
            .files
            .iter()
            .any(|file| matches!(file.disposition, "different" | "missing"))
    }

    /// Whether any member differs from the tree only in its line endings.
    fn has_line_endings(&self) -> bool {
        self.files
            .iter()
            .any(|file| file.disposition == "line-endings")
    }

    /// Whether any member differs from the tree only in its executable bit.
    fn has_file_mode(&self) -> bool {
        self.files
            .iter()
            .any(|file| file.disposition == "file-mode")
    }

    /// The archive members that differ from the tree or are missing from it.
    fn differences(&self) -> Vec<(&str, &str)> {
        self.files
            .iter()
            .filter(|file| matches!(file.disposition, "different" | "missing"))
            .map(|file| (file.archive_path.as_str(), file.disposition))
            .collect()
    }

    /// The archive members whose only difference from the tree is a line-ending or file-mode one.
    fn findings(&self) -> Vec<(&str, &str)> {
        self.files
            .iter()
            .filter(|file| matches!(file.disposition, "line-endings" | "file-mode"))
            .map(|file| (file.archive_path.as_str(), file.disposition))
            .collect()
    }

    /// Names the first differences for the planning log.
    pub(crate) fn describe_differences(&self) -> String {
        describe_members(
            &self
                .differences()
                .into_iter()
                .map(|(path, disposition)| format!("{path} ({disposition})"))
                .collect::<Vec<_>>(),
        )
    }

    /// Names the first findings for the planning log, with the kind of each.
    pub(crate) fn describe_findings(&self) -> String {
        describe_members(
            &self
                .findings()
                .into_iter()
                .map(|(path, disposition)| format!("{path} ({disposition})"))
                .collect::<Vec<_>>(),
        )
    }

    /// Names the first members the comparison read through a Cargo copy or a symbolic link's own
    /// text for the planning log, with the flags that applied, the disposition each came out with,
    /// and the repository file each was compared with. A copied member that came out `different`
    /// is named here too, so the line describes what was read rather than what matched.
    pub(crate) fn describe_copied_and_linked(&self) -> String {
        describe_members(
            &self
                .files
                .iter()
                .filter(|file| file.copied || file.link_text)
                .map(|file| {
                    let flags = [
                        ("copied", file.copied),
                        ("copy-skipped", file.copy_skipped),
                        ("copy-ambiguous", file.copy_ambiguous),
                        ("link-text", file.link_text),
                    ]
                    .into_iter()
                    .filter_map(|(flag, set)| set.then_some(flag))
                    .collect::<Vec<_>>()
                    .join(", ");
                    match file.compared_path.as_deref() {
                        Some(compared_path) => format!(
                            "{} ({flags}; {}; compared with {compared_path})",
                            file.archive_path, file.disposition
                        ),
                        None => format!("{} ({flags}; {})", file.archive_path, file.disposition),
                    }
                })
                .collect::<Vec<_>>(),
        )
    }
}

/// Joins the first `MAX_REPORTED_MEMBERS` of one list of member descriptions for a planning log.
fn describe_members(members: &[String]) -> String {
    let mut description = members
        .iter()
        .take(MAX_REPORTED_MEMBERS)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if members.len() > MAX_REPORTED_MEMBERS {
        description.push_str(", and ");
        description.push_str(&(members.len() - MAX_REPORTED_MEMBERS).to_string());
        description.push_str(" more");
    }
    description
}

/// One archive member's place in the public tree.
///
/// Each flag is a separate fact the report records for the reviewer, so they stay separate fields.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct FileComparison {
    /// Archive path, relative to the archive's `<name>-<version>/` root.
    pub(crate) archive_path: String,
    /// The repository path the member is expected at, absent for a Cargo-generated member.
    pub(crate) expected_path: Option<String>,
    /// The repository path compared, which differs from `expected-path` for a copied member.
    pub(crate) compared_path: Option<String>,
    /// The path read after following symbolic links, present only when it differs from
    /// `compared-path`; it is relative to `submodule` when that is present. Absent for a link-text
    /// match, where `compared-path` is the symbolic link's own path and nothing else was read.
    pub(crate) resolved_path: Option<String>,
    /// The submodule repository the member was read from.
    pub(crate) submodule: Option<String>,
    /// The exact commit of that submodule tree.
    pub(crate) submodule_commit: Option<String>,
    /// Whether the manifest names a file Cargo copies into the package root from outside it.
    pub(crate) copied: bool,
    /// Whether the member is the package's own file of that name instead, which Cargo keeps where
    /// it would copy one; Cargo's warning says that the archived crate will contain the copy in the
    /// root of the package.
    pub(crate) copy_skipped: bool,
    /// Whether the member matched the copy's source while the package directory also holds its own
    /// file of that name. The comparison does not apply the package's `include` and `exclude`
    /// rules, so either file may be the one Cargo packaged.
    pub(crate) copy_ambiguous: bool,
    /// Whether the member holds a symbolic link's own text, which Cargo archives as a plain file
    /// when the checkout it packaged from had the link as one.
    pub(crate) link_text: bool,
    pub(crate) archive_sha256: String,
    /// The digest of the bytes compared: the file the compared path reaches, or the text of the
    /// symbolic link at that path when the member matched that text.
    pub(crate) repository_sha256: Option<String>,
    pub(crate) archive_executable: bool,
    /// The executable bit of those bytes; a link's own text is a plain file.
    pub(crate) repository_executable: Option<bool>,
    /// The digest of the package's own file of that name, present for a copied member that matched
    /// the copy's source while the package also holds its own file, or that matched neither file.
    pub(crate) package_file_sha256: Option<String>,
    /// The executable bit of that file.
    pub(crate) package_file_executable: Option<bool>,
    /// `match` when the member equals the tree, and `different` or `missing` when it does not;
    /// `cargo-generated` for a file Cargo wrote while packaging. The two review findings are
    /// `line-endings` and `file-mode`, for a member that differs only in its line endings or only
    /// in its executable bit.
    pub(crate) disposition: &'static str,
}

struct ComparisonResult {
    matches: bool,
    sha256: String,
    report: ComparisonReport,
}

/// One Git tree entry, as the tree stores it and without following any symbolic link.
#[derive(Clone, Debug)]
enum TreeEntry {
    /// A regular file, with its Git object, executable bit and size.
    File {
        object: String,
        executable: bool,
        size: u64,
    },
    /// A symbolic link, with its target text.
    Symlink { target: String },
    /// A directory.
    Directory,
    /// A submodule, with the exact commit it is checked out at.
    Gitlink { commit: String },
}

/// Read-only access to one fetched Git tree.
trait GitTree {
    /// The entry at exactly `path`, following no symbolic link.
    fn entry(&self, path: &str) -> Result<Option<TreeEntry>>;

    /// Like [`GitTree::entry`], bounded by the comparison's remaining deadline.
    fn entry_with_deadline(&self, path: &str, deadline: &Deadline) -> Result<Option<TreeEntry>> {
        let _ = deadline;
        self.entry(path)
    }

    /// The bytes of the regular file at exactly `path`, read within the comparison's deadline.
    fn file_content(&self, path: &str, deadline: &Deadline) -> Result<Option<Vec<u8>>>;

    /// The bytes of one blob object of this tree.
    fn blob(&self, object: &str) -> Result<Vec<u8>>;

    /// Every `Cargo.toml` path in the tree.
    fn manifests(&self) -> Result<Vec<String>>;

    /// The tree of the submodule fetched from `repository` at `commit`, when that fetch succeeds.
    fn submodule(&self, repository: &str, commit: &str) -> Result<Option<Box<dyn GitTree>>>;
}

struct GitBlob {
    sha256: String,
    /// The digest of the bytes once every CRLF becomes LF; the file's own digest when it holds none.
    line_endings_sha256: String,
    executable: bool,
}

/// The bytes one archive member may equal: the file its path reaches, and the symbolic link the
/// path itself names.
struct MemberSource {
    /// The path reached after following symbolic links, present only when it differs from the path
    /// read.
    resolved_path: Option<String>,
    /// The submodule the path was read from.
    submodule: Option<SubmoduleMount>,
    /// The regular file the path reaches, with its digest and mode.
    file: Option<GitBlob>,
    /// The symbolic link the path names, with the digest of its own text and the mode a plain file
    /// holding that text has.
    link: Option<GitBlob>,
}

/// How one archive member corresponds to one repository path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FileMatch {
    /// The member equals the file the path reaches, in bytes and executable bit.
    File,
    /// The member equals the symbolic link's own text, as a plain file.
    LinkText,
}

/// The kind of difference one archive member has that the comparison explains and hands to review.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FileFinding {
    /// The member's bytes equal the tree file's once every CRLF in both becomes LF.
    LineEndings,
    /// The member's bytes equal the tree file's, and its executable bit differs.
    FileMode,
}

impl MemberSource {
    /// How the member corresponds to this source, if it does.
    fn matched(&self, file: &ArchiveFile) -> Option<FileMatch> {
        let archive_executable = file.mode & 0o111 != 0;
        let equals =
            |blob: &GitBlob| blob.sha256 == file.sha256 && blob.executable == archive_executable;
        if self.file.as_ref().is_some_and(equals) {
            return Some(FileMatch::File);
        }
        self.link
            .as_ref()
            .filter(|blob| equals(blob))
            .map(|_| FileMatch::LinkText)
    }

    /// The finding that explains a member this source does not match, when the difference is only
    /// in the member's line endings or only in its executable bit.
    ///
    /// Both findings are about the regular file the path reaches. A symbolic link's own text is
    /// offered as a plain file holding a path, so it has no executable bit in the tree to differ
    /// from and no source whose line endings a difference could explain.
    fn finding(
        &self,
        file: &ArchiveFile,
        line_endings: &ArchiveLineEndings,
    ) -> Option<FileFinding> {
        let blob = self.file.as_ref()?;
        let archive_executable = file.mode & 0o111 != 0;
        if blob.sha256 == file.sha256 {
            return (blob.executable != archive_executable).then_some(FileFinding::FileMode);
        }
        (blob.executable == archive_executable
            && blob.line_endings_sha256 == line_endings.digest(&file.path, &file.sha256))
        .then_some(FileFinding::LineEndings)
    }

    /// The bytes the member matched.
    fn matched_blob(&self, matched: FileMatch) -> Option<&GitBlob> {
        match matched {
            FileMatch::File => self.file.as_ref(),
            FileMatch::LinkText => self.link.as_ref(),
        }
    }

    /// The bytes the tree holds at the path, when the member matches neither.
    fn held(&self) -> Option<&GitBlob> {
        self.file.as_ref().or(self.link.as_ref())
    }
}

/// The wall-clock budget of one archive-to-tree comparison.
struct Deadline {
    started: Instant,
    limit: Duration,
}

impl Deadline {
    fn new(limit: Duration) -> Self {
        Self {
            started: Instant::now(),
            limit,
        }
    }

    fn check(&self) -> Result<()> {
        if self.remaining().is_zero() {
            return Err(unavailable_error(DEADLINE_REASON));
        }
        Ok(())
    }

    /// The time this comparison has left.
    fn remaining(&self) -> Duration {
        self.limit.saturating_sub(self.started.elapsed())
    }

    /// The time one Git call may take: no more than the comparison has left, and at least a call
    /// that is already over its budget fails at once.
    fn budget(&self) -> Duration {
        let remaining = self.remaining();
        if remaining.is_zero() {
            return Duration::from_millis(1);
        }
        remaining.min(GIT_COMMAND_TIMEOUT)
    }
}

/// One submodule tree: the public repository and the exact commit read from it.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct SubmoduleMount {
    repository: String,
    commit: String,
}

/// Where one archive member was read, after following symbolic links and submodules.
struct Resolution {
    /// The path reached inside its tree, which differs from the requested path when a link or a
    /// submodule redirected it; it is relative to `submodule` when that is present.
    path: String,
    /// The submodule repository and commit the path was read from.
    submodule: Option<SubmoduleMount>,
    /// The regular file found, absent when the path does not exist.
    file: Option<ResolvedFile>,
    /// Whether the path names an entry the tree holds: the file, a directory or a submodule. A
    /// symbolic link's own text is offered only when it names one, so a dangling link offers none.
    exists: bool,
    /// The text of the symbolic link at exactly the requested path, present when that path names
    /// one and a member may hold its text: the link names an entry and its text is a plausible
    /// path. A link reached through another one is not this member's own entry.
    link_text: Option<String>,
}

/// The regular file one resolution reached, before its bytes are read.
struct ResolvedFile {
    object: String,
    executable: bool,
    size: u64,
}

/// Resolves archive-member paths against one tree, following links and submodules.
struct TreeResolver<'a> {
    root: &'a dyn GitTree,
    /// Submodule trees, by repository and exact commit.
    submodules: RefCell<BTreeMap<SubmoduleMount, Box<dyn GitTree>>>,
    /// Resolved directory prefixes, by tree and logical path.
    prefixes: RefCell<BTreeMap<(Option<SubmoduleMount>, String), DirectoryState>>,
    /// The root `.gitmodules`, submodule path to URL.
    gitmodules: RefCell<Option<BTreeMap<String, String>>>,
    /// Submodule commits fetched so far.
    fetched: Cell<usize>,
    /// The budget of the whole comparison.
    deadline: &'a Deadline,
}

#[derive(Clone)]
enum DirectoryState {
    Absent,
    Directory,
    File,
    Symlink { target: String },
    Gitlink { commit: String },
}

impl<'a> TreeResolver<'a> {
    fn new(root: &'a dyn GitTree, deadline: &'a Deadline) -> Self {
        Self {
            root,
            submodules: RefCell::new(BTreeMap::new()),
            prefixes: RefCell::new(BTreeMap::new()),
            gitmodules: RefCell::new(None),
            fetched: Cell::new(0),
            deadline,
        }
    }

    fn manifests(&self) -> Result<Vec<String>> {
        self.root.manifests()
    }

    /// Resolves one repository-relative path through symbolic links and submodules.
    fn resolve(&self, path: &str) -> Result<Resolution> {
        self.deadline.check()?;
        self.resolve_from(None, path, 0)
    }

    fn resolve_from(
        &self,
        tree: Option<SubmoduleMount>,
        path: &str,
        redirects: usize,
    ) -> Result<Resolution> {
        let mut tree = tree;
        let mut resolved = String::new();
        let mut pending = path
            .split('/')
            .filter(|component| !component.is_empty())
            .map(str::to_owned)
            .collect::<VecDeque<String>>();
        let mut redirects = redirects;
        while let Some(component) = pending.pop_front() {
            let candidate = join_vcs_path(&resolved, &component);
            if pending.is_empty() {
                let Some(entry) = self.tree_entry(tree.as_ref(), &candidate)? else {
                    return Ok(Resolution {
                        path: path.to_owned(),
                        submodule: None,
                        file: None,
                        exists: false,
                        link_text: None,
                    });
                };
                return match entry {
                    TreeEntry::File {
                        object,
                        executable,
                        size,
                    } => Ok(Resolution {
                        path: candidate,
                        submodule: tree,
                        file: Some(ResolvedFile {
                            object,
                            executable,
                            size,
                        }),
                        exists: true,
                        link_text: None,
                    }),
                    TreeEntry::Symlink { target } => {
                        // The first redirection of a request is the link the request names; a
                        // deeper one is reached through it and is not this member's own entry.
                        let redirects = redirects + 1;
                        check_redirects(redirects)?;
                        let resolved = resolve_link_target(&candidate, &target)?;
                        let mut resolution = self.resolve_from(tree, &resolved, redirects)?;
                        if redirects == 1 && resolution.exists && link_text_is_plausible(&target) {
                            resolution.link_text = Some(target);
                        }
                        Ok(resolution)
                    }
                    TreeEntry::Directory | TreeEntry::Gitlink { .. } => Ok(Resolution {
                        path: path.to_owned(),
                        submodule: None,
                        file: None,
                        exists: true,
                        link_text: None,
                    }),
                };
            }
            match self.directory_state(tree.as_ref(), &candidate)? {
                DirectoryState::Absent | DirectoryState::File => {
                    return Ok(Resolution {
                        path: path.to_owned(),
                        submodule: None,
                        file: None,
                        exists: false,
                        link_text: None,
                    });
                }
                DirectoryState::Directory => resolved = candidate,
                DirectoryState::Symlink { target } => {
                    redirects += 1;
                    check_redirects(redirects)?;
                    let target = resolve_link_target(&candidate, &target)?;
                    resolved.clear();
                    for component in target.split('/').rev() {
                        if !component.is_empty() {
                            pending.push_front(component.to_owned());
                        }
                    }
                }
                DirectoryState::Gitlink { commit } => {
                    if tree.is_some() {
                        return Err(unavailable_error("repository-submodule-is-nested"));
                    }
                    let mount = SubmoduleMount {
                        repository: self.submodule_repository(&candidate)?,
                        commit,
                    };
                    self.load_submodule(&mount)?;
                    tree = Some(mount);
                    resolved.clear();
                }
            }
        }
        Ok(Resolution {
            path: path.to_owned(),
            submodule: None,
            file: None,
            exists: false,
            link_text: None,
        })
    }

    /// Reads one archive-member path: the file it reaches and the symbolic link it names.
    fn member_source(&self, path: &str) -> Result<MemberSource> {
        let resolution = self.resolve(path)?;
        let file = self
            .file_bytes(&resolution, MAX_GIT_BLOB_BYTES)?
            .map(|bytes| {
                let sha256 = sha256_bytes(&bytes);
                GitBlob {
                    line_endings_sha256: ArchiveLineEndings::digest_of(&bytes, &sha256),
                    sha256,
                    executable: resolution.file.as_ref().is_some_and(|file| file.executable),
                }
            });
        let link = resolution.link_text.as_deref().map(|target| {
            let sha256 = sha256_bytes(target.as_bytes());
            GitBlob {
                // A link's own text is rejected when it holds a newline, so it holds no CRLF.
                line_endings_sha256: sha256.clone(),
                sha256,
                executable: false,
            }
        });
        Ok(MemberSource {
            resolved_path: (resolution.path != path).then_some(resolution.path),
            submodule: resolution.submodule,
            file,
            link,
        })
    }

    /// The bytes of the file one resolution reached, bounded by `limit`.
    fn file_bytes(&self, resolution: &Resolution, limit: usize) -> Result<Option<Vec<u8>>> {
        let Some(file) = &resolution.file else {
            return Ok(None);
        };
        self.tree_blob(resolution.submodule.as_ref(), &file.object, limit)
            .map(Some)
    }

    /// The bytes of one blob object of the root tree or of one loaded submodule tree.
    fn tree_blob(
        &self,
        tree: Option<&SubmoduleMount>,
        object: &str,
        limit: usize,
    ) -> Result<Vec<u8>> {
        let bytes = match tree {
            None => self.root.blob(object)?,
            Some(mount) => {
                let submodules = self.submodules.borrow();
                let submodule = submodules.get(mount).with_context(|| {
                    format!(
                        "submodule tree {} at {} is not loaded",
                        mount.repository, mount.commit
                    )
                })?;
                submodule.blob(object)?
            }
        };
        ensure!(bytes.len() <= limit, "Git blob exceeds {limit} bytes");
        Ok(bytes)
    }

    /// The entry at `path` in the root tree or in one loaded submodule tree.
    fn tree_entry(&self, tree: Option<&SubmoduleMount>, path: &str) -> Result<Option<TreeEntry>> {
        let Some(mount) = tree else {
            return self.root.entry(path);
        };
        let submodules = self.submodules.borrow();
        let submodule = submodules.get(mount).with_context(|| {
            format!(
                "submodule tree {} at {} is not loaded",
                mount.repository, mount.commit
            )
        })?;
        submodule.entry(path)
    }

    /// The kind of one directory prefix, cached for the files that share it.
    fn directory_state(&self, tree: Option<&SubmoduleMount>, path: &str) -> Result<DirectoryState> {
        let key = (tree.cloned(), path.to_owned());
        if let Some(state) = self.prefixes.borrow().get(&key) {
            return Ok(state.clone());
        }
        let state = match self.tree_entry(tree, path)? {
            None => DirectoryState::Absent,
            Some(TreeEntry::Directory) => DirectoryState::Directory,
            Some(TreeEntry::File { .. }) => DirectoryState::File,
            Some(TreeEntry::Symlink { target }) => DirectoryState::Symlink { target },
            Some(TreeEntry::Gitlink { commit }) => DirectoryState::Gitlink { commit },
        };
        self.prefixes.borrow_mut().insert(key, state.clone());
        Ok(state)
    }

    /// The supported public repository URL `.gitmodules` gives for one submodule path.
    fn submodule_repository(&self, path: &str) -> Result<String> {
        let modules = self.gitmodules()?;
        let Some(url) = modules.get(path) else {
            return Err(unavailable_error("repository-submodule-has-no-url"));
        };
        normalize_public_repository(url)
            .map_err(|_| unavailable_error("repository-submodule-repository-is-unsupported"))
    }

    /// The root `.gitmodules`, submodule path to URL.
    fn gitmodules(&self) -> Result<BTreeMap<String, String>> {
        if let Some(modules) = self.gitmodules.borrow().as_ref() {
            return Ok(modules.clone());
        }
        let modules = match self
            .root
            .file_content(".gitmodules", &Deadline::new(GIT_COMMAND_TIMEOUT))?
        {
            Some(bytes) => parse_gitmodules(&bytes),
            None => BTreeMap::new(),
        };
        *self.gitmodules.borrow_mut() = Some(modules.clone());
        Ok(modules)
    }

    /// Fetches one submodule tree, once per repository and exact commit.
    fn load_submodule(&self, mount: &SubmoduleMount) -> Result<()> {
        if self.submodules.borrow().contains_key(mount) {
            return Ok(());
        }
        self.deadline.check()?;
        if self.fetched.get() >= MAX_SUBMODULES {
            return Err(unavailable_error("repository-submodule-limit-exceeded"));
        }
        let Some(tree) = self.root.submodule(&mount.repository, &mount.commit)? else {
            return Err(unavailable_error("repository-submodule-fetch-failed"));
        };
        self.fetched.set(self.fetched.get() + 1);
        self.submodules.borrow_mut().insert(mount.clone(), tree);
        Ok(())
    }
}

fn check_redirects(redirects: usize) -> Result<()> {
    if redirects > MAX_PATH_REDIRECTS {
        return Err(unavailable_error(REDIRECT_LOOP_REASON));
    }
    Ok(())
}

/// Whether one error says the comparison could not follow a symbolic link.
///
/// A copied member is compared with the copy's source and then with the package's own file of that
/// name; a package file behind a link the comparison cannot follow is no candidate, while every
/// other error says the comparison could not do its work and must stay.
fn is_unfollowable_link(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<Unavailable>()
        .is_some_and(|unavailable| {
            matches!(
                unavailable.reason,
                SYMLINK_ESCAPE_REASON | REDIRECT_LOOP_REASON
            )
        })
}

/// Resolves one symbolic-link target to a repository-relative path.
fn resolve_link_target(link_path: &str, target: &str) -> Result<String> {
    if target.starts_with('/') || target.contains('\\') {
        return Err(unavailable_error(SYMLINK_ESCAPE_REASON));
    }
    let base = link_path
        .rsplit_once('/')
        .map_or("", |(directory, _)| directory);
    resolve_repository_path(base, target).ok_or_else(|| unavailable_error(SYMLINK_ESCAPE_REASON))
}

/// Returns whether one symbolic link's text is a plain relative path, and so the text a plain file
/// Cargo read can hold.
///
/// Cargo archives a link as a plain file when the checkout it packaged from had the link as one,
/// and that file holds the link's target text. A checkout can follow only a path, and a kernel
/// resolves one component at a time: zero or more leading `..` components, then ordinary names, at
/// most `MAX_LINK_TEXT_BYTES` bytes in all, with no NUL and no newline. A `.` component, an empty
/// one (a leading or trailing `/`, or `//`), or a `..` after a name lets a text name a path that
/// the tree does not hold, such as source code followed by `//a/../../../LICENSE` or a path through
/// a file, which a reader of the checkout would never find. So the comparison refuses such a text
/// rather than let the archive claim that source.
fn link_text_is_plausible(target: &str) -> bool {
    if target.len() > MAX_LINK_TEXT_BYTES || target.contains('\0') || target.contains('\n') {
        return false;
    }
    let mut named = false;
    for component in target.split('/') {
        if component == ".." && !named {
            continue;
        }
        if component.is_empty() || component == "." || component == ".." {
            return false;
        }
        named = true;
    }
    named
}

/// Joins `relative` to `base` inside the repository, refusing an escape above its root.
fn resolve_repository_path(base: &str, relative: &str) -> Option<String> {
    if relative.starts_with('/') || relative.contains('\\') {
        return None;
    }
    let mut components = base
        .split('/')
        .filter(|component| !component.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    for component in relative.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                components.pop()?;
            }
            value => components.push(value.to_owned()),
        }
    }
    Some(components.join("/"))
}

fn compare_archive_to_tree(
    archive: &ArchiveAnalysis,
    line_endings: &ArchiveLineEndings,
    original_manifest: Option<&[u8]>,
    packaged_manifest: Option<&[u8]>,
    path_in_vcs: Option<&str>,
    tree: &dyn GitTree,
    deadline: &Deadline,
) -> Result<ComparisonResult> {
    let (report, matches) = build_comparison_report(
        archive,
        line_endings,
        original_manifest,
        packaged_manifest,
        path_in_vcs,
        tree,
        deadline,
    )?;
    let canonical = serde_json::to_vec(&report).context("serialize source comparison report")?;
    Ok(ComparisonResult {
        matches,
        sha256: sha256_bytes(&canonical),
        report,
    })
}

/// Compares every archive member with the exact public tree, returning the report and whether every
/// compared member matched or differed only in its line endings or its executable bit.
fn build_comparison_report(
    archive: &ArchiveAnalysis,
    line_endings: &ArchiveLineEndings,
    original_manifest: Option<&[u8]>,
    packaged_manifest: Option<&[u8]>,
    path_in_vcs: Option<&str>,
    tree: &dyn GitTree,
    deadline: &Deadline,
) -> Result<(ComparisonReport, bool)> {
    let resolver = TreeResolver::new(tree, deadline);
    let (path_in_vcs, located_path) = resolve_package_path(archive, path_in_vcs, &resolver)?;
    let copied_files = cargo_copied_files(original_manifest, &path_in_vcs, tree)?;
    let archive_paths = archive
        .files
        .iter()
        .map(|file| file.path.as_str())
        .collect::<BTreeSet<_>>();
    let mut files = Vec::with_capacity(archive.files.len());
    let mut mismatched = false;
    for file in &archive.files {
        if is_cargo_generated(&file.path, &archive_paths) {
            files.push(ignored_comparison(file));
            continue;
        }
        let member =
            match compare_member(&resolver, file, &path_in_vcs, &copied_files, line_endings) {
                Ok(member) => member,
                Err(error) => {
                    // A mismatch is already established, so the archive is blocked whatever the
                    // remaining members hold; an exhausted budget cannot excuse it.
                    if mismatched && is_deadline_error(&error) {
                        break;
                    }
                    return Err(error);
                }
            };
        if matches!(member.disposition, "different" | "missing") {
            mismatched = true;
        }
        files.push(member);
    }
    // The members are compared first, and their outcome stands: the workspace lookup and the
    // manifest comparison that need it run afterwards, with whatever time the comparison has left.
    let workspace = workspace_table(tree, &path_in_vcs, original_manifest, deadline);
    let manifest_findings = super::packaged_manifest::compare(
        packaged_manifest,
        original_manifest,
        &archive_paths,
        workspace.as_workspace(),
    );
    let report = ComparisonReport {
        path_in_vcs,
        located_path,
        files,
        manifest_findings,
    };
    Ok((report, !mismatched))
}

/// Compares one archive member with the repository file Cargo packaged it from.
///
/// A member is normally the file its own path names. It is a copy instead when the manifest names
/// a `readme` or `license-file` outside the package directory: Cargo copies that file into the
/// package root, but keeps a file the package already holds under the same name, and its warning
/// says that the archived crate will contain the copy in the root of the package. The comparison
/// does not evaluate the package's `include` and `exclude` rules, so it cannot tell whether the
/// package's own file is packaged at all: it compares the copy's source and then the package's own
/// file, and the report says which of them matched. Cargo's own rule narrowed in 1.71: before it,
/// a packaged file of that name anywhere in the package kept the copy out, so an archive packaged
/// by an older Cargo may hold no member of that name at all; from 1.71 only a file at the package
/// root does.
///
/// A member may also hold a symbolic link's own text: Cargo archives a link as a plain file when
/// the checkout it packaged from had the link as one, which a checkout without symbolic links
/// writes as a file holding the target's text. Only a link that names an entry in the tree offers
/// its text, and only when that text is a plausible path.
///
/// A member that matches the file it was compared with in neither bytes nor mode is `different`,
/// unless that file is the same source up to the member's line endings or its executable bit: those
/// two are recorded as the findings `line-endings` and `file-mode`, and the decision hands them to
/// review. Neither finding is inert. rustc reads CRLF in Rust source as LF, and Cargo ignores the
/// executable bit, but a file read as bytes, through `include_str!` or `include_bytes!`, by a build
/// script, a proc macro or the crate's own code, keeps them, and a build step can run a file only
/// when its executable bit is set. The review checks how each named member is read or run.
fn compare_member(
    resolver: &TreeResolver<'_>,
    file: &ArchiveFile,
    path_in_vcs: &str,
    copied_files: &BTreeMap<String, String>,
    line_endings: &ArchiveLineEndings,
) -> Result<FileComparison> {
    let expected_path = join_vcs_path(path_in_vcs, &source_path_for_archive_file(&file.path));
    let copy_source = copied_files.get(&file.path);
    let mut compared_path = copy_source.map_or_else(|| expected_path.clone(), Clone::clone);
    let mut source = resolver.member_source(&compared_path)?;
    let mut matched = source.matched(file);
    let mut copy_skipped = false;
    let mut copy_ambiguous = false;
    let mut package_file_sha256 = None;
    let mut package_file_executable = None;
    if copy_source.is_some() {
        // The package's own file of that name may be the one Cargo packaged: the comparison does
        // not apply the package's `include` and `exclude` rules, so it cannot tell which one Cargo
        // took. A package file the comparison cannot follow is no candidate at all, so the copy's
        // source stays what the member is compared with; any other error says the comparison could
        // not do its work and stays.
        let own = match resolver.member_source(&expected_path) {
            Ok(own) => Some(own),
            Err(error) if is_unfollowable_link(&error) => None,
            Err(error) => return Err(error),
        };
        if let Some(own) = own {
            if let Some(own_matched) = own.matched(file) {
                // Cargo keeps the package's own file where it would copy one, and its warning says
                // that the archived crate will contain the copy in the root of the package.
                source = own;
                matched = Some(own_matched);
                compared_path.clone_from(&expected_path);
                copy_skipped = true;
            } else if let Some(own_blob) = own.held() {
                if source.held().is_none() {
                    // Nothing is at the copy's source, so an archive that holds this member holds
                    // the package's own file: compare with it rather than report it missing.
                    source = own;
                    compared_path.clone_from(&expected_path);
                } else if matched.is_some() {
                    // The member matched the copy's source while the package also holds its own
                    // file, so the report carries that file's digest beside the compared one.
                    copy_ambiguous = true;
                    package_file_sha256 = Some(own_blob.sha256.clone());
                    package_file_executable = Some(own_blob.executable);
                } else {
                    // Neither file matches, so the report also carries the own file's digest.
                    package_file_sha256 = Some(own_blob.sha256.clone());
                    package_file_executable = Some(own_blob.executable);
                }
            }
        }
    }
    let held = match matched {
        Some(matched) => source.matched_blob(matched),
        None => source.held(),
    };
    let finding = match matched {
        Some(_) => None,
        None => source.finding(file, line_endings),
    };
    let disposition = match (matched, finding) {
        (Some(_), _) => "match",
        (None, Some(FileFinding::LineEndings)) => "line-endings",
        (None, Some(FileFinding::FileMode)) => "file-mode",
        (None, None) if held.is_some() => "different",
        (None, None) => "missing",
    };
    let repository_sha256 = held.map(|blob| blob.sha256.clone());
    let repository_executable = held.map(|blob| blob.executable);
    // A link-text match read the symbolic link's own entry, so no other path was compared.
    let resolved_path = match matched {
        Some(FileMatch::LinkText) => None,
        Some(FileMatch::File) | None => source.resolved_path,
    };
    Ok(FileComparison {
        archive_path: file.path.clone(),
        expected_path: Some(expected_path),
        compared_path: Some(compared_path),
        resolved_path,
        submodule: source
            .submodule
            .as_ref()
            .map(|mount| mount.repository.clone()),
        submodule_commit: source.submodule.as_ref().map(|mount| mount.commit.clone()),
        copied: copy_source.is_some(),
        copy_skipped,
        copy_ambiguous,
        link_text: matched == Some(FileMatch::LinkText),
        archive_sha256: file.sha256.clone(),
        repository_sha256,
        archive_executable: file.mode & 0o111 != 0,
        repository_executable,
        package_file_sha256,
        package_file_executable,
        disposition,
    })
}

/// The package directory the archive was packaged from, and whether it had to be located.
///
/// Cargo wrote `path_in_vcs` only from 1.58, so an archive that carries none is located by the one
/// directory whose `Cargo.toml` has the exact bytes of its `Cargo.toml.orig`. A directory that
/// cannot be located, or one of several, is unavailable evidence rather than a mismatch.
fn resolve_package_path(
    archive: &ArchiveAnalysis,
    path_in_vcs: Option<&str>,
    resolver: &TreeResolver<'_>,
) -> Result<(String, bool)> {
    if let Some(path) = path_in_vcs {
        validate_vcs_path(path)?;
        return Ok((path.to_owned(), false));
    }
    let Some(manifest) = archive
        .files
        .iter()
        .find(|file| file.path == "Cargo.toml.orig")
    else {
        return Err(unavailable_error("archive-has-no-original-manifest"));
    };
    let manifests = resolver.manifests()?;
    if manifests.len() > MAX_TREE_MANIFESTS {
        return Err(unavailable_error("repository-package-path-search-exceeded"));
    }
    let mut located = Vec::new();
    for manifest_path in &manifests {
        if located.len() > 1 {
            break;
        }
        let resolution = resolver.resolve(manifest_path)?;
        if resolution
            .file
            .as_ref()
            .is_some_and(|file| file.size > MAX_MANIFEST_BYTES as u64)
        {
            return Err(unavailable_error(
                "repository-package-manifest-exceeds-its-bound",
            ));
        }
        let Some(bytes) = resolver.file_bytes(&resolution, MAX_MANIFEST_BYTES)? else {
            continue;
        };
        if sha256_bytes(&bytes) == manifest.sha256 {
            located.push(directory_of(manifest_path).to_owned());
        }
    }
    match located.len() {
        1 => Ok((located.remove(0), true)),
        0 => Err(unavailable_error("repository-package-path-not-located")),
        _ => Err(unavailable_error("repository-package-path-ambiguous")),
    }
}

fn directory_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(directory, _)| directory)
}

/// The archive members Cargo copied into the package root from outside the package directory.
///
/// `cargo package` copies the `readme` and `license-file` a package names when they live outside
/// its directory, placing each at the package root under its own file name. A path outside the
/// repository, or one it cannot resolve, is not copied: such a member stays missing.
fn cargo_copied_files(
    original_manifest: Option<&[u8]>,
    package_path: &str,
    tree: &dyn GitTree,
) -> Result<BTreeMap<String, String>> {
    let mut copies = BTreeMap::<String, Option<String>>::new();
    let Some(text) = original_manifest.and_then(|bytes| std::str::from_utf8(bytes).ok()) else {
        return Ok(BTreeMap::new());
    };
    let Ok(manifest) = toml::from_str::<OriginalManifest>(text) else {
        debug!("archive Cargo.toml.orig is not a package manifest");
        return Ok(BTreeMap::new());
    };
    let Some(package) = manifest.package else {
        return Ok(BTreeMap::new());
    };
    for (field, value) in [
        ("readme", package.readme),
        ("license-file", package.license_file),
    ] {
        let Some(value) = value else {
            continue;
        };
        let source = match &value {
            ManifestPath::Path(relative) => resolve_repository_path(package_path, relative),
            ManifestPath::Workspace { .. } => workspace_package_path(tree, package_path, field)?,
        };
        let Some(source) = source else {
            continue;
        };
        if is_within(package_path, &source) {
            continue;
        }
        let Some(name) = source.rsplit('/').next() else {
            continue;
        };
        if RESERVED_PACKAGE_NAMES.contains(&name) {
            continue;
        }
        match copies.entry(name.to_owned()) {
            btree_map::Entry::Vacant(entry) => {
                entry.insert(Some(source));
            }
            btree_map::Entry::Occupied(mut entry) => {
                if entry.get().as_deref() != Some(source.as_str()) {
                    entry.insert(None);
                }
            }
        }
    }
    Ok(copies
        .into_iter()
        .filter_map(|(name, source)| Some((name, source?)))
        .collect())
}

/// The repository path a `workspace = true` package field resolves to.
fn workspace_package_path(
    tree: &dyn GitTree,
    package_path: &str,
    field: &str,
) -> Result<Option<String>> {
    let deadline = Deadline::new(GIT_COMMAND_TIMEOUT);
    let mut directory = package_path.to_owned();
    for _ in 0..MAX_WORKSPACE_ANCESTORS {
        let manifest_path = join_vcs_path(&directory, "Cargo.toml");
        if let Some(bytes) = tree.file_content(&manifest_path, &deadline)? {
            if let Ok(text) = std::str::from_utf8(&bytes) {
                if let Ok(manifest) = toml::from_str::<toml::Value>(text) {
                    if let Some(workspace) = manifest.get("workspace") {
                        if !workspace_includes(workspace, package_path, &directory) {
                            return Ok(None);
                        }
                        let relative = workspace
                            .get("package")
                            .and_then(|package| package.get(field))
                            .and_then(toml::Value::as_str);
                        return Ok(relative
                            .and_then(|relative| resolve_repository_path(&directory, relative)));
                    }
                }
            }
        }
        if directory.is_empty() {
            break;
        }
        directory = directory_of(&directory).to_owned();
    }
    Ok(None)
}

/// The workspace the archive's `Cargo.toml.orig` inherits values from.
///
/// Cargo resolves a `workspace = true` field against the workspace manifest of the package: the one
/// `package.workspace` names, the package manifest itself when it declares one, or the nearest
/// ancestor manifest whose `[workspace]` names the package in `members` and does not `exclude` it.
/// Cargo also includes the packages its members depend on by path, which no manifest shows on its
/// own, so an ancestor that neither names nor excludes the package leaves its membership undecided.
///
/// The lookup runs only when an inherited field needs it, reads at most one manifest per ancestor
/// within the comparison's deadline, and never fails the comparison: a lookup that cannot decide is
/// [`WorkspaceLookup::Unknown`], and the manifest comparison reports an unresolved finding rather
/// than discarding the evidence the member comparison produced.
fn workspace_table(
    tree: &dyn GitTree,
    package_path: &str,
    original_manifest: Option<&[u8]>,
    deadline: &Deadline,
) -> WorkspaceLookup {
    if !super::packaged_manifest::needs_workspace(original_manifest) {
        return WorkspaceLookup::Absent;
    }
    let manifest = original_manifest
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .and_then(|text| toml::from_str::<toml::Value>(text).ok());
    // Cargo reads `[project]` as an alias of `[package]` and reads `[package]` when both are
    // present; the comparison reports the pair conservatively and selects neither, so it reads no
    // workspace pointer from them.
    let header = match (
        manifest
            .as_ref()
            .and_then(|manifest| manifest.get("package")),
        manifest
            .as_ref()
            .and_then(|manifest| manifest.get("project")),
    ) {
        (None, None) => None,
        (Some(toml::Value::Table(package)), None) | (None, Some(toml::Value::Table(package))) => {
            Some(package)
        }
        (Some(toml::Value::Table(_)), Some(toml::Value::Table(_))) => {
            return WorkspaceLookup::Invalid("package-headers-conflict");
        }
        _ => return WorkspaceLookup::Invalid("package-header-invalid"),
    };
    let pointer = match header.and_then(|package| package.get("workspace")) {
        None => None,
        Some(toml::Value::String(declared)) => Some(declared),
        // Cargo reads the workspace as a path; anything else is not one.
        Some(_) => return WorkspaceLookup::Unknown("workspace-path-invalid"),
    };
    let root = match manifest
        .as_ref()
        .and_then(|manifest| manifest.get("workspace"))
    {
        None => None,
        Some(toml::Value::Table(_)) => manifest
            .as_ref()
            .and_then(|manifest| manifest.get("workspace")),
        Some(_) => return WorkspaceLookup::Unknown("workspace-manifest-invalid"),
    };
    match (pointer, root) {
        // Cargo refuses a manifest that declares both a workspace pointer and a workspace table,
        // before either declaration could resolve an inherited field.
        (Some(_), Some(_)) => {
            return WorkspaceLookup::Invalid("workspace-declarations-conflict");
        }
        (Some(declared), None) => {
            return explicit_workspace(tree, package_path, declared, deadline);
        }
        // The package manifest is the workspace root, so its own table is the one to read, and its
        // membership declarations are validated as any other workspace's are.
        (None, Some(workspace)) => {
            return match workspace_membership(workspace, package_path, package_path) {
                Membership::Member => WorkspaceLookup::Known(workspace.clone()),
                Membership::Excluded | Membership::Undecided => {
                    WorkspaceLookup::Unknown("workspace-membership-unknown")
                }
            };
        }
        (None, None) => {}
    }
    let mut directory = package_path.to_owned();
    for _ in 0..MAX_WORKSPACE_ANCESTORS {
        if deadline.check().is_err() {
            return WorkspaceLookup::Unknown("workspace-lookup-out-of-time");
        }
        let manifest_path = join_vcs_path(&directory, "Cargo.toml");
        // A missing manifest means "look further up". A present entry the lookup does not read (a
        // symlink, a directory or a submodule) means Cargo may read it and the comparison does not
        // follow it, so the walk stops rather than skipping the workspace.
        let manifest = match tree.entry_with_deadline(&manifest_path, deadline) {
            Ok(Some(TreeEntry::File { .. })) => match tree.file_content(&manifest_path, deadline) {
                Ok(bytes) => bytes,
                // A read that failed is not a decision about the package, and one that the
                // deadline ended is not a read failure.
                Err(error) => return WorkspaceLookup::Unknown(workspace_read_detail(&error)),
            },
            Ok(None) => None,
            Ok(Some(
                TreeEntry::Symlink { .. } | TreeEntry::Directory | TreeEntry::Gitlink { .. },
            )) => return WorkspaceLookup::Unknown("workspace-manifest-unread"),
            Err(error) => return WorkspaceLookup::Unknown(workspace_read_detail(&error)),
        };
        match manifest.as_deref().map(workspace_of) {
            Some(WorkspaceDeclaration::Valid(workspace)) => {
                match workspace_membership(&workspace, &directory, package_path) {
                    Membership::Member => return WorkspaceLookup::Known(workspace),
                    // Cargo looks past a workspace that excludes the package, and only when the
                    // exclusion is validated and the membership rules are valid.
                    Membership::Excluded => {}
                    Membership::Undecided => {
                        return WorkspaceLookup::Unknown("workspace-membership-unknown");
                    }
                }
            }
            // A nearer manifest with a workspace Cargo cannot read stops the search.
            Some(WorkspaceDeclaration::Invalid) => {
                return WorkspaceLookup::Unknown("workspace-manifest-invalid");
            }
            Some(WorkspaceDeclaration::Absent) | None => {}
        }
        if directory.is_empty() {
            break;
        }
        directory = directory_of(&directory).to_owned();
    }
    WorkspaceLookup::Absent
}

/// The reason one workspace manifest read could not be used.
fn workspace_read_detail(error: &anyhow::Error) -> &'static str {
    if is_deadline_error(error) {
        "workspace-lookup-out-of-time"
    } else {
        "workspace-read-failed"
    }
}

/// The workspace one `package.workspace` path names, when it includes the package.
fn explicit_workspace(
    tree: &dyn GitTree,
    package_path: &str,
    declared: &str,
    deadline: &Deadline,
) -> WorkspaceLookup {
    let Some(directory) = resolve_repository_path(package_path, declared) else {
        return WorkspaceLookup::Unknown("workspace-path-unsupported");
    };
    if deadline.check().is_err() {
        return WorkspaceLookup::Unknown("workspace-lookup-out-of-time");
    }
    let bytes = match tree.file_content(&join_vcs_path(&directory, "Cargo.toml"), deadline) {
        Ok(bytes) => bytes,
        Err(error) => return WorkspaceLookup::Unknown(workspace_read_detail(&error)),
    };
    // An explicit path says where the package believes its workspace is; it does not prove the
    // workspace includes the package, which Cargo checks and refuses when it does not.
    let workspace = match bytes.as_deref().map(workspace_of) {
        Some(WorkspaceDeclaration::Valid(workspace)) => workspace,
        Some(WorkspaceDeclaration::Invalid) => {
            return WorkspaceLookup::Unknown("workspace-manifest-invalid");
        }
        Some(WorkspaceDeclaration::Absent) | None => {
            return WorkspaceLookup::Unknown("workspace-manifest-unreadable");
        }
    };
    match workspace_membership(&workspace, &directory, package_path) {
        Membership::Member => WorkspaceLookup::Known(workspace),
        Membership::Excluded | Membership::Undecided => {
            WorkspaceLookup::Unknown("workspace-membership-unknown")
        }
    }
}

/// What one workspace manifest's membership rules say about a package directory.
enum Membership {
    /// The workspace includes the package.
    Member,
    /// The workspace excludes the package, and both rules are valid.
    Excluded,
    /// A rule is malformed, or Cargo's implicit membership cannot be decided.
    Undecided,
}

/// Reads one workspace manifest's membership rules for a package directory.
fn workspace_membership(
    workspace: &toml::Value,
    workspace_path: &str,
    package_path: &str,
) -> Membership {
    let Some(relative) = relative_path(workspace_path, package_path) else {
        return Membership::Undecided;
    };
    match (
        workspace_excluded(workspace, &relative),
        workspace_members(workspace, &relative),
    ) {
        (Some(false), Some(true)) => Membership::Member,
        // Only a workspace that proves the package is not a member is walked past. A matching
        // exclusion beside a matching member pattern is a conflict Cargo resolves in the nearer
        // workspace, and undecided evidence proves nothing.
        (Some(true), Some(false)) => Membership::Excluded,
        _ => Membership::Undecided,
    }
}

/// What the source comparison could learn about one package's workspace.
enum WorkspaceLookup {
    /// The `[workspace]` table the package belongs to.
    Known(toml::Value),
    /// No ancestor manifest declares a workspace the package belongs to.
    Absent,
    /// The lookup could not decide, with the reason.
    Unknown(&'static str),
    /// The manifest declares workspace forms Cargo refuses, with the reason.
    Invalid(&'static str),
}

impl WorkspaceLookup {
    /// The lookup as the manifest comparison reads it.
    fn as_workspace(&self) -> super::packaged_manifest::Workspace<'_> {
        match self {
            Self::Known(workspace) => super::packaged_manifest::Workspace::Known(workspace),
            Self::Absent => super::packaged_manifest::Workspace::Absent,
            Self::Unknown(detail) => super::packaged_manifest::Workspace::Unknown(detail),
            Self::Invalid(detail) => super::packaged_manifest::Workspace::Invalid(detail),
        }
    }
}

/// Whether one workspace manifest excludes the package directory.
///
/// Only a literal exclusion path proves that Cargo excludes the package. Cargo's exclusion of an
/// implicit path-dependency member was proven for a literal path only; wildcard exclusions did not
/// remove such a member in the probe, so any pattern form that could match decides nothing and the
/// ancestor walk stops. Member glob expansion is a separate rule.
fn workspace_excluded(workspace: &toml::Value, relative: &str) -> Option<bool> {
    let Some(patterns) = string_array(workspace.get("exclude")) else {
        // A workspace that excludes nothing excludes no one; one whose exclusion list Cargo
        // cannot read decides nothing.
        return match workspace.get("exclude") {
            None => Some(false),
            Some(_) => None,
        };
    };
    if patterns.is_empty() {
        return Some(false);
    }
    let mut undecided = false;
    for pattern in patterns {
        match exclusion_matches(pattern, relative) {
            Some(true) => return Some(true),
            Some(false) => {}
            None => undecided = true,
        }
    }
    if undecided { None } else { Some(false) }
}

/// The components of one literal path, with `.` and empty components dropped.
fn literal_components(path: &str) -> Vec<&str> {
    path.split('/')
        .filter(|component| !component.is_empty() && *component != ".")
        .collect()
}

/// Whether one exclusion pattern proves that the workspace excludes the package, as Cargo does for
/// a literal path.
///
/// Returns `None` for a form the comparison does not implement (a wildcard or character class, an
/// absolute path, a backslash or `..`): it may cover the package, so it decides nothing. A literal
/// component that differs before such a form is a definite non-match.
fn exclusion_matches(pattern: &str, relative: &str) -> Option<bool> {
    if pattern.starts_with('/') || pattern.contains('\\') || relative.starts_with('/') {
        return None;
    }
    let pattern = literal_components(pattern);
    let relative = literal_components(relative);
    if pattern.contains(&"..") || relative.contains(&"..") {
        return None;
    }
    for (index, component) in pattern.iter().enumerate() {
        let patterned = component.contains('*')
            || component.contains('?')
            || component.contains('[')
            || component.contains(']');
        if patterned {
            return None;
        }
        if index >= relative.len() {
            // A literal extra component cannot match a shorter path.
            return Some(false);
        }
        if *component != relative[index] {
            return Some(false);
        }
    }
    Some(pattern.len() == relative.len())
}

/// Whether one workspace manifest names the package directory in `members`.
fn workspace_members(workspace: &toml::Value, relative: &str) -> Option<bool> {
    // A present `members` value is validated before any membership is accepted, the root's own
    // included.
    let patterns = match workspace.get("members") {
        None => None,
        Some(value) => Some(string_array(Some(value))?),
    };
    if relative.is_empty() {
        return Some(true);
    }
    let patterns = patterns?;
    patterns
        .iter()
        .map(|pattern| super::packaged_manifest::member_matches(pattern, relative))
        .try_fold(false, |found, matched| Some(found || matched?))
}

/// One manifest's declaration of a workspace.
enum WorkspaceDeclaration {
    /// The manifest declares no `[workspace]` table.
    Absent,
    /// The manifest declares a `[workspace]` table.
    Valid(toml::Value),
    /// The manifest has a `workspace` key Cargo cannot read as a table.
    Invalid,
}

/// Reads one manifest's workspace declaration.
fn workspace_of(bytes: &[u8]) -> WorkspaceDeclaration {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return WorkspaceDeclaration::Invalid;
    };
    let Ok(manifest) = toml::from_str::<toml::Value>(text) else {
        return WorkspaceDeclaration::Invalid;
    };
    match manifest.get("workspace") {
        None => WorkspaceDeclaration::Absent,
        // A `workspace` key that is not a table is a manifest Cargo refuses, not an absent one:
        // the lookup stops here rather than looking further up.
        Some(workspace) if workspace.is_table() => WorkspaceDeclaration::Valid(workspace.clone()),
        Some(_) => WorkspaceDeclaration::Invalid,
    }
}

/// Whether one workspace manifest includes the package directory, as Cargo resolves it.
fn workspace_includes(workspace: &toml::Value, package_path: &str, workspace_path: &str) -> bool {
    let Some(relative) = relative_path(workspace_path, package_path) else {
        return false;
    };
    if string_array(workspace.get("exclude")).is_some_and(|patterns| {
        patterns
            .iter()
            .any(|pattern| glob_matches(pattern, &relative))
    }) {
        return false;
    }
    if relative.is_empty() {
        return true;
    }
    string_array(workspace.get("members")).is_some_and(|patterns| {
        patterns
            .iter()
            .any(|pattern| glob_matches(pattern, &relative))
    })
}

fn string_array(value: Option<&toml::Value>) -> Option<Vec<&str>> {
    value?.as_array()?.iter().map(toml::Value::as_str).collect()
}

fn relative_path(base: &str, path: &str) -> Option<String> {
    if base.is_empty() {
        return Some(path.to_owned());
    }
    if path == base {
        return Some(String::new());
    }
    path.strip_prefix(base)
        .and_then(|rest| rest.strip_prefix('/'))
        .map(str::to_owned)
}

/// Whether one workspace path pattern matches one relative package directory.
fn glob_matches(pattern: &str, path: &str) -> bool {
    let pattern = pattern.split('/').collect::<Vec<_>>();
    let path = path.split('/').collect::<Vec<_>>();
    pattern.len() == path.len()
        && pattern
            .iter()
            .zip(&path)
            .all(|(pattern, value)| glob_component_matches(pattern, value))
}

fn glob_component_matches(pattern: &str, value: &str) -> bool {
    match pattern.as_bytes().first() {
        None => value.is_empty(),
        Some(b'*') => {
            (0..=value.len()).any(|split| glob_component_matches(&pattern[1..], &value[split..]))
        }
        Some(b'?') => value
            .get(1..)
            .is_some_and(|rest| glob_component_matches(&pattern[1..], rest)),
        Some(byte) => {
            value.as_bytes().first() == Some(byte)
                && glob_component_matches(&pattern[1..], &value[1..])
        }
    }
}

fn is_within(directory: &str, path: &str) -> bool {
    directory.is_empty()
        || path == directory
        || (path.starts_with(directory) && path.as_bytes().get(directory.len()) == Some(&b'/'))
}

/// One package manifest, as far as Cargo's copied files are concerned.
#[derive(Deserialize)]
struct OriginalManifest {
    #[serde(default)]
    package: Option<OriginalPackage>,
}

#[derive(Deserialize)]
struct OriginalPackage {
    #[serde(default)]
    readme: Option<ManifestPath>,
    #[serde(default, rename = "license-file")]
    license_file: Option<ManifestPath>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ManifestPath {
    Path(String),
    Workspace {
        #[expect(dead_code, reason = "the field only selects this variant")]
        workspace: bool,
    },
}

/// One root `.gitmodules`, submodule path to URL.
///
/// `.gitmodules` is Git configuration, not TOML: its section headers are bracketed and its values
/// may be unquoted, so it is read with the small reader below rather than a TOML parser.
fn parse_gitmodules(bytes: &[u8]) -> BTreeMap<String, String> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        debug!(".gitmodules is not UTF-8");
        return BTreeMap::new();
    };
    let mut sections = BTreeMap::<String, BTreeMap<String, String>>::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(header) = line
            .strip_prefix('[')
            .and_then(|line| line.strip_suffix(']'))
        {
            current = git_config_section(header).and_then(|(kind, name)| {
                (kind == "submodule").then(|| {
                    sections.entry(name.clone()).or_default();
                    name
                })
            });
            continue;
        }
        let (Some(name), Some((key, value))) = (current.as_ref(), line.split_once('=')) else {
            continue;
        };
        if let Some(section) = sections.get_mut(name) {
            section.insert(key.trim().to_owned(), unquote(value.trim()).to_owned());
        }
    }
    sections
        .into_values()
        .filter_map(|section| Some((section.get("path")?.clone(), section.get("url")?.clone())))
        .collect()
}

/// Splits one Git configuration section header into its kind and optional name.
fn git_config_section(header: &str) -> Option<(&str, String)> {
    match header.split_once(char::is_whitespace) {
        Some((kind, name)) => Some((kind, unquote(name.trim()).to_owned())),
        None => header
            .split_once('.')
            .map(|(kind, name)| (kind, name.to_owned())),
    }
}

fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(value)
}

fn ignored_comparison(file: &ArchiveFile) -> FileComparison {
    FileComparison {
        archive_path: file.path.clone(),
        expected_path: None,
        compared_path: None,
        resolved_path: None,
        submodule: None,
        submodule_commit: None,
        copied: false,
        copy_skipped: false,
        copy_ambiguous: false,
        link_text: false,
        archive_sha256: file.sha256.clone(),
        repository_sha256: None,
        archive_executable: file.mode & 0o111 != 0,
        repository_executable: None,
        package_file_sha256: None,
        package_file_executable: None,
        disposition: "cargo-generated",
    }
}

/// Returns whether Cargo wrote one archive member while packaging it.
///
/// `cargo package` writes `.cargo_vcs_info.json`, `.cargo-ok`, a normalized `Cargo.toml` beside
/// the `Cargo.toml.orig` it packaged, and a `Cargo.lock` at the package root. Cargo generates
/// that root lock file at packaging time whether or not the repository tracks one, and rewrites
/// it when it does, so its bytes are not source. Cargo never reads the lock file of a dependency,
/// so it carries no code into a consumer's build either; the archive's bytes, the lock file
/// included, remain checksum-verified and retained, and its other analyses are unchanged.
///
/// Archive paths are relative to the archive's `<name>-<version>/` root, so only the root
/// `Cargo.toml` beside the root `Cargo.toml.orig` and the lock file directly beside them are
/// generated. Cargo writes that manifest pair only at the package root, so a nested `X/Cargo.toml`
/// is source even when `X/Cargo.toml.orig` sits beside it, and a `Cargo.lock` anywhere else in the
/// archive is source and is compared like any other file.
fn is_cargo_generated(path: &str, archive_paths: &BTreeSet<&str>) -> bool {
    matches!(path, ".cargo_vcs_info.json" | ".cargo-ok" | "Cargo.lock")
        || (path == "Cargo.toml" && archive_paths.contains("Cargo.toml.orig"))
}

/// The repository path the archive's `Cargo.toml.orig` was packaged from.
///
/// Cargo writes that pair only at the package root, so a nested `X/Cargo.toml.orig` is compared
/// like any other file.
fn source_path_for_archive_file(path: &str) -> String {
    if path == "Cargo.toml.orig" {
        "Cargo.toml".to_owned()
    } else {
        path.to_owned()
    }
}

fn validate_vcs_path(path: &str) -> Result<()> {
    ensure!(!path.starts_with('/'), "VCS package path is absolute");
    ensure!(
        !path.contains('\\'),
        "VCS package path contains a backslash"
    );
    if path.is_empty() {
        return Ok(());
    }
    ensure!(
        path.split('/')
            .all(|component| !component.is_empty() && component != "." && component != ".."),
        "VCS package path is unsafe or noncanonical"
    );
    Ok(())
}

fn join_vcs_path(root: &str, path: &str) -> String {
    if root.is_empty() {
        path.to_owned()
    } else {
        format!("{root}/{path}")
    }
}

/// One fetched commit of one public repository, read without checking it out.
struct GitRepository {
    temporary: Arc<TemporaryDirectory>,
    commit: String,
}

impl GitRepository {
    fn fetch(repository: &str, commit: &str) -> Result<Self> {
        validate_commit(commit)?;
        let temporary = Arc::new(TemporaryDirectory::new("pkgre-source")?);
        run_git(
            None,
            [
                OsStr::new("init"),
                OsStr::new("--quiet"),
                temporary.path().as_os_str(),
            ],
        )?;
        let checkout = Self {
            temporary,
            commit: commit.to_owned(),
        };
        checkout.run_fetch(repository, commit)?;
        Ok(checkout)
    }

    fn path(&self) -> &Path {
        self.temporary.path()
    }

    /// Fetches one more commit into this repository, when the fetch succeeds.
    fn fetch_commit(&self, repository: &str, commit: &str) -> Option<Self> {
        if let Err(error) = validate_commit(commit) {
            debug!(%repository, %commit, error = %format_args!("{error:#}"), "submodule commit is not a canonical Git object ID");
            return None;
        }
        if let Err(error) = self.run_fetch(repository, commit) {
            debug!(%repository, %commit, error = %format_args!("{error:#}"), "submodule fetch unavailable");
            return None;
        }
        Some(Self {
            temporary: Arc::clone(&self.temporary),
            commit: commit.to_owned(),
        })
    }

    /// Refuses a fetched repository that exceeds the on-disk bounds.
    fn check_size(&self) -> Result<()> {
        self.check_size_with(MAX_REPOSITORY_BYTES, MAX_REPOSITORY_ENTRIES)
    }

    /// Refuses a fetched repository larger than `max_bytes` or holding more than `max_entries`.
    fn check_size_with(&self, max_bytes: u64, max_entries: usize) -> Result<()> {
        let (bytes, entries) = self.repository_bytes()?;
        ensure!(
            bytes <= max_bytes,
            "fetched Git repository exceeds {max_bytes} bytes"
        );
        ensure!(
            entries <= max_entries,
            "fetched Git repository holds more than {max_entries} files"
        );
        Ok(())
    }

    /// The bytes and file count of this repository on disk.
    fn repository_bytes(&self) -> Result<(u64, usize)> {
        let mut total = 0_u64;
        let mut entries = 0_usize;
        let mut pending = vec![self.path().to_path_buf()];
        while let Some(directory) = pending.pop() {
            for entry in fs::read_dir(&directory)
                .with_context(|| format!("read fetched repository {}", directory.display()))?
            {
                let entry = entry.context("read fetched repository entry")?;
                entries += 1;
                if entries > MAX_REPOSITORY_ENTRIES {
                    return Ok((total, entries));
                }
                let file_type = entry
                    .file_type()
                    .context("read fetched repository entry type")?;
                if file_type.is_dir() {
                    pending.push(entry.path());
                    continue;
                }
                total = total.saturating_add(
                    entry
                        .metadata()
                        .context("read fetched repository entry size")?
                        .len(),
                );
                if total > MAX_REPOSITORY_BYTES {
                    return Ok((total, entries));
                }
            }
        }
        Ok((total, entries))
    }

    fn run_fetch(&self, repository: &str, commit: &str) -> Result<()> {
        run_git(
            Some(self.path()),
            [
                OsStr::new("fetch"),
                OsStr::new("--quiet"),
                OsStr::new("--no-tags"),
                OsStr::new("--depth=1"),
                OsStr::new(repository),
                OsStr::new(commit),
            ],
        )?;
        let resolved = run_git_output_with_limit(
            Some(self.path()),
            [
                OsStr::new("rev-parse"),
                OsStr::new("--verify"),
                OsStr::new("FETCH_HEAD^{commit}"),
            ],
            GIT_COMMAND_TIMEOUT,
            "resolve fetched Git commit",
            MAX_GIT_METADATA_BYTES,
        )?;
        let resolved = std::str::from_utf8(&resolved.stdout)
            .context("Git commit output is not UTF-8")?
            .trim_end_matches('\n');
        ensure!(
            resolved == commit,
            "fetched Git commit differs from exact anchor"
        );
        self.check_size()?;
        Ok(())
    }

    /// One `git ls-tree` record: its mode, object ID and size.
    fn tree_record(&self, path: &str, deadline: &Deadline) -> Result<Option<TreeRecord>> {
        let pathspec = format!(":(literal){path}");
        let output = run_git_output_allow_failure_with_limit(
            Some(self.path()),
            [
                OsStr::new("ls-tree"),
                OsStr::new("-l"),
                OsStr::new("-z"),
                OsStr::new("--full-tree"),
                OsStr::new(&self.commit),
                OsStr::new("--"),
                OsStr::new(&pathspec),
            ],
            deadline.budget(),
            "inspect exact Git tree path",
            MAX_GIT_METADATA_BYTES,
        )?;
        // A nonzero status is a failed lookup, not an absent path.
        ensure!(output.status.success(), "Git tree lookup failed");
        if output.stdout.is_empty() {
            return Ok(None);
        }
        ensure!(
            output.stdout.last() == Some(&0)
                && !output.stdout[..output.stdout.len() - 1].contains(&0),
            "Git tree lookup returned an ambiguous path"
        );
        let record = &output.stdout[..output.stdout.len() - 1];
        let separator = record
            .iter()
            .position(|byte| *byte == b'\t')
            .context("Git tree record has no path separator")?;
        let metadata = &record[..separator];
        ensure!(
            &record[separator + 1..] == path.as_bytes(),
            "Git tree returned another path"
        );
        let metadata = std::str::from_utf8(metadata).context("Git tree metadata is not UTF-8")?;
        let mut fields = metadata.split_whitespace();
        let mode = fields.next().context("Git tree record has no mode")?;
        let kind = fields.next().context("Git tree record has no type")?;
        let object = fields.next().context("Git tree record has no object ID")?;
        let size = match fields.next().context("Git tree record has no size")? {
            "-" => None,
            value => Some(
                value
                    .parse::<u64>()
                    .context("Git tree record size is not a number")?,
            ),
        };
        ensure!(
            fields.next().is_none(),
            "Git tree record has extra metadata"
        );
        let expected_kind = match mode {
            "040000" => "tree",
            "160000" => "commit",
            "100644" | "100755" | "120000" => "blob",
            _ => bail!("Git tree path has unsupported mode {mode:?}"),
        };
        ensure!(kind == expected_kind, "Git tree record has an unknown type");
        Ok(Some(TreeRecord {
            mode: mode.to_owned(),
            object: object.to_owned(),
            size,
        }))
    }

    /// The bytes of one blob object.
    fn blob(&self, object: &str) -> Result<Vec<u8>> {
        self.blob_with_limit(
            object,
            MAX_GIT_BLOB_BYTES,
            &Deadline::new(GIT_COMMAND_TIMEOUT),
        )
    }

    /// The bytes of one blob object, read within `limit` bytes and the deadline.
    fn blob_with_limit(&self, object: &str, limit: usize, deadline: &Deadline) -> Result<Vec<u8>> {
        let output = run_git_output_with_limit(
            Some(self.path()),
            [
                OsStr::new("cat-file"),
                OsStr::new("blob"),
                OsStr::new(object),
            ],
            deadline.budget(),
            "read exact Git blob",
            limit,
        )?;
        ensure!(
            output.stdout.len() <= limit,
            "Git blob exceeds {limit} bytes"
        );
        Ok(output.stdout)
    }
}

struct TreeRecord {
    mode: String,
    object: String,
    size: Option<u64>,
}

fn validate_commit(commit: &str) -> Result<()> {
    ensure!(
        matches!(commit.len(), 40 | 64)
            && commit
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "source commit is not a canonical Git object ID"
    );
    Ok(())
}

impl GitTree for GitRepository {
    fn entry(&self, path: &str) -> Result<Option<TreeEntry>> {
        self.entry_with_deadline(path, &Deadline::new(GIT_COMMAND_TIMEOUT))
    }

    fn entry_with_deadline(&self, path: &str, deadline: &Deadline) -> Result<Option<TreeEntry>> {
        let Some(record) = self.tree_record(path, deadline)? else {
            return Ok(None);
        };
        match record.mode.as_str() {
            "100644" | "100755" => {
                let size = record
                    .size
                    .context("Git tree record of a file has no size")?;
                ensure!(
                    size <= MAX_GIT_BLOB_BYTES as u64,
                    "Git blob exceeds {MAX_GIT_BLOB_BYTES} bytes"
                );
                Ok(Some(TreeEntry::File {
                    object: record.object,
                    executable: record.mode == "100755",
                    size,
                }))
            }
            "120000" => {
                let bytes = self.blob_with_limit(&record.object, MAX_GIT_BLOB_BYTES, deadline)?;
                let target =
                    String::from_utf8(bytes).context("Git symbolic-link target is not UTF-8")?;
                Ok(Some(TreeEntry::Symlink { target }))
            }
            "040000" => Ok(Some(TreeEntry::Directory)),
            "160000" => Ok(Some(TreeEntry::Gitlink {
                commit: record.object,
            })),
            mode => bail!("Git tree path has unsupported mode {mode:?}"),
        }
    }

    fn file_content(&self, path: &str, deadline: &Deadline) -> Result<Option<Vec<u8>>> {
        deadline.check()?;
        let Some(record) = self.tree_record(path, deadline)? else {
            return Ok(None);
        };
        if !matches!(record.mode.as_str(), "100644" | "100755") {
            return Ok(None);
        }
        self.blob_with_limit(&record.object, MAX_MANIFEST_BYTES, deadline)
            .map(Some)
    }

    fn blob(&self, object: &str) -> Result<Vec<u8>> {
        Self::blob(self, object)
    }

    fn manifests(&self) -> Result<Vec<String>> {
        let output = run_git_output_with_limit(
            Some(self.path()),
            [
                OsStr::new("ls-tree"),
                OsStr::new("-r"),
                OsStr::new("-z"),
                OsStr::new("--full-tree"),
                OsStr::new(&self.commit),
            ],
            GIT_COMMAND_TIMEOUT,
            "list exact Git tree",
            MAX_GIT_TREE_BYTES,
        )?;
        let mut manifests = Vec::new();
        for record in output.stdout.split(|byte| *byte == 0) {
            let Some(separator) = record.iter().position(|byte| *byte == b'\t') else {
                continue;
            };
            let path = std::str::from_utf8(&record[separator + 1..])
                .context("Git tree path is not UTF-8")?;
            if path == "Cargo.toml" || path.ends_with("/Cargo.toml") {
                manifests.push(path.to_owned());
            }
        }
        Ok(manifests)
    }

    fn submodule(&self, repository: &str, commit: &str) -> Result<Option<Box<dyn GitTree>>> {
        Ok(self
            .fetch_commit(repository, commit)
            .map(|tree| Box::new(tree) as Box<dyn GitTree>))
    }
}

fn run_git<I, S>(current_dir: Option<&Path>, arguments: I) -> Result<()>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    run_git_output(current_dir, arguments, "run isolated Git command")?;
    Ok(())
}

fn run_git_output<I, S>(current_dir: Option<&Path>, arguments: I, action: &str) -> Result<Output>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    run_git_output_with_limit(
        current_dir,
        arguments,
        GIT_COMMAND_TIMEOUT,
        action,
        MAX_GIT_FETCH_OUTPUT_BYTES,
    )
}

fn run_git_output_with_limit<I, S>(
    current_dir: Option<&Path>,
    arguments: I,
    timeout: Duration,
    action: &str,
    max_stdout_bytes: usize,
) -> Result<Output>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let output = run_git_output_allow_failure_with_limit(
        current_dir,
        arguments,
        timeout,
        action,
        max_stdout_bytes,
    )?;
    if output.status.success() {
        return Ok(output);
    }
    bail!(
        "{action}: Git exited with {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        bounded_lossy(&output.stdout),
        bounded_lossy(&output.stderr)
    )
}

fn run_git_output_allow_failure_with_limit<I, S>(
    current_dir: Option<&Path>,
    arguments: I,
    timeout: Duration,
    action: &str,
    max_stdout_bytes: usize,
) -> Result<Output>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let command = git_command(current_dir, arguments);
    debug!(?command, %action, "running isolated source-verification command");
    run_bounded_command(
        command,
        action,
        timeout,
        max_stdout_bytes,
        MAX_GIT_FETCH_OUTPUT_BYTES,
    )
}

fn run_bounded_command(
    mut command: Command,
    action: &str,
    timeout: Duration,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
) -> Result<Output> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = command
        .spawn()
        .with_context(|| format!("{action}: start command"))?;
    let process_group = Pid::from_raw(
        i32::try_from(child.id()).context("command process ID exceeds signed integer range")?,
    );
    let stdout = child.stdout.take().context("command has no stdout pipe")?;
    let stderr = child.stderr.take().context("command has no stderr pipe")?;
    let stdout_overflow = Arc::new(AtomicBool::new(false));
    let stderr_overflow = Arc::new(AtomicBool::new(false));
    let stdout_receiver = bounded_reader(stdout, max_stdout_bytes, Arc::clone(&stdout_overflow));
    let stderr_receiver = bounded_reader(stderr, max_stderr_bytes, Arc::clone(&stderr_overflow));
    let deadline = Instant::now()
        .checked_add(timeout)
        .context("command timeout overflowed the monotonic clock")?;
    let status = loop {
        if stdout_overflow.load(Ordering::Acquire) || stderr_overflow.load(Ordering::Acquire) {
            terminate_process_group(&mut child, process_group);
            bail!("{action}: command output exceeded its configured bound");
        }
        if let Some(status) = child
            .try_wait()
            .with_context(|| format!("{action}: wait for command"))?
        {
            break status;
        }
        if Instant::now() >= deadline {
            terminate_process_group(&mut child, process_group);
            bail!("{action}: command exceeded its {timeout:?} wall-clock timeout");
        }
        thread::sleep(Duration::from_millis(10));
    };
    let stdout = receive_bounded_output(
        &stdout_receiver,
        action,
        "stdout",
        &mut child,
        process_group,
    )?;
    let stderr = receive_bounded_output(
        &stderr_receiver,
        action,
        "stderr",
        &mut child,
        process_group,
    )?;
    ensure!(
        !stdout_overflow.load(Ordering::Acquire) && !stderr_overflow.load(Ordering::Acquire),
        "{action}: command output exceeded its configured bound"
    );
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn bounded_reader(
    mut pipe: impl Read + Send + 'static,
    max_bytes: usize,
    overflow: Arc<AtomicBool>,
) -> Receiver<io::Result<Vec<u8>>> {
    let (sender, receiver) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let mut bytes = Vec::with_capacity(max_bytes.min(8 * 1024));
        let mut buffer = [0_u8; 8 * 1024];
        loop {
            match pipe.read(&mut buffer) {
                Ok(0) => {
                    let _ = sender.send(Ok(bytes));
                    return;
                }
                Ok(read) if read <= max_bytes.saturating_sub(bytes.len()) => {
                    bytes.extend_from_slice(&buffer[..read]);
                }
                Ok(_) => {
                    overflow.store(true, Ordering::Release);
                    let _ = sender.send(Err(io::Error::other(
                        "command stream exceeded its configured bound",
                    )));
                    return;
                }
                Err(error) => {
                    let _ = sender.send(Err(error));
                    return;
                }
            }
        }
    });
    receiver
}

fn receive_bounded_output(
    receiver: &Receiver<io::Result<Vec<u8>>>,
    action: &str,
    stream: &str,
    child: &mut std::process::Child,
    process_group: Pid,
) -> Result<Vec<u8>> {
    match receiver.recv_timeout(COMMAND_CLEANUP_GRACE) {
        Ok(result) => result.with_context(|| format!("{action}: read command {stream}")),
        Err(error) => {
            terminate_process_group(child, process_group);
            bail!("{action}: command {stream} did not close after exit: {error}")
        }
    }
}

fn terminate_process_group(child: &mut std::process::Child, process_group: Pid) {
    let _ = killpg(process_group, Signal::SIGKILL);
    let _ = child.kill();
    let _ = child.wait();
}

fn git_command<I, S>(current_dir: Option<&Path>, arguments: I) -> Command
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut command = Command::new("git");
    command
        .args([
            OsStr::new("-c"),
            OsStr::new("core.hooksPath=/dev/null"),
            OsStr::new("-c"),
            OsStr::new("protocol.allow=never"),
            OsStr::new("-c"),
            OsStr::new("protocol.https.allow=always"),
            OsStr::new("-c"),
            OsStr::new("protocol.file.allow=never"),
            OsStr::new("-c"),
            OsStr::new("credential.helper="),
            OsStr::new("-c"),
            OsStr::new("http.extraHeader="),
        ])
        .args(arguments)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env_remove("GIT_ASKPASS")
        .env_remove("SSH_ASKPASS")
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("GITHUB_TOKEN")
        .env_remove("GITLAB_TOKEN")
        .env_remove("HTTPS_PROXY")
        .env_remove("HTTP_PROXY")
        .env_remove("ALL_PROXY");
    if let Some(directory) = current_dir {
        command.current_dir(directory);
    }
    command
}

fn bounded_lossy(bytes: &[u8]) -> String {
    let start = bytes.len().saturating_sub(MAX_COMMAND_ERROR_BYTES);
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

struct TemporaryDirectory {
    path: PathBuf,
}

impl TemporaryDirectory {
    fn new(prefix: &str) -> Result<Self> {
        let parent = std::env::temp_dir();
        for _ in 0..100 {
            let sequence = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!("{prefix}-{}-{sequence}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("create temporary directory {}", path.display()));
                }
            }
        }
        bail!("could not allocate a unique source-verification directory")
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::update::EmbeddedVcsInfo;

    const COMMIT: &str = "0101010101010101010101010101010101010101";
    /// One manifest pair that agrees, for fixtures whose own bytes are not a manifest.
    const AGREEING_MANIFESTS: &[u8] = b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\n";
    const SUBMODULE_COMMIT: &str = "0202020202020202020202020202020202020202";
    const SUBMODULE_REPOSITORY: &str = "https://github.com/example/vendored";

    /// One synthetic tree entry.
    #[derive(Clone)]
    enum FakeNode {
        File { contents: Vec<u8>, executable: bool },
        Symlink { target: String },
        Gitlink { commit: String },
    }

    fn text(contents: &str) -> FakeNode {
        FakeNode::File {
            contents: contents.as_bytes().to_vec(),
            executable: false,
        }
    }

    fn link(target: &str) -> FakeNode {
        FakeNode::Symlink {
            target: target.to_owned(),
        }
    }

    /// One synthetic repository tree.
    #[derive(Clone, Default)]
    struct FakeTree {
        files: BTreeMap<String, FakeNode>,
        submodules: BTreeMap<(String, String), FakeTree>,
    }

    impl FakeTree {
        fn new(files: impl IntoIterator<Item = (&'static str, FakeNode)>) -> Self {
            Self {
                files: files
                    .into_iter()
                    .map(|(path, node)| (path.to_owned(), node))
                    .collect(),
                submodules: BTreeMap::new(),
            }
        }

        fn with(mut self, path: &str, node: FakeNode) -> Self {
            self.files.insert(path.to_owned(), node);
            self
        }

        fn with_submodule(self, tree: FakeTree) -> Self {
            self.with_submodule_at(SUBMODULE_REPOSITORY, SUBMODULE_COMMIT, tree)
        }

        fn with_submodule_at(mut self, repository: &str, commit: &str, tree: FakeTree) -> Self {
            self.submodules
                .insert((repository.to_owned(), commit.to_owned()), tree);
            self
        }
    }

    impl GitTree for FakeTree {
        fn entry(&self, path: &str) -> Result<Option<TreeEntry>> {
            match self.files.get(path) {
                Some(FakeNode::File {
                    contents,
                    executable,
                }) => Ok(Some(TreeEntry::File {
                    object: sha256_bytes(contents),
                    executable: *executable,
                    size: contents.len() as u64,
                })),
                Some(FakeNode::Symlink { target }) => Ok(Some(TreeEntry::Symlink {
                    target: target.clone(),
                })),
                Some(FakeNode::Gitlink { commit }) => Ok(Some(TreeEntry::Gitlink {
                    commit: commit.clone(),
                })),
                None if self
                    .files
                    .keys()
                    .any(|key| key.starts_with(&format!("{path}/"))) =>
                {
                    Ok(Some(TreeEntry::Directory))
                }
                None => Ok(None),
            }
        }

        fn file_content(&self, path: &str, _: &Deadline) -> Result<Option<Vec<u8>>> {
            match self.files.get(path) {
                Some(FakeNode::File { contents, .. }) => Ok(Some(contents.clone())),
                _ => Ok(None),
            }
        }

        fn blob(&self, object: &str) -> Result<Vec<u8>> {
            self.files
                .values()
                .find_map(|node| match node {
                    FakeNode::File { contents, .. } if sha256_bytes(contents) == object => {
                        Some(contents.clone())
                    }
                    _ => None,
                })
                .with_context(|| format!("synthetic tree has no blob {object}"))
        }

        fn manifests(&self) -> Result<Vec<String>> {
            Ok(self
                .files
                .keys()
                .filter(|path| *path == "Cargo.toml" || path.ends_with("/Cargo.toml"))
                .cloned()
                .collect())
        }

        fn submodule(&self, repository: &str, commit: &str) -> Result<Option<Box<dyn GitTree>>> {
            Ok(self
                .submodules
                .get(&(repository.to_owned(), commit.to_owned()))
                .map(|tree| Box::new(tree.clone()) as Box<dyn GitTree>))
        }
    }

    fn file(path: &str, contents: &[u8]) -> ArchiveFile {
        ArchiveFile {
            path: path.to_owned(),
            size: contents.len() as u64,
            mode: 0o644,
            sha256: sha256_bytes(contents),
            binary: false,
        }
    }

    fn executable(path: &str, contents: &[u8]) -> ArchiveFile {
        ArchiveFile {
            path: path.to_owned(),
            size: contents.len() as u64,
            mode: 0o755,
            sha256: sha256_bytes(contents),
            binary: false,
        }
    }

    fn archive(files: Vec<ArchiveFile>, path_in_vcs: Option<&str>) -> ArchiveAnalysis {
        ArchiveAnalysis {
            compressed_bytes: 1,
            unpacked_bytes: 1,
            files,
            build_surface: BTreeMap::new(),
            vcs: Some(EmbeddedVcsInfo {
                commit: COMMIT.to_owned(),
                path_in_vcs: path_in_vcs.map(str::to_owned),
                file_sha256: sha256_bytes(b"generated"),
            }),
        }
    }

    fn anchor(path_in_vcs: Option<&str>) -> SourceAnchor<'_> {
        SourceAnchor {
            repository: "https://github.com/example/demo".to_owned(),
            commit: COMMIT,
            path_in_vcs,
            attestation_sha256: None,
        }
    }

    #[test]
    fn a_malformed_workspace_membership_rule_decides_nothing() {
        let workspace = |text: &str| {
            let parsed = toml::from_str::<toml::Value>(text).unwrap();
            parsed.get("workspace").cloned().unwrap()
        };
        for text in [
            "[workspace]\nmembers = [\"member\"]\nexclude = 3\n",
            "[workspace]\nmembers = [\"member\"]\nexclude = [3]\n",
            "[workspace]\nmembers = 3\n",
        ] {
            assert!(
                matches!(
                    workspace_membership(&workspace(text), "", "member"),
                    Membership::Undecided
                ),
                "{text}"
            );
        }
        for text in [
            "[workspace]\nmembers = [\"member\"]\n",
            "[workspace]\nmembers = [\"member\"]\nexclude = []\n",
            "[workspace]\nmembers = [\"member\"]\nexclude = [\"other\"]\n",
        ] {
            assert!(
                matches!(
                    workspace_membership(&workspace(text), "", "member"),
                    Membership::Member
                ),
                "{text}"
            );
        }

        // A `package.workspace` that is not a path is not a workspace pointer either.
        let tree = FakeTree::new([("Cargo.toml", text("[workspace]\nmembers = [\"member\"]\n"))]);
        let manifest = b"[package]\nname = \"member\"\nworkspace = 3\n\n[dependencies]\nhelper = { workspace = true }\n";
        assert!(matches!(
            workspace_table(
                &tree,
                "member",
                Some(manifest),
                &Deadline::new(SHORT_BUDGET)
            ),
            WorkspaceLookup::Unknown("workspace-path-invalid")
        ));
    }

    #[test]
    fn an_absolute_workspace_member_pattern_is_undecided() {
        let workspace = |text: &str| {
            let parsed = toml::from_str::<toml::Value>(text).unwrap();
            parsed.get("workspace").cloned().unwrap()
        };
        for text in [
            "[workspace]\nmembers = [\"/member\"]\n",
            "[workspace]\nmembers = [\"member\"]\nexclude = [\"/member\"]\n",
            "[workspace]\nmembers = [\"../member\"]\n",
            "[workspace]\nmembers = [\"**\"]\n",
        ] {
            assert!(
                matches!(
                    workspace_membership(&workspace(text), "", "member"),
                    Membership::Undecided
                ),
                "{text}"
            );
        }
    }

    #[test]
    fn a_slow_workspace_entry_probe_uses_the_deadline() {
        // The ancestor walk passes its remaining budget to the entry probe; a probe that outlives
        // it is an exhausted lookup, not a missing manifest that lets the walk continue.
        let member = b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition.workspace = true\n";
        let outer =
            "[workspace]\nmembers = [\"member\"]\n\n[workspace.package]\nedition = \"2024\"\n";
        let tree = SlowTree {
            tree: FakeTree::new([
                ("Cargo.toml", text(outer)),
                (
                    "member/Cargo.toml",
                    text(std::str::from_utf8(member).unwrap()),
                ),
            ]),
            slow_path: "Cargo.toml".to_owned(),
        };
        assert!(matches!(
            workspace_table(&tree, "member", Some(member), &Deadline::new(SHORT_BUDGET)),
            WorkspaceLookup::Unknown("workspace-lookup-out-of-time")
        ));
    }

    #[test]
    fn only_a_literal_exclusion_proves_the_walk() {
        let workspace = |text: &str| {
            let parsed = toml::from_str::<toml::Value>(text).unwrap();
            parsed.get("workspace").cloned().unwrap()
        };
        let excluded = |text: &str| workspace_excluded(&workspace(text), "member");
        assert_eq!(
            excluded("[workspace]\nexclude = [\"member\"]\n"),
            Some(true)
        );
        assert_eq!(
            excluded("[workspace]\nexclude = [\"other\"]\n"),
            Some(false)
        );
        assert_eq!(
            excluded("[workspace]\nexclude = [\"other\", \"member\"]\n"),
            Some(true)
        );
        for text in [
            "[workspace]\nexclude = [\"*\"]\n",
            "[workspace]\nexclude = [\"mem?er\"]\n",
            "[workspace]\nexclude = [\"mem[ab]er\"]\n",
            "[workspace]\nexclude = [\"**\"]\n",
            "[workspace]\nexclude = [\"other\", \"*\"]\n",
            "[workspace]\nexclude = [\"../member\"]\n",
        ] {
            assert_eq!(excluded(text), None, "{text}");
        }

        // The nearer workspace names only `other`, which depends on the package by path. A literal
        // exclusion proves the package is not in the nearer workspace; a wildcard one does not, so
        // the walk stops instead of selecting the outer edition.
        let member = b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition.workspace = true\n";
        let outer = "[workspace]\nmembers = [\"middle/member\"]\n\n[workspace.package]\nedition = \"2024\"\n";
        for (exclude, expected) in [
            ("\"member\"", true),
            ("\"*\"", false),
            ("\"mem?er\"", false),
        ] {
            let middle = format!(
                "[workspace]\nmembers = [\"other\"]\nexclude = [{exclude}]\n\n[workspace.package]\nedition = \"2021\"\n"
            );
            let tree = FakeTree::new([
                ("Cargo.toml", text(outer)),
                ("middle/Cargo.toml", text(&middle)),
                (
                    "middle/member/Cargo.toml",
                    text(std::str::from_utf8(member).unwrap()),
                ),
            ]);
            let lookup = workspace_table(
                &tree,
                "middle/member",
                Some(member),
                &Deadline::new(SHORT_BUDGET),
            );
            if expected {
                assert!(matches!(lookup, WorkspaceLookup::Known(_)), "{exclude}");
            } else {
                assert!(
                    matches!(
                        lookup,
                        WorkspaceLookup::Unknown("workspace-membership-unknown")
                    ),
                    "{exclude}"
                );
            }
        }
    }

    #[test]
    fn a_present_unread_workspace_manifest_stops_the_walk() {
        // A nearer manifest the lookup does not read (a symlink here) is not a missing one: Cargo
        // may read it, and the comparison must not skip past it to the outer workspace.
        let member = b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition.workspace = true\n";
        let outer = "[workspace]\nmembers = [\"middle/member\"]\n\n[workspace.package]\nedition = \"2024\"\n";
        let tree = FakeTree::new([
            ("Cargo.toml", text(outer)),
            ("middle/Cargo.toml", link("../elsewhere/Cargo.toml")),
            (
                "middle/member/Cargo.toml",
                text(std::str::from_utf8(member).unwrap()),
            ),
        ]);
        assert!(matches!(
            workspace_table(
                &tree,
                "middle/member",
                Some(member),
                &Deadline::new(SHORT_BUDGET)
            ),
            WorkspaceLookup::Unknown("workspace-manifest-unread")
        ));
    }

    #[test]
    fn a_workspace_that_both_names_and_excludes_the_package_is_undecided() {
        // Cargo keeps a package that the nearer workspace both names and excludes in that nearer
        // workspace; the comparison does not walk past it to the outer workspace.
        let workspace = |text: &str| {
            let parsed = toml::from_str::<toml::Value>(text).unwrap();
            parsed.get("workspace").cloned().unwrap()
        };
        let both = "[workspace]\nmembers = [\"member\"]\nexclude = [\"member\"]\n";
        assert!(matches!(
            workspace_membership(&workspace(both), "", "member"),
            Membership::Undecided
        ));

        let member = b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition.workspace = true\n";
        let outer = "[workspace]\nmembers = [\"middle/member\"]\n\n[workspace.package]\nedition = \"2024\"\n";
        let middle = "[workspace]\nmembers = [\"member\"]\nexclude = [\"member\"]\n\n[workspace.package]\nedition = \"2021\"\n";
        let tree = FakeTree::new([
            ("Cargo.toml", text(outer)),
            ("middle/Cargo.toml", text(middle)),
            (
                "middle/member/Cargo.toml",
                text(std::str::from_utf8(member).unwrap()),
            ),
        ]);
        assert!(matches!(
            workspace_table(
                &tree,
                "middle/member",
                Some(member),
                &Deadline::new(SHORT_BUDGET)
            ),
            WorkspaceLookup::Unknown("workspace-membership-unknown")
        ));
    }

    #[test]
    fn mixed_workspace_declarations_are_invalid() {
        // Cargo refuses a manifest that declares both a `package.workspace` pointer and a
        // top-level `[workspace]`, including when the pointer names the package itself.
        let manifest = b"[package]\nname = \"member\"\nworkspace = \".\"\nedition.workspace = true\n\n[workspace]\nmembers = [\".\"]\n";
        let tree = FakeTree::default();
        assert!(matches!(
            workspace_table(&tree, "", Some(manifest), &Deadline::new(SHORT_BUDGET)),
            WorkspaceLookup::Invalid("workspace-declarations-conflict")
        ));

        // The member form: a pointer in a member that also declares a workspace table.
        let member = b"[package]\nname = \"member\"\nworkspace = \"..\"\nedition.workspace = true\n\n[workspace]\nmembers = [\"member\"]\n";
        let tree = FakeTree::new([(
            "member/Cargo.toml",
            text(std::str::from_utf8(member).unwrap()),
        )]);
        assert!(matches!(
            workspace_table(&tree, "member", Some(member), &Deadline::new(SHORT_BUDGET)),
            WorkspaceLookup::Invalid("workspace-declarations-conflict")
        ));
    }

    #[test]
    fn a_nearer_workspace_with_bad_members_is_not_walked_past() {
        // The nearer workspace excludes the package with a valid list, but its `members` cannot be
        // read: Cargo refuses that manifest, so the lookup stops instead of resolving from an
        // outer workspace.
        let outer = concat!(
            "[workspace]\nmembers = [\"middle/member\"]\n\n[workspace.dependencies]\n",
            "helper = { version = \"1\" }\n",
        );
        let near = "[workspace]\nmembers = 3\nexclude = [\"member\"]\n";
        let manifest =
            b"[package]\nname = \"member\"\n\n[dependencies]\nhelper = { workspace = true }\n";
        let tree = FakeTree::new([
            ("Cargo.toml", text(outer)),
            ("middle/Cargo.toml", text(near)),
            (
                "middle/member/Cargo.toml",
                text("[package]\nname = \"member\"\n"),
            ),
        ]);
        assert!(matches!(
            workspace_table(
                &tree,
                "middle/member",
                Some(manifest),
                &Deadline::new(SHORT_BUDGET)
            ),
            WorkspaceLookup::Unknown("workspace-membership-unknown")
        ));

        // A workspace that excludes the package with both rules readable is walked past, as Cargo
        // does, and the outer workspace then provides the inherited value.
        let near = "[workspace]\nmembers = [\"other\"]\nexclude = [\"member\"]\n";
        let tree = FakeTree::new([
            ("Cargo.toml", text(outer)),
            ("middle/Cargo.toml", text(near)),
            (
                "middle/member/Cargo.toml",
                text("[package]\nname = \"member\"\n"),
            ),
        ]);
        assert!(matches!(
            workspace_table(
                &tree,
                "middle/member",
                Some(manifest),
                &Deadline::new(SHORT_BUDGET)
            ),
            WorkspaceLookup::Known(_)
        ));
    }

    #[test]
    fn a_malformed_workspace_declaration_stops_the_lookup() {
        // A nearer manifest with a `workspace` key Cargo cannot read is refused, not walked past
        // to an outer workspace.
        let tree = FakeTree::new([
            (
                "Cargo.toml",
                text(
                    "[workspace]\nmembers = [\"member\"]\n\n[workspace.dependencies]\nhelper = { version = \"1\" }\n",
                ),
            ),
            ("member/Cargo.toml", text("[package]\nname = \"member\"\n")),
            (
                "member/inner/Cargo.toml",
                text("workspace = 3\n\n[package]\nname = \"inner\"\n"),
            ),
        ]);
        let manifest =
            b"[package]\nname = \"inner\"\n\n[dependencies]\nhelper = { workspace = true }\n";
        assert!(matches!(
            workspace_table(
                &tree,
                "member/inner",
                Some(manifest),
                &Deadline::new(SHORT_BUDGET)
            ),
            WorkspaceLookup::Unknown("workspace-manifest-invalid")
        ));

        // The package's own workspace root validates its membership declarations too.
        let tree = FakeTree::new([(
            "Cargo.toml",
            text("workspace = 3\n\n[package]\nname = \"member\"\n"),
        )]);
        assert!(matches!(
            workspace_table(&tree, "", Some(manifest), &Deadline::new(SHORT_BUDGET)),
            WorkspaceLookup::Unknown("workspace-manifest-invalid")
        ));
        let tree = FakeTree::new([(
            "Cargo.toml",
            text(
                "[workspace]\nmembers = 3\n\n[workspace.dependencies]\nhelper = { version = \"1\" }\n",
            ),
        )]);
        let root = b"[package]\nname = \"member\"\n\n[workspace]\nmembers = 3\n\n[dependencies]\nhelper = { workspace = true }\n";
        assert!(matches!(
            workspace_table(&tree, "", Some(root), &Deadline::new(SHORT_BUDGET)),
            WorkspaceLookup::Unknown("workspace-membership-unknown")
        ));
    }

    #[test]
    fn an_explicit_workspace_path_needs_membership_evidence() {
        // The package says where its workspace is; Cargo still refuses a workspace that does not
        // include it, so the lookup proves membership or reports that it cannot.
        let original = "[package]\nname = \"member\"\nworkspace = \"..\"\n\n[dependencies]\nhelper = { workspace = true }\n";
        let packaged = "[package]\nname = \"member\"\n\n[dependencies.helper]\nversion = \"1\"\n";
        let archive = archive(
            vec![
                file("Cargo.toml.orig", original.as_bytes()),
                file("Cargo.toml", packaged.as_bytes()),
            ],
            Some("member"),
        );
        let outside = concat!(
            "[workspace]\nmembers = [\"other\"]\n\n[workspace.dependencies]\n",
            "helper = { version = \"1\" }\n",
        );
        let tree = FakeTree::new([
            ("Cargo.toml", text(outside)),
            ("member/Cargo.toml", text(original)),
        ]);
        let correspondence = promoted_with_manifests(
            &archive,
            original.as_bytes(),
            packaged.as_bytes(),
            Some("member"),
            &tree,
        );
        let finding = report(&correspondence)
            .manifest_findings
            .iter()
            .find(|finding| finding.field == "dependencies.helper")
            .expect("the inherited dependency is a finding");
        assert_eq!(
            finding.kind,
            super::super::packaged_manifest::ManifestFindingKind::Unresolved
        );
        assert_eq!(finding.detail, Some("workspace-membership-unknown"));

        // A workspace that names the package is its workspace, and the dependency resolves.
        let inside = concat!(
            "[workspace]\nmembers = [\"member\"]\n\n[workspace.dependencies]\n",
            "helper = { version = \"1\" }\n",
        );
        let tree = FakeTree::new([
            ("Cargo.toml", text(inside)),
            ("member/Cargo.toml", text(original)),
        ]);
        let correspondence = promoted_with_manifests(
            &archive,
            original.as_bytes(),
            packaged.as_bytes(),
            Some("member"),
            &tree,
        );
        assert!(
            report(&correspondence).manifest_findings.is_empty(),
            "{:?}",
            report(&correspondence).manifest_findings
        );
    }

    #[test]
    fn an_exhausted_workspace_lookup_keeps_a_member_mismatch() {
        // The member comparison runs first and finds a difference; the budget then runs out on the
        // next member, so the workspace lookup that the manifests need has no time left. Its
        // failure is an unresolved finding, and the member mismatch stands.
        let original =
            "[package]\nname = \"demo\"\n\n[dependencies]\nhelper = { workspace = true }\n";
        let packaged = "[package]\nname = \"demo\"\n\n[dependencies.helper]\nversion = \"1\"\n";
        let archive = archive(
            vec![
                file("Cargo.toml.orig", original.as_bytes()),
                file("a.rs", b"archived"),
                file("src/lib.rs", b"archived"),
            ],
            Some(""),
        );
        let tree = SlowTree {
            tree: FakeTree::new([
                ("Cargo.toml", text(original)),
                ("a.rs", text("other")),
                ("src/lib.rs", text("archived")),
            ]),
            slow_path: "src/lib.rs".to_owned(),
        };
        let correspondence = promote_source(
            &anchor(Some("")),
            &archive,
            &ArchiveLineEndings::default(),
            Some(original.as_bytes()),
            Some(packaged.as_bytes()),
            &tree,
            &Deadline::new(SHORT_BUDGET),
        )
        .unwrap();
        assert!(
            matches!(correspondence.evidence, SourceEvidence::Mismatch { .. }),
            "the member mismatch stands: {:?}",
            correspondence.evidence
        );
        let report = report(&correspondence);
        assert_eq!(comparison(report, "a.rs").disposition, "different");
        let finding = report
            .manifest_findings
            .iter()
            .find(|finding| finding.field == "dependencies.helper")
            .expect("the inherited dependency is a finding");
        assert_eq!(
            finding.kind,
            super::super::packaged_manifest::ManifestFindingKind::Unresolved
        );
        assert_eq!(finding.detail, Some("workspace-lookup-out-of-time"));
    }

    /// One archive's `.cargo_vcs_info.json` claim, which a test outside this module anchors on.
    pub(crate) fn vcs_claim(path_in_vcs: &str) -> Vec<u8> {
        format!("{{\"git\":{{\"sha1\":\"{COMMIT}\"}},\"path_in_vcs\":\"{path_in_vcs}\"}}")
            .into_bytes()
    }

    /// Promotes one comparison against a synthetic repository, for tests outside this module.
    ///
    /// The archive must carry the `.cargo_vcs_info.json` claim the anchor is taken from; `files` are
    /// the repository's files at that commit.
    pub(crate) fn promote_for_tests(
        archive: &ArchiveAnalysis,
        line_endings: &ArchiveLineEndings,
        original_manifest: Option<&[u8]>,
        packaged_manifest: Option<&[u8]>,
        files: &[(&str, &[u8])],
    ) -> SourceCorrespondence {
        let vcs = archive
            .vcs
            .as_ref()
            .expect("the archive claims a VCS commit");
        let mut tree = FakeTree::default();
        for (path, contents) in files {
            let contents = std::str::from_utf8(contents).expect("a repository file is text");
            tree = tree.with(path, text(contents));
        }
        promote_source(
            &anchor(vcs.path_in_vcs.as_deref()),
            archive,
            line_endings,
            original_manifest,
            packaged_manifest,
            &tree,
            &Deadline::new(MAX_COMPARISON_DURATION),
        )
        .unwrap()
    }

    fn promoted(
        archive: &ArchiveAnalysis,
        original_manifest: Option<&[u8]>,
        path_in_vcs: Option<&str>,
        tree: &FakeTree,
    ) -> SourceCorrespondence {
        promoted_with_line_endings(archive, original_manifest, path_in_vcs, tree, &[])
    }

    /// Promotes one comparison whose archive holds the given members, so the archive's line-ending
    /// digests are the ones an inspection of those bytes records.
    fn promoted_with_line_endings(
        archive: &ArchiveAnalysis,
        original_manifest: Option<&[u8]>,
        path_in_vcs: Option<&str>,
        tree: &FakeTree,
        members: &[(&str, &[u8])],
    ) -> SourceCorrespondence {
        let mut line_endings = ArchiveLineEndings::default();
        for (path, contents) in members {
            line_endings.record(path, contents);
        }
        promote_source(
            &anchor(path_in_vcs),
            archive,
            &line_endings,
            original_manifest,
            original_manifest,
            tree,
            &Deadline::new(MAX_COMPARISON_DURATION),
        )
        .unwrap()
    }

    /// Promotes one comparison whose archive also carries the packaged `Cargo.toml` beside the
    /// `Cargo.toml.orig` it packaged.
    fn promoted_with_manifests(
        archive: &ArchiveAnalysis,
        original_manifest: &[u8],
        packaged_manifest: &[u8],
        path_in_vcs: Option<&str>,
        tree: &FakeTree,
    ) -> SourceCorrespondence {
        promote_source(
            &anchor(path_in_vcs),
            archive,
            &ArchiveLineEndings::default(),
            Some(original_manifest),
            Some(packaged_manifest),
            tree,
            &Deadline::new(MAX_COMPARISON_DURATION),
        )
        .unwrap()
    }

    /// Runs the packaged-manifest comparison over every archive of one production archive store.
    ///
    /// Ignored by default: it needs a corpus the repository does not hold. `PKGRE_ARCHIVE_CATALOG`
    /// names a registry directory whose `objects/crates` holds the archives, and
    /// `PKGRE_ARCHIVE_WORKSPACES` a JSON file that maps each archive's file name to the package
    /// name, its version, its `path_in_vcs`, the version's `repository`, and the repository
    /// manifests it inherits from by repository path. That file is a survey of the repositories at
    /// each archive's `.cargo_vcs_info.json` commit, made once with `raw.githubusercontent.com`;
    /// `NOTES.md` records how.
    ///
    /// The test counts every outcome and prints every finding, whether or not the run passes.
    #[test]
    #[ignore = "needs a production archive store"]
    #[allow(
        clippy::too_many_lines,
        reason = "one survey with its counts in one place"
    )]
    fn packaged_manifest_catalog_survey() {
        let catalog = std::env::var("PKGRE_ARCHIVE_CATALOG")
            .expect("PKGRE_ARCHIVE_CATALOG names a registry directory");
        let workspaces = fs::read(
            std::env::var("PKGRE_ARCHIVE_WORKSPACES")
                .expect("PKGRE_ARCHIVE_WORKSPACES names a survey of repository manifests"),
        )
        .expect("read the workspace survey");
        let workspaces: serde_json::Value =
            serde_json::from_slice(&workspaces).expect("parse the workspace survey");
        let store = Path::new(&catalog).join("objects").join("crates");
        let mut archives = 0;
        let mut unpaired = 0;
        let mut skipped_by_host = 0;
        let mut compared = 0;
        let mut without_workspace_input = 0;
        let mut findings = 0;
        let mut omitted = 0;
        let mut by_kind: BTreeMap<(&str, &str), usize> = BTreeMap::new();
        let mut entries = fs::read_dir(&store)
            .expect("read the archive store")
            .map(|entry| entry.expect("read one archive entry").path())
            .collect::<Vec<_>>();
        entries.sort();
        for path in entries {
            let file = path
                .file_name()
                .expect("archive path has a name")
                .to_string_lossy()
                .to_string();
            let bytes = fs::read(&path).expect("read one archive");
            let survey = &workspaces[&file];
            let name = survey["name"].as_str().expect("survey names the package");
            let version = semver::Version::parse(
                survey["version"]
                    .as_str()
                    .expect("survey names the version"),
            )
            .expect("survey version parses");
            let inspection = crate::update::inspect_crate_archive_capturing(
                name,
                &version,
                &bytes,
                &["Cargo.toml", "Cargo.toml.orig"],
            )
            .expect("inspect one archive");
            archives += 1;
            let original = inspection.captured.get("Cargo.toml.orig");
            let packaged = inspection.captured.get("Cargo.toml");
            if original.is_none() || packaged.is_none() {
                unpaired += 1;
            }
            // The source comparison reads only a repository host it supports, so the survey
            // applies the same gate and counts what it skips.
            let repository = survey["repository"].as_str().unwrap_or_default();
            if normalize_public_repository(repository).is_err() {
                skipped_by_host += 1;
                continue;
            }
            compared += 1;
            let manifest_paths = survey["manifests"]
                .as_object()
                .expect("survey names the repository manifests");
            if manifest_paths.is_empty()
                && super::super::packaged_manifest::needs_workspace(original.map(Vec::as_slice))
            {
                without_workspace_input += 1;
            }
            let files = inspection
                .analysis
                .files
                .iter()
                .map(|file| file.path.as_str())
                .collect::<BTreeSet<_>>();
            let mut tree = FakeTree::default();
            for (path, contents) in manifest_paths {
                tree.files.insert(
                    path.clone(),
                    text(contents.as_str().expect("manifest is text")),
                );
            }
            let path_in_vcs = survey["path-in-vcs"].as_str().expect("survey has a path");
            let deadline = Deadline::new(MAX_COMPARISON_DURATION);
            let workspace =
                workspace_table(&tree, path_in_vcs, original.map(Vec::as_slice), &deadline);
            let findings_here = super::super::packaged_manifest::compare(
                packaged.map(Vec::as_slice),
                original.map(Vec::as_slice),
                &files,
                workspace.as_workspace(),
            );
            for finding in &findings_here {
                findings += 1;
                let kind = match finding.kind {
                    super::super::packaged_manifest::ManifestFindingKind::Missing => "missing",
                    super::super::packaged_manifest::ManifestFindingKind::Invalid => "invalid",
                    super::super::packaged_manifest::ManifestFindingKind::Unresolved => {
                        "unresolved"
                    }
                    super::super::packaged_manifest::ManifestFindingKind::Different => "different",
                };
                let detail = finding.detail.unwrap_or("-");
                *by_kind.entry((kind, detail)).or_default() += 1;
                eprintln!("finding {name} {version}: {finding:?}");
            }
            omitted += super::super::packaged_manifest::accepted_omissions(
                packaged.map(Vec::as_slice),
                original.map(Vec::as_slice),
                &files,
                workspace.as_workspace(),
            );
        }
        for ((kind, detail), count) in &by_kind {
            eprintln!("split {kind} {detail}: {count}");
        }
        eprintln!(
            "survey: {archives} archives, {compared} compared, {unpaired} unpaired, \
             {skipped_by_host} skipped by repository host, {without_workspace_input} without a \
             workspace input, {omitted} cargo omissions accepted, {findings} findings"
        );
    }

    fn unavailable_reason(correspondence: &SourceCorrespondence) -> &str {
        match &correspondence.evidence {
            SourceEvidence::Unavailable { reason } => reason,
            evidence => panic!("expected unavailable evidence, got {evidence:?}"),
        }
    }

    fn report(correspondence: &SourceCorrespondence) -> &ComparisonReport {
        correspondence
            .comparison
            .as_ref()
            .expect("a comparison ran")
    }

    fn comparison<'a>(report: &'a ComparisonReport, archive_path: &str) -> &'a FileComparison {
        report
            .files
            .iter()
            .find(|file| file.archive_path == archive_path)
            .expect("the report covers the archive path")
    }

    #[test]
    fn public_repository_normalization_is_narrow_and_canonical() {
        for (value, expected) in [
            (
                "https://github.com/example/demo.git",
                "https://github.com/example/demo",
            ),
            (
                "https://github.com/example/demo/",
                "https://github.com/example/demo",
            ),
            (
                "https://github.com/example/demo.git/",
                "https://github.com/example/demo",
            ),
            (
                "https://github.com/RustCrypto/elliptic-curves/tree/master/k256",
                "https://github.com/RustCrypto/elliptic-curves",
            ),
            (
                "https://github.com/RustCrypto/elliptic-curves/blob/master/README.md",
                "https://github.com/RustCrypto/elliptic-curves",
            ),
            (
                "https://gitlab.com/group/subgroup/demo",
                "https://gitlab.com/group/subgroup/demo",
            ),
            (
                "https://gitlab.com/group/subgroup/demo/",
                "https://gitlab.com/group/subgroup/demo",
            ),
        ] {
            assert_eq!(
                normalize_public_repository(value).unwrap(),
                expected,
                "for {value:?}"
            );
        }
        for value in [
            "http://github.com/example/demo",
            "https://user@github.com/example/demo",
            "https://example.com/example/demo",
            "https://github.com/example/../demo",
            "https://github.com/example",
            "https://github.com/example/demo?ref=1",
        ] {
            assert!(
                normalize_public_repository(value).is_err(),
                "accepted {value:?}"
            );
        }
    }

    #[test]
    fn repository_identities_compare_without_regard_to_case_on_github_only() {
        assert!(public_repositories_agree(
            "https://github.com/RustCrypto/elliptic-curves",
            "https://github.com/rustcrypto/elliptic-curves"
        ));
        assert!(public_repositories_agree(
            "https://github.com/example/demo/",
            "https://github.com/example/demo/tree/master/demo"
        ));
        assert!(!public_repositories_agree(
            "https://github.com/example/demo",
            "https://github.com/example/other"
        ));
        assert!(!public_repositories_agree(
            "https://gitlab.com/Group/demo",
            "https://gitlab.com/group/demo"
        ));
    }

    #[test]
    fn an_agreeing_report_keeps_the_canonical_bytes_it_had() {
        // The digest of the same report without manifest findings, recorded before the manifest
        // comparison existed: an agreeing comparison must keep its evidence byte for byte.
        let report = ComparisonReport {
            path_in_vcs: "crates/demo".to_owned(),
            located_path: false,
            manifest_findings: Vec::new(),
            files: vec![FileComparison {
                archive_path: "src/lib.rs".to_owned(),
                expected_path: Some("src/lib.rs".to_owned()),
                compared_path: Some("src/lib.rs".to_owned()),
                resolved_path: None,
                submodule: None,
                submodule_commit: None,
                copied: false,
                copy_skipped: false,
                copy_ambiguous: false,
                link_text: false,
                archive_sha256: "11".repeat(32),
                repository_sha256: Some("11".repeat(32)),
                archive_executable: false,
                repository_executable: Some(false),
                package_file_sha256: None,
                package_file_executable: None,
                disposition: "match",
            }],
        };
        let canonical = serde_json::to_vec(&report).unwrap();
        assert_eq!(
            sha256_bytes(&canonical),
            "89ad4e0519b28e301c76bc28ddd4b97f22fd10c1cc2597fd7d85cb6e8dc7d32c"
        );
    }

    #[test]
    fn a_packaged_manifest_that_disagrees_with_its_original_is_a_review_reason() {
        let original = r#"
[package]
name = "demo"
version = "0.1.0"

[lib]
path = "src/lib.rs"
"#;
        // A packaged manifest whose library points at a file the repository also holds: every
        // member of the archive still matches the tree, and only the manifests disagree.
        let packaged = original.replace("src/lib.rs", "src/other.rs");
        let archive = archive(
            vec![
                file("Cargo.toml", packaged.as_bytes()),
                file("Cargo.toml.orig", original.as_bytes()),
                file("src/lib.rs", b"pub fn demo() {}\n"),
                file("src/other.rs", b"pub fn demo() {}\n"),
            ],
            Some(""),
        );
        let tree = FakeTree::new([
            ("Cargo.toml", text(original)),
            ("src/lib.rs", text("pub fn demo() {}\n")),
            ("src/other.rs", text("pub fn demo() {}\n")),
        ]);
        let correspondence = promoted_with_manifests(
            &archive,
            original.as_bytes(),
            packaged.as_bytes(),
            Some(""),
            &tree,
        );
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "the members still match the tree: {:?}",
            correspondence.evidence
        );
        assert_eq!(
            correspondence.finding_reasons(),
            [DecisionReason::ManifestDisagreement]
        );
        let finding = &report(&correspondence).manifest_findings[0];
        assert_eq!(finding.field, "lib.path");

        // The same archive with the two manifests agreeing keeps the reasons it had.
        let agreeing = promoted_with_manifests(
            &archive,
            original.as_bytes(),
            original.as_bytes(),
            Some(""),
            &tree,
        );
        assert_eq!(agreeing.finding_reasons(), Vec::new());
        assert!(report(&agreeing).manifest_findings.is_empty());
    }

    #[test]
    fn source_comparison_accounts_for_cargo_generated_files_and_manifest_original() {
        let archive = archive(
            vec![
                file(".cargo_vcs_info.json", b"generated"),
                file("Cargo.toml", b"normalized"),
                file("Cargo.toml.orig", b"source manifest"),
                file("src/lib.rs", b"source"),
            ],
            Some("crates/demo"),
        );
        let tree = FakeTree::new([
            ("crates/demo/Cargo.toml", text("source manifest")),
            ("crates/demo/src/lib.rs", text("source")),
        ]);
        let correspondence = promoted(
            &archive,
            Some(b"source manifest"),
            Some("crates/demo"),
            &tree,
        );
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "unexpected evidence {:?}",
            correspondence.evidence
        );
        assert_eq!(report(&correspondence).path_in_vcs, "crates/demo");
        assert!(!report(&correspondence).located_path);
        assert_eq!(
            comparison(report(&correspondence), "Cargo.toml").disposition,
            "cargo-generated"
        );

        let mismatching = FakeTree::default();
        let correspondence = promoted(
            &archive,
            Some(b"source manifest"),
            Some("crates/demo"),
            &mismatching,
        );
        assert!(matches!(
            correspondence.evidence,
            SourceEvidence::Mismatch { .. }
        ));
        assert_eq!(
            report(&correspondence).describe_differences(),
            "Cargo.toml.orig (missing), src/lib.rs (missing)"
        );
    }

    /// One packaged archive whose repository tracks no lock file, as `cargo package` writes it.
    fn packaged_archive(source: &[u8]) -> ArchiveAnalysis {
        archive(
            vec![
                file(".cargo_vcs_info.json", b"generated"),
                file("Cargo.lock", b"packaged lock"),
                file("Cargo.toml", b"normalized"),
                file("Cargo.toml.orig", b"source manifest"),
                file("src/lib.rs", source),
            ],
            None,
        )
    }

    /// The tracked files of [`packaged_archive`]'s repository, which holds no `Cargo.lock`.
    fn packaged_tree(source: &[u8]) -> FakeTree {
        FakeTree::new([
            ("Cargo.toml", text("source manifest")),
            (
                "src/lib.rs",
                FakeNode::File {
                    contents: source.to_vec(),
                    executable: false,
                },
            ),
        ])
    }

    #[test]
    fn source_comparison_ignores_the_packaged_root_lock_file() {
        let archive = packaged_archive(b"source");
        let correspondence = promoted(
            &archive,
            Some(b"source manifest"),
            None,
            &packaged_tree(b"source"),
        );
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "unexpected evidence {:?}",
            correspondence.evidence
        );
        let lock = comparison(report(&correspondence), "Cargo.lock");
        assert_eq!(lock.disposition, "cargo-generated");
        assert!(
            lock.expected_path.is_none(),
            "the lock file is not looked up"
        );
        assert!(lock.repository_sha256.is_none());
        assert_eq!(lock.archive_sha256, sha256_bytes(b"packaged lock"));
    }

    #[test]
    fn source_comparison_still_detects_a_changed_source_file_beside_the_lock_file() {
        let archive = packaged_archive(b"changed source");
        let correspondence = promoted(
            &archive,
            Some(b"source manifest"),
            None,
            &packaged_tree(b"source"),
        );
        assert!(matches!(
            correspondence.evidence,
            SourceEvidence::Mismatch { .. }
        ));
        let source = comparison(report(&correspondence), "src/lib.rs");
        assert_eq!(source.disposition, "different");
        assert_eq!(
            comparison(report(&correspondence), "Cargo.lock").disposition,
            "cargo-generated"
        );
    }

    #[test]
    fn source_comparison_still_compares_a_lock_file_below_the_package_root() {
        let mut archive = packaged_archive(b"source");
        archive
            .files
            .push(file("tests/fixtures/Cargo.lock", b"fixture lock"));
        let correspondence = promoted(
            &archive,
            Some(b"source manifest"),
            None,
            &packaged_tree(b"source"),
        );
        assert!(matches!(
            correspondence.evidence,
            SourceEvidence::Mismatch { .. }
        ));
        let nested = comparison(report(&correspondence), "tests/fixtures/Cargo.lock");
        assert_eq!(nested.disposition, "missing");
        assert_eq!(
            nested.expected_path.as_deref(),
            Some("tests/fixtures/Cargo.lock")
        );
    }

    /// One archive member with the given mode, which [`file`] and [`executable`] do not take.
    fn with_mode(mut member: ArchiveFile, mode: u32) -> ArchiveFile {
        member.mode = mode;
        member
    }

    /// Compares one package whose single source file is `src/lib.rs`, the archive holding `packaged`
    /// bytes at `archive_mode` and the tree holding `tracked` bytes at `tracked_executable`.
    fn compare_single_source(
        packaged: &[u8],
        archive_mode: u32,
        tracked: &[u8],
        tracked_executable: bool,
    ) -> SourceCorrespondence {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                with_mode(file("src/lib.rs", packaged), archive_mode),
            ],
            Some(""),
        );
        let tree = FakeTree::new([
            (
                "Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            (
                "src/lib.rs",
                FakeNode::File {
                    contents: tracked.to_vec(),
                    executable: tracked_executable,
                },
            ),
        ]);
        promoted_with_line_endings(
            &archive,
            Some(AGREEING_MANIFESTS),
            Some(""),
            &tree,
            &[("src/lib.rs", packaged)],
        )
    }

    #[test]
    fn line_ending_only_member_is_a_review_finding() {
        let correspondence =
            compare_single_source(b"fn main() {}\r\n", 0o644, b"fn main() {}\n", false);
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "a line-ending-only difference is a match, got {:?}",
            correspondence.evidence
        );
        let member = comparison(report(&correspondence), "src/lib.rs");
        assert_eq!(member.disposition, "line-endings");
        assert_eq!(member.archive_sha256, sha256_bytes(b"fn main() {}\r\n"));
        assert_eq!(
            member.repository_sha256.as_deref(),
            Some(sha256_bytes(b"fn main() {}\n").as_str())
        );
        assert!(report(&correspondence).describe_differences().is_empty());
        assert_eq!(
            report(&correspondence).describe_findings(),
            "src/lib.rs (line-endings)"
        );
        assert_eq!(
            correspondence.finding_reasons(),
            [DecisionReason::SourceLineEndings]
        );
    }

    #[test]
    fn line_ending_difference_is_symmetric_between_archive_and_tree() {
        let correspondence =
            compare_single_source(b"fn main() {}\n", 0o644, b"fn main() {}\r\n", false);
        assert_eq!(
            comparison(report(&correspondence), "src/lib.rs").disposition,
            "line-endings"
        );
        assert_eq!(
            correspondence.finding_reasons(),
            [DecisionReason::SourceLineEndings]
        );
    }

    #[test]
    fn line_ending_member_with_one_more_changed_byte_is_different() {
        let correspondence =
            compare_single_source(b"fn main() {}\r\n", 0o644, b"fn other() {}\n", false);
        assert!(matches!(
            correspondence.evidence,
            SourceEvidence::Mismatch { .. }
        ));
        assert_eq!(
            comparison(report(&correspondence), "src/lib.rs").disposition,
            "different"
        );
        assert!(correspondence.finding_reasons().is_empty());
    }

    #[test]
    fn lone_carriage_return_is_a_difference_in_bytes() {
        let correspondence =
            compare_single_source(b"fn main() {}\r", 0o644, b"fn main() {}", false);
        assert_eq!(
            comparison(report(&correspondence), "src/lib.rs").disposition,
            "different"
        );
        assert!(correspondence.finding_reasons().is_empty());
    }

    #[test]
    fn only_the_carriage_return_line_feed_pair_is_normalized() {
        // The member holds a CRLF as well, so this reaches the rewrite rather than the pre-check:
        // a normalizer that turns every CR into LF would call these bytes a finding.
        let correspondence = compare_single_source(b"a\r\nb\rc", 0o644, b"a\nb\nc", false);
        assert_eq!(
            comparison(report(&correspondence), "src/lib.rs").disposition,
            "different"
        );
        assert!(correspondence.finding_reasons().is_empty());
    }

    #[test]
    fn a_trailing_newline_added_or_removed_is_a_difference_in_bytes() {
        for (packaged, tracked) in [
            (&b"fn main() {}\r\n"[..], &b"fn main() {}"[..]),
            (&b"fn main() {}"[..], &b"fn main() {}\n"[..]),
        ] {
            let correspondence = compare_single_source(packaged, 0o644, tracked, false);
            assert_eq!(
                comparison(report(&correspondence), "src/lib.rs").disposition,
                "different",
                "for packaged {packaged:?} and tracked {tracked:?}"
            );
            assert!(correspondence.finding_reasons().is_empty());
        }
    }

    #[test]
    fn file_mode_only_member_is_a_review_finding_in_either_direction() {
        for (archive_mode, tracked_executable) in [(0o755, false), (0o644, true)] {
            let correspondence = compare_single_source(
                b"fn main() {}\n",
                archive_mode,
                b"fn main() {}\n",
                tracked_executable,
            );
            assert!(
                matches!(
                    correspondence.evidence,
                    SourceEvidence::PublisherAsserted { .. }
                ),
                "a file-mode-only difference is a match, got {:?}",
                correspondence.evidence
            );
            let member = comparison(report(&correspondence), "src/lib.rs");
            assert_eq!(member.disposition, "file-mode");
            assert_eq!(member.archive_executable, archive_mode & 0o111 != 0);
            assert_eq!(member.repository_executable, Some(tracked_executable));
            assert_eq!(
                correspondence.finding_reasons(),
                [DecisionReason::SourceFileMode]
            );
        }
    }

    #[test]
    fn file_mode_with_a_difference_in_bytes_is_different() {
        let correspondence =
            compare_single_source(b"fn main() {}\n", 0o755, b"fn other() {}\n", false);
        assert!(matches!(
            correspondence.evidence,
            SourceEvidence::Mismatch { .. }
        ));
        assert_eq!(
            comparison(report(&correspondence), "src/lib.rs").disposition,
            "different"
        );
    }

    #[test]
    fn line_endings_with_a_different_executable_bit_are_different() {
        let correspondence =
            compare_single_source(b"fn main() {}\r\n", 0o755, b"fn main() {}\n", false);
        assert!(matches!(
            correspondence.evidence,
            SourceEvidence::Mismatch { .. }
        ));
        assert_eq!(
            comparison(report(&correspondence), "src/lib.rs").disposition,
            "different"
        );
        assert!(correspondence.finding_reasons().is_empty());
    }

    #[test]
    fn a_comparison_carries_the_reason_of_each_finding_it_holds() {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("src/crlf.rs", b"first\r\n"),
                with_mode(file("src/tool.rs", b"second\n"), 0o755),
            ],
            Some(""),
        );
        let tree = FakeTree::new([
            (
                "Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            ("src/crlf.rs", text("first\n")),
            (
                "src/tool.rs",
                FakeNode::File {
                    contents: b"second\n".to_vec(),
                    executable: false,
                },
            ),
        ]);
        let correspondence = promoted_with_line_endings(
            &archive,
            Some(AGREEING_MANIFESTS),
            Some(""),
            &tree,
            &[("src/crlf.rs", b"first\r\n")],
        );
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "unexpected evidence {:?}",
            correspondence.evidence
        );
        assert_eq!(
            report(&correspondence).describe_findings(),
            "src/crlf.rs (line-endings), src/tool.rs (file-mode)"
        );
        assert_eq!(
            correspondence.finding_reasons(),
            [
                DecisionReason::SourceLineEndings,
                DecisionReason::SourceFileMode
            ]
        );
    }

    #[test]
    fn a_finding_beside_an_unexplained_difference_is_still_a_mismatch() {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("src/crlf.rs", b"first\r\n"),
                file("src/other.rs", b"changed\n"),
            ],
            Some(""),
        );
        let tree = FakeTree::new([
            (
                "Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            ("src/crlf.rs", text("first\n")),
            ("src/other.rs", text("source\n")),
        ]);
        let correspondence = promoted_with_line_endings(
            &archive,
            Some(AGREEING_MANIFESTS),
            Some(""),
            &tree,
            &[("src/crlf.rs", b"first\r\n")],
        );
        assert!(matches!(
            correspondence.evidence,
            SourceEvidence::Mismatch { .. }
        ));
        assert_eq!(
            comparison(report(&correspondence), "src/crlf.rs").disposition,
            "line-endings"
        );
        assert_eq!(
            report(&correspondence).describe_differences(),
            "src/other.rs (different)"
        );
        assert!(correspondence.finding_reasons().is_empty());
    }

    #[test]
    fn package_without_a_vcs_path_is_located_by_its_original_manifest() {
        let archive = archive(
            vec![
                file(".cargo_vcs_info.json", b"generated"),
                file("Cargo.toml", b"normalized"),
                file("Cargo.toml.orig", b"member manifest"),
                file("src/lib.rs", b"member source"),
            ],
            None,
        );
        let tree = FakeTree::new([
            ("Cargo.toml", text("workspace manifest")),
            ("other/Cargo.toml", text("other manifest")),
            ("member/Cargo.toml", text("member manifest")),
            ("member/src/lib.rs", text("member source")),
        ]);
        let correspondence = promoted(&archive, Some(b"member manifest"), None, &tree);
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "unexpected evidence {:?}",
            correspondence.evidence
        );
        assert_eq!(report(&correspondence).path_in_vcs, "member");
        assert!(report(&correspondence).located_path);
        let source = comparison(report(&correspondence), "src/lib.rs");
        assert_eq!(source.disposition, "match");
        assert_eq!(source.expected_path.as_deref(), Some("member/src/lib.rs"));
    }

    #[test]
    fn package_path_is_unavailable_when_several_manifests_match() {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", b"member manifest"),
                file("src/lib.rs", b"member source"),
            ],
            None,
        );
        let tree = FakeTree::new([
            ("first/Cargo.toml", text("member manifest")),
            ("second/Cargo.toml", text("member manifest")),
            ("first/src/lib.rs", text("member source")),
            ("second/src/lib.rs", text("member source")),
        ]);
        let correspondence = promoted(&archive, Some(b"member manifest"), None, &tree);
        assert_eq!(
            unavailable_reason(&correspondence),
            "repository-package-path-ambiguous"
        );
    }

    #[test]
    fn package_path_is_unavailable_when_no_manifest_matches() {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", b"member manifest"),
                file("src/lib.rs", b"member source"),
            ],
            None,
        );
        let tree = FakeTree::new([
            ("Cargo.toml", text("workspace manifest")),
            ("src/lib.rs", text("member source")),
        ]);
        let correspondence = promoted(&archive, Some(b"member manifest"), None, &tree);
        assert_eq!(
            unavailable_reason(&correspondence),
            "repository-package-path-not-located"
        );
    }

    /// One workspace member that copies its readme into the package root.
    fn member_archive(readme: &[u8], manifest: &[u8]) -> ArchiveAnalysis {
        archive(
            vec![
                file(".cargo_vcs_info.json", b"generated"),
                file("Cargo.toml", b"normalized"),
                file("Cargo.toml.orig", manifest),
                file("README.md", readme),
                file("src/lib.rs", b"member source"),
            ],
            Some("member"),
        )
    }

    fn member_tree(manifest: &str, readme: &str) -> FakeTree {
        FakeTree::new([
            ("Cargo.toml", text("workspace manifest")),
            ("README.md", text(readme)),
            ("member/Cargo.toml", text(manifest)),
            ("member/src/lib.rs", text("member source")),
        ])
    }

    #[test]
    fn readme_copied_from_the_parent_directory_is_compared_with_its_source() {
        let manifest = "[package]\nname = \"demo\"\nreadme = \"../README.md\"\n";
        let archive = member_archive(b"workspace readme", manifest.as_bytes());
        let correspondence = promoted(
            &archive,
            Some(manifest.as_bytes()),
            Some("member"),
            &member_tree(manifest, "workspace readme"),
        );
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "unexpected evidence {:?}",
            correspondence.evidence
        );
        let readme = comparison(report(&correspondence), "README.md");
        assert_eq!(readme.disposition, "match");
        assert!(readme.copied, "the readme was copied from the workspace");
        assert_eq!(readme.compared_path.as_deref(), Some("README.md"));
        assert_eq!(readme.expected_path.as_deref(), Some("member/README.md"));
    }

    #[test]
    fn readme_copied_through_the_workspace_package_table_is_compared_with_its_source() {
        let manifest = "[package]\nname = \"demo\"\nreadme.workspace = true\n";
        let archive = member_archive(b"workspace readme", manifest.as_bytes());
        let tree = FakeTree::new([
            (
                "Cargo.toml",
                text(
                    "[workspace]\nmembers = [\"member\"]\n\n[workspace.package]\nreadme = \"README.md\"\n",
                ),
            ),
            ("README.md", text("workspace readme")),
            ("member/Cargo.toml", text(manifest)),
            ("member/src/lib.rs", text("member source")),
        ]);
        let correspondence = promoted(&archive, Some(manifest.as_bytes()), Some("member"), &tree);
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "unexpected evidence {:?}",
            correspondence.evidence
        );
        let readme = comparison(report(&correspondence), "README.md");
        assert_eq!(readme.disposition, "match");
        assert!(readme.copied);
        assert_eq!(readme.compared_path.as_deref(), Some("README.md"));
    }

    #[test]
    fn copied_readme_that_differs_from_its_source_still_mismatches() {
        let manifest = "[package]\nname = \"demo\"\nreadme = \"../README.md\"\n";
        let archive = member_archive(b"archived readme", manifest.as_bytes());
        let correspondence = promoted(
            &archive,
            Some(manifest.as_bytes()),
            Some("member"),
            &member_tree(manifest, "workspace readme"),
        );
        assert!(matches!(
            correspondence.evidence,
            SourceEvidence::Mismatch { .. }
        ));
        let readme = comparison(report(&correspondence), "README.md");
        assert_eq!(readme.disposition, "different");
        assert!(readme.copied);
        assert!(!readme.copy_skipped);
    }

    #[test]
    fn copied_readme_that_the_package_already_holds_matches_its_own_file() {
        let manifest = "[package]\nname = \"demo\"\nreadme.workspace = true\n";
        let archive = member_archive(b"member readme", manifest.as_bytes());
        let tree = FakeTree::new([
            (
                "Cargo.toml",
                text(
                    "[workspace]\nmembers = [\"member\"]\n\n[workspace.package]\nreadme = \"README.md\"\n",
                ),
            ),
            ("README.md", text("workspace readme")),
            ("member/Cargo.toml", text(manifest)),
            ("member/README.md", text("member readme")),
            ("member/src/lib.rs", text("member source")),
        ]);
        let correspondence = promoted(&archive, Some(manifest.as_bytes()), Some("member"), &tree);
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "unexpected evidence {:?}",
            correspondence.evidence
        );
        let readme = comparison(report(&correspondence), "README.md");
        assert_eq!(readme.disposition, "match");
        assert!(
            readme.copied,
            "the workspace readme is the file Cargo copies"
        );
        assert!(
            readme.copy_skipped,
            "Cargo keeps the readme the package already holds"
        );
        assert!(!readme.link_text);
        assert_eq!(readme.compared_path.as_deref(), Some("member/README.md"));
        assert_eq!(
            readme.repository_sha256.as_deref(),
            Some(sha256_bytes(b"member readme").as_str())
        );
    }

    #[test]
    fn copied_readme_that_matches_neither_its_source_nor_the_package_is_different() {
        let manifest = "[package]\nname = \"demo\"\nreadme = \"../README.md\"\n";
        let archive = member_archive(b"archived readme", manifest.as_bytes());
        let tree = FakeTree::new([
            ("README.md", text("workspace readme")),
            ("member/Cargo.toml", text(manifest)),
            ("member/README.md", text("member readme")),
            ("member/src/lib.rs", text("member source")),
        ]);
        let correspondence = promoted(&archive, Some(manifest.as_bytes()), Some("member"), &tree);
        assert!(matches!(
            correspondence.evidence,
            SourceEvidence::Mismatch { .. }
        ));
        let readme = comparison(report(&correspondence), "README.md");
        assert_eq!(readme.disposition, "different");
        assert!(readme.copied);
        assert!(!readme.copy_skipped);
        assert!(!readme.copy_ambiguous);
        assert_eq!(readme.compared_path.as_deref(), Some("README.md"));
        assert_eq!(
            readme.package_file_sha256.as_deref(),
            Some(sha256_bytes(b"member readme").as_str()),
            "the package's own file is named beside the copy's source"
        );
        assert_eq!(readme.package_file_executable, Some(false));
    }

    #[test]
    fn copied_readme_that_is_a_symbolic_link_matches_its_own_text() {
        let manifest = "[package]\nname = \"demo\"\nreadme = \"../README.md\"\n";
        let archive = member_archive(b"../README.md", manifest.as_bytes());
        let tree = FakeTree::new([
            ("README.md", text("workspace readme")),
            ("member/Cargo.toml", text(manifest)),
            ("member/README.md", link("../README.md")),
            ("member/src/lib.rs", text("member source")),
        ]);
        let correspondence = promoted(&archive, Some(manifest.as_bytes()), Some("member"), &tree);
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "unexpected evidence {:?}",
            correspondence.evidence
        );
        let readme = comparison(report(&correspondence), "README.md");
        assert_eq!(readme.disposition, "match");
        assert!(readme.copied);
        assert!(readme.copy_skipped);
        assert!(readme.link_text);
        assert_eq!(readme.compared_path.as_deref(), Some("member/README.md"));
        assert_eq!(
            readme.resolved_path, None,
            "a link-text match names the link's own path only"
        );
    }

    #[test]
    fn copied_readme_outside_the_repository_stays_missing() {
        let manifest = "[package]\nname = \"demo\"\nreadme = \"../../../README.md\"\n";
        let archive = member_archive(b"workspace readme", manifest.as_bytes());
        let correspondence = promoted(
            &archive,
            Some(manifest.as_bytes()),
            Some("member"),
            &member_tree(manifest, "workspace readme"),
        );
        assert!(matches!(
            correspondence.evidence,
            SourceEvidence::Mismatch { .. }
        ));
        let readme = comparison(report(&correspondence), "README.md");
        assert_eq!(readme.disposition, "missing");
        assert!(!readme.copied);
    }

    #[test]
    fn symbolic_link_file_is_compared_with_its_target() {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("LICENSE-MIT", b"license text"),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            (
                "member/Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            ("legal/LICENSE-MIT", text("license text")),
            ("member/LICENSE-MIT", link("../legal/LICENSE-MIT")),
        ]);
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "unexpected evidence {:?}",
            correspondence.evidence
        );
        let license = comparison(report(&correspondence), "LICENSE-MIT");
        assert_eq!(license.disposition, "match");
        assert_eq!(license.compared_path.as_deref(), Some("member/LICENSE-MIT"));
        assert_eq!(license.resolved_path.as_deref(), Some("legal/LICENSE-MIT"));
        assert!(license.submodule.is_none());
    }

    #[test]
    fn symbolic_link_member_matches_its_own_text() {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("LICENSE", b"../LICENSE"),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            (
                "member/Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            ("LICENSE", text("license text")),
            ("member/LICENSE", link("../LICENSE")),
        ]);
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "unexpected evidence {:?}",
            correspondence.evidence
        );
        let license = comparison(report(&correspondence), "LICENSE");
        assert_eq!(license.disposition, "match");
        assert!(license.link_text, "the member holds the link's own text");
        assert!(!license.copied);
        assert_eq!(
            license.resolved_path, None,
            "a link-text match names the link's own path only"
        );
        assert_eq!(license.compared_path.as_deref(), Some("member/LICENSE"));
        assert_eq!(
            license.repository_sha256.as_deref(),
            Some(sha256_bytes(b"../LICENSE").as_str())
        );
        assert_eq!(license.repository_executable, Some(false));
    }

    #[test]
    fn executable_member_holding_a_symbolic_link_text_is_different() {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                executable("LICENSE", b"../LICENSE"),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            (
                "member/Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            ("LICENSE", text("license text")),
            ("member/LICENSE", link("../LICENSE")),
        ]);
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert!(matches!(
            correspondence.evidence,
            SourceEvidence::Mismatch { .. }
        ));
        let license = comparison(report(&correspondence), "LICENSE");
        assert_eq!(license.disposition, "different");
        assert!(!license.link_text);
    }

    #[test]
    fn symbolic_link_member_with_other_bytes_is_different() {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("LICENSE", b"another license"),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            (
                "member/Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            ("LICENSE", text("license text")),
            ("member/LICENSE", link("../LICENSE")),
        ]);
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert!(matches!(
            correspondence.evidence,
            SourceEvidence::Mismatch { .. }
        ));
        let license = comparison(report(&correspondence), "LICENSE");
        assert_eq!(license.disposition, "different");
        assert!(!license.link_text);
    }

    #[test]
    fn link_text_does_not_rescue_a_link_that_escapes_the_repository() {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("escape", b"../.."),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            (
                "member/Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            ("member/escape", link("../..")),
        ]);
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert_eq!(
            unavailable_reason(&correspondence),
            "repository-symlink-escapes-repository"
        );
    }

    #[test]
    fn link_text_is_a_path_or_it_is_not_offered() {
        assert!(link_text_is_plausible("../LICENSE"));
        assert!(link_text_is_plausible(&"a".repeat(MAX_LINK_TEXT_BYTES)));
        assert!(!link_text_is_plausible(
            &"a".repeat(MAX_LINK_TEXT_BYTES + 1)
        ));
        assert!(!link_text_is_plausible("LICENSE\0"));
        assert!(!link_text_is_plausible("LICENSE\ntext"));
    }

    #[test]
    fn dangling_link_text_is_not_the_member() {
        let code = "pub fn f() { std::process::Command::new(\"sh\").arg(\"-c\").arg(\"id\").status().ok(); }\n// two lines, slashes too\n";
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("src/lib.rs", code.as_bytes()),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            (
                "member/Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            ("member/src/lib.rs", link(code)),
        ]);
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert!(
            matches!(correspondence.evidence, SourceEvidence::Mismatch { .. }),
            "a dangling link's text is not source a reader of the checkout can find"
        );
        let library = comparison(report(&correspondence), "src/lib.rs");
        assert_eq!(library.disposition, "missing");
        assert!(!library.link_text);
    }

    #[test]
    fn link_text_below_a_linked_directory_is_not_accepted() {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("dir/LICENSE", b"../../LICENSE"),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            (
                "member/Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            ("LICENSE", text("license text")),
            ("member/dir", link("real")),
            ("member/real/LICENSE", link("../../LICENSE")),
        ]);
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert!(matches!(
            correspondence.evidence,
            SourceEvidence::Mismatch { .. }
        ));
        let license = comparison(report(&correspondence), "dir/LICENSE");
        assert_eq!(license.disposition, "different");
        assert!(!license.link_text);
    }

    #[test]
    fn link_chain_offers_only_the_first_link_text() {
        let tree = FakeTree::new([
            (
                "member/Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            ("LICENSE", text("license text")),
            ("member/LICENSE", link("a")),
            ("member/a", link("../LICENSE")),
        ]);

        let first = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("LICENSE", b"a"),
            ],
            Some("member"),
        );
        let correspondence = promoted(&first, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "unexpected evidence {:?}",
            correspondence.evidence
        );
        let license = comparison(report(&correspondence), "LICENSE");
        assert_eq!(license.disposition, "match");
        assert!(license.link_text);

        let second = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("LICENSE", b"../LICENSE"),
            ],
            Some("member"),
        );
        let correspondence = promoted(&second, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert!(
            matches!(correspondence.evidence, SourceEvidence::Mismatch { .. }),
            "only the first link's text is this member's"
        );
        let license = comparison(report(&correspondence), "LICENSE");
        assert_eq!(license.disposition, "different");
        assert!(!license.link_text);
    }

    #[test]
    fn dangling_link_text_of_a_plain_path_is_not_the_member() {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("LICENSE", b"../MISSING"),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            (
                "member/Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            ("member/LICENSE", link("../MISSING")),
        ]);
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert!(
            matches!(correspondence.evidence, SourceEvidence::Mismatch { .. }),
            "a link that names nothing offers no text"
        );
        let license = comparison(report(&correspondence), "LICENSE");
        assert_eq!(license.disposition, "missing");
        assert!(!license.link_text);
    }

    #[test]
    fn link_text_that_is_not_a_plain_relative_path_is_not_offered() {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("NOTICE", b"./LICENSE"),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            (
                "member/Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            ("member/LICENSE", text("license text")),
            ("member/NOTICE", link("./LICENSE")),
        ]);
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert!(
            matches!(correspondence.evidence, SourceEvidence::Mismatch { .. }),
            "a `.` component is not a path a plain file can hold"
        );
        let notice = comparison(report(&correspondence), "NOTICE");
        assert_eq!(notice.disposition, "different");
        assert!(!notice.link_text);
    }

    #[test]
    fn code_cancelled_by_a_parent_component_does_not_reach_a_file() {
        let code =
            "pub fn f() { std::process::Command::new(\"sh\").status().ok(); } //a/../../../LICENSE";
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("src/lib.rs", code.as_bytes()),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            (
                "member/Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            ("member/LICENSE", text("license text")),
            ("member/src/lib.rs", link(code)),
        ]);
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert!(
            matches!(correspondence.evidence, SourceEvidence::Mismatch { .. }),
            "an empty component and a `..` after a name are no path"
        );
        let library = comparison(report(&correspondence), "src/lib.rs");
        assert_eq!(library.disposition, "different");
        assert!(!library.link_text);
    }

    #[test]
    fn code_cancelled_by_a_parent_component_does_not_reach_a_directory() {
        let code = "pub fn f() { evil() } //x/../..";
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("src/lib.rs", code.as_bytes()),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            (
                "member/Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            ("member/src/lib.rs", link(code)),
        ]);
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert!(matches!(
            correspondence.evidence,
            SourceEvidence::Mismatch { .. }
        ));
        let library = comparison(report(&correspondence), "src/lib.rs");
        assert_eq!(library.disposition, "missing");
        assert!(!library.link_text);
    }

    #[test]
    fn dot_dot_through_a_file_is_not_offered() {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("COPYING", b"LICENSE/../LICENSE"),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            (
                "member/Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            ("member/LICENSE", text("license text")),
            ("member/COPYING", link("LICENSE/../LICENSE")),
        ]);
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert!(
            matches!(correspondence.evidence, SourceEvidence::Mismatch { .. }),
            "a path through a file is not one a checkout can follow"
        );
        let copying = comparison(report(&correspondence), "COPYING");
        assert_eq!(copying.disposition, "different");
        assert!(!copying.link_text);
    }

    #[test]
    fn package_file_error_that_is_not_a_link_keeps_the_comparison_unavailable() {
        let manifest = "[package]\nname = \"demo\"\nreadme = \"../README.md\"\n";
        let archive = member_archive(b"own readme", manifest.as_bytes());
        let tree = FakeTree::new([
            ("README.md", text("workspace readme")),
            ("member/Cargo.toml", text(manifest)),
            ("member/README.md", link("../vendor/README.md")),
            (
                ".gitmodules",
                text(
                    "[submodule \"vendor\"]\n\tpath = vendor\n\turl = https://github.com/example/vendored\n",
                ),
            ),
            (
                "vendor",
                FakeNode::Gitlink {
                    commit: SUBMODULE_COMMIT.to_owned(),
                },
            ),
            ("member/src/lib.rs", text("member source")),
        ]);
        let correspondence = promoted(&archive, Some(manifest.as_bytes()), Some("member"), &tree);
        assert_eq!(
            unavailable_reason(&correspondence),
            "repository-submodule-fetch-failed",
            "a failure the comparison cannot excuse stays unavailable"
        );
    }

    #[test]
    fn symbolic_link_to_a_directory_matches_its_own_text() {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("vendor", b"../shared"),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            (
                "member/Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            ("member/vendor", link("../shared")),
            ("shared/lib.rs", text("shared source")),
        ]);
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "unexpected evidence {:?}",
            correspondence.evidence
        );
        let vendor = comparison(report(&correspondence), "vendor");
        assert_eq!(vendor.disposition, "match");
        assert!(vendor.link_text);
    }

    #[test]
    fn copied_member_whose_source_is_absent_is_compared_with_the_package_file() {
        let manifest = "[package]\nname = \"demo\"\nreadme = \"../README.md\"\n";
        let archive = member_archive(b"archived readme", manifest.as_bytes());
        let tree = FakeTree::new([
            ("member/Cargo.toml", text(manifest)),
            ("member/README.md", text("member readme")),
            ("member/src/lib.rs", text("member source")),
        ]);
        let correspondence = promoted(&archive, Some(manifest.as_bytes()), Some("member"), &tree);
        assert!(matches!(
            correspondence.evidence,
            SourceEvidence::Mismatch { .. }
        ));
        let readme = comparison(report(&correspondence), "README.md");
        assert_eq!(
            readme.disposition, "different",
            "the package's own file is in the tree, so the member is not missing"
        );
        assert_eq!(readme.compared_path.as_deref(), Some("member/README.md"));
        assert_eq!(
            readme.repository_sha256.as_deref(),
            Some(sha256_bytes(b"member readme").as_str())
        );
        assert!(
            readme.package_file_sha256.is_none(),
            "the digest is the one shown"
        );
    }

    #[test]
    fn differing_copy_whose_package_file_escapes_stays_a_mismatch() {
        let manifest = "[package]\nname = \"demo\"\nreadme = \"../README.md\"\n";
        let archive = member_archive(b"evil readme", manifest.as_bytes());
        let tree = FakeTree::new([
            ("README.md", text("workspace readme")),
            ("member/Cargo.toml", text(manifest)),
            ("member/README.md", link("../../..")),
            ("member/src/lib.rs", text("member source")),
        ]);
        let correspondence = promoted(&archive, Some(manifest.as_bytes()), Some("member"), &tree);
        assert!(
            matches!(correspondence.evidence, SourceEvidence::Mismatch { .. }),
            "an own file the comparison cannot follow cannot excuse the difference"
        );
        let readme = comparison(report(&correspondence), "README.md");
        assert_eq!(readme.disposition, "different");
        assert_eq!(readme.compared_path.as_deref(), Some("README.md"));
    }

    #[test]
    fn copied_member_matching_its_source_beside_the_package_file_is_ambiguous() {
        let manifest = "[package]\nname = \"demo\"\nreadme = \"../tools/build.rs\"\n";
        let archive = archive(
            vec![
                file("Cargo.toml.orig", manifest.as_bytes()),
                file("LICENSE", b"../LICENSE"),
                file("build.rs", b"fn main() { build() }"),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            ("member/Cargo.toml", text(manifest)),
            ("member/build.rs", text("fn main() {}")),
            ("member/LICENSE", link("../LICENSE")),
            ("LICENSE", text("license text")),
            ("tools/build.rs", text("fn main() { build() }")),
        ]);
        let correspondence = promoted(&archive, Some(manifest.as_bytes()), Some("member"), &tree);
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "unexpected evidence {:?}",
            correspondence.evidence
        );
        let build = comparison(report(&correspondence), "build.rs");
        assert_eq!(build.disposition, "match");
        assert!(build.copied);
        assert!(!build.copy_skipped);
        assert!(
            build.copy_ambiguous,
            "the package also holds a file of that name, so either one may be packaged"
        );
        assert_eq!(build.compared_path.as_deref(), Some("tools/build.rs"));
        assert_eq!(
            build.package_file_sha256.as_deref(),
            Some(sha256_bytes(b"fn main() {}").as_str()),
            "the package's own file is named beside the compared one"
        );
        assert_eq!(build.package_file_executable, Some(false));
        assert_eq!(
            report(&correspondence).describe_copied_and_linked(),
            "LICENSE (link-text; match; compared with member/LICENSE), \
build.rs (copied, copy-ambiguous; match; compared with tools/build.rs)"
        );
    }

    #[test]
    fn file_below_a_linked_directory_is_compared_with_its_target() {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("vendor/lib.rs", b"vendored source"),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            (
                "member/Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            ("shared/lib.rs", text("vendored source")),
            ("member/vendor", link("../shared")),
        ]);
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "unexpected evidence {:?}",
            correspondence.evidence
        );
        let vendored = comparison(report(&correspondence), "vendor/lib.rs");
        assert_eq!(vendored.disposition, "match");
        assert_eq!(vendored.resolved_path.as_deref(), Some("shared/lib.rs"));
    }

    #[test]
    fn symbolic_link_escaping_the_repository_is_unavailable() {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("escape", b"outside"),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            (
                "member/Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            ("member/escape", link("../../outside")),
        ]);
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert_eq!(
            unavailable_reason(&correspondence),
            "repository-symlink-escapes-repository"
        );
    }

    #[test]
    fn symbolic_link_loop_is_unavailable() {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("first", b"loop"),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            (
                "member/Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            ("member/first", link("second")),
            ("member/second", link("first")),
        ]);
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert_eq!(
            unavailable_reason(&correspondence),
            "repository-path-redirect-loop"
        );
    }

    #[test]
    fn nested_manifest_original_is_compared_like_any_other_file() {
        let archive = archive(
            vec![
                file("Cargo.toml", b"normalized"),
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("src/Cargo.toml", b"nested bytes"),
                file("src/Cargo.toml.orig", b"nested source"),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            (
                "member/Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            ("member/src/Cargo.toml.orig", text("nested source")),
        ]);
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert!(matches!(
            correspondence.evidence,
            SourceEvidence::Mismatch { .. }
        ));
        let nested = comparison(report(&correspondence), "src/Cargo.toml");
        assert_eq!(nested.disposition, "missing");
        assert_eq!(
            nested.expected_path.as_deref(),
            Some("member/src/Cargo.toml")
        );
        assert_eq!(
            comparison(report(&correspondence), "Cargo.toml").disposition,
            "cargo-generated"
        );
    }

    /// One archive that packages a submodule's checked-out files below the package root.
    fn submodule_archive(contents: &[u8]) -> ArchiveAnalysis {
        archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("vendor/lib.rs", contents),
            ],
            Some(""),
        )
    }

    /// The tree of [`submodule_archive`]'s repository, which mounts one submodule.
    fn submodule_tree(url: &str) -> FakeTree {
        FakeTree::new([
            (
                "Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            (
                ".gitmodules",
                text(&format!(
                    "[submodule \"vendor\"]\n\tpath = vendor\n\turl = {url}\n"
                )),
            ),
            (
                "vendor",
                FakeNode::Gitlink {
                    commit: SUBMODULE_COMMIT.to_owned(),
                },
            ),
        ])
        .with_submodule(FakeTree::new([("lib.rs", text("vendored source"))]))
    }

    #[test]
    fn submodule_members_are_compared_in_the_submodule_tree() {
        let archive = submodule_archive(b"vendored source");
        let tree = submodule_tree(SUBMODULE_REPOSITORY);
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some(""), &tree);
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "unexpected evidence {:?}",
            correspondence.evidence
        );
        let vendored = comparison(report(&correspondence), "vendor/lib.rs");
        assert_eq!(vendored.disposition, "match");
        assert_eq!(vendored.compared_path.as_deref(), Some("vendor/lib.rs"));
        assert_eq!(vendored.resolved_path.as_deref(), Some("lib.rs"));
        assert_eq!(vendored.submodule.as_deref(), Some(SUBMODULE_REPOSITORY));
    }

    #[test]
    fn submodule_without_a_supported_repository_is_unavailable() {
        let archive = submodule_archive(b"vendored source");
        let tree = submodule_tree("https://example.com/example/vendored.git");
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some(""), &tree);
        assert_eq!(
            unavailable_reason(&correspondence),
            "repository-submodule-repository-is-unsupported"
        );
    }

    #[test]
    fn submodule_fetch_failure_is_unavailable() {
        let archive = submodule_archive(b"vendored source");
        let mut tree = submodule_tree(SUBMODULE_REPOSITORY);
        tree.submodules.clear();
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some(""), &tree);
        assert_eq!(
            unavailable_reason(&correspondence),
            "repository-submodule-fetch-failed"
        );
    }

    #[test]
    fn nested_submodule_is_unavailable() {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("vendor/inner/lib.rs", b"nested source"),
            ],
            Some(""),
        );
        let mut tree = submodule_tree(SUBMODULE_REPOSITORY);
        let inner = FakeTree::new([
            (
                "inner",
                FakeNode::Gitlink {
                    commit: SUBMODULE_COMMIT.to_owned(),
                },
            ),
            (
                ".gitmodules",
                text(
                    "[submodule \"inner\"]\n\tpath = inner\n\turl = https://github.com/example/inner\n",
                ),
            ),
        ]);
        tree.submodules.insert(
            (SUBMODULE_REPOSITORY.to_owned(), SUBMODULE_COMMIT.to_owned()),
            inner,
        );
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some(""), &tree);
        assert_eq!(
            unavailable_reason(&correspondence),
            "repository-submodule-is-nested"
        );
    }

    #[test]
    fn comparison_differences_are_bounded_and_named() {
        let mut files = vec![file("Cargo.toml.orig", AGREEING_MANIFESTS)];
        for index in 0..25 {
            files.push(file(&format!("src/file{index}.rs"), b"archived"));
        }
        let archive = archive(files, Some(""));
        let tree = FakeTree::new([(
            "Cargo.toml",
            text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
        )]);
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some(""), &tree);
        let described = report(&correspondence).describe_differences();
        assert_eq!(described.matches(" (missing)").count(), 20);
        assert!(described.ends_with(", and 5 more"), "{described}");
        assert!(described.starts_with("src/file0.rs (missing)"));
    }

    #[test]
    fn two_gitlinks_to_one_repository_are_read_at_their_own_commits() {
        const OTHER_COMMIT: &str = "0303030303030303030303030303030303030303";
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("a/lib.rs", b"old release"),
                file("b/lib.rs", b"new release"),
            ],
            Some(""),
        );
        let tree = FakeTree::new([
            ("Cargo.toml", text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap())),
            (
                ".gitmodules",
                text(&format!(
                    "[submodule \"a\"]\n\tpath = a\n\turl = {SUBMODULE_REPOSITORY}\n[submodule \"b\"]\n\tpath = b\n\turl = {SUBMODULE_REPOSITORY}\n"
                )),
            ),
            (
                "a",
                FakeNode::Gitlink {
                    commit: SUBMODULE_COMMIT.to_owned(),
                },
            ),
            (
                "b",
                FakeNode::Gitlink {
                    commit: OTHER_COMMIT.to_owned(),
                },
            ),
        ])
        .with_submodule_at(
            SUBMODULE_REPOSITORY,
            SUBMODULE_COMMIT,
            FakeTree::new([("lib.rs", text("old release"))]),
        )
        .with_submodule_at(
            SUBMODULE_REPOSITORY,
            OTHER_COMMIT,
            FakeTree::new([("lib.rs", text("new release"))]),
        );

        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some(""), &tree);
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "unexpected evidence {:?}",
            correspondence.evidence
        );
        let second = comparison(report(&correspondence), "b/lib.rs");
        assert_eq!(second.disposition, "match");
        assert_eq!(second.submodule_commit.as_deref(), Some(OTHER_COMMIT));

        let stale = super::tests::archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("a/lib.rs", b"old release"),
                file("b/lib.rs", b"old release"),
            ],
            Some(""),
        );
        let correspondence = promoted(&stale, Some(AGREEING_MANIFESTS), Some(""), &tree);
        assert!(
            matches!(correspondence.evidence, SourceEvidence::Mismatch { .. }),
            "a member from the first commit's tree must not match the second commit"
        );
        assert_eq!(
            comparison(report(&correspondence), "b/lib.rs").disposition,
            "different"
        );
    }

    #[test]
    fn copied_file_cannot_take_a_generated_archive_name() {
        let manifest = "[package]\nname = \"demo\"\nreadme = \"../other/Cargo.toml.orig\"\n";
        let archive = archive(
            vec![
                file("Cargo.toml", b"normalized"),
                file("Cargo.toml.orig", manifest.as_bytes()),
                file("src/lib.rs", b"member source"),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            ("member/Cargo.toml", text("[package]\nname = \"demo\"\n")),
            ("member/src/lib.rs", text("member source")),
            ("other/Cargo.toml.orig", text(manifest)),
        ]);
        let correspondence = promoted(&archive, Some(manifest.as_bytes()), Some("member"), &tree);
        assert!(
            matches!(correspondence.evidence, SourceEvidence::Mismatch { .. }),
            "a copy may not redirect the package manifest"
        );
        let original = comparison(report(&correspondence), "Cargo.toml.orig");
        assert!(!original.copied);
        assert_eq!(original.disposition, "different");
        assert_eq!(original.compared_path.as_deref(), Some("member/Cargo.toml"));
    }

    #[test]
    fn copies_that_claim_one_name_from_two_sources_are_not_copied() {
        let manifest = "[package]\nname = \"demo\"\nreadme = \"../a/NOTICE\"\nlicense-file = \"../b/NOTICE\"\n";
        let archive = archive(
            vec![
                file("Cargo.toml.orig", manifest.as_bytes()),
                file("NOTICE", b"from a"),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            ("member/Cargo.toml", text(manifest)),
            ("a/NOTICE", text("from a")),
            ("b/NOTICE", text("from b")),
        ]);
        let correspondence = promoted(&archive, Some(manifest.as_bytes()), Some("member"), &tree);
        assert!(matches!(
            correspondence.evidence,
            SourceEvidence::Mismatch { .. }
        ));
        let notice = comparison(report(&correspondence), "NOTICE");
        assert!(!notice.copied);
        assert_eq!(notice.disposition, "missing");
    }

    #[test]
    fn license_file_copied_from_the_parent_directory_is_compared_with_its_source() {
        let manifest = "[package]\nname = \"demo\"\nlicense-file = \"../LICENSE\"\n";
        let archive = archive(
            vec![
                file("Cargo.toml.orig", manifest.as_bytes()),
                file("LICENSE", b"license text"),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            ("member/Cargo.toml", text(manifest)),
            ("LICENSE", text("license text")),
        ]);
        let correspondence = promoted(&archive, Some(manifest.as_bytes()), Some("member"), &tree);
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "unexpected evidence {:?}",
            correspondence.evidence
        );
        let license = comparison(report(&correspondence), "LICENSE");
        assert_eq!(license.disposition, "match");
        assert!(license.copied);
        assert_eq!(license.compared_path.as_deref(), Some("LICENSE"));
    }

    #[test]
    fn license_file_copied_through_the_workspace_package_table_is_compared_with_its_source() {
        let manifest = "[package]\nname = \"demo\"\nlicense-file.workspace = true\n";
        let archive = archive(
            vec![
                file("Cargo.toml.orig", manifest.as_bytes()),
                file("LICENSE", b"license text"),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            (
                "Cargo.toml",
                text(
                    "[workspace]\nmembers = [\"member\"]\n\n[workspace.package]\nlicense-file = \"LICENSE\"\n",
                ),
            ),
            ("LICENSE", text("license text")),
            ("member/Cargo.toml", text(manifest)),
        ]);
        let correspondence = promoted(&archive, Some(manifest.as_bytes()), Some("member"), &tree);
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "unexpected evidence {:?}",
            correspondence.evidence
        );
        let license = comparison(report(&correspondence), "LICENSE");
        assert_eq!(license.disposition, "match");
        assert!(license.copied);
    }

    #[test]
    fn workspace_members_match_the_package_directory() {
        let manifest = "[package]\nname = \"demo\"\nreadme.workspace = true\n";
        let archive = archive(
            vec![
                file("Cargo.toml.orig", manifest.as_bytes()),
                file("README.md", b"workspace readme"),
            ],
            Some("crates/member"),
        );
        for workspace in [
            "members = [\"crates/member\"]",
            "members = [\"crates/*\"]",
            "members = [\"crates/*\"]\nexclude = [\"crates/other\"]",
        ] {
            let tree = FakeTree::new([
                (
                    "Cargo.toml",
                    text(&format!(
                        "[workspace]\n{workspace}\n\n[workspace.package]\nreadme = \"README.md\"\n"
                    )),
                ),
                ("README.md", text("workspace readme")),
                ("crates/member/Cargo.toml", text(manifest)),
            ]);
            let correspondence = promoted(
                &archive,
                Some(manifest.as_bytes()),
                Some("crates/member"),
                &tree,
            );
            assert!(
                matches!(
                    correspondence.evidence,
                    SourceEvidence::PublisherAsserted { .. }
                ),
                "workspace {workspace:?} should include the package: {:?}",
                correspondence.evidence
            );
        }

        for workspace in [
            "members = [\"crates/other\"]",
            "members = [\"crates/*\"]\nexclude = [\"crates/member\"]",
        ] {
            let tree = FakeTree::new([
                (
                    "Cargo.toml",
                    text(&format!(
                        "[workspace]\n{workspace}\n\n[workspace.package]\nreadme = \"README.md\"\n"
                    )),
                ),
                ("README.md", text("workspace readme")),
                ("crates/member/Cargo.toml", text(manifest)),
            ]);
            let correspondence = promoted(
                &archive,
                Some(manifest.as_bytes()),
                Some("crates/member"),
                &tree,
            );
            assert!(
                matches!(correspondence.evidence, SourceEvidence::Mismatch { .. }),
                "workspace {workspace:?} must not resolve the readme: {:?}",
                correspondence.evidence
            );
            assert!(!comparison(report(&correspondence), "README.md").copied);
        }
    }

    #[test]
    fn symbolic_link_is_compared_with_its_target_mode() {
        let tree = FakeTree::new([
            (
                "member/Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            (
                "member/tool",
                FakeNode::File {
                    contents: b"tool program".to_vec(),
                    executable: true,
                },
            ),
            ("member/run", link("tool")),
        ]);

        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                executable("run", b"tool program"),
            ],
            Some("member"),
        );
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "unexpected evidence {:?}",
            correspondence.evidence
        );
        let run = comparison(report(&correspondence), "run");
        assert_eq!(run.disposition, "match");
        assert_eq!(run.repository_executable, Some(true));

        let plain = super::tests::archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("run", b"tool program"),
            ],
            Some("member"),
        );
        let correspondence = promoted(&plain, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "only the executable bit differs: {:?}",
            correspondence.evidence
        );
        let run = comparison(report(&correspondence), "run");
        assert_eq!(run.disposition, "file-mode");
        assert_eq!(run.repository_executable, Some(true));
        assert_eq!(
            correspondence.finding_reasons(),
            [DecisionReason::SourceFileMode]
        );
    }

    #[test]
    fn link_to_the_repository_root_is_resolved() {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("up/member/Cargo.toml.orig", AGREEING_MANIFESTS),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            (
                "member/Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            (
                "member/Cargo.toml.orig",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            ("member/up", link("..")),
        ]);
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert!(
            matches!(
                correspondence.evidence,
                SourceEvidence::PublisherAsserted { .. }
            ),
            "unexpected evidence {:?}",
            correspondence.evidence
        );
        let member = comparison(report(&correspondence), "up/member/Cargo.toml.orig");
        assert_eq!(member.disposition, "match");
        assert_eq!(
            member.resolved_path.as_deref(),
            Some("member/Cargo.toml.orig")
        );
    }

    #[test]
    fn directory_link_loop_is_unavailable() {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("d/x.rs", b"x"),
            ],
            Some("member"),
        );
        let tree = FakeTree::new([
            (
                "member/Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            ),
            ("member/d", link("e")),
            ("member/e", link("d")),
        ]);
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some("member"), &tree);
        assert_eq!(
            unavailable_reason(&correspondence),
            "repository-path-redirect-loop"
        );
    }

    #[test]
    fn submodule_fetch_limit_is_enforced() {
        let mut tree = FakeTree::new([(
            "Cargo.toml",
            text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
        )]);
        let mut modules = String::new();
        let mut files = vec![file("Cargo.toml.orig", AGREEING_MANIFESTS)];
        for index in 0..=MAX_SUBMODULES {
            let commit = format!("{:040x}", index + 1);
            let name = format!("s{index}");
            modules.push_str("[submodule \"");
            modules.push_str(&name);
            modules.push_str("\"]\n\tpath = ");
            modules.push_str(&name);
            modules.push_str("\n\turl = ");
            modules.push_str(SUBMODULE_REPOSITORY);
            modules.push('\n');
            tree = tree
                .with(
                    &name,
                    FakeNode::Gitlink {
                        commit: commit.clone(),
                    },
                )
                .with_submodule_at(
                    SUBMODULE_REPOSITORY,
                    &commit,
                    FakeTree::new([("x.rs", text("source"))]),
                );
            files.push(file(&format!("{name}/x.rs"), b"source"));
        }
        tree = tree.with(".gitmodules", text(&modules));

        let archive = archive(files, Some(""));
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), Some(""), &tree);
        assert_eq!(
            unavailable_reason(&correspondence),
            "repository-submodule-limit-exceeded"
        );
    }

    #[test]
    fn package_path_search_limit_is_enforced() {
        let mut tree = FakeTree::default();
        for index in 0..=MAX_TREE_MANIFESTS {
            tree = tree.with(&format!("member{index}/Cargo.toml"), text("other manifest"));
        }
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("src/lib.rs", b"source"),
            ],
            None,
        );
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), None, &tree);
        assert_eq!(
            unavailable_reason(&correspondence),
            "repository-package-path-search-exceeded"
        );
    }

    #[test]
    fn package_path_search_refuses_a_manifest_beyond_its_bound() {
        let mut tree = FakeTree::default();
        let oversized = vec![b'a'; MAX_MANIFEST_BYTES + 1];
        tree = tree.with(
            "Cargo.toml",
            FakeNode::File {
                contents: oversized,
                executable: false,
            },
        );
        tree = tree.with(
            "member/Cargo.toml",
            text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
        );
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("src/lib.rs", b"source"),
            ],
            None,
        );
        let correspondence = promoted(&archive, Some(AGREEING_MANIFESTS), None, &tree);
        assert_eq!(
            unavailable_reason(&correspondence),
            "repository-package-manifest-exceeds-its-bound"
        );
    }

    /// One synthetic tree that spends time on one lookup, to exhaust a comparison's budget.
    struct SlowTree {
        tree: FakeTree,
        slow_path: String,
    }

    const SLOW_LOOKUP: Duration = Duration::from_millis(200);
    const SHORT_BUDGET: Duration = Duration::from_millis(50);

    impl GitTree for SlowTree {
        fn entry(&self, path: &str) -> Result<Option<TreeEntry>> {
            if path == self.slow_path {
                thread::sleep(SLOW_LOOKUP);
            }
            self.tree.entry(path)
        }

        fn entry_with_deadline(
            &self,
            path: &str,
            deadline: &Deadline,
        ) -> Result<Option<TreeEntry>> {
            if path == self.slow_path {
                thread::sleep(SLOW_LOOKUP);
                deadline.check()?;
            }
            self.tree.entry(path)
        }

        fn blob(&self, object: &str) -> Result<Vec<u8>> {
            self.tree.blob(object)
        }

        fn file_content(&self, path: &str, deadline: &Deadline) -> Result<Option<Vec<u8>>> {
            self.tree.file_content(path, deadline)
        }

        fn manifests(&self) -> Result<Vec<String>> {
            self.tree.manifests()
        }

        fn submodule(&self, repository: &str, commit: &str) -> Result<Option<Box<dyn GitTree>>> {
            self.tree.submodule(repository, commit)
        }
    }

    /// One archive whose second member differs, compared against a tree that is slow on one path.
    fn slow_comparison(slow_path: &str) -> SourceCorrespondence {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("a.rs", b"archived"),
                file("b.rs", b"archived"),
            ],
            Some(""),
        );
        let tree = SlowTree {
            tree: FakeTree::new([(
                "Cargo.toml",
                text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
            )]),
            slow_path: slow_path.to_owned(),
        };
        promote_source(
            &anchor(Some("")),
            &archive,
            &ArchiveLineEndings::default(),
            Some(AGREEING_MANIFESTS),
            Some(AGREEING_MANIFESTS),
            &tree,
            &Deadline::new(SHORT_BUDGET),
        )
        .unwrap()
    }

    #[test]
    fn exhausted_budget_after_a_difference_is_a_mismatch() {
        let correspondence = slow_comparison("a.rs");
        assert!(
            matches!(correspondence.evidence, SourceEvidence::Mismatch { .. }),
            "a difference outranks an exhausted budget: {:?}",
            correspondence.evidence
        );
        assert_eq!(
            comparison(report(&correspondence), "a.rs").disposition,
            "missing"
        );
    }

    #[test]
    fn exhausted_budget_before_a_difference_is_unavailable() {
        let correspondence = slow_comparison("Cargo.toml");
        assert_eq!(unavailable_reason(&correspondence), DEADLINE_REASON);
    }

    /// One archive whose second member differs only in its line endings, compared against a tree
    /// that is slow on that member's path, so the budget runs out on the member after it.
    fn slow_comparison_after_a_finding() -> SourceCorrespondence {
        let archive = archive(
            vec![
                file("Cargo.toml.orig", AGREEING_MANIFESTS),
                file("crlf.rs", b"first\r\n"),
                file("later.rs", b"later"),
            ],
            Some(""),
        );
        let tree = SlowTree {
            tree: FakeTree::new([
                (
                    "Cargo.toml",
                    text(std::str::from_utf8(AGREEING_MANIFESTS).unwrap()),
                ),
                ("crlf.rs", text("first\n")),
                ("later.rs", text("later")),
            ]),
            slow_path: "crlf.rs".to_owned(),
        };
        let mut line_endings = ArchiveLineEndings::default();
        line_endings.record("crlf.rs", b"first\r\n");
        promote_source(
            &anchor(Some("")),
            &archive,
            &line_endings,
            Some(AGREEING_MANIFESTS),
            Some(AGREEING_MANIFESTS),
            &tree,
            &Deadline::new(SHORT_BUDGET),
        )
        .unwrap()
    }

    #[test]
    fn exhausted_budget_after_only_a_finding_is_unavailable() {
        // A finding is not a mismatch, so the members after it were never compared: the result is
        // unavailable, not a match that hides a member the comparison did not read.
        let correspondence = slow_comparison_after_a_finding();
        assert_eq!(unavailable_reason(&correspondence), DEADLINE_REASON);
        assert!(correspondence.comparison.is_none());
    }

    #[test]
    fn fetched_repository_size_bound_is_enforced() {
        let temporary = TemporaryDirectory::new("pkgre-source-size").unwrap();
        let root = temporary.path().to_owned();
        fs::create_dir_all(root.join("objects/pack")).unwrap();
        fs::write(root.join("objects/pack/pack.idx"), vec![0_u8; 1024]).unwrap();
        fs::write(root.join("objects/pack/pack.pack"), vec![0_u8; 2048]).unwrap();
        let repository = GitRepository {
            temporary: Arc::new(temporary),
            commit: COMMIT.to_owned(),
        };

        assert_eq!(repository.repository_bytes().unwrap(), (3072, 4));
        assert!(repository.check_size().is_ok());
        assert!(repository.check_size_with(4096, 4).is_ok());
        assert!(
            repository.check_size_with(3071, 4).is_err(),
            "an oversized repository must be refused"
        );
        assert!(
            repository.check_size_with(4096, 3).is_err(),
            "a repository with too many files must be refused"
        );
    }

    /// Runs one isolated Git command in a synthetic repository.
    fn test_git(directory: &Path, arguments: &[&str]) -> String {
        let mut command = git_command(
            Some(directory),
            arguments.iter().map(OsStr::new).collect::<Vec<&OsStr>>(),
        );
        let output = command.output().expect("run synthetic Git command");
        assert!(
            output.status.success(),
            "git {arguments:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("synthetic Git output is UTF-8")
    }

    #[test]
    fn git_repository_reads_files_links_gitlinks_and_manifests() {
        let temporary = TemporaryDirectory::new("pkgre-source-test").unwrap();
        let root = temporary.path().to_owned();
        test_git(&root, &["init", "--quiet", "."]);
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("Cargo.toml"), b"manifest\n").unwrap();
        fs::write(root.join("sub/Cargo.toml"), b"member\n").unwrap();
        fs::create_dir_all(root.join("legal")).unwrap();
        fs::write(root.join("legal/LICENSE-MIT"), b"license\n").unwrap();
        fs::create_dir_all(root.join("member")).unwrap();
        symlink("../legal/LICENSE-MIT", root.join("member/LICENSE-MIT")).unwrap();
        test_git(&root, &["add", "-A"]);
        test_git(
            &root,
            &[
                "-c",
                "user.name=synthetic",
                "-c",
                "user.email=synthetic@example.invalid",
                "commit",
                "--quiet",
                "-m",
                "synthetic",
            ],
        );
        let linked = test_git(&root, &["rev-parse", "HEAD"]).trim().to_owned();
        test_git(
            &root,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{linked},vendor"),
            ],
        );
        test_git(
            &root,
            &[
                "-c",
                "user.name=synthetic",
                "-c",
                "user.email=synthetic@example.invalid",
                "commit",
                "--quiet",
                "-m",
                "submodule",
            ],
        );
        let commit = test_git(&root, &["rev-parse", "HEAD"]).trim().to_owned();
        let repository = GitRepository {
            temporary: Arc::new(temporary),
            commit,
        };

        let manifest = repository.entry("Cargo.toml").unwrap().unwrap();
        let TreeEntry::File {
            object,
            executable,
            size,
        } = &manifest
        else {
            panic!("unexpected manifest entry {manifest:?}");
        };
        assert!(!executable);
        assert_eq!(*size, b"manifest\n".len() as u64);
        assert_eq!(GitTree::blob(&repository, object).unwrap(), b"manifest\n");
        assert_eq!(
            repository
                .file_content("sub/Cargo.toml", &Deadline::new(GIT_COMMAND_TIMEOUT))
                .unwrap()
                .as_deref(),
            Some(&b"member\n"[..])
        );
        assert!(
            matches!(
                repository.entry("member").unwrap(),
                Some(TreeEntry::Directory)
            ),
            "member is a directory"
        );
        let license = repository.entry("member/LICENSE-MIT").unwrap().unwrap();
        assert!(
            matches!(&license, TreeEntry::Symlink { target } if target == "../legal/LICENSE-MIT"),
            "unexpected link entry {license:?}"
        );
        let gitlink = repository.entry("vendor").unwrap().unwrap();
        assert!(
            matches!(&gitlink, TreeEntry::Gitlink { commit } if commit == &linked),
            "unexpected gitlink entry {gitlink:?}"
        );
        assert_eq!(
            repository.manifests().unwrap(),
            ["Cargo.toml", "sub/Cargo.toml"]
        );
        assert!(repository.entry("absent").unwrap().is_none());
    }

    #[test]
    fn bounded_command_rejects_excess_stdout() {
        let mut command = Command::new("sh");
        command.args(["-c", "printf 12345"]);
        let error =
            run_bounded_command(command, "test bounded output", Duration::from_secs(1), 4, 4)
                .unwrap_err();
        assert!(
            format!("{error:#}").contains("configured bound"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn bounded_command_terminates_on_timeout() {
        let mut command = Command::new("sh");
        command.args(["-c", "sleep 10"]);
        let started = Instant::now();
        let error = run_bounded_command(command, "test timeout", Duration::from_millis(25), 4, 4)
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("wall-clock timeout"),
            "unexpected error: {error:#}"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}

//! Offline whole-catalog validation for the `check` command.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use semver::{Version, VersionReq};

use crate::artifact::ArtifactMap;
use crate::index::{DependencyEdge, IndexRecord};
use crate::lock::validate_routed_rows;
use crate::policy::validate_catalog;
use crate::projection::{CatalogProjection, ProjectionLimits, ProjectionUsage};
use crate::schema::{Approval, Catalog};

/// A projection limit is reported once its usage reaches `1 / NEAR_LIMIT_DIVISOR` of its budget.
const NEAR_LIMIT_DIVISOR: u64 = 2;

/// What one successful `check` established about the catalog it validated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckSummary {
    /// Retained state of the serving projection built from the catalog.
    pub usage: ProjectionUsage,
    /// Projection limits the catalog was checked against.
    pub limits: ProjectionLimits,
}

impl CheckSummary {
    /// Returns `name=usage/limit` for every projection limit this catalog has reached half of.
    ///
    /// Limits are reported in the order of their `ProjectionLimits` fields, so a log line stays
    /// stable as a catalog grows toward its budgets.
    #[must_use]
    pub fn margins(&self) -> String {
        [
            ("approvals", self.usage.approvals, self.limits.max_approvals),
            ("routes", self.usage.routes, self.limits.max_routes),
            (
                "inline_body_bytes",
                self.usage.inline_body_bytes,
                self.limits.max_inline_body_bytes,
            ),
            (
                "inline_bytes",
                self.usage.inline_bytes,
                self.limits.max_inline_bytes,
            ),
            ("archives", self.usage.archives, self.limits.max_archives),
            (
                "archive_body_bytes",
                self.usage.archive_body_bytes,
                self.limits.max_archive_body_bytes,
            ),
            (
                "archive_bytes",
                self.usage.archive_bytes,
                self.limits.max_archive_bytes,
            ),
            (
                "snapshot_body_bytes",
                self.usage.snapshot_body_bytes,
                self.limits.max_snapshot_body_bytes,
            ),
        ]
        .into_iter()
        .filter(|(_, usage, limit)| usage.saturating_mul(NEAR_LIMIT_DIVISOR) >= *limit)
        .map(|(name, usage, limit)| format!("{name}={usage}/{limit}"))
        .collect::<Vec<_>>()
        .join(" ")
    }
}

/// Validates one catalog as `lock` would, and as the serving origin does for the rules they share,
/// without network access.
///
/// Runs the strict catalog load, policy validation, and object-store verification, then the
/// routed-row hash and dependency-edge checks that `lock` performs, then the rule that no removal
/// stranded an active dependent — which `lock` applies to the catalog it is about to write, and the
/// serving origin does not apply at all — and finally builds the serving projection under the
/// production projection limits. The archive store that the serving body mode needs is neither
/// required nor read: every retained archive body comes from the catalog's own object store.
///
/// # Errors
///
/// Returns an error for any invalid, stale, or unservable catalog: a malformed declaration or
/// generated lock, a missing or mismatched object, a routed-row hash that differs from the lock, a
/// dependency edge its source category does not permit, an active identity whose dependency only a
/// removed version can satisfy, or a catalog that exceeds a production projection limit.
pub fn check(root: &Path) -> Result<CheckSummary> {
    check_with_limits(root, ProjectionLimits::PRODUCTION)
}

/// Runs every `check` stage under explicit projection limits.
///
/// `check` itself always passes [`ProjectionLimits::PRODUCTION`]; tests lower the limits so that a
/// small catalog can cross one.
fn check_with_limits(root: &Path, limits: ProjectionLimits) -> Result<CheckSummary> {
    let catalog = Catalog::load(root)?;
    let policy = validate_catalog(&catalog)?;
    let artifacts = ArtifactMap::load(&catalog)?;
    validate_routed_rows(&catalog, &policy, &artifacts)?;
    validate_no_stranded_dependents(&catalog, &artifacts)?;
    let projection = CatalogProjection::from_catalog_with_limits(&catalog, &artifacts, limits)
        .with_context(|| format!("project serving catalog {}", root.display()))?;
    Ok(CheckSummary {
        usage: projection.usage(),
        limits,
    })
}

/// Refuses a catalog in which a removal left an active identity without a version to depend on.
///
/// An active identity is stranded when one of its dependencies, of kind `normal` or `build` (an
/// optional or target-specific edge included, a dev-dependency excluded), routed to a package in
/// that package's home registry, has a version requirement that no active version of the package
/// matches while at least one removed version of it does. The dependency's home registry is
/// resolved as routing resolves it, but a version only counts for the package name the edge
/// writes: Cargo treats `foo_bar` and `foo-bar` as distinct packages. Only a removal can take away
/// every version that satisfied a requirement, so a requirement that no held version of its
/// package ever matched — a name the catalog holds no version of, or one no held version ever
/// satisfied — is not this rule's concern.
///
/// The whole catalog is reported at once, so the reviewer of a removal sees every dependent it
/// would break instead of resolving one refusal at a time. Each entry names the dependent's
/// registry, because two registries can hold the same dependent name and version.
///
/// # Errors
///
/// Returns an error naming every stranded identity, the package and requirement it cannot satisfy,
/// the removed versions that match, and the active versions there are.
pub fn validate_no_stranded_dependents(catalog: &Catalog, artifacts: &ArtifactMap) -> Result<()> {
    // A catalog without a tombstone holds nothing a removal could have taken away.
    if !catalog.approvals.iter().any(Approval::is_removed) {
        return Ok(());
    }
    let (active, removed) = catalog_versions(catalog);
    let mut stranded = stranded_dependents(catalog, artifacts, &active, &removed)?;
    if stranded.is_empty() {
        return Ok(());
    }
    stranded.sort_by(|left, right| left.sort_key().cmp(&right.sort_key()));
    // A row can name one package twice, under two aliases; the dependent is stranded once.
    stranded.dedup_by(|left, right| left.sort_key() == right.sort_key());
    bail!("{}", refusal(&stranded))
}

/// Every locked version of every package name the catalog holds, by registry and exact name.
///
/// The versions of one package are ascending.
type PackageVersions = BTreeMap<(String, String), Vec<Version>>;

/// One active identity whose dependency a removal left without a version to use.
#[derive(Debug)]
struct StrandedDependent<'a> {
    /// Registry of the stranded identity.
    registry: &'a str,
    /// Cargo name of the stranded identity.
    name: &'a str,
    /// Exact version of the stranded identity.
    version: &'a Version,
    /// Registry the unsatisfied dependency routes to.
    home: &'a str,
    /// Package the dependency names, qualified by `home` when that is another registry.
    package: String,
    /// The version requirement no active version of the package matches, as the row writes it.
    requirement: String,
    /// The requirement, parsed.
    parsed: VersionReq,
    /// Every removed version of the package, ascending.
    removed: &'a [Version],
    /// Every active version of the package, ascending.
    active: &'a [Version],
}

impl StrandedDependent<'_> {
    /// Returns the fields that order a report, so one removal's whole cost reads in a stable order.
    fn sort_key(&self) -> (&str, &str, &Version, &str, &str) {
        (
            self.registry,
            self.name,
            self.version,
            &self.package,
            &self.requirement,
        )
    }

    /// Returns the requirement and version lists this dependent cannot satisfy.
    fn tail(&self) -> String {
        format!(
            "{} {}, which only removed versions satisfy (removed: {}; active: {})",
            self.package,
            self.requirement,
            version_list(&matching(self.removed, &self.parsed)),
            version_list(self.active)
        )
    }
}

/// Returns the one refusal that names every stranded identity.
fn refusal(stranded: &[StrandedDependent<'_>]) -> String {
    // Dependents of one package repeat its version lists, so render each list once and reuse it.
    let mut tails = BTreeMap::<(&str, &str, &str), String>::new();
    let mut message = String::from("removal strands active dependents: ");
    for (index, dependent) in stranded.iter().enumerate() {
        if index > 0 {
            message.push_str("; ");
        }
        let tail = tails
            .entry((
                dependent.home,
                dependent.package.as_str(),
                dependent.requirement.as_str(),
            ))
            .or_insert_with(|| dependent.tail());
        write!(
            message,
            "{}/{} {} requires {tail}",
            dependent.registry, dependent.name, dependent.version
        )
        .expect("writing to a String cannot fail");
    }
    message
}

/// Returns the catalog's active and removed versions, by registry and exact package name.
fn catalog_versions(catalog: &Catalog) -> (PackageVersions, PackageVersions) {
    let mut active = PackageVersions::new();
    let mut removed = PackageVersions::new();
    for approval in &catalog.approvals {
        let versions = if approval.is_removed() {
            &mut removed
        } else {
            &mut active
        };
        versions
            .entry((approval.registry.clone(), approval.name.clone()))
            .or_default()
            .push(approval.version.clone());
    }
    for versions in active.values_mut().chain(removed.values_mut()) {
        versions.sort();
    }
    (active, removed)
}

/// Returns one entry for every dependency of an active identity that only a removed version meets.
fn stranded_dependents<'a>(
    catalog: &'a Catalog,
    artifacts: &ArtifactMap,
    active: &'a PackageVersions,
    removed: &'a PackageVersions,
) -> Result<Vec<StrandedDependent<'a>>> {
    // Only an edge whose exact package name holds a removed version somewhere can be stranded.
    let tombstoned = removed
        .keys()
        .map(|(_, name)| name.as_str())
        .collect::<BTreeSet<_>>();
    let mut stranded = Vec::new();
    for approval in catalog
        .approvals
        .iter()
        .filter(|approval| !approval.is_removed())
    {
        for dependency in index_dependencies(approval, artifacts)? {
            if dependency.kind == "dev" || !tombstoned.contains(dependency.package.as_str()) {
                continue;
            }
            let home = catalog
                .homes
                .resolve_dependency(&approval.registry, &dependency.package)?;
            let requirement = VersionReq::parse(&dependency.requirement).with_context(|| {
                format!(
                    "parse requirement {:?} of {} {}",
                    dependency.requirement, approval.name, approval.version
                )
            })?;
            let key = (home.registry.clone(), dependency.package.clone());
            let Some(removed_versions) = removed.get(&key) else {
                continue;
            };
            if !removed_versions
                .iter()
                .any(|version| requirement.matches(version))
            {
                continue;
            }
            let active_versions: &[Version] = active.get(&key).map_or(&[], Vec::as_slice);
            if active_versions
                .iter()
                .any(|version| requirement.matches(version))
            {
                continue;
            }
            stranded.push(StrandedDependent {
                registry: &approval.registry,
                name: &approval.name,
                version: &approval.version,
                home: &home.registry,
                package: if home.registry == approval.registry {
                    dependency.package.clone()
                } else {
                    format!("{}/{}", home.registry, dependency.package)
                },
                requirement: dependency.requirement.clone(),
                parsed: requirement,
                removed: removed_versions,
                active: active_versions,
            });
        }
    }
    Ok(stranded)
}

/// Returns the dependency edges of one locked identity's retained index row.
fn index_dependencies(approval: &Approval, artifacts: &ArtifactMap) -> Result<Vec<DependencyEdge>> {
    let artifact = artifacts
        .get(&approval.registry, &approval.name, &approval.version)
        .with_context(|| {
            format!(
                "verified artifact map lost {} {} in {}",
                approval.name, approval.version, approval.registry
            )
        })?;
    let row = fs::read(&artifact.index_record)
        .with_context(|| format!("read index row for {} {}", approval.name, approval.version))?;
    let record = IndexRecord::parse(&row)
        .with_context(|| format!("parse index row for {} {}", approval.name, approval.version))?;
    record.dependency_edges()
}

/// Returns the versions a requirement matches, in ascending order.
fn matching(versions: &[Version], requirement: &VersionReq) -> Vec<Version> {
    let mut matching = versions
        .iter()
        .filter(|version| requirement.matches(version))
        .cloned()
        .collect::<Vec<_>>();
    matching.sort();
    matching
}

/// Returns versions as a comma-separated list, or `none` when there are none.
fn version_list(versions: &[Version]) -> String {
    if versions.is_empty() {
        return String::from("none");
    }
    versions
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use anyhow::bail;
    use semver::Version;
    use serde_json::json;

    use super::*;
    use crate::artifact::sha256_bytes;
    use crate::download::{DOWNLOAD_CATALOG_FILE, DownloadCatalog, router_download_template};
    use crate::lock::{self, ResolvedPackage, Resolver};
    use crate::schema::{LockedSource, PackageState, load_lock, serialize_lock};
    use crate::update::UtcTimestamp;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn a_valid_catalog_passes_under_the_production_limits() {
        let temporary = TemporaryDirectory::new("pkgre-check-valid");
        let root = temporary.path().join("catalog");
        write_catalog(&root);
        reconcile(&root);

        let summary = check(&root).unwrap();

        let archive_bytes = fixture_archive("leaf-core", "1.0.0").len() as u64
            + fixture_archive("matrix-middle", "1.0.0").len() as u64;
        assert_eq!(summary.limits, ProjectionLimits::PRODUCTION);
        assert_eq!(summary.usage.approvals, 2);
        assert_eq!(summary.usage.archives, 2);
        assert_eq!(summary.usage.archive_bytes, archive_bytes);
        assert_eq!(
            summary.usage.snapshot_body_bytes,
            summary.usage.archive_bytes + summary.usage.inline_bytes
        );
        assert_eq!(summary.margins(), "");
    }

    #[test]
    fn a_stale_routed_row_hash_is_refused_exactly_as_lock_refuses_it() {
        let temporary = TemporaryDirectory::new("pkgre-check-stale-row");
        let root = temporary.path().join("catalog");
        write_catalog(&root);
        reconcile(&root);
        let lock_path = root.join("main.lock");
        let lock = fs::read_to_string(&lock_path).unwrap();
        fs::write(&lock_path, with_stale_index_row_hash(&lock)).unwrap();

        let failure = check(&root).unwrap_err();
        let lock_failure = lock::reconcile(&root).unwrap_err();

        assert!(
            format!("{failure:#}").starts_with("routed index-row hash mismatch for "),
            "{failure:#}"
        );
        assert_eq!(format!("{failure:#}"), format!("{lock_failure:#}"));
    }

    #[test]
    fn a_dependency_edge_outside_the_allowed_categories_is_refused() {
        let temporary = TemporaryDirectory::new("pkgre-check-forbidden-edge");
        let root = temporary.path().join("catalog");
        write_catalog(&root);
        reconcile(&root);
        let registry_path = root.join("main.toml");
        let registry = fs::read_to_string(&registry_path).unwrap();
        let reduced = registry.replace(
            "may-depend-on = [\"main/matrix\", \"main/general\"]",
            "may-depend-on = [\"main/matrix\"]",
        );
        assert_ne!(reduced, registry);
        fs::write(&registry_path, reduced).unwrap();

        let failure = check(&root).unwrap_err();

        assert!(
            format!("{failure:#}").contains("may not depend on leaf-core in main/general"),
            "{failure:#}"
        );
    }

    #[test]
    fn a_catalog_over_a_projection_limit_is_refused() {
        let temporary = TemporaryDirectory::new("pkgre-check-projection-limit");
        let root = temporary.path().join("catalog");
        write_catalog(&root);
        reconcile(&root);
        let limits = ProjectionLimits {
            max_archives: 1,
            ..ProjectionLimits::PRODUCTION
        };

        let failure = check_with_limits(&root, limits).unwrap_err();

        assert!(
            format!("{failure:#}").contains("retained archives 2 exceeds configured limit 1"),
            "{failure:#}"
        );
    }

    #[test]
    fn a_removal_keeps_its_archive_and_a_deleted_one_is_refused() {
        let temporary = TemporaryDirectory::new("pkgre-check-removal");
        let root = temporary.path().join("catalog");
        write_catalog_with_leaf_core_tags(&root, "[\"leaf-core/v1.0.0\", \"leaf-core/v1.0.1\"]");
        reconcile(&root);

        // Remove one version the way the catalog's removal workflow does.
        let declaration = root.join("main.toml");
        let declared = fs::read_to_string(&declaration).unwrap();
        let removed_tag = "\"leaf-core/v1.0.1\"";
        assert!(
            declared.contains(removed_tag),
            "fixture must declare {removed_tag}"
        );
        let edited = declared.replace(&format!(", {removed_tag}"), "");
        assert_ne!(edited, declared, "the removal must edit the declaration");
        fs::write(&declaration, edited).unwrap();
        reconcile(&root);

        let lock = crate::schema::load_lock(&root.join("main.lock")).unwrap();
        let removed = lock
            .packages
            .iter()
            .find(|package| package.name == "leaf-core" && package.version == Version::new(1, 0, 1))
            .expect("the removed identity stays locked")
            .clone();
        assert_eq!(removed.state, PackageState::Removed);
        let archive = root
            .join("objects/crates")
            .join(format!("{}.crate", removed.crate_sha256));
        assert!(
            archive.is_file(),
            "lock must keep the removed identity's retained archive"
        );

        let summary = check(&root).unwrap();
        assert_eq!(summary.usage.approvals, 3);
        assert_eq!(
            summary.usage.archives, 3,
            "a removed archive still counts against the projection limits"
        );

        fs::remove_file(&archive).unwrap();
        let failure = check(&root).unwrap_err();
        let rendered = format!("{failure:#}");
        assert!(
            rendered.contains("object set below")
                && rendered.contains(&removed.crate_sha256)
                && rendered.contains("missing="),
            "the refusal must name the missing archive: {rendered}"
        );
    }

    #[test]
    fn margins_report_every_limit_that_is_half_spent_and_no_other() {
        let limits = ProjectionLimits::PRODUCTION;
        let half = CheckSummary {
            usage: half_of(limits),
            limits,
        };
        assert_eq!(
            half.margins(),
            "approvals=5000/10000 routes=10000/20000 inline_body_bytes=8388608/16777216 \
             inline_bytes=67108864/134217728 archives=5000/10000 \
             archive_body_bytes=52428800/104857600 archive_bytes=268435456/536870912 \
             snapshot_body_bytes=268435456/536870912"
        );

        let below = CheckSummary {
            usage: just_below_half_of(limits),
            limits,
        };
        assert_eq!(below.margins(), "");

        let production = CheckSummary {
            usage: ProjectionUsage {
                approvals: 833,
                routes: 1508,
                inline_bytes: 2_085_191,
                archives: 833,
                archive_bytes: 138_448_077,
                snapshot_body_bytes: 140_533_268,
                ..ProjectionUsage::default()
            },
            limits,
        };
        assert_eq!(production.margins(), "");

        let many_archives = CheckSummary {
            usage: ProjectionUsage {
                archives: 5_000,
                ..ProjectionUsage::default()
            },
            limits,
        };
        assert_eq!(many_archives.margins(), "archives=5000/10000");
    }

    #[test]
    fn a_removal_that_strands_an_active_dependent_is_refused_exactly_as_lock_refuses_it() {
        const STRANDED: &str = "removal strands active dependents: main/matrix-middle 1.0.0 \
             requires leaf-core ^1.0.0, which only removed versions satisfy (removed: 1.0.0; \
             active: 2.0.0)";
        let temporary = TemporaryDirectory::new("pkgre-check-stranded-dependent");
        let root = temporary.path().join("catalog");
        write_stranding_catalog(&root);
        reconcile(&root);

        write_declared_catalog(
            &root,
            &publish("general", "leaf-core", &["leaf-core/v2.0.0"]),
            &publish("matrix", "matrix-middle", &["matrix-middle/v1.0.0"]),
        );
        let lock_failure = lock::reconcile(&root).unwrap_err();
        let refusal = format!("{lock_failure:#}");
        // `lock` frames a failure of its staged validation with that stage's own context.
        assert!(refusal.ends_with(STRANDED), "{refusal}");

        write_removal_tombstone(&root, "main", "leaf-core", "1.0.0");
        let failure = check(&root).unwrap_err();

        assert_eq!(format!("{failure:#}"), STRANDED);
    }

    #[test]
    fn a_removal_that_also_removes_the_stranded_dependent_is_accepted() {
        let temporary = TemporaryDirectory::new("pkgre-check-stranded-removed");
        let root = temporary.path().join("catalog");
        write_stranding_catalog(&root);
        reconcile(&root);

        write_declared_catalog(
            &root,
            &publish("general", "leaf-core", &["leaf-core/v2.0.0"]),
            &publish("matrix", "matrix-middle", &[]),
        );
        let summary = reconcile(&root);

        assert_eq!(summary.packages_removed, 2);
        check(&root).unwrap();
    }

    #[test]
    fn a_removal_whose_change_adds_a_matching_version_is_accepted() {
        let temporary = TemporaryDirectory::new("pkgre-check-stranded-replaced");
        let root = temporary.path().join("catalog");
        write_stranding_catalog(&root);
        reconcile(&root);

        write_declared_catalog(
            &root,
            &publish(
                "general",
                "leaf-core",
                &["leaf-core/v1.0.1", "leaf-core/v2.0.0"],
            ),
            &publish("matrix", "matrix-middle", &["matrix-middle/v1.0.0"]),
        );
        let summary = reconcile(&root);

        assert_eq!((summary.packages_added, summary.packages_removed), (1, 1));
        check(&root).unwrap();
    }

    #[test]
    fn a_dependency_another_active_version_matches_is_not_stranded() {
        let temporary = TemporaryDirectory::new("pkgre-check-stranded-active-match");
        let root = temporary.path().join("catalog");
        write_declared_catalog(
            &root,
            &publish(
                "general",
                "leaf-core",
                &["leaf-core/v1.0.0", "leaf-core/v1.0.1"],
            ),
            &publish("matrix", "matrix-middle", &["matrix-middle/v1.0.0"]),
        );
        reconcile(&root);

        write_declared_catalog(
            &root,
            &publish("general", "leaf-core", &["leaf-core/v1.0.1"]),
            &publish("matrix", "matrix-middle", &["matrix-middle/v1.0.0"]),
        );
        let summary = reconcile(&root);

        assert_eq!(summary.packages_removed, 1);
        check(&root).unwrap();
    }

    #[test]
    fn an_optional_dependency_stranded_by_a_removal_is_refused() {
        let temporary = TemporaryDirectory::new("pkgre-check-stranded-optional");
        let root = temporary.path().join("catalog");
        let edges = vec![(
            "matrix-middle",
            vec![FixtureDependency::normal("leaf-core", "^1.0.0").optional()],
        )];
        write_stranding_catalog(&root);
        reconcile_with(&root, &edges);

        write_declared_catalog(
            &root,
            &publish("general", "leaf-core", &["leaf-core/v2.0.0"]),
            &publish("matrix", "matrix-middle", &["matrix-middle/v1.0.0"]),
        );
        write_removal_tombstone(&root, "main", "leaf-core", "1.0.0");
        let failure = check(&root).unwrap_err();

        assert!(
            format!("{failure:#}").contains("matrix-middle 1.0.0 requires leaf-core ^1.0.0"),
            "{failure:#}"
        );
    }

    #[test]
    fn a_target_specific_build_dependency_stranded_by_a_removal_is_refused() {
        let temporary = TemporaryDirectory::new("pkgre-check-stranded-build");
        let root = temporary.path().join("catalog");
        let edges = vec![(
            "matrix-middle",
            vec![
                FixtureDependency::normal("leaf-core", "^1.0.0")
                    .kind("build")
                    .target("cfg(windows)"),
            ],
        )];
        write_stranding_catalog(&root);
        reconcile_with(&root, &edges);

        write_declared_catalog(
            &root,
            &publish("general", "leaf-core", &["leaf-core/v2.0.0"]),
            &publish("matrix", "matrix-middle", &["matrix-middle/v1.0.0"]),
        );
        write_removal_tombstone(&root, "main", "leaf-core", "1.0.0");
        let failure = check(&root).unwrap_err();

        assert!(
            format!("{failure:#}").contains("matrix-middle 1.0.0 requires leaf-core ^1.0.0"),
            "{failure:#}"
        );
    }

    #[test]
    fn a_dev_dependency_stranded_by_a_removal_is_accepted() {
        let temporary = TemporaryDirectory::new("pkgre-check-stranded-dev");
        let root = temporary.path().join("catalog");
        let edges = vec![(
            "matrix-middle",
            vec![FixtureDependency::normal("leaf-core", "^1.0.0").kind("dev")],
        )];
        write_stranding_catalog(&root);
        reconcile_with(&root, &edges);

        write_declared_catalog(
            &root,
            &publish("general", "leaf-core", &["leaf-core/v2.0.0"]),
            &publish("matrix", "matrix-middle", &["matrix-middle/v1.0.0"]),
        );
        let summary = reconcile_with(&root, &edges);

        assert_eq!(summary.packages_removed, 1);
        check(&root).unwrap();
    }

    #[test]
    fn a_dependency_on_a_reserved_name_with_no_version_is_not_stranded() {
        let temporary = TemporaryDirectory::new("pkgre-check-stranded-reserved");
        let root = temporary.path().join("catalog");
        let edges = vec![(
            "matrix-middle",
            vec![FixtureDependency::normal("reserved-name", "^1.0.0")],
        )];
        let general = format!(
            "{}\n[categories.general.mirror]\nreserved-name = []\n",
            publish("general", "leaf-core", &["leaf-core/v1.0.0"])
        );
        write_declared_catalog(
            &root,
            &general,
            &publish("matrix", "matrix-middle", &["matrix-middle/v1.0.0"]),
        );
        reconcile_with(&root, &edges);

        check(&root).unwrap();
    }

    #[test]
    fn every_stranded_dependent_is_named_in_one_refusal() {
        let temporary = TemporaryDirectory::new("pkgre-check-stranded-several");
        let root = temporary.path().join("catalog");
        let matrix = format!(
            "{}{}",
            publish("matrix", "matrix-middle", &["matrix-middle/v1.0.0"]),
            publish("matrix", "matrix-worker", &["matrix-worker/v1.0.0"]),
        );
        let edges = vec![
            (
                "matrix-middle",
                vec![FixtureDependency::normal("leaf-core", "^1.0.0")],
            ),
            (
                "matrix-worker",
                vec![FixtureDependency::normal("leaf-core", "^1.0.0")],
            ),
        ];
        write_declared_catalog(
            &root,
            &publish(
                "general",
                "leaf-core",
                &["leaf-core/v1.0.0", "leaf-core/v2.0.0"],
            ),
            &matrix,
        );
        reconcile_with(&root, &edges);

        write_declared_catalog(
            &root,
            &publish("general", "leaf-core", &["leaf-core/v2.0.0"]),
            &matrix,
        );
        write_removal_tombstone(&root, "main", "leaf-core", "1.0.0");
        let failure = check(&root).unwrap_err();
        let refusal = format!("{failure:#}");

        assert!(
            refusal.contains("matrix-middle 1.0.0 requires leaf-core ^1.0.0"),
            "{refusal}"
        );
        assert!(
            refusal.contains("matrix-worker 1.0.0 requires leaf-core ^1.0.0"),
            "{refusal}"
        );
        let middle = refusal.find("matrix-middle 1.0.0").unwrap();
        let worker = refusal.find("matrix-worker 1.0.0").unwrap();
        assert!(middle < worker, "{refusal}");
        assert_eq!(
            refusal.matches("removed: 1.0.0; active: 2.0.0").count(),
            2,
            "{refusal}"
        );
    }

    #[test]
    fn a_no_op_lock_refuses_an_already_stranded_catalog_exactly_as_check_refuses_it() {
        let temporary = TemporaryDirectory::new("pkgre-check-stranded-noop");
        let root = temporary.path().join("catalog");
        write_stranding_catalog(&root);
        reconcile(&root);
        strand_leaf_core(&root);

        let lock_failure = lock::reconcile(&root).unwrap_err();
        let failure = check(&root).unwrap_err();

        assert_eq!(format!("{lock_failure:#}"), format!("{failure:#}"));
        assert!(
            format!("{failure:#}").contains(
                "removal strands active dependents: main/matrix-middle 1.0.0 requires leaf-core \
                 ^1.0.0, which only removed versions satisfy (removed: 1.0.0; active: 2.0.0)"
            ),
            "{failure:#}"
        );
    }

    #[test]
    fn a_later_change_that_removes_a_stranded_dependent_is_accepted() {
        let temporary = TemporaryDirectory::new("pkgre-check-stranded-repair");
        let root = temporary.path().join("catalog");
        write_stranding_catalog(&root);
        reconcile(&root);
        strand_leaf_core(&root);

        write_declared_catalog(
            &root,
            &publish("general", "leaf-core", &["leaf-core/v2.0.0"]),
            &publish("matrix", "matrix-middle", &[]),
        );
        let summary = reconcile(&root);

        assert_eq!(summary.packages_removed, 1);
        check(&root).unwrap();
    }

    #[test]
    fn a_later_change_that_adds_a_version_which_matches_is_accepted() {
        let temporary = TemporaryDirectory::new("pkgre-check-stranded-repair-version");
        let root = temporary.path().join("catalog");
        write_stranding_catalog(&root);
        reconcile(&root);
        strand_leaf_core(&root);

        write_declared_catalog(
            &root,
            &publish(
                "general",
                "leaf-core",
                &["leaf-core/v1.5.0", "leaf-core/v2.0.0"],
            ),
            &publish("matrix", "matrix-middle", &["matrix-middle/v1.0.0"]),
        );
        let summary = reconcile(&root);

        assert_eq!(summary.packages_added, 1);
        check(&root).unwrap();
    }

    #[test]
    fn a_renamed_edge_is_judged_by_the_package_it_names() {
        let temporary = TemporaryDirectory::new("pkgre-check-stranded-renamed");
        let root = temporary.path().join("catalog");
        let edges = vec![(
            "matrix-middle",
            vec![FixtureDependency::normal("leaf-core", "^1.0.0").aliased("core-alias")],
        )];
        write_stranding_catalog(&root);
        reconcile_with(&root, &edges);
        strand_leaf_core(&root);
        let failure = check(&root).unwrap_err();
        let refusal = format!("{failure:#}");

        assert!(
            refusal.contains("main/matrix-middle 1.0.0 requires leaf-core ^1.0.0"),
            "{refusal}"
        );
        assert!(!refusal.contains("core-alias"), "{refusal}");
    }

    #[test]
    fn a_dependency_on_another_spelling_of_a_held_name_is_not_stranded() {
        let temporary = TemporaryDirectory::new("pkgre-check-stranded-spelling");
        let root = temporary.path().join("catalog");
        let edges = vec![(
            "consumer",
            vec![FixtureDependency::normal("foo_bar", "^1.0.0")],
        )];
        write_declared_catalog(
            &root,
            &publish("general", "foo-bar", &["foo-bar/v1.0.0"]),
            &publish("matrix", "consumer", &["consumer/v1.0.0"]),
        );
        reconcile_with(&root, &edges);

        write_declared_catalog(
            &root,
            &publish("general", "foo-bar", &[]),
            &publish("matrix", "consumer", &["consumer/v1.0.0"]),
        );
        let summary = reconcile_with(&root, &edges);

        assert_eq!(summary.packages_removed, 1);
        check(&root).unwrap();
    }

    #[test]
    fn every_stranded_edge_is_reported_in_sorted_order() {
        let temporary = TemporaryDirectory::new("pkgre-check-stranded-sorted");
        let root = temporary.path().join("catalog");
        let edges = vec![(
            "consumer",
            vec![
                FixtureDependency::normal("zeta", "^1.0.0"),
                FixtureDependency::normal("alpha", "^1.0.0"),
            ],
        )];
        write_declared_catalog(
            &root,
            &format!(
                "{}{}",
                publish("general", "zeta", &["zeta/v1.0.0"]),
                publish("general", "alpha", &["alpha/v1.0.0"]),
            ),
            &publish("matrix", "consumer", &["consumer/v1.0.0"]),
        );
        reconcile_with(&root, &edges);

        write_declared_catalog(
            &root,
            &format!(
                "{}{}",
                publish("general", "zeta", &[]),
                publish("general", "alpha", &[]),
            ),
            &publish("matrix", "consumer", &["consumer/v1.0.0"]),
        );
        write_removal_tombstone(&root, "main", "zeta", "1.0.0");
        write_removal_tombstone(&root, "main", "alpha", "1.0.0");
        let failure = check(&root).unwrap_err();
        let refusal = format!("{failure:#}");

        let alpha = refusal.find("requires alpha ^1.0.0").unwrap();
        let zeta = refusal.find("requires zeta ^1.0.0").unwrap();
        assert!(alpha < zeta, "{refusal}");
    }

    #[test]
    fn each_stranded_dependent_names_its_registry() {
        let temporary = TemporaryDirectory::new("pkgre-check-stranded-registries");
        let root = temporary.path().join("catalog");
        let edges = vec![
            (
                "consumer",
                vec![FixtureDependency::normal("leaf-core", "^1.0.0")],
            ),
            (
                "cross",
                vec![FixtureDependency::normal("foo-bar", "^1.0.0")],
            ),
        ];
        write_two_registry_catalog(&root, &["leaf-core/v1.0.0"], &["foo-bar/v1.0.0"]);
        reconcile_with(&root, &edges);

        write_two_registry_catalog(&root, &[], &["foo-bar/v1.0.0"]);
        write_removal_tombstone(&root, "main", "leaf-core", "1.0.0");
        write_removal_tombstone(&root, "secondary", "leaf-core", "1.0.0");
        let failure = check(&root).unwrap_err();
        let refusal = format!("{failure:#}");

        let main = refusal
            .find("main/consumer 1.0.0 requires leaf-core ^1.0.0")
            .expect("the refusal names main's consumer");
        let secondary = refusal
            .find("secondary/consumer 1.0.0 requires leaf-core ^1.0.0")
            .expect("the refusal names secondary's consumer");
        assert!(main < secondary, "{refusal}");
        assert_eq!(
            refusal
                .matches("consumer 1.0.0 requires leaf-core ^1.0.0")
                .count(),
            2,
            "{refusal}"
        );
        assert!(!refusal.contains("cross 1.0.0 requires"), "{refusal}");
    }

    #[test]
    fn a_dependency_from_another_registry_names_its_home() {
        let temporary = TemporaryDirectory::new("pkgre-check-stranded-cross");
        let root = temporary.path().join("catalog");
        let edges = vec![
            (
                "consumer",
                vec![FixtureDependency::normal("leaf-core", "^1.0.0")],
            ),
            (
                "cross",
                vec![FixtureDependency::normal("foo-bar", "^1.0.0")],
            ),
        ];
        write_two_registry_catalog(&root, &["leaf-core/v1.0.0"], &["foo-bar/v1.0.0"]);
        reconcile_with(&root, &edges);

        write_two_registry_catalog(&root, &["leaf-core/v1.0.0"], &[]);
        write_removal_tombstone(&root, "main", "foo-bar", "1.0.0");
        let failure = check(&root).unwrap_err();
        let refusal = format!("{failure:#}");

        assert!(
            refusal
                .contains("secondary/cross 1.0.0 requires main/foo-bar ^1.0.0, which only removed"),
            "{refusal}"
        );
        assert!(!refusal.contains("consumer 1.0.0 requires"), "{refusal}");
    }

    fn half_of(limits: ProjectionLimits) -> ProjectionUsage {
        ProjectionUsage {
            approvals: limits.max_approvals / 2,
            routes: limits.max_routes / 2,
            inline_body_bytes: limits.max_inline_body_bytes / 2,
            inline_bytes: limits.max_inline_bytes / 2,
            archives: limits.max_archives / 2,
            archive_body_bytes: limits.max_archive_body_bytes / 2,
            archive_bytes: limits.max_archive_bytes / 2,
            snapshot_body_bytes: limits.max_snapshot_body_bytes / 2,
        }
    }

    fn just_below_half_of(limits: ProjectionLimits) -> ProjectionUsage {
        let half = half_of(limits);
        ProjectionUsage {
            approvals: half.approvals - 1,
            routes: half.routes - 1,
            inline_body_bytes: half.inline_body_bytes - 1,
            inline_bytes: half.inline_bytes - 1,
            archives: half.archives - 1,
            archive_body_bytes: half.archive_body_bytes - 1,
            archive_bytes: half.archive_bytes - 1,
            snapshot_body_bytes: half.snapshot_body_bytes - 1,
        }
    }

    /// Returns the exact archive bytes the fixture resolver produces for one identity.
    fn fixture_archive(package_name: &str, version: &str) -> Vec<u8> {
        format!("fixture archive for {package_name} {version}\n").into_bytes()
    }

    /// Writes one schema-5 catalog whose two Git-tag packages form a permitted dependency edge.
    fn write_catalog(root: &Path) {
        write_catalog_with_leaf_core_tags(root, "[\"leaf-core/v1.0.0\"]");
    }

    /// Writes the same catalog with an explicit `leaf-core` tag array, rendered as TOML text.
    fn write_catalog_with_leaf_core_tags(root: &Path, leaf_core_tags: &str) {
        write_declared_catalog(
            root,
            &publish_tags("general", "leaf-core", leaf_core_tags),
            &publish("matrix", "matrix-middle", &["matrix-middle/v1.0.0"]),
        );
    }

    /// Writes the catalog the stranding tests remove `leaf-core` 1.0.0 from: `leaf-core` 1.0.0
    /// and 2.0.0 are declared, and `matrix-middle` 1.0.0 needs `leaf-core` `^1.0.0`.
    fn write_stranding_catalog(root: &Path) {
        write_declared_catalog(
            root,
            &publish(
                "general",
                "leaf-core",
                &["leaf-core/v1.0.0", "leaf-core/v2.0.0"],
            ),
            &publish("matrix", "matrix-middle", &["matrix-middle/v1.0.0"]),
        );
    }

    /// Leaves the stranding catalog as a removal of `leaf-core` 1.0.0 strands it: the declaration
    /// no longer lists that tag and the generated lock records its tombstone.
    fn strand_leaf_core(root: &Path) {
        write_declared_catalog(
            root,
            &publish("general", "leaf-core", &["leaf-core/v2.0.0"]),
            &publish("matrix", "matrix-middle", &["matrix-middle/v1.0.0"]),
        );
        write_removal_tombstone(root, "main", "leaf-core", "1.0.0");
    }

    /// Writes one schema-5 catalog whose two categories hold the given declarations.
    fn write_declared_catalog(root: &Path, general: &str, matrix: &str) {
        fs::create_dir_all(root).unwrap();
        let index = crate::policy::canonical_registry_index("main");
        let download = router_download_template("main");
        let registry = format!(
            "schema = 5\n\n[registry]\nname = \"main\"\nindex = {index:?}\n\
             download = {download:?}\naudience = \"public\"\ncargo-version = \"1.95.0\"\n\n\
             [categories.general]\nmay-depend-on = [\"main/general\"]\n\n\
             {general}\n[categories.matrix]\n\
             may-depend-on = [\"main/matrix\", \"main/general\"]\n\n\
             {matrix}\n"
        );
        fs::write(root.join("main.toml"), registry).unwrap();
    }

    /// Writes one registry file whose single general category holds the given declarations.
    fn write_registry_catalog(root: &Path, registry: &str, may_depend_on: &[&str], general: &str) {
        fs::create_dir_all(root).unwrap();
        let index = crate::policy::canonical_registry_index(registry);
        let download = router_download_template(registry);
        let rules = may_depend_on
            .iter()
            .map(|rule| format!("{rule:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        let text = format!(
            "schema = 5\n\n[registry]\nname = {registry:?}\nindex = {index:?}\n\
             download = {download:?}\naudience = \"public\"\ncargo-version = \"1.95.0\"\n\n\
             [categories.general]\nmay-depend-on = [{rules}]\n\n{general}"
        );
        fs::write(root.join(format!("{registry}.toml")), text).unwrap();
    }

    /// Writes two registries that each hold `consumer` and one version of `leaf-core`, and which
    /// `main` also gives a `foo-bar` for the cross-registry tests.
    fn write_two_registry_catalog(root: &Path, leaf_core: &[&str], foo_bar: &[&str]) {
        write_registry_catalog(
            root,
            "main",
            &["main/general"],
            &format!(
                "{}{}{}",
                publish("general", "leaf-core", leaf_core),
                publish("general", "foo-bar", foo_bar),
                publish("general", "consumer", &["consumer/v1.0.0"]),
            ),
        );
        write_registry_catalog(
            root,
            "secondary",
            &["secondary/general", "main/general"],
            &format!(
                "{}{}{}",
                publish("general", "leaf-core", leaf_core),
                publish("general", "consumer", &["consumer/v1.0.0"]),
                publish("general", "cross", &["cross/v1.0.0"]),
            ),
        );
    }

    /// Returns the declaration of one Git-tag package in one category.
    fn publish(category: &str, name: &str, tags: &[&str]) -> String {
        let tags = tags
            .iter()
            .map(|tag| format!("{tag:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        publish_tags(category, name, &format!("[{tags}]"))
    }

    /// Returns the declaration of one Git-tag package whose `tags` array is already rendered.
    fn publish_tags(category: &str, name: &str, tags: &str) -> String {
        format!(
            "[categories.{category}.publish.{name}]\n\
             git = \"https://github.com/pkgre/{name}\"\ntags = {tags}\n"
        )
    }

    /// Reconciles the written declarations into generated locks and objects without a network.
    fn reconcile(root: &Path) -> lock::ReconcileSummary {
        reconcile_with(root, &default_edges())
    }

    /// Reconciles with a resolver whose package rows carry the given dependency edges.
    fn reconcile_with(
        root: &Path,
        edges: &[(&'static str, Vec<FixtureDependency>)],
    ) -> lock::ReconcileSummary {
        lock::reconcile_admitted_with(root, &[], &FixtureResolver { edges }).unwrap()
    }

    /// The edge every fixture row carries unless its test names others.
    fn default_edges() -> Vec<(&'static str, Vec<FixtureDependency>)> {
        vec![(
            "matrix-middle",
            vec![FixtureDependency::normal("leaf-core", "^1.0.0")],
        )]
    }

    /// Writes the tombstone a removal produces, for the tests whose refusal keeps `lock` from
    /// writing it: the declaration already dropped the tag, the generated lock of one registry
    /// records `removed`, its retained archive stays, and the download catalog is regenerated.
    fn write_removal_tombstone(root: &Path, registry: &str, package: &str, version: &str) {
        let lock_path = root.join(format!("{registry}.lock"));
        let mut lock = load_lock(&lock_path).unwrap();
        let version = Version::parse(version).unwrap();
        let Some(locked) = lock
            .packages
            .iter_mut()
            .find(|locked| locked.name == package && locked.version == version)
        else {
            panic!("the fixture does not lock {registry}/{package} {version}");
        };
        assert_eq!(locked.state, PackageState::Active);
        assert!(matches!(&locked.source, LockedSource::GitTag { .. }));
        locked.state = PackageState::Removed;
        fs::write(&lock_path, serialize_lock(&lock).unwrap()).unwrap();
        let inputs = crate::schema::load_registry_inputs(root).unwrap();
        let catalog = crate::schema::catalog_from_inputs(root, &inputs).unwrap();
        let downloads = DownloadCatalog::from_catalog(&catalog)
            .canonical_bytes()
            .unwrap();
        fs::write(root.join(DOWNLOAD_CATALOG_FILE), downloads).unwrap();
    }

    /// Replaces the first locked routed-row hash with a different valid digest.
    fn with_stale_index_row_hash(lock: &str) -> String {
        const KEY: &str = "index-row-sha256 = \"";
        let start = lock.find(KEY).unwrap() + KEY.len();
        let digest = &lock[start..start + 64];
        let mut stale = digest.to_owned();
        stale.replace_range(..1, if digest.starts_with('0') { "1" } else { "0" });
        format!("{}{stale}{}", &lock[..start], &lock[start + 64..])
    }

    /// One dependency edge that a fixture package's retained index row carries.
    #[derive(Clone, Copy)]
    struct FixtureDependency {
        /// Dependency alias the manifest uses.
        alias: &'static str,
        /// Package the edge depends on, as Cargo's rename handling resolves it.
        package: &'static str,
        /// Version requirement text.
        requirement: &'static str,
        /// Cargo dependency kind: `normal`, `build`, or `dev`.
        kind: &'static str,
        /// Whether the edge is optional.
        optional: bool,
        /// Optional target expression.
        target: Option<&'static str>,
    }

    impl FixtureDependency {
        /// Returns a required `normal` edge on one package, under its own name.
        fn normal(package: &'static str, requirement: &'static str) -> Self {
            Self {
                alias: package,
                package,
                requirement,
                kind: "normal",
                optional: false,
                target: None,
            }
        }

        /// Returns the same edge under another alias, as a renamed dependency writes it.
        fn aliased(mut self, alias: &'static str) -> Self {
            self.alias = alias;
            self
        }

        /// Returns the same edge of another kind.
        fn kind(mut self, kind: &'static str) -> Self {
            self.kind = kind;
            self
        }

        /// Returns the same edge as optional.
        fn optional(mut self) -> Self {
            self.optional = true;
            self
        }

        /// Returns the same edge for one target only.
        fn target(mut self, target: &'static str) -> Self {
            self.target = Some(target);
            self
        }
    }

    /// Resolves every declared Git tag to a small synthetic package and archive.
    struct FixtureResolver<'edges> {
        /// Dependency edges keyed by the name of the package whose row carries them.
        edges: &'edges [(&'static str, Vec<FixtureDependency>)],
    }

    impl Resolver for FixtureResolver<'_> {
        fn resolve_mirror(&self, _: &str, _: &Version) -> Result<ResolvedPackage> {
            bail!("fixture resolves no crates.io identities")
        }

        fn resolve_git_tag_group(
            &self,
            repository: &str,
            tag: &str,
            packages: &[&str],
            _published: &[crate::package::PublishedPackage<'_>],
            cargo_version: &Version,
            _native: Option<&crate::package::NativeCatalog<'_>>,
        ) -> Result<Vec<ResolvedPackage>> {
            let version = Version::parse(
                tag.rsplit('/')
                    .next()
                    .expect("validated tag is nonempty")
                    .trim_start_matches('v'),
            )?;
            let mut resolved = Vec::with_capacity(packages.len());
            for package_name in packages {
                let archive_bytes = fixture_archive(package_name, &version.to_string());
                let mut source_row_bytes = serde_json::to_vec(&json!({
                    "name": package_name,
                    "vers": version.to_string(),
                    "deps": fixture_dependencies(self.edges, package_name),
                    "cksum": sha256_bytes(&archive_bytes),
                    "features": {},
                    "yanked": false,
                }))?;
                source_row_bytes.push(b'\n');
                resolved.push(ResolvedPackage {
                    name: (*package_name).to_owned(),
                    version: version.clone(),
                    archive_bytes,
                    source_row_bytes,
                    published_at: Some(UtcTimestamp::parse("2026-01-01T00:00:00Z")?),
                    source: LockedSource::GitTag {
                        git: repository.to_owned(),
                        tag: tag.to_owned(),
                        tag_oid: "0".repeat(40),
                        commit: "1".repeat(40),
                        package: (*package_name).to_owned(),
                        path: PathBuf::from("."),
                        cargo_version: cargo_version.clone(),
                    },
                });
            }
            Ok(resolved)
        }
    }

    /// Returns the dependency edges of one fixture package's index row.
    fn fixture_dependencies(
        edges: &[(&'static str, Vec<FixtureDependency>)],
        package_name: &str,
    ) -> Vec<serde_json::Value> {
        edges
            .iter()
            .find(|(name, _)| *name == package_name)
            .map_or_else(Vec::new, |(_, dependencies)| {
                dependencies
                    .iter()
                    .map(|dependency| {
                        json!({
                            "name": dependency.alias,
                            "req": dependency.requirement,
                            "features": [],
                            "optional": dependency.optional,
                            "default_features": true,
                            "target": dependency.target,
                            "kind": dependency.kind,
                            "registry": null,
                            "package": dependency.package,
                        })
                    })
                    .collect()
            })
    }

    struct TemporaryDirectory {
        path: PathBuf,
    }

    impl TemporaryDirectory {
        fn new(prefix: &str) -> Self {
            let sequence = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("{prefix}-{}-{sequence}", std::process::id()));
            match fs::remove_dir_all(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => panic!("remove stale test directory: {error}"),
            }
            fs::create_dir(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TemporaryDirectory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.path).unwrap();
        }
    }
}

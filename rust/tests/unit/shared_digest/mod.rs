//! A two-registry catalog whose two mirror identities share one archive object.
//!
//! `main` declares the delivery the caller chooses, `staging` always declares retained
//! delivery, and both declare the same mirror name and version, which one resolver
//! gives the same bytes, so both download routes name one content-addressed object.
//! Removal states are reached by dropping the declared version from either registry
//! and reconciling again, exactly as `lock` does.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use semver::Version;

use crate::download::router_download_template;
use crate::lock::{ResolvedPackage, Resolver, reconcile_direct_with};
use crate::policy::canonical_registry_index;
use crate::schema::{Catalog, LockedSource};
use crate::update::time::UtcTimestamp;

/// The mirror package both registries declare.
pub const PACKAGE: &str = "shared-archive";
/// The one version both registries declare.
pub const VERSION: &str = "1.0.0";
/// The registry whose delivery the caller chooses.
pub const MAIN: &str = "main";
/// The registry that always declares retained delivery.
pub const STAGING: &str = "staging";
/// Publication time of the one synthetic crates.io source row.
const PUBLISHED_AT: &str = "2026-01-01T00:00:00Z";

/// Builds the catalog below `parent` and returns its root.
///
/// `main_delivery` is `main`'s delivery declaration verbatim; `None` leaves the default
/// redirect delivery.
#[must_use]
pub fn build(parent: &Path, main_delivery: Option<&str>) -> PathBuf {
    let root = parent.join("catalog");
    fs::create_dir_all(&root).unwrap();
    write_registry(&root, MAIN, main_delivery, true);
    write_registry(&root, STAGING, Some("retained"), true);
    reconcile_direct_with(&root, &FixtureResolver).unwrap();
    root
}

/// Returns the digest of the one archive the fixture's resolver produces.
#[must_use]
pub fn digest() -> String {
    crate::artifact::sha256_bytes(&archive())
}

/// Returns the archive bytes the fixture's resolver produces.
#[must_use]
pub fn archive() -> Vec<u8> {
    format!("shared-digest fixture archive for {PACKAGE} {VERSION}\n").into_bytes()
}

/// Returns the path of the one retained object in a fixture catalog.
#[must_use]
pub fn object(root: &Path) -> PathBuf {
    root.join("objects/crates")
        .join(format!("{}.crate", digest()))
}

/// Drops the fixture's version from the declarations of `registries` and reconciles again.
pub fn remove(root: &Path, registries: &[&str]) {
    for name in registries {
        let path = root.join(format!("{name}.toml"));
        let text = fs::read_to_string(&path).unwrap();
        let declared = format!("{PACKAGE} = [\"{VERSION}\"]");
        assert!(
            text.contains(&declared),
            "{name} must declare {PACKAGE} {VERSION}"
        );
        fs::write(&path, text.replace(&declared, &format!("{PACKAGE} = []"))).unwrap();
    }
    reconcile_direct_with(root, &FixtureResolver).unwrap();
}

/// Returns the loaded route table of one fixture catalog.
#[must_use]
pub fn downloads(root: &Path) -> crate::download::DownloadCatalog {
    crate::download::DownloadCatalog::load_from_root(root).unwrap()
}

/// Returns the loaded catalog of one fixture catalog.
#[must_use]
pub fn catalog(root: &Path) -> Catalog {
    Catalog::load(root).unwrap()
}

/// Writes one registry that declares the fixture's one mirror name.
fn write_registry(root: &Path, name: &str, delivery: Option<&str>, declared: bool) {
    let index = canonical_registry_index(name);
    let download = router_download_template(name);
    let delivery = delivery
        .map(|value| format!("delivery = {value:?}\n"))
        .unwrap_or_default();
    let versions = if declared {
        format!("[\"{VERSION}\"]")
    } else {
        "[]".to_owned()
    };
    fs::write(
        root.join(format!("{name}.toml")),
        format!(
            "schema = 5\n\n[registry]\nname = {name:?}\nindex = {index:?}\n\
             download = {download:?}\naudience = \"public\"\n{delivery}cargo-version = \"1.95.0\"\n\n\
             [categories.general]\nmay-depend-on = [\"{name}/general\"]\n\n\
             [categories.general.mirror]\n{PACKAGE} = {versions}\n"
        ),
    )
    .unwrap();
}

/// Resolves the fixture's one mirror identity to one synthetic archive and row.
struct FixtureResolver;

impl Resolver for FixtureResolver {
    fn resolve_mirror(&self, name: &str, version: &Version) -> Result<ResolvedPackage> {
        assert_eq!(name, PACKAGE, "the fixture resolves one package");
        assert_eq!(
            version.to_string(),
            VERSION,
            "the fixture resolves one version"
        );
        let archive_bytes = archive();
        let mut source_row_bytes = serde_json::to_vec(&serde_json::json!({
            "name": name,
            "vers": version.to_string(),
            "deps": [],
            "cksum": crate::artifact::sha256_bytes(&archive_bytes),
            "features": {},
            "yanked": false,
            "pubtime": PUBLISHED_AT,
        }))?;
        source_row_bytes.push(b'\n');
        Ok(ResolvedPackage {
            name: name.to_owned(),
            version: version.clone(),
            archive_bytes,
            source_row_bytes,
            published_at: Some(UtcTimestamp::parse(PUBLISHED_AT)?),
            source: LockedSource::CratesIo {},
        })
    }

    fn resolve_git_tag_group(
        &self,
        _: &str,
        _: &str,
        _: &[&str],
        _: &[crate::package::PublishedPackage<'_>],
        _: &Version,
        _: Option<&crate::package::NativeCatalog<'_>>,
    ) -> Result<Vec<ResolvedPackage>> {
        bail!("the shared-digest fixture resolves no Git tags")
    }
}

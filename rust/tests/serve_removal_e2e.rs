//! Integration tests of the serving snapshot of a removed retained identity.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pkgre_rust::http_response::{ApplicationResponse, evaluate_request};
use pkgre_rust::projection::{FirstPartyOrigin, ProjectionLimits};
use pkgre_rust::serve::{DeliveryMode, build_snapshot};

#[allow(dead_code)]
mod support;

use support::{locked_field, retained_catalog, run_lock};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// The first-party origin the redirect-mode snapshots resolve their `Location` against.
const FIRST_PARTY_ORIGIN: &str = "https://rust.pkg.re";

/// Removes one Git tag from a retained catalog the way the catalog's removal workflow does.
///
/// Returns the catalog root and the archive checksum of the removed identity.
fn removed_catalog(parent: &Path) -> (PathBuf, String) {
    let catalog = retained_catalog(parent, "retained");
    let declaration = catalog.join("main.toml");
    let declared = fs::read_to_string(&declaration).unwrap();
    let removed_tag = "\"indexer/v0.3.0\"";
    assert!(
        declared.contains(removed_tag),
        "fixture must declare {removed_tag}"
    );
    let edited = declared.replace(&format!(", {removed_tag}"), "");
    assert_ne!(edited, declared, "the removal must edit the declaration");
    fs::write(&declaration, edited).unwrap();
    run_lock(&catalog);
    let archive = locked_field(
        &fs::read_to_string(catalog.join("main.lock")).unwrap(),
        "pkgre-indexer",
        "0.3.0",
        "crate-sha256",
    );
    (catalog, archive)
}

/// Returns the object bytes of one content-addressed archive in a catalog.
fn archive_bytes(catalog: &Path, archive: &str) -> Vec<u8> {
    let path = catalog
        .join("objects/crates")
        .join(format!("{archive}.crate"));
    fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

/// Returns the archived checksum the lock records for one active version.
fn locked_archive(catalog: &Path, version: &str) -> String {
    locked_field(
        &fs::read_to_string(catalog.join("main.lock")).unwrap(),
        "pkgre-indexer",
        version,
        "crate-sha256",
    )
}

/// Returns the value of one response header, if the response carries it.
fn header<'a>(response: &'a ApplicationResponse, name: &str) -> Option<&'a str> {
    response
        .headers()
        .iter()
        .find(|header| header.name() == name)
        .map(pkgre_rust::http_response::ResponseHeader::value)
}

#[test]
fn body_mode_serves_a_removed_identitys_archive_from_the_catalog() {
    let temporary = TemporaryDirectory::new("pkgre-serve-removal-body");
    let (catalog, archive) = removed_catalog(temporary.path());
    let bytes = archive_bytes(&catalog, &archive);
    let store = temporary.path().join("store");
    fs::create_dir(&store).unwrap();

    let snapshot = build_snapshot(
        &catalog,
        DeliveryMode::Body,
        Some(&store),
        None,
        ProjectionLimits::PRODUCTION,
    )
    .unwrap();
    assert_eq!(snapshot.mode, DeliveryMode::Body);
    assert_eq!(snapshot.counts(), (4, 6, 0));

    // The removed identity's route serves its archive, and so does its object route.
    let route = format!("/v1/main/pkgre-indexer/0.3.0/{archive}");
    let response = evaluate_request(route.as_bytes(), "GET", &[], &snapshot.routes);
    assert_eq!(response.status(), 200, "{route}");
    assert_eq!(response.body(), Some(bytes.as_slice()), "{route}");
    let object = format!("/crates/{archive}.crate");
    let response = evaluate_request(object.as_bytes(), "GET", &[], &snapshot.routes);
    assert_eq!(response.status(), 200, "{object}");
    assert_eq!(response.body(), Some(bytes.as_slice()), "{object}");

    // The two active versions keep their own routes and bodies, byte for byte.
    for version in ["0.1.1", "0.2.0"] {
        let kept = locked_archive(&catalog, version);
        let kept_bytes = archive_bytes(&catalog, &kept);
        let route = format!("/v1/main/pkgre-indexer/{version}/{kept}");
        let response = evaluate_request(route.as_bytes(), "GET", &[], &snapshot.routes);
        assert_eq!(response.status(), 200, "{route}");
        assert_eq!(response.body(), Some(kept_bytes.as_slice()), "{route}");
        let object = format!("/crates/{kept}.crate");
        let response = evaluate_request(object.as_bytes(), "GET", &[], &snapshot.routes);
        assert_eq!(response.status(), 200, "{object}");
        assert_eq!(response.body(), Some(kept_bytes.as_slice()), "{object}");
    }

    // Nothing was read from, or written to, the empty archive store.
    assert_eq!(fs::read_dir(&store).unwrap().count(), 0);
}

#[test]
fn redirect_mode_points_a_removed_identitys_route_at_its_first_party_object() {
    let temporary = TemporaryDirectory::new("pkgre-serve-removal-redirect");
    let (catalog, archive) = removed_catalog(temporary.path());
    let bytes = archive_bytes(&catalog, &archive);
    let origin = FirstPartyOrigin::parse(FIRST_PARTY_ORIGIN).unwrap();

    let snapshot = build_snapshot(
        &catalog,
        DeliveryMode::Redirect,
        None,
        Some(&origin),
        ProjectionLimits::PRODUCTION,
    )
    .unwrap();
    assert_eq!(snapshot.mode, DeliveryMode::Redirect);
    assert_eq!(snapshot.counts(), (4, 3, 3));

    // The removed identity's route still redirects, and its target answers with the bytes.
    let route = format!("/v1/main/pkgre-indexer/0.3.0/{archive}");
    let response = evaluate_request(route.as_bytes(), "GET", &[], &snapshot.routes);
    assert_eq!(response.status(), 302, "{route}");
    let object = format!("/crates/{archive}.crate");
    let expected = format!("{FIRST_PARTY_ORIGIN}{object}");
    assert_eq!(
        header(&response, "Location"),
        Some(expected.as_str()),
        "{route}"
    );
    let response = evaluate_request(object.as_bytes(), "GET", &[], &snapshot.routes);
    assert_eq!(response.status(), 200, "{object}");
    assert_eq!(response.body(), Some(bytes.as_slice()), "{object}");

    // The two active versions keep their own redirects and objects.
    for version in ["0.1.1", "0.2.0"] {
        let kept = locked_archive(&catalog, version);
        let kept_bytes = archive_bytes(&catalog, &kept);
        let route = format!("/v1/main/pkgre-indexer/{version}/{kept}");
        let response = evaluate_request(route.as_bytes(), "GET", &[], &snapshot.routes);
        assert_eq!(response.status(), 302, "{route}");
        let object = format!("/crates/{kept}.crate");
        let expected = format!("{FIRST_PARTY_ORIGIN}{object}");
        assert_eq!(
            header(&response, "Location"),
            Some(expected.as_str()),
            "{route}"
        );
        let response = evaluate_request(object.as_bytes(), "GET", &[], &snapshot.routes);
        assert_eq!(response.status(), 200, "{object}");
        assert_eq!(response.body(), Some(kept_bytes.as_slice()), "{object}");
    }
}

struct TemporaryDirectory(PathBuf);

impl TemporaryDirectory {
    fn new(label: &str) -> Self {
        let sequence = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{label}-{}-{sequence}", std::process::id()));
        match fs::remove_dir_all(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => panic!("failed to remove stale temporary directory: {error}"),
        }
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

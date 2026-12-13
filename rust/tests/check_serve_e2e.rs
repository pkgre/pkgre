//! Integration tests of `pkgre-rust check-serve`, which run the binary on frozen catalogs.

use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

#[allow(dead_code)]
mod support;

use support::{extract_fixture, locked_field, retained_catalog};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn command() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pkgre-rust"))
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Returns the failure message the binary logs for one unsuccessful run.
fn failure_message(output: &Output) -> String {
    let error = stderr(output);
    assert!(!output.status.success(), "{error}");
    error
        .lines()
        .find_map(|line| {
            line.split_once("error=")
                .map(|(_, message)| message.to_owned())
        })
        .unwrap_or_else(|| panic!("no logged failure in {error}"))
}

#[test]
fn a_retained_catalog_builds_the_body_mode_snapshot_with_an_empty_archive_store() {
    let temporary = TemporaryDirectory::new("pkgre-check-serve-body");
    let catalog = retained_catalog(temporary.path(), "retained");
    let store = temporary.path().join("store");
    fs::create_dir(&store).unwrap();

    let output = command()
        .arg("check-serve")
        .arg(&catalog)
        .arg("--delivery=body")
        .arg(format!("--archive-store={}", store.display()))
        .output()
        .unwrap();

    let log = stderr(&output);
    assert!(output.status.success(), "{log}");
    // Every route the catalog advertises is retained, so body delivery converts all three
    // first-party redirects into bodies this origin serves and no archive comes from the store.
    assert!(
        log.contains(
            "catalog builds a valid serving snapshot mode=\"body\" inline_routes=4 \
             archive_routes=6 redirect_routes=0 routes=10"
        ),
        "{log}"
    );
}

#[test]
fn a_retained_catalog_builds_the_redirect_mode_snapshot_with_a_first_party_origin() {
    let temporary = TemporaryDirectory::new("pkgre-check-serve-redirect");
    let catalog = retained_catalog(temporary.path(), "retained");

    let output = command()
        .arg("check-serve")
        .arg(&catalog)
        .arg("--delivery=redirect")
        .arg("--first-party-origin=https://rust.pkg.re")
        .output()
        .unwrap();

    let log = stderr(&output);
    assert!(output.status.success(), "{log}");
    assert!(
        log.contains(
            "catalog builds a valid serving snapshot mode=\"redirect\" inline_routes=4 \
             archive_routes=3 redirect_routes=3 routes=10"
        ),
        "{log}"
    );
}

#[test]
fn each_delivery_mode_fails_as_the_service_does_without_its_required_option() {
    let temporary = TemporaryDirectory::new("pkgre-check-serve-missing-option");
    // Body delivery refuses a missing store, and redirect delivery a missing first-party origin,
    // before any catalog work, so what the catalog contains cannot change these two refusals.
    let catalog = extract_fixture(&temporary.path().join("frozen"));

    let body = command()
        .arg("check-serve")
        .arg(&catalog)
        .arg("--delivery=body")
        .output()
        .unwrap();
    assert_eq!(
        failure_message(&body),
        "body delivery mode requires an archive store path in the service configuration"
    );

    let redirect = command()
        .arg("check-serve")
        .arg(&catalog)
        .arg("--delivery=redirect")
        .output()
        .unwrap();
    assert_eq!(
        failure_message(&redirect),
        "redirect delivery mode requires a first-party origin in the service configuration"
    );
}

#[test]
fn a_locked_removal_keeps_the_archive_and_both_snapshots_serve_it() {
    let temporary = TemporaryDirectory::new("pkgre-check-serve-removal");
    let catalog = retained_catalog(temporary.path(), "retained");

    // Remove one Git tag the way the catalog's removal workflow does; `lock` records the
    // tombstone and keeps the retained archive its download route still serves.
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
    assert!(
        catalog
            .join("objects/crates")
            .join(format!("{archive}.crate"))
            .is_file(),
        "lock must keep the removed identity's retained archive"
    );

    // Body delivery serves the removed route from the catalog's own body, so an empty archive
    // store no longer changes anything.
    let store = temporary.path().join("store");
    fs::create_dir(&store).unwrap();
    let body = command()
        .arg("check-serve")
        .arg(&catalog)
        .arg("--delivery=body")
        .arg(format!("--archive-store={}", store.display()))
        .output()
        .unwrap();
    let log = stderr(&body);
    assert!(body.status.success(), "{log}");
    assert!(
        log.contains(
            "catalog builds a valid serving snapshot mode=\"body\" inline_routes=4 \
             archive_routes=6 redirect_routes=0 routes=10"
        ),
        "the removed identity keeps its archive body route: {log}"
    );

    // Redirect delivery keeps its route, which the projection still holds a body for.
    let redirect = command()
        .arg("check-serve")
        .arg(&catalog)
        .arg("--delivery=redirect")
        .arg("--first-party-origin=https://rust.pkg.re")
        .output()
        .unwrap();
    let log = stderr(&redirect);
    assert!(redirect.status.success(), "{log}");
    assert!(
        log.contains("archive_routes=3 redirect_routes=3"),
        "the removed identity keeps its redirect route and its object: {log}"
    );
}

/// Runs the real `lock` command on one catalog, requiring success.
fn run_lock(catalog: &std::path::Path) {
    let output = command().arg("lock").arg(catalog).output().unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
}

#[test]
fn argument_errors_fail_closed() {
    let temporary = TemporaryDirectory::new("pkgre-check-serve-arguments");
    // Every refusal below is decided before the catalog is read.
    let catalog = temporary.path().join("absent");

    let cases: [(&str, &[&str], &str); 5] = [
        (
            "unknown",
            &["--delivery=redirect", "--platform=x86_64"],
            "unknown argument \"--platform=x86_64\"",
        ),
        (
            "repeated",
            &["--delivery=redirect", "--delivery=body"],
            "--delivery is given more than once",
        ),
        ("missing-delivery", &[], "--delivery is required"),
        (
            "store-outside-body",
            &["--delivery=redirect", "--archive-store=/srv/pkgre/archives"],
            "--archive-store is only valid with --delivery=body",
        ),
        (
            "origin-outside-redirect",
            &[
                "--delivery=body",
                "--first-party-origin=https://rust.pkg.re",
            ],
            "--first-party-origin is only valid with --delivery=redirect",
        ),
    ];
    for (label, arguments, expected) in cases {
        let output = command()
            .arg("check-serve")
            .arg(&catalog)
            .args(arguments)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{label} must fail");
        let log = stderr(&output);
        assert!(log.contains(expected), "{label}: {log}");
    }

    let arity = command().arg("check-serve").output().unwrap();
    assert_eq!(failure_message(&arity), "wrong number of arguments");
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

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

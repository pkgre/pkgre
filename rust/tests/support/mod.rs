//! Shared frozen-catalog helpers for this crate's integration tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The frozen production catalog the retained-delivery helpers reduce.
pub const FIXTURE_SHA256: &str = "d5d2ce2cf86fafcb52400677c6f020ce096132deb45a24d5535e98149b0baacc";
/// The frozen production catalog, as a gzipped tar of its `registry/` tree.
pub const FIXTURE: &[u8] = include_bytes!("../fixtures/rust-current-catalog-d778238.tar.gz");

/// Extracts the frozen catalog below `destination` and returns its catalog root.
#[must_use]
pub fn extract_fixture(destination: &Path) -> PathBuf {
    assert_eq!(pkgre_rust::artifact::sha256_bytes(FIXTURE), FIXTURE_SHA256);
    let archive = destination.with_extension("tar.gz");
    fs::write(&archive, FIXTURE).unwrap();
    fs::create_dir(destination).unwrap();
    let status = Command::new("tar")
        .args(["--extract", "--gzip", "--file"])
        .arg(&archive)
        .arg("--directory")
        .arg(destination)
        .status()
        .unwrap();
    assert!(status.success());
    fs::remove_file(&archive).unwrap();
    destination.join("registry")
}

/// Builds the frozen catalog reduced to its three retained Git-tag identities.
///
/// Body delivery converts every advertised redirect, so it needs an archive-store body for every
/// crates.io mirror and none for a retained Git tag. The reduction empties every declared mirror
/// version list, which keeps every package home so the locked dependency routes stay valid; it then
/// drops the admission batch that binds only mirror identities, drops every mirror package from the
/// generated lock and the source row only it referenced, and reconciles the retained-delivery
/// declaration with the real `lock`, which fetches nothing because the Git tags stay locked.
#[must_use]
pub fn retained_catalog(parent: &Path, label: &str) -> PathBuf {
    let root = extract_fixture(&parent.join(label));
    declare_retained_delivery(&root.join("main.toml"));
    empty_mirror_version_lists(&root.join("main.toml"));
    empty_category_mirror_version_lists(&root.join("categories"));
    prune_mirror_packages(&root.join("main.lock"));
    prune_row_objects(&root);
    fs::remove_dir_all(root.join("admissions")).unwrap();
    fs::remove_file(root.join("downloads.json")).unwrap();
    run_lock(&root);
    root
}

/// Returns one field's unquoted value from a locked package block.
#[must_use]
pub fn locked_field(lock: &str, name: &str, version: &str, field: &str) -> String {
    let header = format!("[[packages]]\nname = {name:?}\nversion = {version:?}\n");
    let start = lock
        .find(&header)
        .unwrap_or_else(|| panic!("locked package {name} {version} not found"));
    let block = &lock[start + header.len()..];
    let end = block.find("\n[[packages]]").unwrap_or(block.len());
    let block = &block[..end];
    let prefix = format!("{field} = \"");
    let at = block
        .find(&prefix)
        .unwrap_or_else(|| panic!("locked package {name} {version} has no {field}"));
    let value = &block[at + prefix.len()..];
    value[..value.find('"').expect("locked field terminates")].to_owned()
}

/// Declares retained delivery directly below the registry audience.
fn declare_retained_delivery(path: &Path) {
    let text = fs::read_to_string(path).unwrap();
    let audience = "audience = \"public\"\n";
    assert!(text.contains(audience), "fixture declares its audience");
    fs::write(
        path,
        text.replacen(
            audience,
            "audience = \"public\"\ndelivery = \"retained\"\n",
            1,
        ),
    )
    .unwrap();
}

/// Empties the version list of every mirror name declared in one registry or category file.
fn empty_mirror_version_lists(path: &Path) {
    let text = fs::read_to_string(path).unwrap();
    let mut in_mirror = false;
    let mut emptied = String::new();
    for line in text.lines() {
        if line.starts_with('[') {
            in_mirror = line == "[mirror]" || line.ends_with(".mirror]");
        } else if in_mirror {
            if let Some((name, _)) = line.split_once(" = [") {
                emptied.push_str(name);
                emptied.push_str(" = []\n");
                continue;
            }
        }
        emptied.push_str(line);
        emptied.push('\n');
    }
    fs::write(path, emptied).unwrap();
}

/// Empties the mirror version lists of every external category file below `directory`.
fn empty_category_mirror_version_lists(directory: &Path) {
    let mut entries = fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            empty_category_mirror_version_lists(&path);
        } else {
            empty_mirror_version_lists(&path);
        }
    }
}

/// Keeps the header, every reserved name and every retained Git-tag package of one lock.
fn prune_mirror_packages(lock: &Path) {
    let text = fs::read_to_string(lock).unwrap();
    let mut blocks = Vec::<String>::new();
    for line in text.lines() {
        if line.starts_with("[[") || blocks.is_empty() {
            blocks.push(String::new());
        }
        let block = blocks.last_mut().unwrap();
        block.push_str(line);
        block.push('\n');
    }
    let kept = blocks
        .into_iter()
        .filter(|block| {
            block.starts_with("schema = ")
                || block.starts_with("[[names]]")
                || (block.starts_with("[[packages]]") && block.contains("kind = \"git-tag\""))
        })
        .collect::<String>();
    fs::write(lock, format!("{}\n", kept.trim_end())).unwrap();
}

/// Removes every source row object the reduced lock no longer references.
fn prune_row_objects(root: &Path) {
    let lock = fs::read_to_string(root.join("main.lock")).unwrap();
    let referenced = lock
        .lines()
        .filter_map(|line| line.strip_prefix("source-row-sha256 = \""))
        .map(|value| value.strip_suffix('"').unwrap().to_owned())
        .collect::<Vec<_>>();
    let rows = root.join("objects/rows");
    for entry in fs::read_dir(&rows).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        if !referenced
            .iter()
            .any(|sha256| name == format!("{sha256}.json"))
        {
            fs::remove_file(&path).unwrap();
        }
    }
}

/// Runs the real `lock` command, which must reconcile one catalog without network access.
pub fn run_lock(catalog: &Path) {
    let output = Command::new(env!("CARGO_BIN_EXE_pkgre-rust"))
        .arg("lock")
        .arg(catalog)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

//! Unit coverage for the packaged-manifest comparison.

use std::collections::BTreeSet;

use super::*;

/// The archive's regular files.
fn files<'a>(paths: &'a [&'a str]) -> BTreeSet<&'a str> {
    paths.iter().copied().collect()
}

/// Compares two manifests of one archive that holds `paths`, with no workspace to inherit from.
fn compare(packaged: &str, original: &str, paths: &[&str]) -> Vec<ManifestFinding> {
    let files = files(paths);
    super::compare(
        Some(packaged.as_bytes()),
        Some(original.as_bytes()),
        &files,
        Workspace::Absent,
    )
}

/// Compares two manifests with the workspace manifest their fields inherit from.
fn compare_in_workspace(
    packaged: &str,
    original: &str,
    paths: &[&str],
    workspace: &str,
) -> Vec<ManifestFinding> {
    let files = files(paths);
    let workspace = toml::from_str::<toml::Value>(workspace).unwrap();
    let workspace = workspace
        .get("workspace")
        .expect("the fixture is a workspace");
    super::compare(
        Some(packaged.as_bytes()),
        Some(original.as_bytes()),
        &files,
        Workspace::Known(workspace),
    )
}

/// The field names of one list of findings.
fn fields(findings: &[ManifestFinding]) -> Vec<&str> {
    findings
        .iter()
        .map(|finding| finding.field.as_str())
        .collect()
}

/// The one finding at `field`.
fn at<'a>(findings: &'a [ManifestFinding], field: &str) -> &'a ManifestFinding {
    findings
        .iter()
        .find(|finding| finding.field == field)
        .unwrap_or_else(|| panic!("no finding at {field}: {findings:?}"))
}

/// Asserts that no finding names `field`.
fn assert_absent(findings: &[ManifestFinding], field: &str) {
    assert!(
        !findings.iter().any(|finding| finding.field == field),
        "{field} is a finding: {findings:?}"
    );
}

/// One manifest that declares everything the comparison reads.
const ORIGINAL: &str = r#"
[package]
name = "demo"
version = "0.3.0"
edition = "2021"
build = "build/script.rs"
links = "demo-native"

[lib]
path = "src/lib.rs"
crate-type = ["rlib", "cdylib"]

[[bin]]
name = "tool"
path = "src/bin/tool.rs"
required-features = ["tool"]

[[example]]
name = "sample"
harness = false

[[test]]
name = "suite"
required-features = ["tool"]

[[bench]]
name = "speed"
harness = false

[features]
default = ["tool", "extra"]
tool = []
extra = ["demo-sys/std"]

[dependencies]
demo-sys = { path = "sys", version = "0.3", default-features = false, features = ["std"] }
renamed = { package = "demo-sys", version = "0.3", optional = true }

[build-dependencies]
bundler = { path = "bundler", version = "1", optional = true }

[dev-dependencies]
helper = { path = "helper", version = "1", features = ["test"] }

[target.'cfg(unix)'.dependencies]
libc = { version = "0.2", optional = true, default-features = false }
"#;

/// What Cargo writes while packaging [`ORIGINAL`].
const PACKAGED: &str = r#"
[package]
name = "demo"
version = "0.3.0"
edition = "2021"
build = "build/script.rs"
links = "demo-native"
autolib = false
autobins = false
autoexamples = false
autotests = false
autobenches = false

[lib]
name = "demo"
path = "src/lib.rs"
crate-type = ["cdylib", "rlib"]

[[bin]]
name = "tool"
path = "src/bin/tool.rs"
required-features = ["tool"]

[[example]]
name = "sample"
path = "examples/sample.rs"
harness = false

[[test]]
name = "suite"
path = "tests/suite.rs"
required-features = ["tool"]

[[bench]]
name = "speed"
path = "benches/speed.rs"
harness = false

[features]
default = ["tool", "extra"]
tool = []
extra = ["demo-sys/std"]

[dependencies.demo-sys]
version = "0.3"
features = ["std"]
default-features = false

[dependencies.renamed]
version = "0.3"
package = "demo-sys"
optional = true

[build-dependencies.bundler]
version = "1"
optional = true

[dev-dependencies.helper]
version = "1"
features = ["test"]

[target."cfg(unix)".dependencies.libc]
version = "0.2"
optional = true
default-features = false
"#;

/// The files [`ORIGINAL`] and [`PACKAGED`] name.
const FILES: &[&str] = &[
    "build/script.rs",
    "src/lib.rs",
    "src/bin/tool.rs",
    "examples/sample.rs",
    "tests/suite.rs",
    "benches/speed.rs",
];

/// Compares one packaged manifest with [`ORIGINAL`].
fn compare_fixture(packaged: &str) -> Vec<ManifestFinding> {
    compare(packaged, ORIGINAL, FILES)
}

#[test]
fn member_patterns_match_as_cargo_reads_them() {
    for (pattern, path) in [
        ("crates/ruma-common", "crates/ruma-common"),
        ("crates/*", "crates/ruma-common"),
        ("./crates/*", "crates/ruma-common"),
        ("*", "member"),
        ("member?", "member1"),
        ("src/agent-client-protocol", "src/agent-client-protocol"),
    ] {
        assert_eq!(
            super::member_matches(pattern, path),
            Some(true),
            "{pattern} {path}"
        );
    }
    for (pattern, path) in [
        ("crates/*", "crates"),
        ("crates/*", "other/ruma-common"),
        ("crates/*", "crates/ruma-common/x"),
        ("crates/ruma-common", "crates/ruma-common/x"),
    ] {
        assert_eq!(
            super::member_matches(pattern, path),
            Some(false),
            "{pattern} {path}"
        );
    }
    // A pattern or path beyond the bounds is undecided rather than a wrong answer.
    assert_eq!(super::member_matches(&"*".repeat(5000), "member"), None);
    assert_eq!(
        super::member_matches(&"a/".repeat(100), &"a/".repeat(100)),
        None
    );
    // A non-ASCII name never panics and matches by character.
    assert_eq!(super::member_matches("mémber*", "mémbers"), Some(true));
    assert_eq!(super::member_matches("m?mber", "mémber"), Some(true));
    // An absolute or outside-tree pattern or path is not a relative in-tree path: undecided
    // membership rather than that form's relative spelling.
    for pattern in [
        "/member",
        "/crates/*",
        "crates\\member",
        "../member",
        "member/..",
    ] {
        assert_eq!(super::member_matches(pattern, "member"), None, "{pattern}");
    }
    assert_eq!(super::member_matches("member", "/member"), None);
    assert_eq!(super::member_matches("member", "../member"), None);
    // Glob forms this matcher does not implement decide nothing when the pattern could match.
    for pattern in ["crates/[ab]", "crates/[!a]", "crates/**"] {
        assert_eq!(
            super::member_matches(pattern, "crates/a"),
            None,
            "{pattern}"
        );
    }
    // A component before the unsupported form that cannot match is still a definite non-match.
    assert_eq!(super::member_matches("curves/**", "ec"), Some(false));
    assert_eq!(super::member_matches("curves/[ab]", "ec"), Some(false));
}

#[test]
fn an_archive_whose_two_manifests_agree_has_no_finding() {
    assert_eq!(compare_fixture(PACKAGED), Vec::new());
}

#[test]
fn a_missing_or_unreadable_manifest_is_a_finding() {
    let files = files(FILES);
    let missing = super::compare(Some(PACKAGED.as_bytes()), None, &files, Workspace::Absent);
    assert_eq!(fields(&missing), ["Cargo.toml.orig"]);
    assert_eq!(missing[0].kind, ManifestFindingKind::Missing);

    let missing = super::compare(None, Some(ORIGINAL.as_bytes()), &files, Workspace::Absent);
    assert_eq!(fields(&missing), ["Cargo.toml"]);
    assert_eq!(missing[0].kind, ManifestFindingKind::Missing);

    let unreadable = compare("not a manifest [", ORIGINAL, FILES);
    assert_eq!(fields(&unreadable), ["Cargo.toml"]);
    assert_eq!(unreadable[0].kind, ManifestFindingKind::Invalid);

    let unreadable = compare("[]", ORIGINAL, FILES);
    assert_eq!(fields(&unreadable), ["Cargo.toml"]);
    assert_eq!(unreadable[0].kind, ManifestFindingKind::Invalid);

    let unreadable = compare(PACKAGED, "not a manifest [", FILES);
    assert_eq!(fields(&unreadable), ["Cargo.toml.orig"]);
    assert_eq!(unreadable[0].kind, ManifestFindingKind::Invalid);
}

#[test]
fn a_changed_library_path_is_named_with_both_values() {
    let packaged = PACKAGED.replace("path = \"src/lib.rs\"", "path = \"src/other.rs\"");
    let with_other = [FILES, &["src/other.rs"]].concat();
    let findings = compare(&packaged, ORIGINAL, &with_other);
    assert_eq!(fields(&findings), ["lib.path"]);
    let finding = at(&findings, "lib.path");
    assert_eq!(finding.kind, ManifestFindingKind::Different);
    assert_eq!(finding.packaged.as_deref(), Some("\"src/other.rs\""));
    assert_eq!(finding.original.as_deref(), Some("\"src/lib.rs\""));
}

#[test]
fn every_target_and_dependency_field_is_compared() {
    let cases = [
        (
            PACKAGED.replace("name = \"demo\"\npath", "name = \"other\"\npath"),
            "lib.name",
        ),
        (
            PACKAGED.replace(
                "crate-type = [\"cdylib\", \"rlib\"]",
                "crate-type = [\"cdylib\"]",
            ),
            "lib.crate-type",
        ),
        (
            PACKAGED.replace("crate-type = [\"cdylib\", \"rlib\"]", "proc-macro = true"),
            "lib.proc-macro",
        ),
        (
            PACKAGED.replace("required-features = [\"tool\"]", "required-features = []"),
            "bin.tool.required-features",
        ),
        (
            PACKAGED.replace("harness = false", "harness = true"),
            "example.sample.harness",
        ),
        (
            PACKAGED.replace("version = \"0.2\"", "version = \"0.3\""),
            "target.\"cfg(unix)\".dependencies.libc.version",
        ),
        (
            PACKAGED.replace(
                "package = \"demo-sys\"\noptional = true",
                "package = \"demo-sys\"\noptional = false",
            ),
            "dependencies.renamed.optional",
        ),
        (
            PACKAGED.replace("features = [\"std\"]", "features = [\"alloc\"]"),
            "dependencies.demo-sys.features",
        ),
        (
            PACKAGED.replace("package = \"demo-sys\"", "package = \"demo-core\""),
            "dependencies.renamed.package",
        ),
        (
            PACKAGED.replace(
                "version = \"0.2\"\noptional = true\ndefault-features = false",
                "version = \"0.2\"\noptional = true\ndefault-features = true",
            ),
            "target.\"cfg(unix)\".dependencies.libc.default-features",
        ),
        (
            PACKAGED.replace("links = \"demo-native\"", "links = \"other-native\""),
            "package.links",
        ),
        (
            PACKAGED.replace("build = \"build/script.rs\"", "build = \"build/other.rs\""),
            "package.build",
        ),
        (
            PACKAGED.replace("extra = [\"demo-sys/std\"]", "extra = []"),
            "features.extra",
        ),
        (
            PACKAGED.replace("edition = \"2021\"", "edition = \"2018\""),
            "package.edition",
        ),
        (
            PACKAGED.replace(
                "name = \"sample\"\npath",
                "name = \"sample\"\nedition = \"2018\"\npath",
            ),
            "example.sample.edition",
        ),
    ];
    for (packaged, field) in cases {
        let findings = compare(&packaged, ORIGINAL, FILES);
        assert!(
            fields(&findings).contains(&field),
            "{field} is missing from {:?}",
            fields(&findings)
        );
    }
}

#[test]
fn a_target_the_packaged_manifest_adds_or_drops_is_a_finding() {
    let added = PACKAGED.replace(
        "[[bench]]",
        "[[bin]]\nname = \"extra\"\npath = \"tools/extra.rs\"\n\n[[bench]]",
    );
    let with_extra = [FILES, &["tools/extra.rs"]].concat();
    let findings = compare(&added, ORIGINAL, &with_extra);
    assert_eq!(fields(&findings), ["bin.extra"]);
    assert_eq!(findings[0].kind, ManifestFindingKind::Different);

    let dropped = PACKAGED.replace(
        "[[bench]]\nname = \"speed\"\npath = \"benches/speed.rs\"\nharness = false\n",
        "",
    );
    let findings = compare(&dropped, ORIGINAL, FILES);
    assert_eq!(fields(&findings), ["bench.speed"]);
    assert!(at(&findings, "bench.speed").packaged.is_none());
}

#[test]
fn a_target_the_archive_does_not_hold_follows_cargo_omission_and_the_packaged_declaration() {
    // The archive does not carry `benches/speed.rs`, which the original declares.
    let without_bench = FILES
        .iter()
        .copied()
        .filter(|path| *path != "benches/speed.rs")
        .collect::<Vec<_>>();
    let omitted = PACKAGED.replace(
        "[[bench]]\nname = \"speed\"\npath = \"benches/speed.rs\"\nharness = false\n",
        "",
    );

    // Cargo omitted the target while packaging, which the packaged manifest shows: accepted.
    assert_eq!(compare(&omitted, ORIGINAL, &without_bench), Vec::new());

    // The packaged manifest kept the declaration, and the archive cannot build it: missing.
    let findings = compare(PACKAGED, ORIGINAL, &without_bench);
    assert_eq!(fields(&findings), ["bench.speed"]);
    assert_eq!(findings[0].kind, ManifestFindingKind::Missing);
    assert_eq!(findings[0].detail, Some("target-source-absent"));
    assert!(findings[0].packaged.is_some());

    // The packaged manifest names another source, and that source is absent too: the moved
    // declaration is different, and the packaged one is missing.
    let moved = PACKAGED.replace("path = \"benches/speed.rs\"", "path = \"benches/other.rs\"");
    let findings = compare(&moved, ORIGINAL, &without_bench);
    assert_eq!(fields(&findings), ["bench.speed", "bench.speed"]);
    let moved_finding = findings
        .iter()
        .find(|finding| finding.detail == Some("packaged-source-moved"))
        .expect("the moved declaration");
    assert_eq!(moved_finding.kind, ManifestFindingKind::Different);
    assert!(moved_finding.original.is_some());
    let missing = findings
        .iter()
        .find(|finding| finding.detail == Some("target-source-absent"))
        .expect("the packaged declaration has no source");
    assert_eq!(missing.kind, ManifestFindingKind::Missing);
    assert!(missing.packaged.is_some());

    // The same move onto a source the archive holds is only a different declaration.
    let moved = moved.replace("benches/other.rs", "tools/other.rs");
    let with_other = [without_bench.as_slice(), &["tools/other.rs"]].concat();
    let findings = compare(&moved, ORIGINAL, &with_other);
    assert_eq!(fields(&findings), ["bench.speed"]);
    assert_eq!(findings[0].kind, ManifestFindingKind::Different);
    assert_eq!(findings[0].detail, Some("packaged-source-moved"));
}

#[test]
fn the_project_header_is_the_package_header() {
    // A faithful legacy header compares as the package header: same edition, links, build script
    // and auto-discovery flag.
    let packaged = r#"
[package]
name = "demo"
version = "0.3.0"
edition = "2021"
build = "script.rs"
links = "demo-native"
autobins = false

[lib]
name = "demo"
path = "src/lib.rs"
"#;
    let original = r#"
[project]
name = "demo"
version = "0.3.0"
edition = "2021"
build = "script.rs"
links = "demo-native"
autobins = false

[lib]
name = "demo"
"#;
    assert_eq!(
        compare(packaged, original, &["src/lib.rs", "script.rs"]),
        Vec::new()
    );

    // Without the alias the explicit script would read as no build declaration at all: a packaged
    // manifest with no build key is not the proven omission.
    let packaged = "[package]\nname = \"demo\"\nversion = \"0.3.0\"\nedition = \"2021\"\n";
    let original = "[project]\nname = \"demo\"\nversion = \"0.3.0\"\nedition = \"2021\"\nbuild = \"script.rs\"\n";
    let findings = compare(packaged, original, &["src/lib.rs"]);
    let finding = at(&findings, "package.build");
    assert_eq!(finding.kind, ManifestFindingKind::Missing);
    assert_eq!(finding.detail, Some("build-script-absent"));
    assert_eq!(finding.original.as_deref(), Some("\"script.rs\""));

    // A packaged `build = false` with the script in the archive is a different declaration.
    let disabled =
        "[package]\nname = \"demo\"\nversion = \"0.3.0\"\nedition = \"2021\"\nbuild = false\n";
    let findings = compare(disabled, original, &["src/lib.rs", "script.rs"]);
    let finding = at(&findings, "package.build");
    assert_eq!(finding.kind, ManifestFindingKind::Different);

    // A packaged manifest that names the script the archive does not hold is missing.
    let named = "[package]\nname = \"demo\"\nversion = \"0.3.0\"\nedition = \"2021\"\nbuild = \"script.rs\"\n";
    let findings = compare(named, original, &["src/lib.rs"]);
    let finding = at(&findings, "package.build");
    assert_eq!(finding.kind, ManifestFindingKind::Missing);

    // Both headers are refused, and neither is selected.
    let both = "[package]\nname = \"demo\"\nedition = \"2021\"\n\n[project]\nname = \"demo\"\nedition = \"2018\"\n";
    let findings = compare(both, both, &[]);
    let headers = findings
        .iter()
        .filter(|finding| finding.field == "package")
        .collect::<Vec<_>>();
    assert_eq!(headers.len(), 2, "{findings:?}");
    assert!(headers[0].packaged.is_some());
    assert_eq!(headers[0].kind, ManifestFindingKind::Invalid);
    assert_eq!(headers[0].detail, Some("package-headers-conflict"));
    assert!(headers[1].original.is_some());

    // A header that is not a table is validated even beside the other one.
    let findings = compare(
        "[package]\nname = \"demo\"\n",
        "project = 3\n\n[package]\nname = \"demo\"\n",
        &[],
    );
    let finding = at(&findings, "package");
    assert_eq!(finding.kind, ManifestFindingKind::Invalid);
    assert_eq!(finding.detail, Some("not-a-table"));
    assert_eq!(finding.original.as_deref(), Some("3"));
}

#[test]
fn a_manifest_without_a_package_header_is_invalid() {
    let manifest = "[dependencies]\nhelper = { version = \"1\" }\n";
    let findings = compare(manifest, manifest, &[]);
    let finding = at(&findings, "package");
    assert_eq!(finding.kind, ManifestFindingKind::Invalid);
    assert_eq!(finding.detail, Some("package-absent"));
    // No header means no edition to read.
    assert_absent(&findings, "package.edition");
}

#[test]
fn a_build_script_the_archive_does_not_hold_follows_cargo_omission_and_the_packaged_declaration() {
    let without_script = FILES
        .iter()
        .copied()
        .filter(|path| *path != "build/script.rs")
        .collect::<Vec<_>>();

    // Cargo set `package.build = false` because the script was kept out: accepted.
    let disabled = PACKAGED.replace("build = \"build/script.rs\"", "build = false");
    assert_eq!(compare(&disabled, ORIGINAL, &without_script), Vec::new());

    // The packaged manifest still names the script the archive does not hold: missing.
    let findings = compare(PACKAGED, ORIGINAL, &without_script);
    assert_eq!(fields(&findings), ["package.build"]);
    assert_eq!(findings[0].kind, ManifestFindingKind::Missing);
    assert_eq!(findings[0].detail, Some("build-script-absent"));
    assert!(findings[0].packaged.is_some());
    assert!(findings[0].original.is_some());

    // The packaged manifest names another script that is absent as well: different, and missing.
    let moved = PACKAGED.replace("build = \"build/script.rs\"", "build = \"build/other.rs\"");
    let findings = compare(&moved, ORIGINAL, &without_script);
    assert_eq!(fields(&findings), ["package.build", "package.build"]);
    assert!(
        findings
            .iter()
            .any(|finding| finding.detail == Some("packaged-source-moved")
                && finding.kind == ManifestFindingKind::Different)
    );
    assert!(
        findings
            .iter()
            .any(|finding| finding.detail == Some("build-script-absent")
                && finding.kind == ManifestFindingKind::Missing)
    );

    // A packaged manifest that names no script at all is not the proven disable either.
    let omitted_key = PACKAGED.replace("build = \"build/script.rs\"\n", "");
    let findings = compare(&omitted_key, ORIGINAL, &without_script);
    let finding = findings
        .iter()
        .find(|finding| finding.field == "package.build")
        .expect("a missing key does not explain the omission");
    assert_eq!(finding.kind, ManifestFindingKind::Missing);
    assert_eq!(finding.detail, Some("build-script-absent"));
    assert!(finding.original.is_some());
}

#[test]
fn a_packaged_package_build_of_false_drops_the_build_script() {
    let packaged = PACKAGED.replace("build = \"build/script.rs\"", "build = false");
    let findings = compare(&packaged, ORIGINAL, FILES);
    assert_eq!(fields(&findings), ["package.build"]);
    assert!(at(&findings, "package.build").packaged.is_none());
    assert_eq!(
        at(&findings, "package.build").original.as_deref(),
        Some("\"build/script.rs\"")
    );
}

#[test]
fn cargo_rewrites_paths_into_the_archive_root_and_refuses_the_rest() {
    let original = r#"
[package]
name = "demo"

[lib]
path = "./src/./lib.rs"
"#;
    let packaged = r#"
[package]
name = "demo"

[lib]
name = "demo"
path = "src/lib.rs"
"#;
    assert_eq!(compare(packaged, original, &["src/lib.rs"]), Vec::new());

    for path in ["/etc/lib.rs", "../lib.rs", "src/../../lib.rs"] {
        let packaged = PACKAGED.replace("path = \"src/lib.rs\"", &format!("path = {path:?}"));
        let findings = compare(&packaged, ORIGINAL, FILES);
        let finding = at(&findings, "lib.path");
        assert_eq!(finding.kind, ManifestFindingKind::Invalid, "{path}");
        assert!(finding.detail.is_some(), "{path}");
    }
}

#[test]
fn cargo_makes_every_discovered_target_explicit() {
    let original = r#"
[package]
name = "demo"
"#;
    let packaged = r#"
[package]
name = "demo"
build = "build.rs"
autolib = false
autobins = false
autoexamples = false
autotests = false
autobenches = false

[lib]
name = "demo"
path = "src/lib.rs"

[[bin]]
name = "demo"
path = "src/main.rs"

[[bin]]
name = "tool"
path = "src/bin/tool.rs"

[[example]]
name = "sample"
path = "examples/sample.rs"

[[test]]
name = "suite"
path = "tests/suite.rs"

[[bench]]
name = "speed"
path = "benches/speed.rs"
"#;
    let files = [
        "build.rs",
        "src/lib.rs",
        "src/main.rs",
        "src/bin/tool.rs",
        "examples/sample.rs",
        "tests/suite.rs",
        "benches/speed.rs",
    ];
    assert_eq!(compare(packaged, original, &files), Vec::new());
}

#[test]
fn edition_2015_discovers_no_kind_the_manifest_declares() {
    // Cargo 1.95 finds only the declared binary in an edition-2015 package that declares one, and
    // the `auto*` field turns discovery back on.
    let original = r#"
[package]
name = "demo"
edition = "2015"

[[bin]]
name = "tool"
path = "src/bin/tool.rs"
"#;
    let files = [
        "src/main.rs",
        "src/bin/tool.rs",
        "src/bin/extra.rs",
        "tests/t.rs",
    ];
    let packaged_2015 = r#"
[package]
name = "demo"
edition = "2015"
autobins = false

[[bin]]
name = "tool"
path = "src/bin/tool.rs"

[[test]]
name = "t"
path = "tests/t.rs"
"#;
    assert_eq!(compare(packaged_2015, original, &files), Vec::new());

    // The same layout in edition 2021 discovers the conventional binaries beside the declared one.
    let original_2021 = original.replace("edition = \"2015\"", "edition = \"2021\"");
    let packaged_2021 = r#"
[package]
name = "demo"
edition = "2021"
autobins = false

[[bin]]
name = "demo"
path = "src/main.rs"

[[bin]]
name = "extra"
path = "src/bin/extra.rs"

[[bin]]
name = "tool"
path = "src/bin/tool.rs"

[[test]]
name = "t"
path = "tests/t.rs"
"#;
    assert_eq!(compare(packaged_2021, &original_2021, &files), Vec::new());

    // A packaged manifest that omits a discovered binary disagrees with the original.
    let dropped = packaged_2021.replace(
        "[[bin]]\nname = \"extra\"\npath = \"src/bin/extra.rs\"\n\n",
        "",
    );
    let findings = compare(&dropped, &original_2021, &files);
    assert_eq!(fields(&findings), ["bin.extra"]);

    // `autobins = true` in edition 2015 discovers them too.
    let packaged_flags = packaged_2015.replace("autobins = false", "autobins = true");
    let findings = compare(&packaged_flags, original, &files);
    assert_absent(&findings, "bin.tool");
}

#[test]
fn a_discovered_target_whose_file_an_explicit_target_names_is_not_added() {
    // `tests/error_tests.rs` named by an explicit target `error` is one test, not two.
    let original = r#"
[package]
name = "demo"

[[test]]
name = "error"
path = "tests/error_tests.rs"
"#;
    let packaged = r#"
[package]
name = "demo"
autotests = false

[[test]]
name = "error"
path = "tests/error_tests.rs"
"#;
    let files = ["tests/error_tests.rs"];
    assert_eq!(compare(packaged, original, &files), Vec::new());

    // Removing the explicit target leaves the discovered one, which the original still declares.
    let no_target = packaged.replace(
        "[[test]]\nname = \"error\"\npath = \"tests/error_tests.rs\"\n",
        "",
    );
    let findings = compare(&no_target, original, &files);
    assert_eq!(fields(&findings), ["test.error"]);
}

#[test]
fn cargo_drops_a_dependency_source_and_a_versionless_dev_dependency() {
    let original = r#"
[package]
name = "demo"

[features]
default = ["extra"]
extra = ["helper/test", "renamed/feature"]

[dependencies]
serde = { path = "../serde", version = "1.0", features = ["derive"], optional = true }
renamed = { package = "other", git = "https://github.com/example/other", version = "2" }

[dev-dependencies]
helper = { path = "../helper" }
"#;
    let packaged = r#"
[package]
name = "demo"

[features]
default = ["extra"]
extra = ["renamed/feature"]

[dependencies.renamed]
version = "2"
package = "other"

[dependencies.serde]
version = "1.0"
features = ["derive"]
optional = true
"#;
    assert_eq!(compare(packaged, original, &["src/lib.rs"]), Vec::new());
}

#[test]
fn a_versionless_normal_dependency_is_invalid() {
    let original = r#"
[package]
name = "demo"

[dependencies]
helper = { path = "../helper" }
"#;
    let packaged = r#"
[package]
name = "demo"
"#;
    let findings = compare(packaged, original, &["src/lib.rs"]);
    let finding = at(&findings, "dependencies.helper");
    assert_eq!(finding.kind, ManifestFindingKind::Invalid);
    assert_eq!(finding.detail, Some("dependency-without-version"));
}

#[test]
fn old_spellings_follow_cargo_precedence_and_edition_2024_refuses_them() {
    // Before edition 2024 the old spellings are aliases of the dashed ones.
    let original = r#"
[package]
name = "demo"
edition = "2021"

[lib]
crate_type = ["rlib"]

[dependencies]
serde = { version = "1", default_features = false }

[dev_dependencies]
helper = { version = "1" }
"#;
    let packaged = r#"
[package]
name = "demo"
edition = "2021"

[lib]
name = "demo"
path = "src/lib.rs"
crate-type = ["rlib"]

[dependencies.serde]
version = "1"
default-features = false

[dev-dependencies.helper]
version = "1"
"#;
    assert_eq!(compare(packaged, original, &["src/lib.rs"]), Vec::new());

    // When both spellings are present Cargo reads the dashed one, in the tables and the attributes.
    let both = r#"
[package]
name = "demo"
edition = "2021"

[lib]
crate_type = ["rlib"]
crate-type = ["cdylib"]

[dependencies]
serde = { version = "1", default_features = true, default-features = false }

[dev-dependencies]
kept = { version = "1" }

[dev_dependencies]
ignored = { version = "1" }
"#;
    let packaged = r#"
[package]
name = "demo"
edition = "2021"

[lib]
name = "demo"
path = "src/lib.rs"
crate-type = ["cdylib"]

[dependencies.serde]
version = "1"
default-features = false

[dev-dependencies.kept]
version = "1"
"#;
    assert_eq!(compare(packaged, both, &["src/lib.rs"]), Vec::new());

    // Edition 2024 refuses every old spelling.
    let strict = both.replace("edition = \"2021\"", "edition = \"2024\"");
    let findings = compare(packaged, &strict, &["src/lib.rs"]);
    assert!(findings.iter().any(|finding| {
        finding.kind == ManifestFindingKind::Invalid && finding.detail == Some("old-spelling")
    }));
}

#[test]
fn cargo_resolves_a_dependency_inherited_from_the_workspace() {
    let workspace = r#"
[workspace]
members = ["member"]

[workspace.package]
edition = "2021"

[workspace.dependencies]
serde = { path = "serde", version = "2", features = ["derive"], default-features = false }
helper = { path = "helper", version = "3" }
"#;
    let original = r#"
[package]
name = "member"
version = "0.1.0"
edition.workspace = true

[dependencies]
serde = { workspace = true, features = ["alloc"], optional = true, version = "1" }
helper = { workspace = true, default-features = false }
"#;
    // Cargo takes the workspace version and features, the member's optional flag, and keeps the
    // workspace's default features because the member may not turn them off before edition 2024.
    let packaged = r#"
[package]
name = "member"
version = "0.1.0"
edition = "2021"

[dependencies.serde]
version = "2"
features = ["alloc", "derive"]
optional = true
default-features = false

[dependencies.helper]
version = "3"
"#;
    assert_eq!(
        compare_in_workspace(packaged, original, &["src/lib.rs"], workspace),
        Vec::new()
    );

    // Without the workspace neither the inherited dependencies nor the inherited edition can be
    // normalized, so each is an unresolved finding rather than a pass.
    let findings = compare(packaged, original, &["src/lib.rs"]);
    assert_eq!(
        fields(&findings),
        [
            "package.edition",
            "dependencies.helper",
            "dependencies.serde"
        ]
    );
    assert_eq!(
        at(&findings, "dependencies.helper").kind,
        ManifestFindingKind::Unresolved
    );
    assert_eq!(
        at(&findings, "package.edition").kind,
        ManifestFindingKind::Unresolved
    );

    // Edition 2024 honours the member's `default-features = false` when the workspace entry has
    // them off too; a member cannot turn off what the workspace leaves on, which
    // `a_2024_member_cannot_turn_off_inherited_default_features` covers as an invalid finding.
    let workspace_2024 = workspace
        .replace("edition = \"2021\"", "edition = \"2024\"")
        .replace(
            "helper = { path = \"helper\", version = \"3\" }",
            "helper = { path = \"helper\", version = \"3\", default-features = false }",
        );
    let original_2024 = original.replace("edition.workspace = true", "edition = \"2024\"");
    let packaged_2024 = packaged
        .replace("edition = \"2021\"", "edition = \"2024\"")
        .replace(
            "[dependencies.helper]\nversion = \"3\"",
            "[dependencies.helper]\nversion = \"3\"\ndefault-features = false",
        );
    assert_eq!(
        compare_in_workspace(
            &packaged_2024,
            &original_2024,
            &["src/lib.rs"],
            &workspace_2024
        ),
        Vec::new()
    );
}

#[test]
fn an_unresolved_package_edition_keeps_an_explicit_target_edition() {
    // The package edition is inherited from a workspace the comparison does not have, so it is
    // unresolved. A target edition both manifests declare is known on its own and still compared.
    let original = "[package]\nname = \"demo\"\nedition.workspace = true\n\n[lib]\npath = \"src/lib.rs\"\nedition = \"2021\"\n";
    let packaged =
        "[package]\nname = \"demo\"\n\n[lib]\npath = \"src/lib.rs\"\nedition = \"2021\"\n";
    let findings = compare(packaged, original, &["src/lib.rs"]);
    assert_eq!(fields(&findings), ["package.edition"]);

    // The unresolved package edition is not evidence that the explicit target editions agree.
    let packaged_2018 = packaged.replace("edition = \"2021\"", "edition = \"2018\"");
    let findings = compare(&packaged_2018, original, &["src/lib.rs"]);
    assert_eq!(fields(&findings), ["package.edition", "lib.edition"]);
    let finding = at(&findings, "lib.edition");
    assert_eq!(finding.kind, ManifestFindingKind::Different);
    assert_eq!(finding.packaged.as_deref(), Some("2018"));
    assert_eq!(finding.original.as_deref(), Some("2021"));
}

#[test]
fn an_invalid_workspace_declaration_is_an_invalid_finding() {
    let packaged = "[package]\nname = \"demo\"\nedition = \"2021\"\n";
    let original =
        "[package]\nname = \"demo\"\nedition.workspace = true\n\n[workspace]\nmembers = [\".\"]\n";
    let files = files(&["src/lib.rs"]);
    let findings = super::compare(
        Some(packaged.as_bytes()),
        Some(original.as_bytes()),
        &files,
        Workspace::Invalid("workspace-declarations-conflict"),
    );
    let finding = at(&findings, "package.edition");
    assert_eq!(finding.kind, ManifestFindingKind::Invalid);
    assert_eq!(finding.detail, Some("workspace-declarations-conflict"));
}

#[test]
fn a_member_default_features_turns_on_an_inherited_off() {
    let workspace = r#"
[workspace]
members = ["member"]

[workspace.dependencies]
helper = { path = "helper", version = "3", default-features = false }
"#;
    let original = r#"
[package]
name = "member"
version = "0.1.0"

[dependencies]
helper = { workspace = true, default-features = true }
"#;
    // Cargo 1.95 resolves the member's `true` over the workspace's `false`.
    let packaged = r#"
[package]
name = "member"
version = "0.1.0"

[dependencies.helper]
version = "3"
default-features = true
"#;
    assert_eq!(
        compare_in_workspace(packaged, original, &["src/lib.rs"], workspace),
        Vec::new()
    );
}

#[test]
fn a_packaged_dependency_that_still_inherits_or_names_a_source_is_a_finding() {
    let packaged = r#"
[package]
name = "member"

[dependencies.serde]
workspace = true
version = "1.0"
"#;
    let original = r#"
[package]
name = "member"

[dependencies]
serde = { version = "1.0" }
"#;
    let findings = compare(packaged, original, &["src/lib.rs"]);
    assert_eq!(fields(&findings), ["dependencies.serde"]);
    assert_eq!(findings[0].kind, ManifestFindingKind::Invalid);

    let packaged = r#"
[package]
name = "demo"

[dependencies.helper]
version = "1"
path = "helper"
"#;
    let original = r#"
[package]
name = "demo"

[dependencies]
helper = { version = "1" }
"#;
    let findings = compare(packaged, original, &["src/lib.rs"]);
    assert_eq!(fields(&findings), ["dependencies.helper.path"]);
    assert_eq!(findings[0].kind, ManifestFindingKind::Different);
    assert_eq!(findings[0].detail, Some("packaged-source"));
    assert_eq!(findings[0].packaged.as_deref(), Some("\"helper\""));
}

#[test]
fn a_registry_index_the_archive_cannot_explain_is_a_finding() {
    let original = r#"
[package]
name = "demo"

[dependencies]
helper = { version = "1", registry = "examples" }
plain = { version = "1" }
"#;
    // A packaged index beside a registry name the comparison cannot map is unresolved.
    let packaged = r#"
[package]
name = "demo"

[dependencies.helper]
version = "1"
registry-index = "sparse+https://registry.example/"

[dependencies.plain]
version = "1"
"#;
    let findings = compare(packaged, original, &["src/lib.rs"]);
    assert_eq!(fields(&findings), ["dependencies.helper.registry"]);
    assert_eq!(findings[0].kind, ManifestFindingKind::Unresolved);
    assert_eq!(
        findings[0].packaged.as_deref(),
        Some("\"sparse+https://registry.example/\"")
    );
    assert_eq!(findings[0].original.as_deref(), Some("\"examples\""));

    // An index with no registry name in the original is a different declaration.
    let original_plain = r#"
[package]
name = "demo"

[dependencies]
helper = { version = "1" }
plain = { version = "1" }
"#;
    let findings = compare(packaged, original_plain, &["src/lib.rs"]);
    assert_eq!(fields(&findings), ["dependencies.helper.registry"]);
    assert_eq!(findings[0].kind, ManifestFindingKind::Different);
    assert!(findings[0].original.is_none());

    // A registry name the packaged manifest dropped is a different declaration too.
    let packaged_plain = r#"
[package]
name = "demo"

[dependencies.helper]
version = "1"
"#;
    let original_registry = r#"
[package]
name = "demo"

[dependencies]
helper = { version = "1", registry = "examples" }
"#;
    let findings = compare(packaged_plain, original_registry, &["src/lib.rs"]);
    assert_eq!(fields(&findings), ["dependencies.helper.registry"]);
    assert_eq!(findings[0].kind, ManifestFindingKind::Different);
    assert_eq!(findings[0].original.as_deref(), Some("\"examples\""));
}

#[test]
fn an_invalid_shape_is_a_finding_rather_than_a_pass() {
    let cases = [
        (
            PACKAGED.replace("harness = false", "harness = \"no\""),
            "example.sample.harness",
        ),
        (
            PACKAGED.replace(
                "required-features = [\"tool\"]",
                "required-features = \"tool\"",
            ),
            "bin.tool.required-features",
        ),
        (
            PACKAGED.replace("features = [\"std\"]", "features = 1"),
            "dependencies.demo-sys.features",
        ),
        (
            PACKAGED.replace("extra = [\"demo-sys/std\"]", "extra = 1"),
            "features.extra",
        ),
        (
            PACKAGED.replace("links = \"demo-native\"", "links = 1"),
            "package.links",
        ),
        (
            PACKAGED.replace("edition = \"2021\"", "edition = 2024"),
            "package.edition",
        ),
        (
            PACKAGED.replace("version = \"0.3\"\nfeatures", "version = 3\nfeatures"),
            "dependencies.demo-sys.version",
        ),
    ];
    for (packaged, field) in cases {
        let findings = compare(&packaged, ORIGINAL, FILES);
        let finding = at(&findings, field);
        assert_eq!(finding.kind, ManifestFindingKind::Invalid, "{field}");
    }

    let broken = "[[bin]]\nname = 1\n".to_owned();
    let packaged = PACKAGED.replace(
        "[[bin]]\nname = \"tool\"\npath = \"src/bin/tool.rs\"\nrequired-features = [\"tool\"]\n",
        "",
    );
    let findings = compare(&packaged, &format!("{ORIGINAL}\n{broken}"), FILES);
    assert!(
        findings
            .iter()
            .any(|finding| finding.kind == ManifestFindingKind::Invalid)
    );
}

#[test]
fn a_field_the_comparison_does_not_read_is_not_a_finding() {
    let original = r#"
[package]
name = "demo"
edition = "2021"
readme = "../README.md"
description = "one"

[lints]
workspace = true

[lib]
test = false

[[example]]
name = "sample"
doc-scrape-examples = true
"#;
    let packaged = r#"
[package]
name = "demo"
edition = "2021"
readme = "README.md"
description = "two"
autolib = false
autoexamples = false

[lints.rust]
unused = "allow"

[lib]
name = "demo"
path = "src/lib.rs"
test = true

[[example]]
name = "sample"
path = "examples/sample.rs"
doc-scrape-examples = false
"#;
    assert_eq!(
        compare(packaged, original, &["src/lib.rs", "examples/sample.rs"]),
        Vec::new()
    );
}

#[test]
fn both_manifests_absent_is_a_finding() {
    // The archive validity rules do not require a manifest, so this archive is reachable: it is
    // not a Cargo package, and the comparison says so rather than passing it.
    let findings = super::compare(None, None, &files(FILES), Workspace::Absent);
    assert_eq!(fields(&findings), ["Cargo.toml", "Cargo.toml.orig"]);
    assert!(
        findings
            .iter()
            .all(|finding| finding.kind == ManifestFindingKind::Missing)
    );
}

#[test]
fn a_known_cargo_omission_is_accepted_in_its_own_shape() {
    // A synthetic shape: an original that declares examples whose sources the package's `include`
    // kept out, and a packaged manifest that keeps none of them. (`nom 7.1.3`, the archive this
    // shape was first drawn from, keeps all six examples in both manifests.)
    let original = r#"
[package]
name = "nom"

[[example]]
name = "custom_error"
path = "examples/custom_error.rs"
required-features = ["alloc"]

[[example]]
name = "json"
path = "examples/json.rs"
required-features = ["alloc"]
"#;
    let packaged = r#"
[package]
name = "nom"
autobins = false
autoexamples = false
autotests = false
autobenches = false
"#;
    assert_eq!(compare(packaged, original, &["src/lib.rs"]), Vec::new());

    // `web-time 1.1.0` keeps both declarations in its packaged manifest although neither source is
    // in the package, so the packaged side carries one missing finding for each.
    let original = r#"
[package]
name = "web-time"

[[example]]
name = "benchmark"
path = "benches/benchmark.rs"

[[test]]
name = "serde"
path = "tests/serde.rs"
required-features = ["serde"]
"#;
    let packaged = r#"
[package]
name = "web-time"
autobins = false
autoexamples = false
autotests = false
autobenches = false

[[example]]
name = "benchmark"
path = "benches/benchmark.rs"

[[test]]
name = "serde"
path = "tests/serde.rs"
required-features = ["serde"]
"#;
    let findings = compare(packaged, original, &["src/lib.rs"]);
    assert_eq!(fields(&findings), ["example.benchmark", "test.serde"]);
    assert!(
        findings
            .iter()
            .all(|finding| finding.kind == ManifestFindingKind::Missing
                && finding.original.is_some()
                && finding.packaged.is_some())
    );
}

#[test]
fn each_old_spelling_is_an_alias_before_2024_and_invalid_in_it() {
    let cases = [
        (
            "[dev_dependencies]\nhelper = { version = \"1\" }\n",
            "dev-dependencies",
            "helper",
        ),
        (
            "[build_dependencies]\nhelper = { version = \"1\" }\n",
            "build-dependencies",
            "helper",
        ),
    ];
    for (old_table, dashed, name) in cases {
        let original =
            format!("[package]\nname = \"demo\"\n[lib]\npath = \"src/lib.rs\"\n{old_table}");
        let packaged = format!(
            "[package]\nname = \"demo\"\n[lib]\nname = \"demo\"\npath = \"src/lib.rs\"\n[{dashed}.{name}]\nversion = \"1\"\n"
        );
        assert_eq!(
            compare(&packaged, &original, &["src/lib.rs"]),
            Vec::new(),
            "{old_table}"
        );

        let strict = original.replace("name = \"demo\"\n", "name = \"demo\"\nedition = \"2024\"\n");
        let packaged_strict = packaged.replace(
            "path = \"src/lib.rs\"",
            "path = \"src/lib.rs\"\nedition = \"2024\"",
        );
        let findings = compare(&packaged_strict, &strict, &["src/lib.rs"]);
        assert!(
            findings
                .iter()
                .any(|finding| finding.kind == ManifestFindingKind::Invalid
                    && finding.detail == Some("old-spelling")),
            "{old_table} in 2024: {findings:?}"
        );
    }

    // The attribute spellings, alone and beside the dashed one.
    for (old, dashed) in [
        ("default_features = false", "default-features = false"),
        ("proc_macro = true", "proc-macro = true"),
        ("crate_type = [\"rlib\"]", "crate-type = [\"rlib\"]"),
    ] {
        let original = if old.starts_with("default_features") {
            format!(
                "[package]\nname = \"demo\"\n[lib]\npath = \"src/lib.rs\"\n[dependencies]\nhelper = {{ version = \"1\", {old} }}\n"
            )
        } else {
            format!("[package]\nname = \"demo\"\n[lib]\npath = \"src/lib.rs\"\n{old}\n")
        };
        let packaged = if old.starts_with("default_features") {
            format!(
                "[package]\nname = \"demo\"\n[lib]\nname = \"demo\"\npath = \"src/lib.rs\"\n[dependencies.helper]\nversion = \"1\"\n{dashed}\n"
            )
        } else {
            format!(
                "[package]\nname = \"demo\"\n[lib]\nname = \"demo\"\npath = \"src/lib.rs\"\n{dashed}\n"
            )
        };
        let findings = compare(&packaged, &original, &["src/lib.rs"]);
        assert!(
            findings.is_empty()
                || findings
                    .iter()
                    .all(|finding| finding.detail == Some("old-spelling")),
            "{old}: {findings:?}"
        );
        let strict = original.replace("name = \"demo\"\n", "name = \"demo\"\nedition = \"2024\"\n");
        let packaged_strict = packaged.replace(
            "path = \"src/lib.rs\"",
            "path = \"src/lib.rs\"\nedition = \"2024\"",
        );
        let findings = compare(&packaged_strict, &strict, &["src/lib.rs"]);
        assert!(
            findings
                .iter()
                .any(|finding| finding.kind == ManifestFindingKind::Invalid),
            "{old} in 2024: {findings:?}"
        );
    }
}

#[test]
fn malformed_shapes_are_invalid_and_not_absent() {
    // A table instead of a list for a non-library target, and a list instead of a table for the
    // library.
    let findings = compare(
        "[package]\nname = \"demo\"\n[bin]\nname = \"tool\"\npath = \"src/bin/tool.rs\"\n",
        "[package]\nname = \"demo\"\n[[bin]]\nname = \"tool\"\npath = \"src/bin/tool.rs\"\n",
        &["src/bin/tool.rs"],
    );
    assert_eq!(fields(&findings), ["bin"]);
    assert_eq!(findings[0].kind, ManifestFindingKind::Invalid);

    let findings = compare(
        "[package]\nname = \"demo\"\n[[lib]]\nname = \"demo\"\npath = \"src/lib.rs\"\n",
        "[package]\nname = \"demo\"\n[lib]\npath = \"src/lib.rs\"\n",
        &["src/lib.rs"],
    );
    assert_eq!(fields(&findings), ["lib"]);
    assert_eq!(findings[0].kind, ManifestFindingKind::Invalid);

    // A non-string target path or name, with the declaration attached.
    let findings = compare(
        "[package]\nname = \"demo\"\n[[bin]]\nname = \"tool\"\npath = 1\n",
        "[package]\nname = \"demo\"\n[[bin]]\nname = \"tool\"\npath = \"src/bin/tool.rs\"\n",
        &["src/bin/tool.rs"],
    );
    assert_eq!(fields(&findings), ["bin.path"]);
    assert_eq!(findings[0].kind, ManifestFindingKind::Invalid);
    assert_eq!(findings[0].detail, Some("not-a-string"));
    assert_eq!(findings[0].packaged.as_deref(), Some("1"));

    let findings = compare(
        "[package]\nname = \"demo\"\n[[bin]]\nname = 1\npath = \"src/bin/tool.rs\"\n",
        "[package]\nname = \"demo\"\n[[bin]]\nname = \"tool\"\npath = \"src/bin/tool.rs\"\n",
        &["src/bin/tool.rs"],
    );
    assert_eq!(fields(&findings), ["bin.name"]);
    assert_eq!(findings[0].kind, ManifestFindingKind::Invalid);

    // A dependency table that is not a table.
    let findings = compare(
        "dependencies = 3\n\n[package]\nname = \"demo\"\n",
        "[package]\nname = \"demo\"\n[dependencies]\nhelper = \"1\"\n",
        &["src/lib.rs"],
    );
    let finding = at(&findings, "dependencies");
    assert_eq!(finding.kind, ManifestFindingKind::Invalid);
    assert_eq!(finding.detail, Some("not-a-table"));
}

#[test]
fn a_2024_member_cannot_turn_off_inherited_default_features() {
    let workspace = r#"
[workspace]
members = ["member"]

[workspace.dependencies]
helper = { path = "helper", version = "3" }
"#;
    let original = r#"
[package]
name = "member"
version = "0.1.0"
edition = "2024"

[dependencies]
helper = { workspace = true, default-features = false }
"#;
    let packaged = r#"
[package]
name = "member"
version = "0.1.0"
edition = "2024"

[dependencies.helper]
version = "3"
default-features = false
"#;
    let findings = compare_in_workspace(packaged, original, &["src/lib.rs"], workspace);
    eprintln!("DEBUG {findings:#?}");
    assert_eq!(fields(&findings), ["dependencies.helper"]);
    assert_eq!(findings[0].kind, ManifestFindingKind::Invalid);
    assert_eq!(findings[0].detail, Some("workspace-default-features"));

    // With the workspace entry itself off, the member's off agrees.
    let workspace = workspace.replace(
        "helper = { path = \"helper\", version = \"3\" }",
        "helper = { path = \"helper\", version = \"3\", default-features = false }",
    );
    assert_eq!(
        compare_in_workspace(packaged, original, &["src/lib.rs"], &workspace),
        Vec::new()
    );
}

#[test]
fn a_packaged_registry_name_or_an_original_index_is_a_finding() {
    // A packaged `registry` with no index, when the original declares no source.
    let packaged = r#"
[package]
name = "demo"

[dependencies.helper]
version = "1"
registry = "examples"
"#;
    let original = r#"
[package]
name = "demo"

[dependencies]
helper = { version = "1" }
"#;
    let findings = compare(packaged, original, &["src/lib.rs"]);
    assert_eq!(fields(&findings), ["dependencies.helper.registry"]);
    assert_eq!(findings[0].kind, ManifestFindingKind::Different);
    assert_eq!(findings[0].detail, Some("packaged-source"));
    assert_eq!(findings[0].packaged.as_deref(), Some("\"examples\""));

    // An explicit original `registry-index` is a field Cargo does not read there.
    let original = r#"
[package]
name = "demo"

[dependencies]
helper = { version = "1", registry-index = "sparse+https://registry.example/" }
"#;
    let findings = compare(
        "[package]\nname = \"demo\"\n[dependencies.helper]\nversion = \"1\"\n",
        original,
        &["src/lib.rs"],
    );
    assert_eq!(fields(&findings), ["dependencies.helper.registry-index"]);
    assert_eq!(findings[0].kind, ManifestFindingKind::Unresolved);
    assert_eq!(findings[0].detail, Some("original-registry-index"));
    assert_eq!(
        findings[0].original.as_deref(),
        Some("\"sparse+https://registry.example/\"")
    );
}

#[test]
fn a_packaged_inherited_edition_is_not_a_resolved_manifest() {
    let packaged = r#"
[package]
name = "demo"
edition.workspace = true
"#;
    let original = r#"
[package]
name = "demo"
edition.workspace = true
"#;
    let workspace = r#"
[workspace]
members = ["member"]

[workspace.package]
edition = "2021"
"#;
    let findings = compare_in_workspace(packaged, original, &["src/lib.rs"], workspace);
    let finding = at(&findings, "package.edition");
    assert_eq!(finding.kind, ManifestFindingKind::Invalid);
    assert_eq!(finding.detail, Some("packaged-inherits"));
}

#[test]
fn two_values_that_share_a_prefix_still_differ() {
    // Two long paths that agree on the first 256 bytes are compared as values, and their
    // findings carry the digest of the whole value.
    let directory = "a/".repeat(130);
    let first = format!("src/{directory}first.rs");
    let second = format!("src/{directory}second.rs");
    let original = format!("[package]\nname = \"demo\"\n[lib]\npath = \"{first}\"\n");
    let packaged =
        format!("[package]\nname = \"demo\"\n[lib]\nname = \"demo\"\npath = \"{second}\"\n");
    let files = [first.as_str(), second.as_str()];
    let findings = compare(&packaged, &original, &files);
    assert_eq!(fields(&findings), ["lib.path"]);
    let packaged = findings[0].packaged.as_deref().unwrap();
    let original = findings[0].original.as_deref().unwrap();
    assert!(!packaged.ends_with("second.rs\"\n"));
    assert!(packaged.contains("… (sha256 "), "{packaged}");
    assert!(original.contains("… (sha256 "), "{original}");
    assert_ne!(packaged, original);
}

#[test]
fn an_inherited_field_needs_the_workspace() {
    assert!(super::needs_workspace(Some(
        b"[package]\nname = \"demo\"\n\n[dependencies]\nhelper = { workspace = true }\n"
    )));
    assert!(super::needs_workspace(Some(
        b"[package]\nname = \"demo\"\nedition.workspace = true\n"
    )));
    assert!(!super::needs_workspace(Some(
        b"[package]\nname = \"demo\"\n[dependencies]\nhelper = \"1\"\n"
    )));
    assert!(!super::needs_workspace(None));
}

#[test]
fn a_duplicate_target_is_invalid_with_its_declaration() {
    // Cargo 1.95: "found duplicate example name example, but all example targets must have a
    // unique name".
    let original = r#"
[package]
name = "demo"

[[example]]
name = "sample"
path = "examples/sample.rs"
"#;
    let packaged = r#"
[package]
name = "demo"
autoexamples = false

[[example]]
name = "sample"
path = "examples/sample.rs"

[[example]]
name = "sample"
path = "examples/other.rs"
"#;
    let findings = compare(
        packaged,
        original,
        &["src/lib.rs", "examples/sample.rs", "examples/other.rs"],
    );
    let finding = at(&findings, "example.sample");
    assert_eq!(finding.kind, ManifestFindingKind::Invalid);
    assert_eq!(finding.detail, Some("duplicate-target"));
    let declared = finding
        .packaged
        .as_deref()
        .expect("the declaration is attached");
    assert!(declared.contains("examples/other.rs"), "{declared}");
}

#[test]
fn an_invalid_old_table_beside_a_valid_dashed_one_is_invalid() {
    // Cargo 1.95 refuses `dev_dependencies = 3` even beside a well-formed `[dev-dependencies]`.
    let original = r#"
[package]
name = "demo"

[dev-dependencies]
helper = { version = "1" }
"#;
    let packaged = r#"
dev_dependencies = 3

[package]
name = "demo"

[dev-dependencies.helper]
version = "1"
"#;
    let findings = compare(packaged, original, &["src/lib.rs"]);
    let finding = findings
        .iter()
        .find(|finding| {
            finding.field == "dev-dependencies" && finding.kind == ManifestFindingKind::Invalid
        })
        .expect("the old spelling's shape is invalid");
    assert_eq!(finding.detail, Some("not-a-table"));
    assert_eq!(finding.packaged.as_deref(), Some("3"));
}

#[test]
fn every_invalid_or_unresolved_finding_carries_the_declaration_it_read() {
    // A packaged `package.edition` that inherits carries the row.
    let findings = compare(
        "[package]\nname = \"demo\"\nedition.workspace = true\n",
        "[package]\nname = \"demo\"\nedition = \"2021\"\n",
        &["src/lib.rs"],
    );
    let finding = at(&findings, "package.edition");
    assert_eq!(finding.kind, ManifestFindingKind::Invalid);
    assert_eq!(finding.packaged.as_deref(), Some("{ workspace = true }"));

    // A target table where a list belongs carries the table.
    let findings = compare(
        "[package]\nname = \"demo\"\n[bin]\nname = \"tool\"\npath = \"src/bin/tool.rs\"\n",
        "[package]\nname = \"demo\"\n[[bin]]\nname = \"tool\"\npath = \"src/bin/tool.rs\"\n",
        &["src/bin/tool.rs"],
    );
    let finding = at(&findings, "bin");
    assert_eq!(finding.kind, ManifestFindingKind::Invalid);
    let declared = finding
        .packaged
        .as_deref()
        .expect("the declaration is attached");
    assert!(declared.contains("src/bin/tool.rs"), "{declared}");

    // A rejected path carries the path it names.
    let findings = compare(
        "[package]\nname = \"demo\"\n[lib]\nname = \"demo\"\npath = \"/etc/lib.rs\"\n",
        "[package]\nname = \"demo\"\n[lib]\npath = \"src/lib.rs\"\n",
        &["src/lib.rs"],
    );
    let finding = at(&findings, "lib.path");
    assert_eq!(finding.kind, ManifestFindingKind::Invalid);
    assert_eq!(finding.packaged.as_deref(), Some("\"/etc/lib.rs\""));

    // A dependency whose inherited value cannot be read carries the member's row.
    let original = r#"
[package]
name = "member"

[dependencies]
helper = { workspace = true, optional = true }
"#;
    let packaged =
        "[package]\nname = \"member\"\n[dependencies.helper]\nversion = \"1\"\noptional = true\n";
    let findings = compare(packaged, original, &["src/lib.rs"]);
    let finding = at(&findings, "dependencies.helper");
    assert_eq!(finding.kind, ManifestFindingKind::Unresolved);
    assert_eq!(finding.detail, Some("workspace-absent"));
    let declared = finding.original.as_deref().expect("the member's row");
    assert!(declared.contains("workspace = true"), "{declared}");
    assert!(declared.contains("optional = true"), "{declared}");
}

#[test]
fn a_present_but_malformed_in_scope_field_is_invalid_with_its_declaration() {
    let cases = [
        (
            "features = 3\n\n[package]\nname = \"demo\"\n",
            "features",
            "not-a-table",
        ),
        (
            "target = 3\n\n[package]\nname = \"demo\"\n",
            "target",
            "not-a-table",
        ),
        (
            "[package]\nname = \"demo\"\n[target]\n\"cfg(unix)\" = 3\n",
            "target.\"cfg(unix)\"",
            "not-a-table",
        ),
        (
            "[package]\nname = \"demo\"\n[dependencies]\nhelper = { version = \"1\", workspace = false }\n",
            "dependencies.helper.workspace",
            "workspace-false",
        ),
    ];
    for (packaged, field, detail) in cases {
        let findings = compare(packaged, "[package]\nname = \"demo\"\n", &["src/lib.rs"]);
        let finding = at(&findings, field);
        assert_eq!(finding.kind, ManifestFindingKind::Invalid, "{field}");
        assert_eq!(finding.detail, Some(detail), "{field}");
        assert!(finding.packaged.is_some(), "{field}");
    }

    // A non-boolean old attribute beside a valid dashed one is invalid, whichever Cargo reads.
    let original = r#"
[package]
name = "demo"

[dependencies]
helper = { version = "1", default_features = "not-a-boolean", default-features = false }
"#;
    let findings = compare(
        "[package]\nname = \"demo\"\n[dependencies.helper]\nversion = \"1\"\ndefault-features = false\n",
        original,
        &["src/lib.rs"],
    );
    let finding = at(&findings, "dependencies.helper.default_features");
    assert_eq!(finding.kind, ManifestFindingKind::Invalid);
    assert_eq!(finding.detail, Some("not-a-boolean"));
    assert_eq!(finding.original.as_deref(), Some("\"not-a-boolean\""));

    // A non-boolean `proc_macro` beside a valid `proc-macro` is invalid too.
    let original = "[package]\nname = \"demo\"\n[lib]\npath = \"src/lib.rs\"\nproc_macro = \"yes\"\nproc-macro = true\n";
    let packaged = "[package]\nname = \"demo\"\n[lib]\nname = \"demo\"\npath = \"src/lib.rs\"\nproc-macro = true\n";
    let findings = compare(packaged, original, &["src/lib.rs"]);
    let finding = at(&findings, "lib.proc_macro");
    assert_eq!(finding.kind, ManifestFindingKind::Invalid);
    assert_eq!(finding.detail, Some("not-a-boolean"));
    assert_eq!(finding.original.as_deref(), Some("\"yes\""));
}

#[test]
fn a_missing_source_attaches_each_side_own_declaration() {
    // The same absent path declared with different attributes on each side: the finding names the
    // packaged declaration, not the original's.
    let original = r#"
[package]
name = "demo"

[[bench]]
name = "speed"
path = "benches/speed.rs"
harness = false
"#;
    let packaged = r#"
[package]
name = "demo"
autobenches = false

[[bench]]
name = "speed"
path = "benches/speed.rs"
harness = true
required-features = ["extra"]
"#;
    let findings = compare(packaged, original, &["src/lib.rs"]);
    let finding = findings
        .iter()
        .find(|finding| {
            finding.field == "bench.speed" && finding.kind == ManifestFindingKind::Missing
        })
        .expect("the packaged declaration has no source");
    let packaged = finding
        .packaged
        .as_deref()
        .expect("the packaged declaration");
    assert!(packaged.contains("required-features"), "{packaged}");
    assert!(packaged.contains("harness = true"), "{packaged}");
    let original = finding
        .original
        .as_deref()
        .expect("the original declaration");
    assert!(original.contains("harness = false"), "{original}");
    assert!(!original.contains("required-features"), "{original}");
}

#[test]
fn every_present_alias_is_validated_before_precedence() {
    // Both spellings present and equally valid, in edition 2024: Cargo refuses the old one.
    let original = "[package]\nname = \"demo\"\nedition = \"2024\"\n\n[dependencies]\nhelper = { version = \"1\", default-features = false, default_features = false }\n";
    let packaged = "[package]\nname = \"demo\"\nedition = \"2024\"\n\n[dependencies.helper]\nversion = \"1\"\ndefault-features = false\ndefault_features = false\n";
    let findings = compare(packaged, original, &["src/lib.rs"]);
    assert!(
        findings.iter().any(
            |finding| finding.field == "dependencies.helper.default_features"
                && finding.kind == ManifestFindingKind::Invalid
                && finding.detail == Some("old-spelling")
        ),
        "{findings:?}"
    );

    let original = "[package]\nname = \"demo\"\nedition = \"2024\"\n[lib]\npath = \"src/lib.rs\"\ncrate-type = [\"rlib\"]\ncrate_type = [\"rlib\"]\n";
    let packaged = "[package]\nname = \"demo\"\nedition = \"2024\"\n[lib]\nname = \"demo\"\npath = \"src/lib.rs\"\ncrate-type = [\"rlib\"]\ncrate_type = [\"rlib\"]\n";
    let findings = compare(packaged, original, &["src/lib.rs"]);
    assert!(
        findings
            .iter()
            .any(|finding| finding.field == "lib.crate_type"
                && finding.kind == ManifestFindingKind::Invalid
                && finding.detail == Some("old-spelling")),
        "{findings:?}"
    );

    // A legacy list with a non-string member is invalid even beside a valid dashed list.
    let original = "[package]\nname = \"demo\"\nedition = \"2021\"\n[lib]\npath = \"src/lib.rs\"\ncrate-type = [\"rlib\"]\ncrate_type = [\"rlib\", 3]\n";
    let packaged = "[package]\nname = \"demo\"\nedition = \"2021\"\n[lib]\nname = \"demo\"\npath = \"src/lib.rs\"\ncrate-type = [\"rlib\"]\n";
    let findings = compare(packaged, original, &["src/lib.rs"]);
    let finding = at(&findings, "lib.crate_type");
    assert_eq!(finding.kind, ManifestFindingKind::Invalid);
    assert_eq!(finding.detail, Some("not-a-list"));
    assert_eq!(finding.original.as_deref(), Some("[\"rlib\", 3]"));
}

#[test]
fn an_original_source_key_of_the_wrong_type_is_invalid() {
    for source in ["path", "git", "branch", "tag", "rev"] {
        let original = format!(
            "[package]\nname = \"demo\"\n\n[dependencies]\nhelper = {{ version = \"1\", {source} = 3 }}\n"
        );
        let findings = compare(
            "[package]\nname = \"demo\"\n[dependencies.helper]\nversion = \"1\"\n",
            &original,
            &["src/lib.rs"],
        );
        let finding = at(&findings, &format!("dependencies.helper.{source}"));
        assert_eq!(finding.kind, ManifestFindingKind::Invalid, "{source}");
        assert_eq!(finding.detail, Some("not-a-string"), "{source}");
        assert_eq!(finding.original.as_deref(), Some("3"), "{source}");
    }
}

#[test]
fn an_invalid_dependency_source_combination_is_invalid() {
    let packaged = "[package]\nname = \"demo\"\n[dependencies.helper]\nversion = \"1\"\n";
    for (row, detail) in [
        (
            "{ version = \"1\", git = \"https://example.invalid/repo\", path = \"helper\" }",
            "source-combination",
        ),
        (
            "{ version = \"1\", git = \"https://example.invalid/repo\", branch = \"main\", tag = \"v1\" }",
            "source-selectors",
        ),
        (
            "{ version = \"1\", branch = \"main\" }",
            "selector-without-git",
        ),
        (
            "{ version = \"1\", registry = \"examples\", registry-index = \"sparse+https://registry.example/\" }",
            "source-combination",
        ),
    ] {
        let original = format!("[package]\nname = \"demo\"\n\n[dependencies]\nhelper = {row}\n");
        let findings = compare(packaged, &original, &["src/lib.rs"]);
        let finding = at(&findings, "dependencies.helper");
        assert_eq!(finding.kind, ManifestFindingKind::Invalid, "{row}");
        assert_eq!(finding.detail, Some(detail), "{row}");
        let expected = toml::from_str::<toml::Value>(&format!("helper = {row}"))
            .unwrap()
            .get("helper")
            .unwrap()
            .to_string();
        assert_eq!(
            finding.original.as_deref(),
            Some(expected.as_str()),
            "{row}"
        );
    }

    // `path` with a registry is accepted: the packaged manifest records the registry index, so
    // the provenance is compared as for any registry dependency.
    let accepted_original = "[package]\nname = \"demo\"\n\n[dependencies]\nhelper = { version = \"1\", path = \"helper\", registry = \"examples\" }\n";
    let accepted_packaged = "[package]\nname = \"demo\"\n\n[dependencies.helper]\nversion = \"1\"\nregistry-index = \"sparse+https://registry.example/\"\n";
    let findings = compare(accepted_packaged, accepted_original, &["src/lib.rs"]);
    assert_absent(&findings, "dependencies.helper");
    let finding = at(&findings, "dependencies.helper.registry");
    assert_eq!(finding.kind, ManifestFindingKind::Unresolved);
    assert_eq!(finding.detail, Some("registry-mapping-unknown"));

    // One source, or a Git source with one selector, is the rewrite's accepted input.
    for row in [
        "{ version = \"1\", path = \"helper\" }",
        "{ version = \"1\", git = \"https://example.invalid/repo\", branch = \"main\" }",
    ] {
        let original = format!("[package]\nname = \"demo\"\n\n[dependencies]\nhelper = {row}\n");
        let findings = compare(packaged, &original, &["src/lib.rs"]);
        assert_eq!(findings, Vec::new(), "{row}");
    }
}

#[test]
fn a_non_boolean_workspace_value_leaves_the_entry_unresolved() {
    let packaged = "[package]\nname = \"demo\"\n\n[dependencies.helper]\nversion = \"2\"\n";
    let original = "[package]\nname = \"demo\"\n\n[dependencies]\nhelper = { version = \"1\", workspace = \"yes\" }\n";
    let findings = compare(packaged, original, &["src/lib.rs"]);
    let workspace = at(&findings, "dependencies.helper.workspace");
    assert_eq!(workspace.kind, ManifestFindingKind::Invalid);
    assert_eq!(workspace.detail, Some("not-a-boolean"));
    // The entry is not read as a plain declaration, so its version is not compared.
    assert_absent(&findings, "dependencies.helper.version");
}

#[test]
fn the_ignored_dependency_table_is_validated_too() {
    // A dashed table beside an ignored legacy one: Cargo parses both, so a malformed row or
    // attribute in the ignored one is a finding, and nothing of it becomes a dependency fact.
    let original = r#"
[package]
name = "demo"

[dev-dependencies]
helper = { version = "1" }
"#;
    let packaged = r#"
[package]
name = "demo"

[dev-dependencies.helper]
version = "1"

[dev_dependencies]
other = 3
"#;
    let findings = compare(packaged, original, &["src/lib.rs"]);
    let finding = at(&findings, "dev-dependencies.other");
    assert_eq!(finding.kind, ManifestFindingKind::Invalid);
    assert_eq!(finding.detail, Some("not-a-dependency"));
    assert_eq!(finding.packaged.as_deref(), Some("3"));

    let packaged = r#"
[package]
name = "demo"

[dev-dependencies.helper]
version = "1"

[dev_dependencies.other]
version = "1"
optional = "yes"
"#;
    let findings = compare(packaged, original, &["src/lib.rs"]);
    let finding = at(&findings, "dev-dependencies.other.optional");
    assert_eq!(finding.kind, ManifestFindingKind::Invalid);
    assert_eq!(finding.detail, Some("not-a-boolean"));

    // A well-formed ignored table beside a dashed one is accepted as Cargo accepts it, and its
    // rows are not compared.
    let packaged = r#"
[package]
name = "demo"

[dev-dependencies.helper]
version = "1"

[dev_dependencies.other]
version = "2"
"#;
    assert_eq!(compare(packaged, original, &["src/lib.rs"]), Vec::new());
}

#[test]
fn a_workspace_dependency_cannot_be_optional() {
    let workspace = r#"
[workspace]
members = ["member"]

[workspace.dependencies]
helper = { version = "1", optional = true }
"#;
    let original = r#"
[package]
name = "member"

[dependencies]
helper = { workspace = true }
"#;
    let packaged = "[package]\nname = \"member\"\n[dependencies.helper]\nversion = \"1\"\n";
    let findings = compare_in_workspace(packaged, original, &["src/lib.rs"], workspace);
    let finding = at(&findings, "dependencies.helper");
    assert_eq!(finding.kind, ManifestFindingKind::Invalid);
    assert_eq!(finding.detail, Some("workspace-optional"));
    assert_eq!(finding.original.as_deref(), Some("true"));

    // `optional = false` on the workspace row is accepted.
    let workspace = workspace.replace("optional = true", "optional = false");
    assert_eq!(
        compare_in_workspace(packaged, original, &["src/lib.rs"], &workspace),
        Vec::new()
    );
}

#[test]
fn a_workspace_dependency_registry_is_the_effective_one() {
    let workspace = |row: &str| {
        format!(
            "[workspace]\nmembers = [\"member\"]\n\n[workspace.dependencies]\nhelper = {{ version = \"1\"{row} }}\n"
        )
    };
    let original =
        "[package]\nname = \"member\"\n\n[dependencies]\nhelper = { workspace = true }\n";

    // The workspace names a registry, and the packaged manifest does not: a dropped source.
    let findings = compare_in_workspace(
        "[package]\nname = \"member\"\n[dependencies.helper]\nversion = \"1\"\n",
        original,
        &["src/lib.rs"],
        &workspace(", registry = \"examples\""),
    );
    let finding = at(&findings, "dependencies.helper.registry");
    assert_eq!(finding.kind, ManifestFindingKind::Different);
    assert_eq!(finding.original.as_deref(), Some("\"examples\""));

    // The workspace names a registry and the packaged manifest names an index: unresolved mapping.
    let findings = compare_in_workspace(
        "[package]\nname = \"member\"\n[dependencies.helper]\nversion = \"1\"\nregistry-index = \"sparse+https://registry.example/\"\n",
        original,
        &["src/lib.rs"],
        &workspace(", registry = \"examples\""),
    );
    let finding = at(&findings, "dependencies.helper.registry");
    assert_eq!(finding.kind, ManifestFindingKind::Unresolved);
    assert_eq!(finding.detail, Some("registry-mapping-unknown"));

    // The workspace row itself declares an index, which Cargo does not read there.
    let findings = compare_in_workspace(
        "[package]\nname = \"member\"\n[dependencies.helper]\nversion = \"1\"\n",
        original,
        &["src/lib.rs"],
        &workspace(", registry-index = \"sparse+https://registry.example/\""),
    );
    let finding = at(&findings, "dependencies.helper.registry-index");
    assert_eq!(finding.kind, ManifestFindingKind::Unresolved);
    assert_eq!(finding.detail, Some("original-registry-index"));
    assert_eq!(
        finding.original.as_deref(),
        Some("\"sparse+https://registry.example/\"")
    );

    // A member row that names another registry does not shadow the workspace row's source: the
    // workspace registry is effective, and the member's own key is a separate invalid declaration.
    let member_registry = "[package]\nname = \"member\"\n\n[dependencies]\nhelper = { workspace = true, registry = \"other\" }\n";
    let findings = compare_in_workspace(
        "[package]\nname = \"member\"\n[dependencies.helper]\nversion = \"1\"\n",
        member_registry,
        &["src/lib.rs"],
        &workspace(", registry = \"examples\""),
    );
    let finding = at(&findings, "dependencies.helper.registry");
    assert_eq!(finding.kind, ManifestFindingKind::Different);
    assert_eq!(finding.original.as_deref(), Some("\"examples\""));
    let invalid = at(&findings, "dependencies.helper");
    assert_eq!(invalid.kind, ManifestFindingKind::Invalid);
    assert_eq!(invalid.detail, Some("member-declares-source"));
    assert_eq!(
        invalid.original.as_deref(),
        Some("{ registry = \"other\", workspace = true }")
    );
}

#[test]
fn competing_target_candidates_are_reported() {
    // A name-only target with two plausible paths.
    let original = "[package]\nname = \"demo\"\n[[bin]]\nname = \"auxiliary\"\n";
    let packaged = "[package]\nname = \"demo\"\nautobins = false\n[[bin]]\nname = \"auxiliary\"\npath = \"src/bin/auxiliary.rs\"\n";
    let findings = compare(
        packaged,
        original,
        &["src/bin/auxiliary.rs", "src/bin/auxiliary/main.rs"],
    );
    let finding = at(&findings, "bin.auxiliary.path");
    assert_eq!(finding.kind, ManifestFindingKind::Invalid);
    assert_eq!(finding.detail, Some("ambiguous-target-path"));

    // Two discovered sources under one name.
    let original = "[package]\nname = \"demo\"\n";
    let packaged = "[package]\nname = \"demo\"\nautobins = false\n";
    let findings = compare(
        packaged,
        original,
        &["src/bin/auxiliary.rs", "src/bin/auxiliary/main.rs"],
    );
    let finding = at(&findings, "bin.auxiliary");
    assert_eq!(finding.kind, ManifestFindingKind::Invalid);
    assert_eq!(finding.detail, Some("ambiguous-target-path"));

    // The default binary and a `src/bin` binary of the same name.
    let findings = compare(
        "[package]\nname = \"demo\"\nautobins = false\n",
        "[package]\nname = \"demo\"\n",
        &["src/main.rs", "src/bin/demo.rs"],
    );
    let finding = at(&findings, "bin.demo");
    assert_eq!(finding.kind, ManifestFindingKind::Invalid);
    assert_eq!(finding.detail, Some("ambiguous-target-path"));
}

#[test]
fn a_name_only_package_binary_competes_with_a_conventional_path() {
    // The declared binary takes its name from the package and declares no path, so both
    // `src/main.rs` and `src/bin/demo.rs` are candidates. Auto-discovery is off, so no later
    // discovery step would report the collision.
    let manifest = "[package]\nname = \"demo\"\nedition = \"2021\"\nautobins = false\n[[bin]]\nname = \"demo\"\n";
    let findings = compare(manifest, manifest, &["src/main.rs", "src/bin/demo.rs"]);
    let finding = at(&findings, "bin.demo.path");
    assert_eq!(finding.kind, ManifestFindingKind::Invalid);
    assert_eq!(finding.detail, Some("ambiguous-target-path"));
    assert_eq!(
        finding.packaged.as_deref(),
        Some("[\"src/main.rs\", \"src/bin/demo.rs\"]")
    );

    // One present conventional source is not ambiguous; a path the archive does not hold is not a
    // competing candidate.
    let findings = compare(manifest, manifest, &["src/main.rs"]);
    assert_absent(&findings, "bin.demo.path");
    let findings = compare(manifest, manifest, &["src/bin/demo.rs"]);
    assert_absent(&findings, "bin.demo.path");
}

#[test]
fn an_edition_2015_library_is_inferred_at_its_legacy_path() {
    // Cargo 1.95 inferred a pathless edition-2015 library from `src/demo.rs` and wrote that path
    // into the packaged manifest; the `.orig` keeps the pathless declaration.
    let packaged =
        "[package]\nname = \"demo\"\nedition = \"2015\"\n\n[lib]\npath = \"src/demo.rs\"\n";
    let original = "[package]\nname = \"demo\"\nedition = \"2015\"\n\n[lib]\n";
    assert_eq!(
        compare(packaged, original, &["src/demo.rs", "src/main.rs"]),
        Vec::new()
    );

    // A declared library name selects its own legacy path.
    let packaged = "[package]\nname = \"demo\"\nedition = \"2015\"\n\n[lib]\nname = \"renamed\"\npath = \"src/renamed.rs\"\n";
    let original = "[package]\nname = \"demo\"\nedition = \"2015\"\n\n[lib]\nname = \"renamed\"\n";
    assert_eq!(compare(packaged, original, &["src/renamed.rs"]), Vec::new());

    // If the packaged manifest omits the library, its source is in the archive, so the omission
    // is not Cargo's rewrite and the library is reported.
    let findings = compare(
        "[package]\nname = \"demo\"\nedition = \"2015\"\n",
        original,
        &["src/renamed.rs"],
    );
    let finding = at(&findings, "lib");
    assert_eq!(finding.kind, ManifestFindingKind::Different);
    assert_eq!(
        finding.original.as_deref(),
        Some(
            "{ crate-type = [\"lib\"], edition = 2015, harness = true, name = \"renamed\", path = \"src/renamed.rs\", proc-macro = false }"
        )
    );
}

#[test]
fn an_edition_2015_package_binary_prefers_main() {
    // Cargo 1.95 selected `src/main.rs` over the competing `src/bin` source in edition 2015.
    let manifest = "[package]\nname = \"demo\"\nedition = \"2015\"\nautobins = false\n\n[[bin]]\nname = \"demo\"\n";
    assert_eq!(
        compare(manifest, manifest, &["src/main.rs", "src/bin/demo.rs"]),
        Vec::new()
    );

    // An edition the comparison cannot read decides neither reading.
    let manifest = "[package]\nname = \"demo\"\nedition.workspace = true\nautobins = false\n\n[[bin]]\nname = \"demo\"\n";
    let findings = compare(manifest, manifest, &["src/main.rs", "src/bin/demo.rs"]);
    let finding = at(&findings, "bin.demo.path");
    assert_eq!(finding.kind, ManifestFindingKind::Unresolved);
    assert_eq!(finding.detail, Some("edition-unknown"));
}

#[test]
fn an_edition_2015_pathless_binary_uses_main_for_any_name() {
    // Cargo 1.95 selected `src/main.rs` for a pathless edition 2015 binary named `auxiliary`.
    let original = "[package]\nname = \"demo\"\nedition = \"2015\"\nautobins = false\n\n[[bin]]\nname = \"auxiliary\"\n";
    let packaged = "[package]\nname = \"demo\"\nedition = \"2015\"\nautobins = false\n\n[[bin]]\nname = \"auxiliary\"\npath = \"src/main.rs\"\n";
    assert_eq!(
        compare(packaged, original, &["src/lib.rs", "src/main.rs"]),
        Vec::new()
    );

    // The packaged manifest omits the binary, but its source is in the archive: not an omission.
    let omissions = compare(
        "[package]\nname = \"demo\"\nedition = \"2015\"\nautobins = false\n",
        original,
        &["src/lib.rs", "src/main.rs"],
    );
    let finding = at(&omissions, "bin.auxiliary");
    assert_eq!(finding.kind, ManifestFindingKind::Different);

    // No conventional or legacy source is present: the absence is not proof of Cargo's omission.
    let manifest = "[package]\nname = \"demo\"\nedition = \"2015\"\nautobins = false\n\n[[bin]]\nname = \"auxiliary\"\n";
    let findings = compare(manifest, manifest, &["src/lib.rs"]);
    let finding = at(&findings, "bin.auxiliary.path");
    assert_eq!(finding.kind, ManifestFindingKind::Unresolved);
    assert_eq!(finding.detail, Some("legacy-target-inference"));

    // A pathless edition 2015 example with no source is unresolved too.
    let manifest = "[package]\nname = \"demo\"\nedition = \"2015\"\nautoexamples = false\n\n[[example]]\nname = \"sample\"\n";
    let findings = compare(manifest, manifest, &["src/lib.rs"]);
    let finding = at(&findings, "example.sample.path");
    assert_eq!(finding.kind, ManifestFindingKind::Unresolved);
    assert_eq!(finding.detail, Some("legacy-target-inference"));
}

#[test]
fn an_invalid_auto_flag_does_not_decide_discovery() {
    let manifest = "[package]\nname = \"demo\"\nautobins = \"yes\"\n";
    let findings = compare(manifest, manifest, &["src/lib.rs", "src/bin/tool.rs"]);
    let flag = at(&findings, "autobins");
    assert_eq!(flag.kind, ManifestFindingKind::Invalid);
    assert_eq!(flag.detail, Some("not-a-boolean"));
    let targets = at(&findings, "targets");
    assert_eq!(targets.kind, ManifestFindingKind::Unresolved);
    assert_eq!(targets.detail, Some("auto-flag-invalid"));
    // The invalid flag does not fall back to the default and discover the binary.
    assert_absent(&findings, "bin.tool");
}

#[test]
fn an_invalid_target_edition_is_invalid_and_undecided() {
    let manifest = "[package]\nname = \"demo\"\nedition = \"2021\"\n\n[[bin]]\nname = \"tool\"\npath = \"src/bin/tool.rs\"\nedition = \"2019\"\n";
    let findings = compare(
        manifest,
        manifest,
        &["src/lib.rs", "src/bin/tool.rs", "src/bin/other.rs"],
    );
    let edition = at(&findings, "bin.tool.edition");
    assert_eq!(edition.kind, ManifestFindingKind::Invalid);
    assert_eq!(edition.detail, Some("not-an-edition"));

    // The invalid edition is not replaced by the package's edition in the target fact.
    let without = "[package]\nname = \"demo\"\nedition = \"2021\"\nautobins = false\n";
    let findings = compare(without, manifest, &["src/lib.rs", "src/bin/tool.rs"]);
    let target = findings
        .iter()
        .find(|finding| finding.field == "bin.tool")
        .expect("the one-sided target");
    let original = target
        .original
        .as_deref()
        .expect("the original declaration");
    assert!(!original.contains("edition"), "{original}");
}

#[test]
fn a_target_path_needs_a_name_and_a_name_needs_one_component() {
    // Cargo requires a name for a non-library target that declares a path.
    let manifest = "[package]\nname = \"demo\"\n\n[[bin]]\npath = \"src/tool.rs\"\n";
    let findings = compare(manifest, manifest, &["src/tool.rs"]);
    let finding = at(&findings, "bin.name");
    assert_eq!(finding.kind, ManifestFindingKind::Invalid);
    assert_eq!(finding.detail, Some("target-name-required"));

    // An empty target name is refused.
    let manifest = "[package]\nname = \"demo\"\n\n[[bin]]\nname = \"\"\npath = \"src/main.rs\"\n";
    let findings = compare(manifest, manifest, &["src/main.rs"]);
    let finding = at(&findings, "bin.name");
    assert_eq!(finding.detail, Some("target-name-empty"));

    // A name with a path separator cannot name one conventional source.
    let manifest = "[package]\nname = \"demo\"\nautobins = false\n\n[[bin]]\nname = \"a/b\"\n";
    let findings = compare(manifest, manifest, &["src/bin/a/b.rs"]);
    let finding = at(&findings, "bin.name");
    assert_eq!(finding.detail, Some("target-name-path"));

    // A package name that cannot name a legacy library path is not turned into one either.
    let manifest = "[package]\nname = \"a/b\"\nedition = \"2015\"\n\n[lib]\n";
    let findings = compare(manifest, manifest, &["src/main.rs"]);
    let finding = at(&findings, "lib.path");
    assert_eq!(finding.kind, ManifestFindingKind::Invalid);
    assert_eq!(finding.detail, Some("target-name-path"));
}

#[test]
#[allow(clippy::too_many_lines, reason = "one rule with its cases")]
fn a_versionless_dev_dependency_needs_a_usable_source() {
    let packaged = "[package]\nname = \"demo\"\n\n[features]\nextra = []\n";
    let edge = "[package]\nname = \"demo\"\n\n[features]\nextra = [\"helper/x\"]\n";

    // A local `path` is a source Cargo resolves, so packaging omits the row and the feature entry
    // that names it, as the probe showed.
    let original = format!("{edge}\n[dev-dependencies]\nhelper = {{ path = \"helper\" }}\n");
    assert_eq!(compare(packaged, &original, &["src/lib.rs"]), Vec::new());

    // A Git source is a source, but the comparison cannot prove that Cargo omits the row: the
    // omission is unresolved and the feature edge stays compared.
    let original = format!(
        "{edge}\n[dev-dependencies]\nhelper = {{ git = \"https://example.invalid/reporepo\" }}\n"
    );
    let findings = compare(packaged, &original, &["src/lib.rs"]);
    let row = at(&findings, "dev-dependencies.helper");
    assert_eq!(row.kind, ManifestFindingKind::Unresolved);
    assert_eq!(row.detail, Some("dev-omission-unproven"));
    assert!(
        row.original
            .as_deref()
            .is_some_and(|value| value.contains("git")),
        "the row is attached"
    );
    let feature = at(&findings, "features.extra");
    assert_eq!(feature.kind, ManifestFindingKind::Different);

    // An empty local path is a source, but not a usable one.
    let original = format!("{edge}\n[dev-dependencies]\nhelper = {{ path = \"\" }}\n");
    let findings = compare(packaged, &original, &["src/lib.rs"]);
    let row = at(&findings, "dev-dependencies.helper");
    assert_eq!(row.kind, ManifestFindingKind::Unresolved);
    assert_eq!(row.detail, Some("dev-omission-unproven"));

    // Cargo rejects an optional dev-dependency: the row is invalid and never omitted.
    for row in [
        "{ path = \"helper\", optional = true }",
        "{ version = \"1\", optional = true }",
    ] {
        let original = format!("{edge}\n[dev-dependencies]\nhelper = {row}\n");
        let findings = compare(packaged, &original, &["src/lib.rs"]);
        let finding = at(&findings, "dev-dependencies.helper");
        assert_eq!(finding.kind, ManifestFindingKind::Invalid, "{row}");
        assert_eq!(finding.detail, Some("dev-dependency-optional"), "{row}");
        let feature = at(&findings, "features.extra");
        assert_eq!(feature.kind, ManifestFindingKind::Different, "{row}");
    }

    // A workspace row with a local path supplies the source.
    let workspace = "[workspace]\nmembers = [\"member\"]\n\n[workspace.dependencies]\nhelper = { path = \"helper\" }\n";
    let member_packaged = "[package]\nname = \"member\"\n\n[features]\nextra = []\n";
    let original = "[package]\nname = \"member\"\n\n[features]\nextra = [\"helper/x\"]\n\n[dev-dependencies]\nhelper = { workspace = true }\n";
    assert_eq!(
        compare_in_workspace(member_packaged, original, &["src/lib.rs"], workspace),
        Vec::new()
    );

    // A Git source is usable only when it satisfies the strict grammar Cargo's URL parser
    // accepts: an empty host, a bad port, a user on a non-ssh URL, a non-absolute file URL, an
    // unknown scheme and a scp-like value are all invalid.
    for url in [
        "not-a-url",
        "",
        "git@github.com:example/helper",
        "https://:443/repo",
        "https://example.invalid:port/repo",
        "https://example.invalid:65536/repo",
        "https://example.invalid:123456/repo",
        "https://user@example.invalid/repo",
        "file://tmp/repo",
        "ftp://example.invalid/repo",
    ] {
        let original = format!("{edge}\n[dev-dependencies]\nhelper = {{ git = \"{url}\" }}\n");
        let findings = compare(packaged, &original, &["src/lib.rs"]);
        let git = at(&findings, "dev-dependencies.helper.git");
        assert_eq!(git.kind, ManifestFindingKind::Invalid, "{url}");
        assert_eq!(git.detail, Some("git-url-invalid"), "{url}");
        let row = at(&findings, "dev-dependencies.helper");
        assert_eq!(row.kind, ManifestFindingKind::Unresolved, "{url}");
        assert_eq!(row.detail, Some("dev-omission-unproven"), "{url}");
        let feature = at(&findings, "features.extra");
        assert_eq!(feature.kind, ManifestFindingKind::Different, "{url}");
    }

    // The well-formed forms pass the Git reporting check, but still do not prove an omission.
    for url in [
        "https://example.invalid/reporepo",
        "http://example.invalid/repo",
        "git://example.invalid/repo",
        "ssh://example.invalid:22/repo",
        "ssh://user@example.invalid/repo",
        "https://example.invalid:65535/repo",
        "file:///tmp/repo",
    ] {
        let original = format!("{edge}\n[dev-dependencies]\nhelper = {{ git = \"{url}\" }}\n");
        let findings = compare(packaged, &original, &["src/lib.rs"]);
        assert_absent(&findings, "dev-dependencies.helper.git");
        let row = at(&findings, "dev-dependencies.helper");
        assert_eq!(row.kind, ManifestFindingKind::Unresolved, "{url}");
        assert_eq!(row.detail, Some("dev-omission-unproven"), "{url}");
        let feature = at(&findings, "features.extra");
        assert_eq!(feature.kind, ManifestFindingKind::Different, "{url}");
    }

    // A versioned registry dependency with a malformed Git value is invalid too.
    let versioned_packaged =
        "[package]\nname = \"demo\"\n\n[dependencies.helper]\nversion = \"1\"\n";
    let versioned = "[package]\nname = \"demo\"\n\n[dependencies]\nhelper = { version = \"1\", git = \"not-a-url\" }\n";
    let findings = compare(versioned_packaged, versioned, &["src/lib.rs"]);
    let git = at(&findings, "dependencies.helper.git");
    assert_eq!(git.kind, ManifestFindingKind::Invalid);
    assert_eq!(git.detail, Some("git-url-invalid"));

    // A row with no usable source is refused: it is invalid and its feature entry stays compared.
    for row in [
        "{ features = [\"x\"] }",
        "{ registry = \"examples\" }",
        "{ package = \"other\" }",
    ] {
        let original = format!("{edge}\n[dev-dependencies]\nhelper = {row}\n");
        let findings = compare(packaged, &original, &["src/lib.rs"]);
        let finding = at(&findings, "dev-dependencies.helper");
        assert_eq!(finding.kind, ManifestFindingKind::Invalid, "{row}");
        assert_eq!(finding.detail, Some("dependency-without-source"), "{row}");
        let feature = at(&findings, "features.extra");
        assert_eq!(feature.kind, ManifestFindingKind::Different, "{row}");
        assert_eq!(feature.original.as_deref(), Some("[\"helper/x\"]"), "{row}");
    }
}

#[test]
fn a_versioned_git_source_is_dropped_only_on_a_proven_address() {
    let packaged = "[package]\nname = \"demo\"\n\n[dependencies.helper]\nversion = \"1\"\n";

    // The proven subset: `https`, a DNS host of at least two labels and a plain path.
    for url in [
        "https://github.com/example/helper.git",
        "https://example.invalid/repounits",
        "https://example.invalid",
    ] {
        let original = format!(
            "[package]\nname = \"demo\"\n\n[dependencies]\nhelper = {{ version = \"1\", git = \"{url}\" }}\n"
        );
        assert_eq!(
            compare(packaged, &original, &["src/lib.rs"]),
            Vec::new(),
            "{url}"
        );
    }

    // Any other address leaves the row unresolved: the source is not silently dropped.
    for url in [
        "https://256.0.0.1/repo",
        "https://1..2/repo",
        "https://xn--a.example/repo",
        "https://XN--A.example/repo",
        "https://ab--cd.example/repo",
        "https://xn--bcher-kva.example/repo",
        "https://localhost/repo",
        "http://example.invalid/repo",
        "https://example.invalid:443/repo",
        "https://user@example.invalid/repo",
        "https://example.invalid/reporepo?x=1",
        "https://example.invalid/reporepo#frag",
        "https://example.invalid/reporepo/../x",
        "https://example.invalid/reporepo/",
        "https://-example.invalid/repo",
        "https://example.invalid/reporepo:x",
        "not-a-url",
    ] {
        let original = format!(
            "[package]\nname = \"demo\"\n\n[dependencies]\nhelper = {{ version = \"1\", git = \"{url}\" }}\n"
        );
        let findings = compare(packaged, &original, &["src/lib.rs"]);
        let row = at(&findings, "dependencies.helper");
        assert_eq!(row.kind, ManifestFindingKind::Unresolved, "{url}");
        assert_eq!(row.detail, Some("git-source-unproven"), "{url}");
        assert!(
            row.original
                .as_deref()
                .is_some_and(|value| value.contains("git")),
            "{url}"
        );
    }

    // The lexical diagnostic stays for a malformed address.
    let original = "[package]\nname = \"demo\"\n\n[dependencies]\nhelper = { version = \"1\", git = \"not-a-url\" }\n";
    let findings = compare(packaged, original, &["src/lib.rs"]);
    let git = at(&findings, "dependencies.helper.git");
    assert_eq!(git.kind, ManifestFindingKind::Invalid);
    assert_eq!(git.detail, Some("git-url-invalid"));

    // The effective workspace row is checked the same way.
    let workspace = "[workspace]\nmembers = [\"member\"]\n\n[workspace.dependencies]\nhelper = { version = \"1\", git = \"https://256.0.0.1/repo\" }\n";
    let member_packaged =
        "[package]\nname = \"member\"\n\n[dependencies.helper]\nversion = \"1\"\n";
    let member_original =
        "[package]\nname = \"member\"\n\n[dependencies]\nhelper = { workspace = true }\n";
    let findings =
        compare_in_workspace(member_packaged, member_original, &["src/lib.rs"], workspace);
    let row = at(&findings, "dependencies.helper");
    assert_eq!(row.kind, ManifestFindingKind::Unresolved);
    assert_eq!(row.detail, Some("git-source-unproven"));

    // An inherited workspace row with an ACE-shaped host, including uppercase spelling.
    for url in ["https://xn--a.example/repo", "https://XN--A.example/repo"] {
        let workspace = format!(
            "[workspace]\nmembers = [\"member\"]\n\n[workspace.dependencies]\nhelper = {{ version = \"1\", git = \"{url}\" }}\n"
        );
        let findings = compare_in_workspace(
            member_packaged,
            member_original,
            &["src/lib.rs"],
            &workspace,
        );
        let row = at(&findings, "dependencies.helper");
        assert_eq!(row.kind, ManifestFindingKind::Unresolved, "{url}");
        assert_eq!(row.detail, Some("git-source-unproven"), "{url}");
    }
}

#[test]
fn a_dependency_finding_does_not_hide_a_changed_feature() {
    // The rejected row is on the packaged side, and the changed feature edge is on that same side,
    // so an edge removal keyed by the rejected row would hide it.
    let original = r#"
[package]
name = "demo"

[features]
extra = []

[dependencies]
helper = { version = "1" }
"#;
    let packaged = r#"
[package]
name = "demo"

[features]
extra = ["helper/x"]

[dependencies.helper]
workspace = true
version = "1"
"#;
    let findings = compare(packaged, original, &["src/lib.rs"]);
    assert!(
        findings
            .iter()
            .any(|finding| finding.field == "dependencies.helper"
                && finding.kind == ManifestFindingKind::Invalid),
        "{findings:?}"
    );
    let feature = at(&findings, "features.extra");
    assert_eq!(feature.kind, ManifestFindingKind::Different);
    assert_eq!(feature.packaged.as_deref(), Some("[\"helper/x\"]"));
    assert_eq!(feature.original.as_deref(), Some("[]"));
}

#[test]
fn a_feature_reference_to_an_omitted_dev_dependency_has_one_form() {
    let packaged = "[package]\nname = \"demo\"\n\n[features]\nextra = []\n";
    let dev = "\n[dev-dependencies]\nhelper = { path = \"helper\" }\n";

    // The plain reference is the only form Cargo accepts to a non-optional dev dependency, and
    // the only one dropped with it.
    let original =
        format!("[package]\nname = \"demo\"\n\n[features]\nextra = [\"helper/x\"]\n{dev}");
    assert_eq!(compare(packaged, &original, &["src/lib.rs"]), Vec::new());

    // A weak or `dep:` reference and any other reference-like form is invalid and is not dropped.
    for entry in [
        "helper?/x",
        "dep:helper",
        "helper??/x",
        "helper/x/y",
        "helper/",
        "/x",
        "helper/x?",
        "a:b:c",
        "notdep:helper",
    ] {
        let original =
            format!("[package]\nname = \"demo\"\n\n[features]\nextra = [\"{entry}\"]\n{dev}");
        let findings = compare(packaged, &original, &["src/lib.rs"]);
        let finding = at(&findings, "features.extra");
        assert_eq!(finding.kind, ManifestFindingKind::Invalid, "{entry}");
        assert_eq!(finding.detail, Some("feature-reference-invalid"), "{entry}");
        let rendered = format!("\"{entry}\"");
        assert_eq!(
            finding.original.as_deref(),
            Some(rendered.as_str()),
            "{entry}"
        );
    }
}

#[test]
fn an_invalid_sibling_row_does_not_hide_a_changed_feature() {
    // A proven dev omission of `helper` would drop the original feature edge, but an invalid normal
    // row of the same name means the omission is not proven for every row: the edge stays compared.
    let original = r#"
[package]
name = "demo"

[features]
extra = ["helper/x"]

[dependencies]
helper = { path = "helper" }

[dev-dependencies]
helper = { path = "helper" }
"#;
    let packaged = r#"
[package]
name = "demo"

[features]
extra = []

[dependencies.helper]
version = "1"
"#;
    let findings = compare(packaged, original, &["src/lib.rs"]);
    assert!(
        findings
            .iter()
            .any(|finding| finding.field == "dependencies.helper"
                && finding.kind == ManifestFindingKind::Invalid),
        "{findings:?}"
    );
    let feature = at(&findings, "features.extra");
    assert_eq!(feature.kind, ManifestFindingKind::Different);
    assert_eq!(feature.packaged.as_deref(), Some("[]"));
    assert_eq!(feature.original.as_deref(), Some("[\"helper/x\"]"));
}

#[test]
fn a_dev_dependency_with_an_unreadable_version_is_not_an_omission() {
    // Cargo refuses a non-string version, so the row is invalid rather than a proven dev omission
    // and its feature edge stays compared.
    let original = r#"
[package]
name = "demo"

[features]
extra = ["helper/x"]

[dev-dependencies]
helper = { version = 1, path = "helper" }
"#;
    let packaged = r#"
[package]
name = "demo"

[features]
extra = []
"#;
    let findings = compare(packaged, original, &["src/lib.rs"]);
    let invalid = at(&findings, "dev-dependencies.helper.version");
    assert_eq!(invalid.kind, ManifestFindingKind::Invalid);
    assert_eq!(invalid.detail, Some("not-a-string"));
    let feature = at(&findings, "features.extra");
    assert_eq!(feature.kind, ManifestFindingKind::Different);
    assert_eq!(feature.packaged.as_deref(), Some("[]"));
    assert_eq!(feature.original.as_deref(), Some("[\"helper/x\"]"));
}

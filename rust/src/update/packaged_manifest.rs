//! Cargo's packaged `Cargo.toml` against the `Cargo.toml.orig` it packaged.
//!
//! A crate builds from its packaged `Cargo.toml`, not from the `Cargo.toml.orig` beside it, so an
//! archive whose `Cargo.toml.orig` matches the public tree can still build something else. This
//! module compares the two manifests on the fields that decide a build: the package's `edition`,
//! `links` and build script, every target of every kind, the features table, and every dependency
//! table with each entry's package, version requirement, `optional`, `default-features` and
//! features.
//!
//! The rule the comparison follows is that two different values never agree unless a rewrite that
//! `cargo package` performs explains it, and that a probe of Cargo 1.95 shows the rewrite:
//!
//! - workspace inheritance is resolved for the fields Cargo inherits: `package.edition` from
//!   `[workspace.package]`, and a dependency from `[workspace.dependencies]`, whose version and
//!   `package` always win, whose features are merged with the member's, whose `optional` the member
//!   may set, whose `default-features` the member may only turn on before edition 2024, and whose
//!   `registry` and `registry-index` are the member's effective source;
//! - a dependency's `path`, `git`, `branch`, `tag`, `rev` and `registry` keys are dropped, because a
//!   published dependency resolves by version from the registry its package is published to. They
//!   are dropped only when they form one of Cargo's accepted source forms: one of `git`,
//!   `registry` and `registry-index`, at most one of `branch`, `tag` and `rev` with `git`, and a
//!   `path` beside a registry. A `git` key is dropped only when the address is in the proven
//!   subset: `https://`, a DNS host of at least two labels, no user, port, query or fragment, and a
//!   plain path. Any other address leaves a versioned original row unresolved; the lexical form
//!   check is a separate report-only diagnostic;
//! - a dev-dependency with no version requirement is dropped only when it is not optional and names
//!   a non-empty local `path`; a feature entry in the plain `dep/feat` form that names only such a
//!   dependency is dropped with it. A Git or any other source leaves the omission unresolved, and a
//!   versionless row without a local path, an optional dev row or another reference-like feature
//!   entry is a finding or unresolved, as is a normal or build dependency without a version,
//!   because Cargo refuses to package it;
//! - the old spellings are aliases of the new ones before edition 2024, and edition 2024 refuses
//!   them: `[dev_dependencies]` and `[build_dependencies]` for their dashed tables, and
//!   `default_features`, `proc_macro` and `crate_type` for their dashed keys. When both spellings are
//!   present Cargo reads the dashed one and ignores the old one;
//! - auto-discovered targets are made explicit: the library from `src/lib.rs`, a binary from
//!   `src/main.rs` and from `src/bin`, and examples, tests and benchmarks from their directories.
//!   Edition 2015 discovers no target of a kind the manifest declares one of, unless its `auto*`
//!   field turns discovery on, and a file an explicit target already names is not discovered again.
//!   A pathless library in edition 2015 is read from `src/<name>.rs` when `src/lib.rs` is absent,
//!   a pathless binary may take `src/main.rs` under its own name or any other, and the package-name
//!   binary keeps its competition with `src/bin` from 2018 on;
//! - `package.build` is the build script's path, and no build script when the archive holds none.
//!
//! A package header is `[package]`, or Cargo's `[project]` alias. Cargo reads `[package]` when a
//! manifest declares both; the comparison reports the pair as a finding for review and selects
//! neither, which is conservative policy rather than a Cargo error. In edition 2015, or when the
//! edition is unknown, a pathless target whose source the inference does not find is unresolved
//! rather than an omission, because a legacy rule may have named another source.
//!
//! A workspace exclusion proves that Cargo excludes the package only as a literal path: any
//! wildcard or other pattern form may cover the package, so the membership is unresolved and the
//! ancestor walk stops. A present workspace manifest the lookup does not read (a symlink, a
//! directory or a submodule) likewise leaves the lookup unresolved rather than being skipped.
//!
//! Anything else is a finding rather than a pass: a manifest the archive does not carry, a manifest
//! that is not a TOML table, a field or table whose shape Cargo would reject, a path that is
//! absolute or escapes the package, a declared target or build script whose source the archive does
//! not hold and whose omission Cargo's packaging does not explain, a value inherited from a
//! workspace the comparison could not read or whose membership it could not decide, a manifest that
//! declares both package headers or both `package.workspace` and `[workspace]`, a manifest without
//! a package header, a versionless dev-dependency without a usable source, a dependency whose source
//! keys are not one of Cargo's accepted forms, a target
//! name that cannot name a conventional path, and a registry index the archive cannot explain.
//!
//! Values are compared as Cargo reads them, and only a finding's rendering is bounded: a rendered
//! value longer than [`MAX_VALUE_BYTES`] is cut on a character boundary and carries the digest of
//! the whole value, so two values that share a prefix never look alike.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

/// The package manifest Cargo writes while packaging.
const PACKAGED: &str = "Cargo.toml";
/// The manifest Cargo copies beside it.
const ORIGINAL: &str = "Cargo.toml.orig";
/// The dependency table kinds Cargo reads, in their dashed spelling.
const DEPENDENCY_TABLES: [&str; 3] = ["dependencies", "build-dependencies", "dev-dependencies"];
/// The longest value one finding renders; a longer value is cut on a character boundary and
/// carries the digest of the whole value.
const MAX_VALUE_BYTES: usize = 256;
/// The longest workspace member pattern or package path one lookup matches.
const MAX_PATTERN_BYTES: usize = 4096;
/// The most components one member pattern or package path compares.
const MAX_PATTERN_COMPONENTS: usize = 64;

/// One field the packaged manifest gives a value Cargo's build does not take from the original.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct ManifestFinding {
    /// The field, as a dotted TOML key path such as `lib.path` or `dependencies.serde.version`.
    pub(crate) field: String,
    /// What kind of finding it is.
    pub(crate) kind: ManifestFindingKind,
    /// A short code naming why the comparison could not accept the field, when it could not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) detail: Option<&'static str>,
    /// The packaged `Cargo.toml` value, rendered as TOML and bounded; absent when it holds none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) packaged: Option<String>,
    /// The `Cargo.toml.orig` value, rendered as TOML and bounded; absent when it holds none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) original: Option<String>,
}

impl ManifestFinding {
    fn new(field: impl Into<String>, kind: ManifestFindingKind) -> Self {
        Self {
            field: field.into(),
            kind,
            detail: None,
            packaged: None,
            original: None,
        }
    }

    fn detail(mut self, detail: &'static str) -> Self {
        self.detail = Some(detail);
        self
    }

    fn packaged(mut self, value: Option<String>) -> Self {
        self.packaged = value.map(|value| display(&value));
        self
    }

    fn original(mut self, value: Option<String>) -> Self {
        self.original = value.map(|value| display(&value));
        self
    }
}

/// What kind of finding one manifest field produced.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ManifestFindingKind {
    /// Something a manifest names is not in the archive.
    Missing,
    /// A shape Cargo would reject.
    Invalid,
    /// A value the comparison cannot normalize.
    Unresolved,
    /// Two values that Cargo's rewrites do not explain.
    Different,
}

/// The workspace the original manifest's inherited fields resolve against.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Workspace<'a> {
    /// The `[workspace]` table of the manifest the package belongs to.
    Known(&'a toml::Value),
    /// No ancestor manifest declares a workspace the package belongs to.
    Absent,
    /// The comparison could not decide the package's workspace.
    Unknown(&'static str),
    /// The manifest declares workspace forms Cargo refuses, so inheritance is invalid rather than
    /// undecided.
    Invalid(&'static str),
}

/// Whether one original manifest has a field whose value it inherits from its workspace.
///
/// The comparison asks for the workspace only when this is true, so a package that inherits nothing
/// costs no repository read.
pub(crate) fn needs_workspace(original: Option<&[u8]>) -> bool {
    let Some(manifest) = original.and_then(parse) else {
        return false;
    };
    if is_inherited(&manifest, "edition") {
        return true;
    }
    dependency_tables(&manifest).0.iter().any(|(_, spellings)| {
        spellings.iter().flatten().any(|value| {
            value.as_table().is_some_and(|dependencies| {
                dependencies.values().any(|entry| {
                    entry
                        .as_table()
                        .and_then(|table| table.get("workspace"))
                        .and_then(toml::Value::as_bool)
                        == Some(true)
                })
            })
        })
    })
}

/// The package header Cargo reads: `[package]`, or its `[project]` alias.
#[derive(Clone, Copy)]
enum PackageEntry<'a> {
    /// The manifest declares no package header.
    Absent,
    /// The one header table Cargo reads.
    Table(&'a toml::map::Map<String, toml::Value>),
    /// A header Cargo cannot read, or both headers at once, with the detail and the declaration.
    Invalid {
        detail: &'static str,
        declared: &'a toml::Value,
    },
}

/// Reads the package header, keeping Cargo's `[project]` alias and refusing both headers at once.
fn package_entry(manifest: &toml::Value) -> PackageEntry<'_> {
    let package = manifest.get("package");
    let project = manifest.get("project");
    match (package, project) {
        (None, None) => PackageEntry::Absent,
        (Some(toml::Value::Table(table)), None) | (None, Some(toml::Value::Table(table))) => {
            PackageEntry::Table(table)
        }
        // Cargo accepts both headers and reads `[package]`; the comparison reports the pair
        // conservatively for review and selects neither.
        (Some(toml::Value::Table(_)), Some(declared @ toml::Value::Table(_))) => {
            PackageEntry::Invalid {
                detail: "package-headers-conflict",
                declared,
            }
        }
        // A header that is not a table is invalid; the malformed header is the declaration.
        (Some(toml::Value::Table(_)) | None, Some(declared)) | (Some(declared), _) => {
            PackageEntry::Invalid {
                detail: "not-a-table",
                declared,
            }
        }
    }
}

/// Whether one package field of one manifest is declared as `workspace = true`.
fn is_inherited(manifest: &toml::Value, field: &str) -> bool {
    let PackageEntry::Table(package) = package_entry(manifest) else {
        return false;
    };
    package
        .get(field)
        .and_then(toml::Value::as_table)
        .and_then(|field| field.get("workspace"))
        .and_then(toml::Value::as_bool)
        == Some(true)
}

/// Compares one archive's packaged `Cargo.toml` with the `Cargo.toml.orig` it packaged.
///
/// `files` are the archive's regular files, which decide the targets Cargo discovers and whether a
/// target or the build script is part of the package at all. `workspace` is the workspace the
/// package's `Cargo.toml.orig` belongs to, when the comparison could read it.
///
/// Returns one finding for every field Cargo's packaging does not explain, and an empty list only
/// when both manifests are readable and every compared field agrees.
pub(crate) fn compare(
    packaged: Option<&[u8]>,
    original: Option<&[u8]>,
    files: &BTreeSet<&str>,
    workspace: Workspace<'_>,
) -> Vec<ManifestFinding> {
    let Some(original_bytes) = original else {
        if packaged.is_none() {
            // The archive validity rules do not require either manifest, so an archive that
            // carries neither is reachable; it is not a Cargo package, and the comparison says so
            // rather than passing it.
            return vec![
                ManifestFinding::new(PACKAGED, ManifestFindingKind::Missing)
                    .detail("manifest-absent"),
                ManifestFinding::new(ORIGINAL, ManifestFindingKind::Missing)
                    .detail("manifest-absent"),
            ];
        }
        return vec![
            ManifestFinding::new(ORIGINAL, ManifestFindingKind::Missing).detail("manifest-absent"),
        ];
    };
    let Some(original_manifest) = parse(original_bytes) else {
        return vec![
            ManifestFinding::new(ORIGINAL, ManifestFindingKind::Invalid).detail("not-a-manifest"),
        ];
    };
    let Some(packaged_bytes) = packaged else {
        return vec![
            ManifestFinding::new(PACKAGED, ManifestFindingKind::Missing).detail("manifest-absent"),
        ];
    };
    let Some(packaged_manifest) = parse(packaged_bytes) else {
        return vec![
            ManifestFinding::new(PACKAGED, ManifestFindingKind::Invalid).detail("not-a-manifest"),
        ];
    };
    let packaged = Side::new(SideKind::Packaged, &packaged_manifest, workspace).facts(files);
    let original = Side::new(SideKind::Original, &original_manifest, workspace).facts(files);
    let mut findings = registry_findings(&packaged, &original);
    findings.extend(omission_findings(&packaged, &original));
    findings.extend(packaged.findings.clone());
    findings.extend(original.findings.clone());
    let taken = findings
        .iter()
        .map(|finding| finding.field.clone())
        .collect::<BTreeSet<_>>();
    // An edition either side could not read decides neither the targets Cargo discovers nor the
    // edition of a target, so those fields are not compared against a guess.
    let undecided_edition = !packaged.edition_known || !original.edition_known;
    let (mut packaged_values, mut original_values) = (packaged.values, original.values);
    if undecided_edition {
        // Only a target edition that depends on the package's is undecided: one known on both
        // sides is compared, whether the target or a read package edition declares it.
        let known_edition = |value: Option<&Fact>| match value {
            Some(Fact::Group(attributes)) => attributes.contains_key("edition"),
            _ => false,
        };
        let fields = packaged_values
            .keys()
            .chain(original_values.keys())
            .filter(|field| is_target_field(field))
            .cloned()
            .collect::<BTreeSet<_>>();
        for field in fields {
            let packaged_has = known_edition(packaged_values.get(&field));
            let original_has = known_edition(original_values.get(&field));
            if packaged_has == original_has {
                continue;
            }
            for values in [&mut packaged_values, &mut original_values] {
                if let Some(Fact::Group(attributes)) = values.get_mut(&field) {
                    attributes.remove("edition");
                }
            }
        }
        packaged_values.remove("package.edition");
        original_values.remove("package.edition");
    }
    findings.extend(differences(
        &packaged_values,
        &original_values,
        &taken,
        undecided_edition,
    ));
    findings
}

/// How many declarations one archive's manifests show Cargo's packaging omitting.
///
/// The survey that counts it is a test, so this is too.
///
/// The comparison accepts those silently, so a survey counts them separately: an original target or
/// build script whose source the archive does not hold, and which the packaged manifest omits.
#[cfg(test)]
pub(crate) fn accepted_omissions(
    packaged: Option<&[u8]>,
    original: Option<&[u8]>,
    files: &BTreeSet<&str>,
    workspace: Workspace<'_>,
) -> usize {
    let (Some(packaged_bytes), Some(original_bytes)) = (packaged, original) else {
        return 0;
    };
    let (Some(packaged_manifest), Some(original_manifest)) =
        (parse(packaged_bytes), parse(original_bytes))
    else {
        return 0;
    };
    let packaged = Side::new(SideKind::Packaged, &packaged_manifest, workspace).facts(files);
    let original = Side::new(SideKind::Original, &original_manifest, workspace).facts(files);
    original
        .absent
        .iter()
        .filter(|(field, declaration)| {
            matches!(packaged.declaration(field), Declaration::None)
                && (declaration.kind != AbsentKind::BuildScript || packaged.build_disabled)
        })
        .count()
}

/// Reads one manifest, keeping only a manifest that is a TOML table.
fn parse(bytes: &[u8]) -> Option<toml::Value> {
    let text = std::str::from_utf8(bytes).ok()?;
    let value = toml::from_str::<toml::Value>(text).ok()?;
    value.is_table().then_some(value)
}

/// Which manifest one side of the comparison reads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SideKind {
    /// The packaged `Cargo.toml`, which Cargo writes as a resolved manifest.
    Packaged,
    /// The `Cargo.toml.orig`, which may still inherit values from its workspace.
    Original,
}

/// The edition one manifest or target is read with, and whether the comparison could read it.
///
/// An edition the comparison cannot resolve decides nothing: the rules that depend on it are
/// undecided, and the comparison reports that rather than applying a default.
#[derive(Clone, Copy, Debug)]
struct Edition {
    value: u16,
    known: bool,
}

impl Edition {
    /// The edition a manifest without an `edition` field is read with.
    const DEFAULT: Self = Self {
        value: 2015,
        known: true,
    };
    /// The edition that refuses the field spellings earlier editions accept.
    const STRICT: u16 = 2024;

    fn parse(value: &toml::Value) -> Option<Self> {
        let value = match value.as_str()? {
            "2015" => 2015,
            "2018" => 2018,
            "2021" => 2021,
            "2024" => 2024,
            _ => return None,
        };
        Some(Self { value, known: true })
    }

    fn unknown() -> Self {
        Self {
            value: 2015,
            known: false,
        }
    }

    fn text(self) -> &'static str {
        match self.value {
            2015 => "2015",
            2018 => "2018",
            2021 => "2021",
            2024 => "2024",
            _ => "unknown",
        }
    }

    /// Whether this edition accepts the old underscore spellings of Cargo's fields.
    fn accepts_old_spellings(self) -> Option<bool> {
        self.known.then_some(self.value < Self::STRICT)
    }

    /// Whether Cargo discovers a target kind this edition declares no target of.
    fn discovers_undeclared(self) -> Option<bool> {
        self.known.then_some(self.value > 2015)
    }

    /// Whether Cargo infers a pathless library at `src/<name>.rs` (edition 2015 only).
    fn infers_legacy_library(self) -> Option<bool> {
        self.known.then_some(self.value == 2015)
    }

    /// Whether a package-name binary with `src/main.rs` and a `src/bin` source prefers
    /// `src/main.rs` (edition 2015 only).
    fn prefers_main_binary(self) -> Option<bool> {
        self.known.then_some(self.value == 2015)
    }
}

/// One value the comparison reads out of a manifest.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Field {
    /// One TOML value, rendered.
    Text(String),
    /// One set of names, which Cargo compares without regard to order.
    Set(BTreeSet<String>),
}

impl Field {
    fn render(&self) -> String {
        match self {
            Self::Text(text) => text.clone(),
            Self::Set(names) => toml_array(names.iter().map(String::as_str)),
        }
    }
}

/// One field of one manifest: a value, a table of values, or nothing at all.
#[derive(Clone, Debug)]
enum Fact {
    /// One field that holds one value, such as `package.links` or `features.derive`.
    Scalar(Option<Field>),
    /// One table whose fields are compared one by one, such as `lib` or `dependencies.serde`.
    Group(BTreeMap<String, Option<Field>>),
}

/// The compared fields of one manifest, and the findings that manifest alone establishes.
struct Facts {
    values: BTreeMap<String, Fact>,
    findings: Vec<ManifestFinding>,
    edition_known: bool,
    /// The registry name this manifest declares for each dependency, by field.
    registry: BTreeMap<String, String>,
    /// The registry index this manifest declares for each dependency, by field.
    registry_index: BTreeMap<String, String>,
    /// The targets and build script this manifest declares whose source the archive does not hold.
    absent: BTreeMap<String, AbsentDeclaration>,
    /// Whether this manifest explicitly sets `package.build = false`, which is the only shape that
    /// explains a build script Cargo left out of the package.
    build_disabled: bool,
}

/// What one side declares for a target or build script.
enum Declaration<'a> {
    /// The side declares nothing of that name.
    None,
    /// The side declares it, with the path it names.
    Declared(&'a str),
    /// The side declares it, and the archive does not hold its source.
    AbsentSource(&'a str),
}

/// One target or build script a manifest declares whose source the archive does not carry.
#[derive(Clone, Debug)]
struct AbsentDeclaration {
    /// What the manifest declares, rendered.
    rendered: String,
    /// The archive path it names, rendered the way a target's `path` attribute is.
    path: String,
    /// What kind of declaration it is.
    kind: AbsentKind,
}

/// The kind of one absent declaration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AbsentKind {
    /// A target of one kind.
    Target(TargetKind),
    /// The package's build script.
    BuildScript,
}

impl Facts {
    fn new() -> Self {
        Self {
            values: BTreeMap::new(),
            findings: Vec::new(),
            edition_known: true,
            registry: BTreeMap::new(),
            registry_index: BTreeMap::new(),
            absent: BTreeMap::new(),
            build_disabled: false,
        }
    }

    /// The declaration this side makes for one target or build script.
    fn declaration(&self, field: &str) -> Declaration<'_> {
        if let Some(declaration) = self.absent.get(field) {
            return Declaration::AbsentSource(declaration.path.as_str());
        }
        match self.values.get(field) {
            Some(Fact::Group(attributes)) => {
                match attributes.get("path").and_then(Option::as_ref) {
                    Some(Field::Text(path)) => Declaration::Declared(path.as_str()),
                    _ => Declaration::None,
                }
            }
            Some(Fact::Scalar(Some(Field::Text(path)))) => Declaration::Declared(path.as_str()),
            _ => Declaration::None,
        }
    }

    /// The rendering of one declared target or build script, when this side declares it.
    fn declared_render(&self, field: &str) -> Option<String> {
        if let Some(declaration) = self.absent.get(field) {
            return Some(declaration.rendered.clone());
        }
        match self.values.get(field) {
            Some(Fact::Group(attributes)) => Some(render_group(attributes)),
            Some(Fact::Scalar(value)) => value.as_ref().map(Field::render),
            None => None,
        }
    }
}

/// What one in-scope key of one manifest holds.
#[derive(Clone, Copy, Debug)]
enum Read<'a> {
    /// The key is not there.
    Absent,
    /// The key holds the shape Cargo reads.
    Valid(&'a toml::Value),
    /// The key is there, and Cargo cannot read it as the shape it needs.
    Invalid(&'a toml::Value),
}

/// The shape Cargo needs for one in-scope value.
#[derive(Clone, Copy, Debug)]
enum Shape {
    Table,
    Array,
    String,
    Boolean,
    /// A path string, or a boolean where Cargo reads one.
    Path,
    StringOrTable,
}

impl Shape {
    fn accepts(self, value: &toml::Value) -> bool {
        match self {
            Self::Table => value.is_table(),
            Self::Array => value.is_array(),
            Self::String => value.as_str().is_some(),
            Self::Boolean => value.as_bool().is_some(),
            Self::Path => value.as_str().is_some() || value.as_bool().is_some(),
            Self::StringOrTable => value.is_str() || value.is_table(),
        }
    }

    fn detail(self) -> &'static str {
        match self {
            Self::Table => "not-a-table",
            Self::Array => "not-a-list",
            Self::String => "not-a-string",
            Self::Boolean => "not-a-boolean",
            Self::Path | Self::StringOrTable => "not-a-path",
        }
    }
}

/// Reads one key of one table, telling an absent key from one Cargo cannot read.
fn read<'a>(
    table: Option<&'a toml::map::Map<String, toml::Value>>,
    key: &str,
    shape: Shape,
) -> Read<'a> {
    match table.and_then(|table| table.get(key)) {
        None => Read::Absent,
        Some(value) => {
            if shape.accepts(value) {
                Read::Valid(value)
            } else {
                Read::Invalid(value)
            }
        }
    }
}

/// One side of the comparison, while it builds its facts.
struct Side<'a> {
    kind: SideKind,
    manifest: &'a toml::Value,
    package: PackageEntry<'a>,
    workspace: Workspace<'a>,
    edition: Edition,
    facts: Facts,
}

impl<'a> Side<'a> {
    fn new(kind: SideKind, manifest: &'a toml::Value, workspace: Workspace<'a>) -> Self {
        let package = package_entry(manifest);
        let mut side = Self {
            kind,
            manifest,
            package,
            workspace,
            edition: Edition::DEFAULT,
            facts: Facts::new(),
        };
        match package {
            PackageEntry::Absent => {
                // A package manifest needs a header; the comparison does not read one as a
                // default package.
                side.push_finding("package", ManifestFindingKind::Invalid, "package-absent");
            }
            PackageEntry::Invalid { detail, declared } => side.push_declaration(
                "package",
                ManifestFindingKind::Invalid,
                detail,
                Some(toml_value(declared)),
            ),
            PackageEntry::Table(_) => {}
        }
        side.edition = side.package_edition();
        side.facts.edition_known = side.edition.known;
        side
    }

    /// The package header table Cargo reads, when it can read one.
    fn package(&self) -> Option<&'a toml::map::Map<String, toml::Value>> {
        match self.package {
            PackageEntry::Table(table) => Some(table),
            PackageEntry::Absent | PackageEntry::Invalid { .. } => None,
        }
    }

    /// Every compared field of one manifest.
    fn facts(mut self, files: &BTreeSet<&str>) -> Facts {
        self.package_facts(files);
        self.target_facts(files);
        let dropped = self.dependency_facts();
        self.feature_facts(&dropped);
        self.facts
    }

    /// Records one finding that this manifest alone establishes.
    fn push_finding(
        &mut self,
        field: impl Into<String>,
        kind: ManifestFindingKind,
        detail: &'static str,
    ) {
        let finding = ManifestFinding::new(field, kind).detail(detail);
        self.facts.findings.push(finding);
    }

    /// Reads one in-scope field of this manifest, reporting a shape Cargo would reject.
    ///
    /// A key that is absent is [`Read::Absent`], one Cargo can read is [`Read::Valid`], and one that
    /// is present with the wrong shape is [`Read::Invalid`] with an `invalid` finding that carries
    /// the value: a wrong type never becomes absence or a default.
    fn read<'v>(
        &mut self,
        field: impl Into<String>,
        table: Option<&'v toml::map::Map<String, toml::Value>>,
        key: &str,
        shape: Shape,
    ) -> Read<'v> {
        let value = read(table, key, shape);
        if let Read::Invalid(value) = value {
            self.push_declaration(
                field,
                ManifestFindingKind::Invalid,
                shape.detail(),
                Some(toml_value(value)),
            );
        }
        value
    }

    /// Records one finding with the declaration the comparison could not read.
    fn push_declaration(
        &mut self,
        field: impl Into<String>,
        kind: ManifestFindingKind,
        detail: &'static str,
        declared: Option<String>,
    ) {
        let finding = ManifestFinding::new(field, kind).detail(detail);
        let finding = match self.kind {
            SideKind::Packaged => finding.packaged(declared),
            SideKind::Original => finding.original(declared),
        };
        self.facts.findings.push(finding);
    }

    /// The package's edition, resolving an inherited one and reporting what cannot be read.
    fn package_edition(&mut self) -> Edition {
        let package = match self.package {
            // A manifest without a package header is invalid: it has no edition to read.
            PackageEntry::Absent | PackageEntry::Invalid { .. } => return Edition::unknown(),
            PackageEntry::Table(package) => package,
        };
        let declared = match self.read(
            "package.edition",
            Some(package),
            "edition",
            Shape::StringOrTable,
        ) {
            Read::Absent => return Edition::DEFAULT,
            Read::Invalid(_) => return Edition::unknown(),
            Read::Valid(value) => value,
        };
        if is_inherited(self.manifest, "edition") {
            if self.kind == SideKind::Packaged {
                // Cargo resolves inheritance before it writes the packaged manifest.
                self.push_declaration(
                    "package.edition",
                    ManifestFindingKind::Invalid,
                    "packaged-inherits",
                    Some(toml_value(declared)),
                );
                return Edition::unknown();
            }
            let Some(workspace) =
                self.workspace_table("package.edition", Some(toml_value(declared)))
            else {
                return Edition::unknown();
            };
            let Some(package) = workspace.as_table() else {
                self.push_declaration(
                    "package.edition",
                    ManifestFindingKind::Unresolved,
                    "workspace-field-absent",
                    Some(toml_value(declared)),
                );
                return Edition::unknown();
            };
            let inherited = match self.read(
                "package.edition",
                package.get("package").and_then(toml::Value::as_table),
                "edition",
                Shape::String,
            ) {
                Read::Valid(value) => value,
                Read::Invalid(_) => return Edition::unknown(),
                Read::Absent => {
                    self.push_declaration(
                        "package.edition",
                        ManifestFindingKind::Unresolved,
                        "workspace-field-absent",
                        Some(toml_value(declared)),
                    );
                    return Edition::unknown();
                }
            };
            if let Some(edition) = Edition::parse(inherited) {
                return edition;
            }
            self.push_declaration(
                "package.edition",
                ManifestFindingKind::Invalid,
                "not-an-edition",
                Some(toml_value(inherited)),
            );
            return Edition::unknown();
        }
        if let Some(edition) = Edition::parse(declared) {
            return edition;
        }
        self.push_declaration(
            "package.edition",
            ManifestFindingKind::Invalid,
            "not-an-edition",
            Some(toml_value(declared)),
        );
        Edition::unknown()
    }

    /// The `[workspace]` table, recording why the comparison cannot read one.
    fn workspace_table(&mut self, field: &str, declared: Option<String>) -> Option<toml::Value> {
        match self.workspace {
            Workspace::Known(workspace) => Some(workspace.clone()),
            Workspace::Absent => {
                self.push_declaration(
                    field,
                    ManifestFindingKind::Unresolved,
                    "workspace-absent",
                    declared,
                );
                None
            }
            Workspace::Unknown(detail) => {
                self.push_declaration(field, ManifestFindingKind::Unresolved, detail, declared);
                None
            }
            Workspace::Invalid(detail) => {
                self.push_declaration(field, ManifestFindingKind::Invalid, detail, declared);
                None
            }
        }
    }

    /// `package.edition`, `package.links` and `package.build`.
    fn package_facts(&mut self, files: &BTreeSet<&str>) {
        if self.edition.known {
            let edition = self.edition;
            self.facts.values.insert(
                "package.edition".to_owned(),
                Fact::Scalar(Some(Field::Text(edition.text().to_owned()))),
            );
        }
        let package = self.package();
        let links = match self.read("package.links", package, "links", Shape::String) {
            Read::Absent | Read::Invalid(_) => None,
            Read::Valid(links) => Some(Field::Text(toml_string(links.as_str().expect("a string")))),
        };
        self.facts
            .values
            .insert("package.links".to_owned(), Fact::Scalar(links));
        let declared_build = match self.read("package.build", package, "build", Shape::Path) {
            Read::Absent => None,
            Read::Invalid(_) => Some(None),
            Read::Valid(value) => Some(Some(value)),
        };
        let build = match declared_build {
            None => self.build_script("build.rs", files, false),
            Some(Some(toml::Value::Boolean(false))) => {
                self.facts.build_disabled = true;
                None
            }
            Some(Some(toml::Value::Boolean(true))) => self.build_script("build.rs", files, true),
            Some(Some(toml::Value::String(path))) => match validate_path(path) {
                Ok(path) => self.build_script(&path, files, true),
                Err(detail) => {
                    self.push_declaration(
                        "package.build",
                        ManifestFindingKind::Invalid,
                        detail,
                        Some(toml_string(path)),
                    );
                    None
                }
            },
            Some(_) => None,
        };
        self.facts
            .values
            .insert("package.build".to_owned(), Fact::Scalar(build));
    }

    /// One build script, and whether the manifest names it.
    ///
    /// A build script whose source the package does not hold is recorded as an absent declaration:
    /// whether it is a finding depends on what the other manifest declares, which the comparison
    /// decides once both sides are known.
    fn build_script(
        &mut self,
        path: &str,
        files: &BTreeSet<&str>,
        declared: bool,
    ) -> Option<Field> {
        if declared && !files.contains(path) {
            self.facts.absent.insert(
                "package.build".to_owned(),
                AbsentDeclaration {
                    rendered: toml_string(path),
                    path: toml_string(path),
                    kind: AbsentKind::BuildScript,
                },
            );
            return None;
        }
        files.contains(path).then(|| Field::Text(toml_string(path)))
    }

    /// Every target of every kind, with the targets Cargo would discover.
    #[allow(clippy::too_many_lines, reason = "one table walk with its findings")]
    fn target_facts(&mut self, files: &BTreeSet<&str>) {
        let package = self.package();
        for kind in TargetKind::ALL {
            let declared = self.declared_targets(kind, files);
            let used = declared
                .values()
                .map(|target| target.path.clone())
                .collect::<BTreeSet<_>>();
            let undeclared = TargetKind::discovers_undeclared(self.edition);
            if undeclared.is_none()
                && kind != TargetKind::Lib
                && self.discovers_any(kind, files)
                && !self
                    .facts
                    .findings
                    .iter()
                    .any(|finding| finding.field == "targets")
            {
                // Without a known edition the comparison cannot tell whether Cargo discovers a
                // target of this kind beside the ones the manifest declares.
                self.push_finding(
                    "targets",
                    ManifestFindingKind::Unresolved,
                    "edition-unknown",
                );
            }
            let automatic = undeclared.unwrap_or(false) || declared.is_empty();
            let auto = match self.read(
                kind.auto_field(),
                package,
                kind.auto_field(),
                Shape::Boolean,
            ) {
                Read::Absent => automatic,
                Read::Valid(value) => value.as_bool().expect("a boolean"),
                // Cargo refuses the flag's value; the comparison cannot decide what it selects,
                // so discovery is unresolved rather than a default.
                Read::Invalid(_) => {
                    self.push_finding(
                        "targets",
                        ManifestFindingKind::Unresolved,
                        "auto-flag-invalid",
                    );
                    false
                }
            };
            let discover = auto
                && (kind != TargetKind::Lib || declared.is_empty())
                && (undeclared.is_some() || declared.is_empty());
            let mut targets = declared;
            if discover {
                for (name, paths) in discovered_targets(kind, self.package_name(), files) {
                    // Cargo does not discover a target whose source an explicit target of that kind
                    // already names, whatever name the explicit target gives it.
                    let paths = paths
                        .into_iter()
                        .filter(|path| !used.contains(path))
                        .collect::<Vec<_>>();
                    let field = target_field(kind, &name);
                    if paths.len() > 1 {
                        // Two sources would be discovered under one name: Cargo refuses it.
                        self.push_declaration(
                            &field,
                            ManifestFindingKind::Invalid,
                            "ambiguous-target-path",
                            Some(toml_array(paths.iter().map(String::as_str))),
                        );
                        continue;
                    }
                    let Some(path) = paths.into_iter().next() else {
                        continue;
                    };
                    if targets.contains_key(&name) {
                        // An explicit target of that name and a discovered one compete.
                        self.push_declaration(
                            &field,
                            ManifestFindingKind::Invalid,
                            "duplicate-target",
                            Some(toml_string(&path)),
                        );
                        continue;
                    }
                    targets.insert(
                        name,
                        Target {
                            path,
                            attributes: BTreeMap::new(),
                            edition: self.edition,
                        },
                    );
                }
            }
            for (name, target) in targets {
                let field = target_field(kind, &name);
                if !files.contains(target.path.as_str()) {
                    // Whether a source the archive does not hold is a finding depends on what the
                    // other manifest declares, which the comparison decides once it has both.
                    let rendered = target.render(kind, &name);
                    self.facts.absent.insert(
                        field,
                        AbsentDeclaration {
                            rendered,
                            path: toml_string(&target.path),
                            kind: AbsentKind::Target(kind),
                        },
                    );
                    continue;
                }
                let defaults = target.defaults(kind);
                let mut attributes = target.attributes;
                if kind == TargetKind::Lib {
                    attributes.insert("name".to_owned(), Some(Field::Text(toml_string(&name))));
                }
                attributes.insert(
                    "path".to_owned(),
                    Some(Field::Text(toml_string(&target.path))),
                );
                if target.edition.known {
                    attributes.insert(
                        "edition".to_owned(),
                        Some(Field::Text(target.edition.text().to_owned())),
                    );
                }
                for (attribute, value) in defaults {
                    attributes.entry(attribute.to_owned()).or_insert(value);
                }
                self.facts.values.insert(field, Fact::Group(attributes));
            }
        }
    }

    /// Whether the archive holds a target this kind would discover.
    fn discovers_any(&self, kind: TargetKind, files: &BTreeSet<&str>) -> bool {
        !discovered_targets(kind, self.package_name(), files).is_empty()
    }

    /// The package's name, which names its library and default binary.
    fn package_name(&self) -> &str {
        self.package()
            .and_then(|package| package.get("name"))
            .and_then(toml::Value::as_str)
            .unwrap_or_default()
    }

    /// The targets one manifest declares for one kind, by name.
    fn declared_targets(
        &mut self,
        kind: TargetKind,
        files: &BTreeSet<&str>,
    ) -> BTreeMap<String, Target> {
        let mut targets = BTreeMap::new();
        let Some(declared) = self.manifest.get(kind.table()) else {
            return targets;
        };
        let entries = match declared {
            // One library is a table, every other kind is a list of tables.
            toml::Value::Table(table) if kind == TargetKind::Lib => vec![table],
            toml::Value::Table(_) => {
                self.push_declaration(
                    kind.table(),
                    ManifestFindingKind::Invalid,
                    "not-a-list",
                    Some(toml_value(declared)),
                );
                return targets;
            }
            toml::Value::Array(array) if kind == TargetKind::Lib => {
                self.push_declaration(
                    kind.table(),
                    ManifestFindingKind::Invalid,
                    "not-a-table",
                    Some(toml_value(declared)),
                );
                return targets;
            }
            toml::Value::Array(array) => {
                let mut entries = Vec::new();
                for entry in array {
                    let Some(table) = entry.as_table() else {
                        self.push_declaration(
                            kind.table(),
                            ManifestFindingKind::Invalid,
                            "not-a-table",
                            Some(toml_value(entry)),
                        );
                        return targets;
                    };
                    entries.push(table);
                }
                entries
            }
            _ => {
                self.push_declaration(
                    kind.table(),
                    ManifestFindingKind::Invalid,
                    "not-a-table",
                    Some(toml_value(declared)),
                );
                return targets;
            }
        };
        let package_name = self.package_name().to_owned();
        for entry in entries {
            let Some((name, target)) = self.declared_target(kind, entry, &package_name, files)
            else {
                continue;
            };
            if targets.contains_key(&name) {
                // Cargo refuses two targets of one kind with one name.
                self.push_declaration(
                    target_field(kind, &name),
                    ManifestFindingKind::Invalid,
                    "duplicate-target",
                    Some(toml_value(&toml::Value::Table(entry.clone()))),
                );
                continue;
            }
            targets.insert(name, target);
        }
        targets
    }

    /// One declared target: its name, and its path and attributes.
    #[allow(clippy::too_many_lines, reason = "one table walk with its findings")]
    fn declared_target(
        &mut self,
        kind: TargetKind,
        entry: &toml::map::Map<String, toml::Value>,
        package_name: &str,
        files: &BTreeSet<&str>,
    ) -> Option<(String, Target)> {
        let declared_path = match entry.get("path") {
            None => None,
            Some(value) => {
                if let Some(path) = value.as_str() {
                    Some(path)
                } else {
                    self.push_declaration(
                        format!("{}.path", kind.table()),
                        ManifestFindingKind::Invalid,
                        "not-a-string",
                        Some(toml_value(value)),
                    );
                    return None;
                }
            }
        };
        let declared_name = match entry.get("name") {
            None => None,
            Some(value) => {
                if let Some(name) = value.as_str() {
                    if name.is_empty() {
                        self.push_declaration(
                            format!("{}.name", kind.table()),
                            ManifestFindingKind::Invalid,
                            "target-name-empty",
                            Some(toml_string(name)),
                        );
                        return None;
                    }
                    Some(name)
                } else {
                    self.push_declaration(
                        format!("{}.name", kind.table()),
                        ManifestFindingKind::Invalid,
                        "not-a-string",
                        Some(toml_value(value)),
                    );
                    return None;
                }
            }
        };
        let name_hint = declared_name.map_or_else(|| library_name(package_name), str::to_owned);
        let label = format!("{}.path", target_field(kind, &name_hint));
        if declared_path.is_none() && declared_name.is_none() && kind != TargetKind::Lib {
            self.push_finding(
                label,
                ManifestFindingKind::Invalid,
                "target-without-name-or-path",
            );
            return None;
        }
        // Cargo requires a name for every non-library target that declares a path.
        if declared_path.is_some() && declared_name.is_none() && kind != TargetKind::Lib {
            self.push_declaration(
                format!("{}.name", kind.table()),
                ManifestFindingKind::Invalid,
                "target-name-required",
                declared_path.map(toml_string),
            );
            return None;
        }
        // A name that is not one path component cannot name a conventional source.
        if declared_path.is_none() && declared_name.is_some_and(|name| !inferable_target_name(name))
        {
            self.push_declaration(
                format!("{}.name", kind.table()),
                ManifestFindingKind::Invalid,
                "target-name-path",
                declared_name.map(toml_string),
            );
            return None;
        }
        let path = if let Some(path) = declared_path {
            match validate_path(path) {
                Ok(path) => path,
                Err(detail) => {
                    self.push_declaration(
                        label,
                        ManifestFindingKind::Invalid,
                        detail,
                        Some(toml_string(path)),
                    );
                    return None;
                }
            }
        } else {
            let candidates =
                default_target_path(kind, declared_name, package_name, self.edition, files);
            let candidates = match candidates {
                Inference::Paths(candidates) => candidates,
                Inference::Undecided(detail) => {
                    // The source is not decided, so its absence is not Cargo's omission.
                    self.push_finding(label, ManifestFindingKind::Unresolved, detail);
                    return None;
                }
                Inference::UnsupportedName => {
                    self.push_declaration(
                        label,
                        ManifestFindingKind::Invalid,
                        "target-name-path",
                        declared_name.map(toml_string),
                    );
                    return None;
                }
            };
            if candidates.len() > 1 {
                self.push_declaration(
                    label,
                    ManifestFindingKind::Invalid,
                    "ambiguous-target-path",
                    Some(toml_array(candidates.iter().map(String::as_str))),
                );
                return None;
            }
            candidates.into_iter().next()?
        };
        // Every non-library target that reaches here declares its name; a library takes the
        // package's name, as Cargo names it.
        let name = declared_name.map_or_else(|| library_name(package_name), str::to_owned);
        let mut attributes = BTreeMap::new();
        if kind == TargetKind::Lib {
            attributes.insert("name".to_owned(), Some(Field::Text(toml_string(&name))));
        }
        attributes.insert("path".to_owned(), Some(Field::Text(toml_string(&path))));
        for attribute in [
            "proc-macro",
            "crate-type",
            "required-features",
            "harness",
            "edition",
        ] {
            let field = format!("{}.{attribute}", target_field(kind, &name));
            if let Some(value) = self.target_attribute(entry, attribute, &field) {
                attributes.insert(attribute.to_owned(), Some(value));
            }
        }
        // A declared edition that could not be read is a finding, and it does not fall back to
        // the package edition.
        let edition = if entry.contains_key("edition") && !attributes.contains_key("edition") {
            Edition::unknown()
        } else {
            edition_of(&attributes, self.edition)
        };
        Some((
            name,
            Target {
                path,
                attributes,
                edition,
            },
        ))
    }

    /// One declared target attribute, with Cargo's old spelling where it applies.
    fn target_attribute(
        &mut self,
        entry: &toml::map::Map<String, toml::Value>,
        attribute: &str,
        field: &str,
    ) -> Option<Field> {
        let shape = match attribute {
            "proc-macro" | "harness" => Shape::Boolean,
            "crate-type" | "required-features" => Shape::Array,
            "edition" => Shape::String,
            _ => return None,
        };
        let old = match attribute {
            "proc-macro" => Some("proc_macro"),
            "crate-type" => Some("crate_type"),
            _ => None,
        };
        let dashed = self.read(field, Some(entry), attribute, shape);
        let base = field.strip_suffix(attribute).unwrap_or(field);
        let old_field = old.map(|old| format!("{base}{old}"));
        let old = match (&old_field, old) {
            (Some(old_field), Some(old)) => self.read(old_field, Some(entry), old, shape),
            _ => Read::Absent,
        };
        // Every present alias is validated, including the one Cargo ignores and the elements of a
        // list, before precedence chooses a value.
        let mut usable = true;
        if let (Some(old_field), Read::Valid(value)) = (&old_field, old) {
            if matches!(shape, Shape::Array) && toml_names(value).is_none() {
                self.push_declaration(
                    old_field,
                    ManifestFindingKind::Invalid,
                    "not-a-list",
                    Some(toml_value(value)),
                );
                usable = false;
            }
            match self.edition.accepts_old_spellings() {
                Some(false) => {
                    self.push_declaration(
                        old_field,
                        ManifestFindingKind::Invalid,
                        "old-spelling",
                        Some(toml_value(value)),
                    );
                    usable = false;
                }
                None => self.push_finding(
                    old_field,
                    ManifestFindingKind::Unresolved,
                    "edition-unknown",
                ),
                Some(true) => {}
            }
        }
        let declared = match dashed {
            Read::Valid(value) => value,
            Read::Invalid(_) => return None,
            Read::Absent => match (old, usable) {
                (Read::Valid(value), true)
                    if self.edition.accepts_old_spellings() == Some(true) =>
                {
                    value
                }
                _ => return None,
            },
        };
        match attribute {
            "proc-macro" | "harness" => declared
                .as_bool()
                .map(|value| Field::Text(value.to_string())),
            "crate-type" | "required-features" => {
                if let Some(names) = toml_names(declared) {
                    Some(Field::Set(names))
                } else {
                    self.push_declaration(
                        field,
                        ManifestFindingKind::Invalid,
                        "not-a-list",
                        Some(toml_value(declared)),
                    );
                    None
                }
            }
            "edition" => {
                if let Some(edition) = Edition::parse(declared) {
                    Some(Field::Text(edition.text().to_owned()))
                } else {
                    self.push_declaration(
                        field,
                        ManifestFindingKind::Invalid,
                        "not-an-edition",
                        Some(toml_value(declared)),
                    );
                    None
                }
            }
            _ => None,
        }
    }

    /// Every dependency of one manifest, returning the names of the dependencies it drops.
    fn dependency_facts(&mut self) -> BTreeSet<String> {
        let mut dropped = BTreeSet::new();
        let mut kept = BTreeSet::new();
        let mut selected: Vec<(String, toml::map::Map<String, toml::Value>)> = Vec::new();
        let (tables, invalid) = dependency_tables(self.manifest);
        for (field, value) in invalid {
            self.push_declaration(
                field,
                ManifestFindingKind::Invalid,
                "not-a-table",
                Some(toml_value(value)),
            );
        }
        for (table, spellings) in tables {
            if let Some(entries) = self.select_table(&table, &spellings) {
                // Cargo parses both spellings even when it reads only one: every row and attribute
                // of the ignored table is validated, and none of it becomes a fact.
                let selected_spelling = spellings[0].or(spellings[1]);
                for ignored in spellings.iter().flatten() {
                    if Some(*ignored) == selected_spelling {
                        continue;
                    }
                    let Some(ignored) = ignored.as_table() else {
                        continue;
                    };
                    for (name, value) in ignored {
                        let field = format!("{table}.{}", toml_key(name));
                        let _ = self.declared(&field, value);
                    }
                }
                selected.push((table, entries.clone()));
            }
        }

        for (table, dependencies) in selected {
            let dev = table.ends_with("dev-dependencies");
            for (name, value) in &dependencies {
                let field = format!("{table}.{}", toml_key(name));
                match self.dependency(&field, dev, name, value) {
                    Dependency::Omitted => {
                        // Only Cargo's proven dev omission permits a feature entry to be dropped.
                        dropped.insert(name.clone());
                    }
                    Dependency::Dropped => {
                        // A row of that name exists and is not a proven omission, so a feature
                        // edge naming it stays compared.
                        kept.insert(name.clone());
                    }
                    Dependency::Unresolved => {
                        kept.insert(name.clone());
                    }
                    Dependency::Compared(attributes) => {
                        kept.insert(name.clone());
                        self.facts.values.insert(field, Fact::Group(attributes));
                    }
                }
            }
        }
        // A feature entry that names a dependency another table still declares stays, because a
        // consumer can resolve that dependency.
        dropped.retain(|name| !kept.contains(name));
        dropped
    }

    /// The entries of one dependency table, following Cargo's precedence between the spellings.
    ///
    /// Each spelling's shape is read before a table is selected: a spelling that is not a table is
    /// an invalid finding when it is the one Cargo would read, and an underscore-only table is an
    /// alias before edition 2024 and invalid in it.
    fn select_table<'m>(
        &mut self,
        table: &str,
        spellings: &'m [Option<&'m toml::Value>; 2],
    ) -> Option<&'m toml::map::Map<String, toml::Value>> {
        let dashed = spellings[0];
        let old = spellings[1];
        let dashed_table = match dashed {
            None => None,
            Some(value) => {
                if let Some(entries) = value.as_table() {
                    Some(entries)
                } else {
                    self.push_declaration(
                        table,
                        ManifestFindingKind::Invalid,
                        "not-a-table",
                        Some(toml_value(value)),
                    );
                    return None;
                }
            }
        };
        match (dashed_table, old) {
            (Some(entries), Some(old)) => {
                if old.as_table().is_none() {
                    // Cargo refuses the old spelling beside the dashed one as well.
                    self.push_declaration(
                        table,
                        ManifestFindingKind::Invalid,
                        "not-a-table",
                        Some(toml_value(old)),
                    );
                    return Some(entries);
                }
                self.old_spelling_finding(table);
                Some(entries)
            }
            (Some(entries), None) => Some(entries),
            (None, Some(old)) => {
                let Some(old_table) = old.as_table() else {
                    // Cargo reads this spelling, and it is not a table.
                    self.push_declaration(
                        table,
                        ManifestFindingKind::Invalid,
                        "not-a-table",
                        Some(toml_value(old)),
                    );
                    return None;
                };
                match self.edition.accepts_old_spellings() {
                    Some(true) => Some(old_table),
                    Some(false) => {
                        // Edition 2024 refuses the old table even when it is the only one.
                        self.old_spelling_finding(table);
                        None
                    }
                    None => {
                        self.push_finding(
                            table,
                            ManifestFindingKind::Unresolved,
                            "edition-unknown",
                        );
                        Some(old_table)
                    }
                }
            }
            (None, None) => None,
        }
    }

    /// Records the finding an old table spelling produces.
    fn old_spelling_finding(&mut self, table: &str) {
        match self.edition.accepts_old_spellings() {
            Some(true) => {}
            Some(false) => {
                self.push_finding(table, ManifestFindingKind::Invalid, "old-spelling");
            }
            None => {
                self.push_finding(table, ManifestFindingKind::Unresolved, "edition-unknown");
            }
        }
    }

    /// One dependency entry, normalized as Cargo's packaging leaves it.
    #[allow(clippy::too_many_lines, reason = "one entry walk with its findings")]
    fn dependency(
        &mut self,
        field: &str,
        dev: bool,
        name: &str,
        value: &toml::Value,
    ) -> Dependency {
        let Some(declared) = self.declared(field, value) else {
            return Dependency::Unresolved;
        };
        let inheriting = value
            .as_table()
            .and_then(|table| table.get("workspace"))
            .and_then(toml::Value::as_bool)
            == Some(true);
        // A `workspace` value Cargo cannot read as a boolean is a finding, and the entry is not
        // read as either inheriting or a plain declaration.
        if value
            .as_table()
            .and_then(|table| table.get("workspace"))
            .is_some_and(|workspace| workspace.as_bool().is_none())
        {
            return Dependency::Unresolved;
        }
        // An inheriting member takes the workspace row's provenance: its own source keys are
        // validated above, then reported as a separate invalid declaration and never recorded as
        // the effective source.
        if !inheriting {
            if let Some(name) = &declared.registry {
                self.facts.registry.insert(field.to_owned(), name.clone());
            }
            if let Some(index) = &declared.registry_index {
                self.facts
                    .registry_index
                    .insert(field.to_owned(), index.clone());
            }
        }
        let declared_row = toml_value(value);
        let (attributes, version_unreadable, source) = match (self.kind, inheriting) {
            // Cargo resolves inheritance before it writes the packaged manifest, so a packaged
            // dependency that still inherits one is not a manifest Cargo wrote.
            (SideKind::Packaged, true) => {
                self.push_declaration(
                    field,
                    ManifestFindingKind::Invalid,
                    "packaged-inherits",
                    Some(toml_value(value)),
                );
                return Dependency::Dropped;
            }
            (SideKind::Original, true) => {
                let Some(inherited) = self.inherited_entry(field, name, value.as_table()) else {
                    // A feature entry that names the dependency still stands: it is the entry, not
                    // the dependency, that the comparison could not read.
                    return Dependency::Unresolved;
                };
                // A Git source the rewrite would drop is accepted only in the proven subset; any
                // other address leaves the row unresolved and keeps its declaration.
                if inherited.version.is_some()
                    && inherited
                        .sources
                        .as_ref()
                        .and_then(|sources| sources.get("git"))
                        .is_some_and(|url| !proven_git_source(url))
                {
                    self.push_declaration(
                        field,
                        ManifestFindingKind::Unresolved,
                        "git-source-unproven",
                        Some(declared_row.clone()),
                    );
                    return Dependency::Unresolved;
                }
                // A member that inherits takes the workspace row's provenance, whatever it
                // declares itself: Cargo resolves the workspace row before it reads the member.
                if let Some(name) = &inherited.registry {
                    self.facts.registry.insert(field.to_owned(), name.clone());
                }
                if let Some(index) = &inherited.registry_index {
                    self.facts
                        .registry_index
                        .insert(field.to_owned(), index.clone());
                }
                let version_unreadable = inherited.version_present && inherited.version.is_none();
                let source = Self::omission_source(inherited.sources.as_ref());
                let attributes = self.inherited_attributes(field, inherited, &declared);
                if declared.sources.is_some()
                    || declared.registry.is_some()
                    || declared.registry_index.is_some()
                {
                    // Cargo ignores a member's own source keys beside `workspace = true`: the
                    // workspace row decides the source, so the member's value is reported rather
                    // than used, and it never shadows the effective source above.
                    self.push_declaration(
                        field,
                        ManifestFindingKind::Invalid,
                        "member-declares-source",
                        Some(toml_value(value)),
                    );
                }
                (attributes, version_unreadable, source)
            }
            _ => {
                if self.kind == SideKind::Original
                    && declared.version.is_some()
                    && declared
                        .sources
                        .as_ref()
                        .and_then(|sources| sources.get("git"))
                        .is_some_and(|url| !proven_git_source(url))
                {
                    self.push_declaration(
                        field,
                        ManifestFindingKind::Unresolved,
                        "git-source-unproven",
                        Some(declared_row.clone()),
                    );
                    return Dependency::Unresolved;
                }
                if self.kind == SideKind::Packaged {
                    if let Some(sources) = &declared.sources {
                        for (source, value) in sources {
                            self.facts.findings.push(
                                ManifestFinding::new(
                                    format!("{field}.{source}"),
                                    ManifestFindingKind::Different,
                                )
                                .detail("packaged-source")
                                .packaged(Some(toml_string(value))),
                            );
                        }
                    }
                }
                let version_unreadable = declared.version_present && declared.version.is_none();
                let source = Self::omission_source(declared.sources.as_ref());
                (declared.attributes(), version_unreadable, source)
            }
        };
        self.finish_dependency(
            field,
            dev,
            attributes,
            version_unreadable,
            source,
            &declared_row,
        )
    }

    /// What one declaration says about a source, for the dev-omission rule.
    ///
    /// Only a non-empty local `path` proves that Cargo can resolve the versionless dev-dependency;
    /// a Git or other source is not proof that Cargo omits the row.
    fn omission_source(sources: Option<&BTreeMap<&'static str, String>>) -> OmissionSource {
        let Some(sources) = sources else {
            return OmissionSource {
                local_path: false,
                any_source: false,
            };
        };
        OmissionSource {
            local_path: sources.get("path").is_some_and(|path| !path.is_empty()),
            any_source: !sources.is_empty(),
        }
    }

    /// The entry one inherited dependency takes from its workspace, or a finding.
    fn inherited_entry(
        &mut self,
        field: &str,
        name: &str,
        entry: Option<&toml::map::Map<String, toml::Value>>,
    ) -> Option<Declared> {
        let row = entry.map(|entry| toml_value(&toml::Value::Table(entry.clone())));
        let workspace = self.workspace_table(field, row.clone())?;
        let dependencies =
            match self.read(field, workspace.as_table(), "dependencies", Shape::Table) {
                Read::Absent | Read::Invalid(_) => None,
                Read::Valid(dependencies) => dependencies.as_table(),
            };
        let inherited = dependencies.and_then(|dependencies| dependencies.get(name));
        let Some(inherited) = inherited else {
            self.push_declaration(
                field,
                ManifestFindingKind::Unresolved,
                "workspace-field-absent",
                row,
            );
            return None;
        };
        if inherited
            .as_table()
            .and_then(|table| table.get("workspace"))
            .and_then(toml::Value::as_bool)
            == Some(true)
        {
            self.push_declaration(
                field,
                ManifestFindingKind::Unresolved,
                "workspace-entry-inherits",
                Some(toml_value(inherited)),
            );
            return None;
        }

        let Some(declared) = self.declared(field, inherited) else {
            self.push_declaration(
                field,
                ManifestFindingKind::Unresolved,
                "workspace-entry-unreadable",
                Some(toml_value(inherited)),
            );
            return None;
        };
        Some(declared)
    }

    /// The attributes one member entry has once Cargo applies its workspace entry.
    fn inherited_attributes(
        &mut self,
        field: &str,
        inherited: Declared,
        member: &Declared,
    ) -> BTreeMap<String, Option<Field>> {
        let mut attributes = BTreeMap::new();
        // Cargo takes `version` and `package` from the workspace entry only.
        if let Some(version) = inherited.version {
            attributes.insert("version".to_owned(), Some(Field::Text(version)));
        }
        if let Some(package) = inherited.package {
            attributes.insert("package".to_owned(), Some(Field::Text(package)));
        }
        // Cargo refuses `optional = true` on a workspace dependency declaration, so it is
        // reported and never supplies the member's optionality; only the member's own value is
        // used, after the workspace declaration has been validated.
        if inherited.optional == Some(true) {
            self.push_declaration(
                field,
                ManifestFindingKind::Invalid,
                "workspace-optional",
                Some("true".to_owned()),
            );
        }
        if let Some(optional) = member.optional {
            attributes.insert(
                "optional".to_owned(),
                Some(Field::Text(optional.to_string())),
            );
        }
        // Before edition 2024 a member may turn default features on but not off.
        let workspace_default = inherited.default_features.unwrap_or(true);
        let default_features = match (
            member.default_features,
            self.edition.accepts_old_spellings(),
        ) {
            (Some(value), Some(true)) => value || workspace_default,
            (Some(false), Some(false)) if !workspace_default => false,
            (Some(false), Some(false)) => {
                // Cargo refuses this combination, so the value is a finding rather than an
                // agreement with either reading.
                self.push_declaration(
                    field,
                    ManifestFindingKind::Invalid,
                    "workspace-default-features",
                    Some("false".to_owned()),
                );
                false
            }
            (Some(value), Some(false)) => value,
            (Some(value), None) => {
                // An unknown edition decides neither rule, so the value is unresolved.
                self.push_finding(field, ManifestFindingKind::Unresolved, "edition-unknown");
                value
            }
            (None, _) => workspace_default,
        };
        attributes.insert(
            "default-features".to_owned(),
            Some(Field::Text(default_features.to_string())),
        );
        let mut features = inherited.features.unwrap_or_default();
        features.extend(member.features.iter().flatten().cloned());
        attributes.insert("features".to_owned(), Some(Field::Set(features)));
        let _ = field;
        attributes
    }

    /// One dependency entry, as Cargo's manifest reader sees it.
    #[allow(clippy::too_many_lines, reason = "one entry walk with its findings")]
    fn declared(&mut self, field: &str, value: &toml::Value) -> Option<Declared> {
        match value {
            toml::Value::String(version) => Some(Declared {
                version: Some(toml_string(version)),
                version_present: true,
                ..Declared::default()
            }),
            toml::Value::Table(table) => {
                let mut declared = Declared {
                    version_present: table.contains_key("version"),
                    ..Declared::default()
                };
                if let Read::Valid(value) = self.read(
                    format!("{field}.version"),
                    Some(table),
                    "version",
                    Shape::String,
                ) {
                    declared.version = Some(toml_string(value.as_str().expect("a string")));
                }
                if let Read::Valid(value) = self.read(
                    format!("{field}.package"),
                    Some(table),
                    "package",
                    Shape::String,
                ) {
                    declared.package = Some(toml_string(value.as_str().expect("a string")));
                }
                declared.optional = self.boolean(field, table, "optional");
                declared.default_features = self.boolean(field, table, "default-features");
                if let Read::Valid(value) = self.read(
                    format!("{field}.features"),
                    Some(table),
                    "features",
                    Shape::Array,
                ) {
                    match toml_names(value) {
                        Some(names) => declared.features = Some(names),
                        None => self.push_declaration(
                            format!("{field}.features"),
                            ManifestFindingKind::Invalid,
                            "not-a-list",
                            Some(toml_value(value)),
                        ),
                    }
                }
                // `workspace = false` is not an absence: Cargo refuses it.
                match self.read(
                    format!("{field}.workspace"),
                    Some(table),
                    "workspace",
                    Shape::Boolean,
                ) {
                    Read::Absent | Read::Invalid(_) => {}
                    Read::Valid(value) => {
                        if value.as_bool() == Some(false) {
                            self.push_declaration(
                                format!("{field}.workspace"),
                                ManifestFindingKind::Invalid,
                                "workspace-false",
                                Some(toml_value(value)),
                            );
                        }
                    }
                }
                // `registry` and `registry-index` are accounted for by `registry_findings`, which
                // reads them on both sides; a shape Cargo cannot read is reported here.
                for key in ["registry", "registry-index"] {
                    if let Read::Valid(value) =
                        self.read(format!("{field}.{key}"), Some(table), key, Shape::String)
                    {
                        let name = value.as_str().expect("a string").to_owned();
                        if key == "registry" {
                            declared.registry = Some(name);
                        } else {
                            declared.registry_index = Some(name);
                        }
                    }
                }
                // Every source key the packaging rewrite removes is validated first: a value
                // Cargo cannot read is a finding, and only a string is accepted as the source the
                // rewrite drops.
                let mut sources = BTreeMap::new();
                for source in ["path", "git", "branch", "tag", "rev"] {
                    if let Read::Valid(value) = self.read(
                        format!("{field}.{source}"),
                        Some(table),
                        source,
                        Shape::String,
                    ) {
                        let text = value.as_str().expect("a string").to_owned();
                        if source == "git" && !wellformed_git_url(&text) {
                            // Cargo refuses a Git source that is not an absolute URL;
                            // `git = "not-a-url"` is "relative URL without a base".
                            self.push_declaration(
                                format!("{field}.git"),
                                ManifestFindingKind::Invalid,
                                "git-url-invalid",
                                Some(toml_string(&text)),
                            );
                        }
                        sources.insert(source, text);
                    }
                }
                if !sources.is_empty() {
                    declared.sources = Some(sources);
                }
                // Cargo accepts one of `git`, `registry` and `registry-index`, at most one Git
                // selector, and no selector without `git`. A `path` may accompany a registry,
                // which is then the published dependency's source, but never `git`. Any other
                // combination is refused before packaging could drop its keys.
                let primary = ["git", "registry", "registry-index"]
                    .iter()
                    .filter(|key| table.contains_key(**key))
                    .count();
                if primary > 1 || (table.contains_key("git") && table.contains_key("path")) {
                    self.push_declaration(
                        field,
                        ManifestFindingKind::Invalid,
                        "source-combination",
                        Some(toml_value(value)),
                    );
                }
                let selectors = ["branch", "tag", "rev"]
                    .iter()
                    .filter(|key| table.contains_key(**key))
                    .count();
                if selectors > 1 {
                    self.push_declaration(
                        field,
                        ManifestFindingKind::Invalid,
                        "source-selectors",
                        Some(toml_value(value)),
                    );
                } else if selectors == 1 && !table.contains_key("git") {
                    self.push_declaration(
                        field,
                        ManifestFindingKind::Invalid,
                        "selector-without-git",
                        Some(toml_value(value)),
                    );
                }
                Some(declared)
            }
            _ => {
                self.push_declaration(
                    field,
                    ManifestFindingKind::Invalid,
                    "not-a-dependency",
                    Some(toml_value(value)),
                );
                None
            }
        }
    }

    /// One boolean dependency attribute, with Cargo's old spelling where it applies.
    fn boolean(
        &mut self,
        field: &str,
        table: &toml::map::Map<String, toml::Value>,
        attribute: &str,
    ) -> Option<bool> {
        let old = match attribute {
            "default-features" => Some("default_features"),
            _ => None,
        };
        let dashed = self.read(
            format!("{field}.{attribute}"),
            Some(table),
            attribute,
            Shape::Boolean,
        );
        let old_field = old.map(|old| format!("{field}.{old}"));
        let old = match (&old_field, old) {
            (Some(old_field), Some(old)) => self.read(old_field, Some(table), old, Shape::Boolean),
            _ => Read::Absent,
        };
        // Every present alias is validated before precedence chooses a value.
        let mut usable = true;
        if let (Some(old_field), Read::Valid(value)) = (&old_field, old) {
            match self.edition.accepts_old_spellings() {
                Some(false) => {
                    self.push_declaration(
                        old_field,
                        ManifestFindingKind::Invalid,
                        "old-spelling",
                        Some(toml_value(value)),
                    );
                    usable = false;
                }
                None => self.push_finding(
                    old_field,
                    ManifestFindingKind::Unresolved,
                    "edition-unknown",
                ),
                Some(true) => {}
            }
        }
        match dashed {
            Read::Valid(value) => value.as_bool(),
            Read::Invalid(_) => None,
            Read::Absent => match (old, usable) {
                (Read::Valid(value), true)
                    if self.edition.accepts_old_spellings() == Some(true) =>
                {
                    value.as_bool()
                }
                _ => None,
            },
        }
    }

    /// Adds Cargo's defaults and the version rule, and decides whether the entry exists at all.
    fn finish_dependency(
        &mut self,
        field: &str,
        dev: bool,
        mut attributes: BTreeMap<String, Option<Field>>,
        version_unreadable: bool,
        source: OmissionSource,
        declared_row: &str,
    ) -> Dependency {
        // Cargo rejects an optional dev-dependency, so the row is a finding and is never omitted.
        let optional = matches!(
            attributes.get("optional").and_then(Option::as_ref),
            Some(Field::Text(value)) if value == "true"
        );
        if dev && optional {
            self.push_finding(
                field,
                ManifestFindingKind::Invalid,
                "dev-dependency-optional",
            );
            return Dependency::Dropped;
        }
        let Some(version) = attributes.get("version").cloned().flatten() else {
            // A version key Cargo cannot read is already a finding, and it is not the proven
            // absence that lets a dev-dependency be dropped as an omission.
            if version_unreadable {
                return Dependency::Dropped;
            }
            if dev && self.kind == SideKind::Original {
                // Cargo drops a versionless dev-dependency only when it can resolve a non-empty
                // local `path`; any other source is not proof of Cargo's omission.
                if source.local_path {
                    return Dependency::Omitted;
                }
                if source.any_source {
                    self.push_declaration(
                        field,
                        ManifestFindingKind::Unresolved,
                        "dev-omission-unproven",
                        Some(declared_row.to_owned()),
                    );
                    return Dependency::Unresolved;
                }
                self.push_finding(
                    field,
                    ManifestFindingKind::Invalid,
                    "dependency-without-source",
                );
                return Dependency::Dropped;
            }
            self.push_finding(
                field,
                ManifestFindingKind::Invalid,
                "dependency-without-version",
            );
            return Dependency::Dropped;
        };
        attributes.insert("version".to_owned(), Some(version));
        attributes
            .entry("optional".to_owned())
            .or_insert_with(|| Some(Field::Text("false".to_owned())));
        attributes
            .entry("default-features".to_owned())
            .or_insert_with(|| Some(Field::Text("true".to_owned())));
        attributes
            .entry("features".to_owned())
            .or_insert_with(|| Some(Field::Set(BTreeSet::new())));
        Dependency::Compared(attributes)
    }

    /// The features table, as a set of entries per feature.
    fn feature_facts(&mut self, dropped: &BTreeSet<String>) {
        let top = self.manifest.as_table();
        let features = match self.read("features", top, "features", Shape::Table) {
            Read::Absent | Read::Invalid(_) => return,
            Read::Valid(features) => features.as_table().expect("a table"),
        };
        for (feature, value) in features {
            let field = format!("features.{}", toml_key(feature));
            let Some(values) = value.as_array() else {
                self.push_declaration(
                    &field,
                    ManifestFindingKind::Invalid,
                    "not-a-list",
                    Some(toml_value(value)),
                );
                continue;
            };
            let mut entries = BTreeSet::new();
            let mut invalid = None;
            for entry in values {
                let Some(entry) = entry.as_str() else {
                    invalid = Some(entry);
                    break;
                };
                match feature_reference(entry) {
                    // An omitted dev dependency is never optional, so only the plain reference is
                    // one Cargo accepts to it, and only that form may be dropped.
                    Some(FeatureReference::Plain(dependency)) if dropped.contains(dependency) => {
                        continue;
                    }
                    Some(
                        FeatureReference::Weak(dependency) | FeatureReference::Enable(dependency),
                    ) if dropped.contains(dependency) => {
                        // Cargo refuses these forms for a non-optional dependency: report them
                        // and keep them compared.
                        self.push_declaration(
                            &field,
                            ManifestFindingKind::Invalid,
                            "feature-reference-invalid",
                            Some(toml_string(entry)),
                        );
                    }
                    None if entry.contains('/') || entry.contains(':') => {
                        // A reference-like entry Cargo refuses: report it and keep it compared.
                        self.push_declaration(
                            &field,
                            ManifestFindingKind::Invalid,
                            "feature-reference-invalid",
                            Some(toml_string(entry)),
                        );
                    }
                    Some(_) | None => {}
                }
                entries.insert(entry.to_owned());
            }
            if let Some(entry) = invalid {
                self.push_declaration(
                    &field,
                    ManifestFindingKind::Invalid,
                    "not-a-name",
                    Some(toml_value(entry)),
                );
                continue;
            }
            self.facts
                .values
                .insert(field, Fact::Scalar(Some(Field::Set(entries))));
        }
    }
}

/// What one effective dependency declaration says about its source, for the dev-omission rule.
#[derive(Clone, Copy)]
struct OmissionSource {
    /// The declaration has a local `path` that is a non-empty string.
    local_path: bool,
    /// The declaration names a source key at all, whether or not it is usable.
    any_source: bool,
}

/// One dependency entry as Cargo's manifest reader sees it, before its packaging rules apply.
#[derive(Default)]
struct Declared {
    version: Option<String>,
    /// Whether the entry declares a version key, readable or not.
    version_present: bool,
    package: Option<String>,
    optional: Option<bool>,
    default_features: Option<bool>,
    features: Option<BTreeSet<String>>,
    /// The keys that name where a dependency comes from, rendered, when the entry declares any.
    sources: Option<BTreeMap<&'static str, String>>,
    /// The registry name the entry declares, when it reads as a string.
    registry: Option<String>,
    /// The registry index the entry declares, when it reads as a string.
    registry_index: Option<String>,
}

impl Declared {
    /// The attributes one entry declares, before Cargo's packaging rules apply.
    fn attributes(&self) -> BTreeMap<String, Option<Field>> {
        let mut attributes = BTreeMap::new();
        if let Some(version) = &self.version {
            attributes.insert("version".to_owned(), Some(Field::Text(version.clone())));
        }
        if let Some(package) = &self.package {
            attributes.insert("package".to_owned(), Some(Field::Text(package.clone())));
        }
        if let Some(optional) = self.optional {
            attributes.insert(
                "optional".to_owned(),
                Some(Field::Text(optional.to_string())),
            );
        }
        if let Some(default_features) = self.default_features {
            attributes.insert(
                "default-features".to_owned(),
                Some(Field::Text(default_features.to_string())),
            );
        }
        if let Some(features) = &self.features {
            attributes.insert("features".to_owned(), Some(Field::Set(features.clone())));
        }
        attributes
    }
}

/// How one dependency entry is compared.
enum Dependency {
    /// The entry has no version requirement a registry consumer could resolve.
    Dropped,
    /// Cargo's own packaging rule drops this original dev dependency, and the feature entries that
    /// name it with it.
    Omitted,
    /// The comparison could not normalize the entry; a finding already names it.
    Unresolved,
    /// The entry's attributes, rendered.
    Compared(BTreeMap<String, Option<Field>>),
}

/// One target of one manifest.
struct Target {
    /// The archive path of the target's root source file.
    path: String,
    /// The target's own attributes, rendered.
    attributes: BTreeMap<String, Option<Field>>,
    /// The edition Cargo reads the target with.
    edition: Edition,
}

impl Target {
    /// The attributes Cargo gives a target whose manifest declares none.
    fn defaults(&self, kind: TargetKind) -> [(&'static str, Option<Field>); 3] {
        let proc_macro = self.attributes.get("proc-macro").and_then(Option::as_ref)
            == Some(&Field::Text("true".to_owned()));
        let crate_type = match kind {
            TargetKind::Lib if proc_macro => "proc-macro",
            TargetKind::Lib => "lib",
            _ => "bin",
        };
        [
            ("proc-macro", Some(Field::Text(proc_macro.to_string()))),
            (
                "crate-type",
                Some(Field::Set(BTreeSet::from([crate_type.to_owned()]))),
            ),
            ("harness", Some(Field::Text("true".to_owned()))),
        ]
    }

    /// One target, rendered for a finding whose source the archive does not hold.
    fn render(&self, kind: TargetKind, name: &str) -> String {
        let mut attributes = self.attributes.clone();
        if kind == TargetKind::Lib {
            attributes.insert("name".to_owned(), Some(Field::Text(toml_string(name))));
        }
        attributes.insert(
            "path".to_owned(),
            Some(Field::Text(toml_string(&self.path))),
        );
        render_group(&attributes)
    }
}

/// The edition one target is read with: its own when it declares one, else the package's.
fn edition_of(attributes: &BTreeMap<String, Option<Field>>, package: Edition) -> Edition {
    match attributes.get("edition").and_then(Option::as_ref) {
        Some(Field::Text(text)) => {
            Edition::parse(&toml::Value::String(text.clone())).unwrap_or(package)
        }
        _ => package,
    }
}

/// The names one TOML array holds, or `None` when it holds anything else.
fn toml_names(value: &toml::Value) -> Option<BTreeSet<String>> {
    let values = value.as_array()?;
    let mut names = BTreeSet::new();
    for value in values {
        names.insert(value.as_str()?.to_owned());
    }
    Some(names)
}

/// The kinds of targets Cargo discovers and writes into a packaged manifest.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum TargetKind {
    Lib,
    Bin,
    Example,
    Test,
    Bench,
}

impl TargetKind {
    const ALL: [Self; 5] = [Self::Lib, Self::Bin, Self::Example, Self::Test, Self::Bench];

    /// The manifest table that declares this kind's targets.
    fn table(self) -> &'static str {
        match self {
            Self::Lib => "lib",
            Self::Bin => "bin",
            Self::Example => "example",
            Self::Test => "test",
            Self::Bench => "bench",
        }
    }

    /// The package field that turns this kind's auto-discovery on or off.
    fn auto_field(self) -> &'static str {
        match self {
            Self::Lib => "autolib",
            Self::Bin => "autobins",
            Self::Example => "autoexamples",
            Self::Test => "autotests",
            Self::Bench => "autobenches",
        }
    }

    /// Whether Cargo 1.95 discovers this kind in one edition when the manifest declares none.
    ///
    /// Edition 2015 discovers a kind only when the manifest declares no target of it, which
    /// [`Side::target_facts`] combines with the declared targets; every later edition discovers the
    /// kinds beside whatever the manifest declares.
    fn discovers_undeclared(edition: Edition) -> Option<bool> {
        edition.discovers_undeclared()
    }

    /// The directory Cargo discovers this kind's targets in, when it has one.
    fn directory(self) -> Option<&'static str> {
        match self {
            Self::Lib => None,
            Self::Bin => Some("src/bin"),
            Self::Example => Some("examples"),
            Self::Test => Some("tests"),
            Self::Bench => Some("benches"),
        }
    }
}

/// The field path of one target.
fn target_field(kind: TargetKind, name: &str) -> String {
    match kind {
        TargetKind::Lib => "lib".to_owned(),
        _ => format!("{}.{}", kind.table(), toml_key(name)),
    }
}

/// Cargo's inferred path for a declared target that names none.
enum Inference {
    /// The conventional paths Cargo reads; more than one competes.
    Paths(Vec<String>),
    /// The source is not decided, with the reason: an unknown edition, or a legacy rule that may
    /// name another source.
    Undecided(&'static str),
    /// The name the path would be built from is not a single path component.
    UnsupportedName,
}

/// The path Cargo gives a declared target that names none.
///
/// Only the forms the probes prove are inferred: `src/lib.rs`, the edition 2015 legacy
/// `src/<name>.rs` library and `src/main.rs` binary, the conventional `src/bin` and
/// target-directory paths, and the package-name binary competition. In edition 2015 and when the
/// edition is unknown, a pathless target whose source is not found is `Undecided`: a legacy rule
/// may have named another source, so its absence is not proof of Cargo's omission.
fn default_target_path(
    kind: TargetKind,
    name: Option<&str>,
    package_name: &str,
    edition: Edition,
    files: &BTreeSet<&str>,
) -> Inference {
    let name = name.unwrap_or_default();
    match kind {
        TargetKind::Lib => library_inference(name, package_name, edition, files),
        TargetKind::Bin => binary_inference(name, package_name, edition, files),
        _ => directory_inference(kind, name, edition, files),
    }
}

/// A pathless library's path: `src/lib.rs`, or the edition 2015 `src/<name>.rs`.
fn library_inference(
    name: &str,
    package_name: &str,
    edition: Edition,
    files: &BTreeSet<&str>,
) -> Inference {
    if files.contains("src/lib.rs") {
        return Inference::Paths(vec!["src/lib.rs".to_owned()]);
    }
    let library = if name.is_empty() {
        library_name(package_name)
    } else {
        name.to_owned()
    };
    if !inferable_target_name(&library) {
        return Inference::UnsupportedName;
    }
    let legacy = format!("src/{library}.rs");
    match edition.infers_legacy_library() {
        // Edition 2015 read the legacy path when `src/lib.rs` was absent.
        Some(true) if files.contains(legacy.as_str()) => Inference::Paths(vec![legacy]),
        // A later edition names `src/lib.rs`, which the archive does not hold either.
        Some(false) => Inference::Paths(vec!["src/lib.rs".to_owned()]),
        // Edition 2015 did not find the legacy source, or the edition is unknown: a legacy rule
        // may name another source, so the absence is not Cargo's omission.
        Some(true) | None => Inference::Undecided("legacy-target-inference"),
    }
}

/// A pathless binary's path: `src/main.rs`, and the conventional `src/bin` sources.
fn binary_inference(
    name: &str,
    package_name: &str,
    edition: Edition,
    files: &BTreeSet<&str>,
) -> Inference {
    let main = files.contains("src/main.rs");
    let bins = [
        format!("src/bin/{name}.rs"),
        format!("src/bin/{name}/main.rs"),
    ]
    .into_iter()
    .filter(|path| files.contains(path.as_str()))
    .collect::<Vec<_>>();
    let package_named = name == package_name;
    match edition.prefers_main_binary() {
        // Edition 2015 read `src/main.rs` for a pathless binary of any name when no `src/bin`
        // source competed, and for the package's own binary even when one did.
        Some(true) => {
            if main && (package_named || bins.is_empty()) {
                Inference::Paths(vec!["src/main.rs".to_owned()])
            } else if main || bins.is_empty() {
                // A different name with both sources is unproven; no source at all may still have
                // been named by a legacy rule.
                Inference::Undecided("legacy-target-inference")
            } else {
                Inference::Paths(bins)
            }
        }
        // A later edition reads the conventional `src/bin` sources, with the package-name binary
        // competing against `src/main.rs`.
        Some(false) => {
            if package_named && main {
                let mut paths = vec!["src/main.rs".to_owned()];
                paths.extend(bins);
                Inference::Paths(paths)
            } else if bins.is_empty() {
                Inference::Paths(vec![format!("src/bin/{name}.rs")])
            } else {
                Inference::Paths(bins)
            }
        }
        // An unknown edition decides only what both editions read the same way.
        None => {
            if main && package_named {
                if bins.is_empty() {
                    Inference::Paths(vec!["src/main.rs".to_owned()])
                } else {
                    Inference::Undecided("edition-unknown")
                }
            } else if main || bins.is_empty() {
                Inference::Undecided("legacy-target-inference")
            } else {
                Inference::Paths(bins)
            }
        }
    }
}

/// A pathless example, test or benchmark's conventional path.
fn directory_inference(
    kind: TargetKind,
    name: &str,
    edition: Edition,
    files: &BTreeSet<&str>,
) -> Inference {
    let directory = kind.directory().unwrap_or_default();
    let candidates = [
        format!("{directory}/{name}.rs"),
        format!("{directory}/{name}/main.rs"),
    ];
    let present = candidates
        .iter()
        .filter(|path| files.contains(path.as_str()))
        .cloned()
        .collect::<Vec<_>>();
    if !present.is_empty() {
        return Inference::Paths(present);
    }
    match edition.discovers_undeclared() {
        // A later edition names the first conventional path, which the archive does not hold.
        Some(true) => Inference::Paths(vec![candidates[0].clone()]),
        // Edition 2015 or an unknown edition: a legacy rule may name another source.
        Some(false) | None => Inference::Undecided("legacy-target-inference"),
    }
}

/// Whether Cargo can turn one target name into a conventional path: a name with a path separator
/// is not a single component, and Cargo cannot find the path it names.
fn inferable_target_name(name: &str) -> bool {
    !name.is_empty() && !name.contains('/') && !name.contains('\\') && name != "." && name != ".."
}

/// Whether one Git source is an absolute URL of a form Cargo accepts without a fetch.
///
/// The proven grammar is `scheme://` followed by:
/// - for `http`, `https` and `git`: a non-empty host of ASCII letters, digits, `.` and `-`, an
///   optional `:port` of one to five digits at most 65535, and an optional `/path`;
/// - for `ssh`: an optional `user@` before that host;
/// - for `file`: an absolute path.
///
/// No other scheme, empty host, other port form, bracketed host or whitespace or control
/// character is accepted. Cargo also reads a scp-like `user@host:path`, which this comparison does
/// not parse: it is reported rather than omitted.
fn wellformed_git_url(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    if value
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return false;
    }
    match scheme {
        "http" | "https" | "git" => git_host_port_path(rest, false),
        "ssh" => git_host_port_path(rest, true),
        "file" => rest.starts_with('/') && !rest.contains('\\'),
        _ => false,
    }
}

/// The `host[:port][/path]` part of one Git URL, with an optional `user@` for `ssh`.
fn git_host_port_path(rest: &str, allow_user: bool) -> bool {
    let rest = if allow_user {
        match rest.split_once('@') {
            Some((user, rest)) => {
                if user.is_empty() || user.contains('@') || user.contains('/') || user.contains(':')
                {
                    return false;
                }
                rest
            }
            None => rest,
        }
    } else if rest.contains('@') {
        return false;
    } else {
        rest
    };
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let path = &rest[authority_end..];
    if authority.is_empty() || (!path.is_empty() && !path.starts_with('/')) {
        return false;
    }
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if valid_git_port(port) => host,
        Some(_) => return false,
        None => authority,
    };
    !host.is_empty()
        && host.chars().all(|character| {
            character.is_ascii_alphanumeric() || character == '.' || character == '-'
        })
}

/// Whether one Git URL port is one to five ASCII digits, at most 65535.
fn valid_git_port(port: &str) -> bool {
    (1..=5).contains(&port.len())
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u32>().is_ok_and(|port| port <= 65535)
}

/// Whether one Git source is in the narrow subset whose deletion the packaging rewrite proves:
/// `https://`, a DNS host of at least two labels, no user, port, query or fragment, and a path of
/// plain segments. The lexical check of [`wellformed_git_url`] stays a separate diagnostic; no
/// source is dropped on it alone.
fn proven_git_source(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("https://") else {
        return false;
    };
    if rest.contains('@') || rest.contains('?') || rest.contains('#') {
        return false;
    }
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, Some(path)),
        None => (rest, None),
    };
    if authority.is_empty() || authority.contains(':') || !dns_host_ok(authority) {
        return false;
    }
    match path {
        None => true,
        Some(path) => path.split('/').all(git_path_segment_ok),
    }
}

/// Whether one authority is a DNS host name of at least two labels, as the proven subset requires.
fn dns_host_ok(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let labels = host.split('.').collect::<Vec<_>>();
    if labels.len() < 2 {
        return false;
    }
    let (last, rest) = labels.split_last().expect("at least two labels");
    !last.is_empty()
        && last.len() <= 63
        && last.bytes().all(|byte| byte.is_ascii_alphabetic())
        && rest.iter().all(|label| dns_label_ok(label))
}

/// Whether one DNS host label is 1 to 63 letters, digits and `-`, without a leading or trailing
/// `-` and without an `xn--` ACE label. A label with hyphens in the third and fourth positions is
/// also excluded, as conservative policy rather than Cargo's own reading.
fn dns_label_ok(label: &str) -> bool {
    let bytes = label.as_bytes();
    // An ASCII-encoded IDNA label (`xn--`, case-insensitive) is outside this proof: Cargo reads
    // it as an international domain name, which the comparison does not validate. Excluding a
    // label with hyphens in the third and fourth positions is conservative policy against the
    // reserved ACE shapes, not Cargo's behavior: Cargo accepted a plain `ab--cd` label.
    let ace = label
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("xn--"))
        || (bytes.len() >= 4 && bytes[2] == b'-' && bytes[3] == b'-');
    !ace && !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
}

/// Whether one Git path segment is non-empty, not `.` or `..`, and of plain URL path characters.
fn git_path_segment_ok(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'~' | b'-'))
}

/// One feature entry that references a dependency, in Cargo's reference forms.
enum FeatureReference<'a> {
    /// `dep/feat`, the plain dependency-feature reference.
    Plain(&'a str),
    /// `dep?/feat`, a reference that requires an optional dependency.
    Weak(&'a str),
    /// `dep:dep`, which enables an optional dependency.
    Enable(&'a str),
}

/// The dependency one feature entry references, when the entry is one of Cargo's
/// dependency-feature reference forms with one separator and names in the ASCII subset of Cargo's
/// grammar.
fn feature_reference(entry: &str) -> Option<FeatureReference<'_>> {
    if let Some(dependency) = entry.strip_prefix("dep:") {
        if dependency.contains(':') || dependency.contains('/') || !dependency_name_ok(dependency) {
            return None;
        }
        return Some(FeatureReference::Enable(dependency));
    }
    if entry.contains(':') {
        return None;
    }
    let mut parts = entry.split('/');
    let dependency = parts.next()?;
    let feature = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let (dependency, weak) = match dependency.strip_suffix('?') {
        Some(dependency) => (dependency, true),
        None => (dependency, false),
    };
    if !dependency_name_ok(dependency) || !feature_name_ok(feature) {
        return None;
    }
    Some(if weak {
        FeatureReference::Weak(dependency)
    } else {
        FeatureReference::Plain(dependency)
    })
}

/// Whether one name is in the ASCII subset of Cargo's dependency-name grammar.
fn dependency_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.chars().all(|character| {
            character.is_ascii_alphanumeric() || character == '-' || character == '_'
        })
}

/// Whether one name is in the ASCII subset of Cargo's feature-name grammar.
fn feature_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '+' | '.')
        })
}

/// The name Cargo gives a package's library: the package name with dashes as underscores.
fn library_name(package_name: &str) -> String {
    package_name.replace('-', "_")
}

/// The targets Cargo discovers in one archive, by name.
fn discovered_targets(
    kind: TargetKind,
    package_name: &str,
    files: &BTreeSet<&str>,
) -> BTreeMap<String, Vec<String>> {
    let mut targets: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if kind == TargetKind::Lib {
        if files.contains("src/lib.rs") {
            targets
                .entry(library_name(package_name))
                .or_default()
                .push("src/lib.rs".to_owned());
        }
        return targets;
    }
    if kind == TargetKind::Bin && files.contains("src/main.rs") {
        targets
            .entry(package_name.to_owned())
            .or_default()
            .push("src/main.rs".to_owned());
    }
    if let Some(directory) = kind.directory() {
        for (name, path) in directory_targets(directory, files) {
            targets.entry(name).or_default().push(path);
        }
    }
    targets
}

/// The targets Cargo discovers in one of the target directories: `<directory>/<name>.rs` and
/// `<directory>/<name>/main.rs`, one level deep.
fn directory_targets(directory: &str, files: &BTreeSet<&str>) -> Vec<(String, String)> {
    let mut targets = Vec::new();
    for path in files {
        let Some(rest) = path
            .strip_prefix(directory)
            .and_then(|rest| rest.strip_prefix('/'))
        else {
            continue;
        };
        let mut parts = rest.split('/');
        match (parts.next(), parts.next(), parts.next()) {
            (Some(file), None, None) => {
                if let Some(name) = file.strip_suffix(".rs") {
                    targets.push((name.to_owned(), (*path).to_owned()));
                }
            }
            (Some(name), Some("main.rs"), None) => {
                targets.push((name.to_owned(), (*path).to_owned()));
            }
            _ => {}
        }
    }
    targets
}

/// Every dependency table of one manifest, by its dashed key path, with the entries each spelling
/// holds in the order Cargo prefers them.
/// One dependency table's key path, with the raw value each spelling holds.
type TableSpellings<'a> = Vec<(String, [Option<&'a toml::Value>; 2])>;

/// Every dependency table of one manifest, and every `[target]` section or selector Cargo cannot
/// read, by the field that names it.
fn dependency_tables(manifest: &toml::Value) -> (TableSpellings<'_>, Vec<(String, &toml::Value)>) {
    let mut tables = Vec::new();
    let mut invalid = Vec::new();
    let Some(top) = manifest.as_table() else {
        return (tables, invalid);
    };
    for table in DEPENDENCY_TABLES {
        let spellings = spellings_of(top, table);
        if spellings[0].is_some() || spellings[1].is_some() {
            tables.push((table.to_owned(), spellings));
        }
    }
    match top.get("target") {
        None => {}
        Some(toml::Value::Table(targets)) => {
            for (selector, value) in targets {
                let Some(target) = value.as_table() else {
                    invalid.push((format!("target.{}", toml_key(selector)), value));
                    continue;
                };
                for table in DEPENDENCY_TABLES {
                    let spellings = spellings_of(target, table);
                    if spellings[0].is_some() || spellings[1].is_some() {
                        tables.push((format!("target.{}.{table}", toml_key(selector)), spellings));
                    }
                }
            }
        }
        Some(value) => invalid.push(("target".to_owned(), value)),
    }
    (tables, invalid)
}

/// The raw value one dependency table kind holds under both spellings, dashed first.
fn spellings_of<'a>(
    manifest: &'a toml::map::Map<String, toml::Value>,
    table: &str,
) -> [Option<&'a toml::Value>; 2] {
    let mut names = vec![table.to_owned()];
    if table.contains('-') {
        names.push(table.replace('-', "_"));
    }
    [
        manifest.get(&names[0]),
        names.get(1).and_then(|name| manifest.get(name)),
    ]
}

/// What the two manifests say about a target or build script whose source the archive lacks.
///
/// Cargo's packaging drops a target it did not include, with a warning, and sets `package.build` to
/// `false` when it kept the build script out; the archive's `Cargo.toml.orig` still declares both.
/// So an original declaration with no source is accepted only when the packaged manifest omits it.
/// A packaged declaration with no source is a finding, because nothing in the archive can build it,
/// and a packaged declaration that names another source than the original is a different one.
fn omission_findings(packaged: &Facts, original: &Facts) -> Vec<ManifestFinding> {
    let mut findings = Vec::new();
    for (field, declaration) in &original.absent {
        match (declaration.kind, packaged.declaration(field)) {
            // Cargo left a target out, and the packaged manifest declares none of that name.
            (AbsentKind::Target(_), Declaration::None) => {}
            // Cargo left a build script out only where the packaged manifest disables it.
            (AbsentKind::BuildScript, Declaration::None) => {
                if !packaged.build_disabled {
                    findings.push(
                        ManifestFinding::new(field.clone(), ManifestFindingKind::Missing)
                            .detail(absent_detail(declaration.kind))
                            .original(Some(declaration.rendered.clone())),
                    );
                }
            }
            (kind, Declaration::Declared(path) | Declaration::AbsentSource(path))
                if path == declaration.path =>
            {
                // Each side's own record: a shared path does not mean shared attributes.
                findings.push(
                    ManifestFinding::new(field.clone(), ManifestFindingKind::Missing)
                        .detail(absent_detail(kind))
                        .packaged(packaged.declared_render(field))
                        .original(Some(declaration.rendered.clone())),
                );
            }
            (_, Declaration::Declared(_) | Declaration::AbsentSource(_)) => {
                findings.push(
                    ManifestFinding::new(field.clone(), ManifestFindingKind::Different)
                        .detail("packaged-source-moved")
                        .packaged(packaged.declared_render(field))
                        .original(Some(declaration.rendered.clone())),
                );
                // A packaged declaration whose source the archive does not hold is reported as
                // missing by the loop below, unless it names the same source as the original.
            }
        }
    }
    for (field, declaration) in &packaged.absent {
        if original
            .absent
            .get(field)
            .is_some_and(|original| original.path == declaration.path)
        {
            // Already reported above, as the packaged side of one declaration.
            continue;
        }
        findings.push(
            ManifestFinding::new(field.clone(), ManifestFindingKind::Missing)
                .detail(absent_detail(declaration.kind))
                .packaged(Some(declaration.rendered.clone())),
        );
    }
    findings
}

/// The detail code one absent declaration reports.
fn absent_detail(kind: AbsentKind) -> &'static str {
    match kind {
        AbsentKind::Target(_) => "target-source-absent",
        AbsentKind::BuildScript => "build-script-absent",
    }
}

/// What the two manifests say about where a dependency comes from.
///
/// A packaged manifest names a registry by the index the build environment resolved the original
/// `registry` name through, and the archive does not hold that mapping. Every declared source is
/// accounted for: an index beside a registry name is unresolved, an index with no name or a name
/// the packaged manifest dropped is a different declaration, a registry name the packaged manifest
/// writes is a source Cargo never writes, and a registry index in the original is a field Cargo
/// does not read there.
fn registry_findings(packaged: &Facts, original: &Facts) -> Vec<ManifestFinding> {
    let fields = packaged
        .registry
        .keys()
        .chain(packaged.registry_index.keys())
        .chain(original.registry.keys())
        .chain(original.registry_index.keys())
        .collect::<BTreeSet<&String>>();
    let mut findings = Vec::new();
    for field in fields {
        if let Some(index) = original.registry_index.get(field) {
            findings.push(
                ManifestFinding::new(
                    format!("{field}.registry-index"),
                    ManifestFindingKind::Unresolved,
                )
                .detail("original-registry-index")
                .original(Some(toml_string(index))),
            );
        }
        if let Some(name) = packaged.registry.get(field) {
            findings.push(
                ManifestFinding::new(format!("{field}.registry"), ManifestFindingKind::Different)
                    .detail("packaged-source")
                    .packaged(Some(toml_string(name))),
            );
        }
        let index = packaged.registry_index.get(field);
        let name = original.registry.get(field);
        let finding = match (index, name) {
            (Some(index), Some(name)) => {
                ManifestFinding::new(format!("{field}.registry"), ManifestFindingKind::Unresolved)
                    .detail("registry-mapping-unknown")
                    .packaged(Some(toml_string(index)))
                    .original(Some(toml_string(name)))
            }
            (Some(index), None) => {
                ManifestFinding::new(format!("{field}.registry"), ManifestFindingKind::Different)
                    .packaged(Some(toml_string(index)))
            }
            (None, Some(name)) => {
                ManifestFinding::new(format!("{field}.registry"), ManifestFindingKind::Different)
                    .original(Some(toml_string(name)))
            }
            (None, None) => continue,
        };
        findings.push(finding);
    }
    findings
}

/// The disagreements between the two manifests' compared fields.
fn differences(
    packaged: &BTreeMap<String, Fact>,
    original: &BTreeMap<String, Fact>,
    taken: &BTreeSet<String>,
    undecided_edition: bool,
) -> Vec<ManifestFinding> {
    let fields = packaged
        .keys()
        .chain(original.keys())
        .collect::<BTreeSet<&String>>();
    let mut findings = Vec::new();
    for field in fields {
        if taken.contains(field) {
            continue;
        }
        match (packaged.get(field), original.get(field)) {
            (Some(Fact::Group(packaged)), Some(Fact::Group(original))) => {
                let attributes = packaged
                    .keys()
                    .chain(original.keys())
                    .collect::<BTreeSet<&String>>();
                for attribute in attributes {
                    let field = format!("{field}.{}", toml_key(attribute));
                    if taken.contains(&field) {
                        continue;
                    }
                    let packaged = packaged.get(attribute).cloned().flatten();
                    let original = original.get(attribute).cloned().flatten();
                    if packaged != original {
                        findings.push(
                            ManifestFinding::new(field, ManifestFindingKind::Different)
                                .packaged(packaged.map(|value| value.render()))
                                .original(original.map(|value| value.render())),
                        );
                    }
                }
            }
            (Some(Fact::Scalar(packaged)), Some(Fact::Scalar(original))) => {
                if packaged != original {
                    findings.push(
                        ManifestFinding::new(field.clone(), ManifestFindingKind::Different)
                            .packaged(packaged.as_ref().map(Field::render))
                            .original(original.as_ref().map(Field::render)),
                    );
                }
            }
            (Some(packaged), Some(original)) => {
                let packaged = render_fact(packaged);
                let original = render_fact(original);
                if packaged != original {
                    findings.push(
                        ManifestFinding::new(field.clone(), ManifestFindingKind::Different)
                            .packaged(packaged)
                            .original(original),
                    );
                }
            }
            // A target one side alone holds is undecided when the edition is: Cargo may have
            // discovered it.
            (Some(packaged), None) => {
                if !(undecided_edition && is_target_field(field)) {
                    findings.push(
                        ManifestFinding::new(field.clone(), ManifestFindingKind::Different)
                            .packaged(render_fact(packaged)),
                    );
                }
            }
            (None, Some(original)) => {
                if !(undecided_edition && is_target_field(field)) {
                    findings.push(
                        ManifestFinding::new(field.clone(), ManifestFindingKind::Different)
                            .original(render_fact(original)),
                    );
                }
            }
            (None, None) => {}
        }
    }
    findings
}

/// Whether one field names a target of its own.
fn is_target_field(field: &str) -> bool {
    if field == "lib" {
        return true;
    }
    ["bin.", "example.", "test.", "bench."]
        .iter()
        .any(|prefix| field.starts_with(prefix))
}

/// Renders one fact for a field the other manifest does not hold at all.
fn render_fact(fact: &Fact) -> Option<String> {
    match fact {
        Fact::Scalar(value) => value.as_ref().map(Field::render),
        Fact::Group(attributes) => Some(render_group(attributes)),
    }
}

/// Renders one target or dependency table as an inline TOML table.
fn render_group(attributes: &BTreeMap<String, Option<Field>>) -> String {
    let fields = attributes
        .iter()
        .filter_map(|(attribute, value)| {
            value
                .as_ref()
                .map(|value| format!("{} = {}", toml_key(attribute), value.render()))
        })
        .collect::<Vec<_>>();
    format!("{{ {} }}", fields.join(", "))
}

/// Renders one TOML value as a manifest would hold it, bounded.
fn toml_value(value: &toml::Value) -> String {
    value.to_string()
}

/// Renders one value for a finding, bounded with the digest of the whole value.
///
/// The comparison itself never reads this rendering: it compares the typed values, so two values
/// that differ beyond the bound still differ, and the digest keeps them apart in the report.
fn display(value: &str) -> String {
    if value.len() <= MAX_VALUE_BYTES {
        return value.to_owned();
    }
    let mut end = MAX_VALUE_BYTES;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    let digest = crate::artifact::sha256_bytes(value.as_bytes());
    format!("{}… (sha256 {})", &value[..end], &digest[..16])
}

/// Renders one string as a TOML basic string.
fn toml_string(value: &str) -> String {
    let mut rendered = String::with_capacity(value.len() + 2);
    rendered.push('"');
    for character in value.chars() {
        match character {
            '"' => rendered.push_str("\\\""),
            '\\' => rendered.push_str("\\\\"),
            other => rendered.push(other),
        }
    }
    rendered.push('"');
    rendered
}

/// Renders one string array as a TOML array, in the order given.
fn toml_array<'a>(values: impl IntoIterator<Item = &'a str>) -> String {
    format!(
        "[{}]",
        values
            .into_iter()
            .map(toml_string)
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// Renders one key as a TOML dotted-key segment.
fn toml_key(key: &str) -> String {
    let plain = !key.is_empty()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    if plain {
        return key.to_owned();
    }
    toml_string(key)
}

/// Normalizes one manifest path as Cargo normalizes it, refusing one that leaves the package.
fn validate_path(path: &str) -> Result<String, &'static str> {
    if path.starts_with('/') || path.contains('\\') {
        return Err("path-absolute");
    }
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err("path-escapes-package");
                }
            }
            other => parts.push(other.to_owned()),
        }
    }
    if parts.is_empty() {
        return Err("path-empty");
    }
    Ok(parts.join("/"))
}

/// Whether one workspace member pattern matches one package directory, as Cargo reads it.
///
/// Returns `None` when the pattern or the path is longer or deeper than the comparison bounds, when
/// its form is not a relative in-tree path (an absolute path, a backslash, or `..`), or when the
/// pattern uses a glob form this matcher does not implement (a character class or `**`), so that a
/// caller reports an undecided membership rather than a wrong one.
pub(crate) fn member_matches(pattern: &str, path: &str) -> Option<bool> {
    if pattern.len() > MAX_PATTERN_BYTES || path.len() > MAX_PATTERN_BYTES {
        return None;
    }
    let pattern = pattern_components(pattern)?;
    let path = pattern_components(path)?;
    for (pattern_component, path_component) in pattern.iter().zip(&path) {
        // A glob form this matcher does not implement decides nothing once the components before
        // it agree; a mismatch before it is still a definite non-match.
        if unsupported_glob(pattern_component) {
            return None;
        }
        if !component_matches(pattern_component, path_component) {
            return Some(false);
        }
    }
    if pattern.len() != path.len() {
        // A trailing unsupported component can match zero path components, so the length
        // difference alone decides nothing; a supported extra component cannot match nothing.
        let rest = if pattern.len() > path.len() {
            &pattern[path.len()..]
        } else {
            &[]
        };
        if rest.iter().any(|component| unsupported_glob(component)) {
            return None;
        }
        return Some(false);
    }
    Some(true)
}

/// Whether one pattern component uses a glob form this matcher does not implement: a character
/// class, or the recursive `**`.
fn unsupported_glob(component: &str) -> bool {
    component.contains('[') || component.contains(']') || component.contains("**")
}

/// The components of one relative path inside the tree, with `.` and empty components dropped.
///
/// A leading `/` is the filesystem root and a backslash is a separator on some hosts, while `..`
/// leaves the tree: none of those is an in-tree relative path, so their form decides no
/// membership instead of being normalized into a relative spelling.
fn pattern_components(path: &str) -> Option<Vec<&str>> {
    if path.starts_with('/') || path.contains('\\') {
        return None;
    }
    let components = path
        .split('/')
        .filter(|component| !component.is_empty() && *component != ".")
        .collect::<Vec<_>>();
    if components.contains(&"..") {
        return None;
    }
    (components.len() <= MAX_PATTERN_COMPONENTS).then_some(components)
}

/// Whether one pattern component matches one path component, without backtracking beyond one `*`.
fn component_matches(pattern: &str, value: &str) -> bool {
    let pattern = pattern.chars().collect::<Vec<_>>();
    let value = value.chars().collect::<Vec<_>>();
    let (mut p, mut v) = (0, 0);
    let mut star = None;
    let mut resume = 0;
    while v < value.len() {
        match pattern.get(p) {
            Some('*') => {
                star = Some(p);
                resume = v;
                p += 1;
            }
            Some('?') => {
                p += 1;
                v += 1;
            }
            Some(character) if *character == value[v] => {
                p += 1;
                v += 1;
            }
            _ => match star {
                Some(position) => {
                    p = position + 1;
                    resume += 1;
                    v = resume;
                }
                None => return false,
            },
        }
    }
    while pattern.get(p) == Some(&'*') {
        p += 1;
    }
    p == pattern.len()
}

#[cfg(test)]
#[path = "../../tests/unit/update/packaged_manifest/mod.rs"]
mod tests;

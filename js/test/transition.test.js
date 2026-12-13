import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import { canonicalNpmArchiveUrl, validateCatalog } from "../src/catalog.js";
import { CatalogTransitionError, verifyCatalogTransition } from "../src/transition.js";
import { archiveDigests, fixtureCatalog, packageArchive, withHelperVersion } from "./support.js";

const fixture = fixtureCatalog();

/** The fixture catalog with a second helper version, so a drop keeps the package. */
function transitionCatalog() {
  const catalog = withHelperVersion(fixture.catalog);
  validateCatalog(catalog);
  return catalog;
}

/** A validated candidate made from the accepted catalog by one change. */
function candidateOf(accepted, mutate) {
  const candidate = structuredClone(accepted);
  mutate(candidate);
  validateCatalog(candidate);
  return candidate;
}

function helperEntry(catalog) {
  return catalog.packages.find((entry) => entry.name === "@scope/helper");
}

function helperRecord(catalog, version = "1.2.3") {
  return helperEntry(catalog).versions.find((record) => record.version === version);
}

function pkgreRecord(catalog) {
  const entry = catalog.packages.find((packageEntry) => packageEntry.name === "pkgre-js");
  return entry.versions.find((record) => record.version === "0.1.0");
}

/** One new package that sorts last, so its addition keeps the packages sorted. */
function extraPackage() {
  const version = "1.0.0";
  const manifest = { license: "MIT", name: "zzz-extra", version };
  const digests = archiveDigests(packageArchive(manifest));
  return {
    distTags: { latest: version },
    name: "zzz-extra",
    versions: [{
      admittedAt: "2026-08-25T00:00:00.000Z",
      manifest,
      publishedAt: "2020-01-01T00:00:00.000Z",
      source: {
        ...digests,
        fetchedAt: "2026-08-24T00:00:00.000Z",
        kind: "npmjs",
        metadataSha256: "c".repeat(64),
        url: canonicalNpmArchiveUrl("zzz-extra", version),
      },
      version,
    }],
  };
}

test("an unchanged accepted catalog is a valid transition", () => {
  const accepted = transitionCatalog();
  assert.doesNotThrow(() => verifyCatalogTransition(accepted, accepted));
  // Canonical form is compared, so key order inside an entry changes nothing.
  const reordered = candidateOf(accepted, (catalog) => {
    const versions = helperEntry(catalog).versions;
    const index = versions.findIndex((record) => record.version === "1.2.3");
    versions[index] = Object.fromEntries(Object.entries(versions[index]).reverse());
  });
  assert.doesNotThrow(() => verifyCatalogTransition(accepted, reordered));
});

test("a candidate that adds a version or a package is accepted", () => {
  const accepted = fixture.catalog;
  const addedVersion = withHelperVersion(accepted);
  validateCatalog(addedVersion);
  assert.doesNotThrow(() => verifyCatalogTransition(accepted, addedVersion));

  const addedPackage = candidateOf(accepted, (catalog) => {
    catalog.packages = [...catalog.packages, extraPackage()];
  });
  assert.doesNotThrow(() => verifyCatalogTransition(accepted, addedPackage));
});

test("a changed distTags or evaluationTime alone is accepted", () => {
  const accepted = transitionCatalog();
  const retagged = candidateOf(accepted, (catalog) => {
    helperEntry(catalog).distTags = { latest: "1.2.3" };
  });
  assert.doesNotThrow(() => verifyCatalogTransition(accepted, retagged));

  const reevaluated = candidateOf(accepted, (catalog) => {
    catalog.evaluationTime = "2026-08-26T00:00:00.000Z";
  });
  assert.doesNotThrow(() => verifyCatalogTransition(accepted, reevaluated));
});

test("a dropped version is refused, naming the package and the version", () => {
  const accepted = transitionCatalog();
  const candidate = candidateOf(accepted, (catalog) => {
    helperEntry(catalog).versions = helperEntry(catalog).versions.filter((record) => record.version !== "1.2.3");
  });
  assert.throws(
    () => verifyCatalogTransition(accepted, candidate),
    (error) => error instanceof CatalogTransitionError
      && error.message === "catalog transition refused: @scope/helper@1.2.3 is absent from the candidate catalog",
  );
});

test("a dropped package is refused, naming the package and the version", () => {
  const accepted = transitionCatalog();
  const candidate = candidateOf(accepted, (catalog) => {
    catalog.packages = catalog.packages.filter((entry) => entry.name !== "pkgre-js");
  });
  assert.throws(
    () => verifyCatalogTransition(accepted, candidate),
    (error) => error instanceof CatalogTransitionError
      && error.message === "catalog transition refused: pkgre-js@0.1.0 is absent from the candidate catalog",
  );
});

test("each rewrite of an admitted version entry is refused", () => {
  const accepted = transitionCatalog();
  const rewrites = [
    ["@scope/helper@1.2.3", "the archive sha256", (catalog) => {
      helperRecord(catalog).source.sha256 = "e".repeat(64);
    }],
    ["@scope/helper@1.2.3", "the archive sha1", (catalog) => {
      helperRecord(catalog).source.sha1 = "0".repeat(40);
    }],
    ["@scope/helper@1.2.3", "the archive integrity", (catalog) => {
      helperRecord(catalog).source.integrity = `sha512-${createHash("sha512").update("changed").digest("base64")}`;
    }],
    ["@scope/helper@1.2.3", "the archive size", (catalog) => {
      helperRecord(catalog).source.bytes += 1;
    }],
    ["@scope/helper@1.2.3", "the source fetch time", (catalog) => {
      helperRecord(catalog).source.fetchedAt = "2026-08-23T00:00:00.000Z";
    }],
    ["@scope/helper@1.2.3", "the npm metadata digest", (catalog) => {
      helperRecord(catalog).source.metadataSha256 = "f".repeat(64);
    }],
    ["@scope/helper@1.2.3", "the install manifest", (catalog) => {
      helperRecord(catalog).manifest = { ...helperRecord(catalog).manifest, description: "changed" };
    }],
    ["@scope/helper@1.2.3", "the admission time", (catalog) => {
      helperRecord(catalog).admittedAt = "2026-08-24T12:00:00.000Z";
    }],
    ["@scope/helper@1.2.3", "the publication time", (catalog) => {
      helperRecord(catalog).publishedAt = "2020-01-02T00:00:00.000Z";
    }],
    ["pkgre-js@0.1.0", "the first-party commit", (catalog) => {
      pkgreRecord(catalog).source.commit = "e".repeat(40);
    }],
    ["pkgre-js@0.1.0", "the first-party tag object", (catalog) => {
      pkgreRecord(catalog).source.tagObject = "e".repeat(40);
    }],
  ];
  for (const [identity, label, mutate] of rewrites) {
    const candidate = candidateOf(accepted, mutate);
    assert.throws(
      () => verifyCatalogTransition(accepted, candidate),
      (error) => error instanceof CatalogTransitionError
        && error.message === `catalog transition refused: ${identity} differs from its admitted entry`,
      label,
    );
  }
});

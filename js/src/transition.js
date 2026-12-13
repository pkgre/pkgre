import { canonicalJson, packageIdentity } from "./canonical.js";

/**
 * One refusal of a catalog transition: the candidate drops or rewrites a version
 * the accepted catalog admits.
 *
 * It is a verdict on the candidate, not a failed comparison: the watcher reports
 * this type as `catalog-transition-refused` and any other exception of the
 * comparison as an internal error of its own.
 */
export class CatalogTransitionError extends Error {
  constructor(message) {
    super(message);
    this.name = "CatalogTransitionError";
  }
}

/**
 * Refuses a candidate catalog that drops or rewrites a version the accepted
 * catalog admits.
 *
 * The JavaScript catalog records no removed state, so every drop is refused, a
 * removal included: a version leaves the registry only once the catalog can
 * record that it was removed. Both catalogs are expected to validate on their
 * own; what is compared is the relation between them, in canonical form, on the
 * version entry alone — its `admittedAt`, `manifest`, `publishedAt`, `source`
 * and `version` fields. A new package or version is accepted, and so is a
 * package-level or catalog-level field that is not part of a version entry,
 * such as `distTags` or `evaluationTime`.
 * @param {object} accepted validated accepted catalog
 * @param {object} candidate validated candidate catalog
 * @returns {void}
 * @throws {CatalogTransitionError} naming the package and version of the first
 *   admitted identity that the candidate holds not at all, or with another entry
 */
export function verifyCatalogTransition(accepted, candidate) {
  const successors = new Map();
  for (const entry of candidate.packages) {
    for (const record of entry.versions) {
      successors.set(packageIdentity(entry.name, record.version), record);
    }
  }
  for (const entry of accepted.packages) {
    for (const record of entry.versions) {
      const identity = packageIdentity(entry.name, record.version);
      const successor = successors.get(identity);
      if (successor === undefined) {
        throw new CatalogTransitionError(`catalog transition refused: ${identity} is absent from the candidate catalog`);
      }
      if (canonicalJson(successor) !== canonicalJson(record)) {
        throw new CatalogTransitionError(`catalog transition refused: ${identity} differs from its admitted entry`);
      }
    }
  }
}

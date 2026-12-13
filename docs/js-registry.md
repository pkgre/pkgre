# JavaScript registry

Status:served by `pkgre-js-serve` at `https://js.pkg.re/` in body delivery from the accepted catalog of `github.com/pkgre/js`;the GitHub Pages origin is retired;the reviewed bootstrap in `pkgre/js` `bootstrap/js-v0.1.0/` is the watcher's first catalog input.

## Authority+scope

- `pkgre-js` is the deterministic validator+renderer for one curated npm-protocol registry at `https://js.pkg.re/`;canonical runtime=Node/npm;Bun+Deno are conformance clients.
- Catalog input is reviewed authority;public packuments are derived artifacts;no mutable publish API,upstream metadata fallback,dynamic proxy catalog,or package-manager resolution decision is authoritative.
- v1 registry alias=`main`;minimum upstream npm age=`2592000s`=30d;first-party `pkgre-js` is explicitly age-exempt and bound to `github.com/pkgre/pkgre` tag `js/v<version>`.
- Initial closure=`{pkgre-js@0.1.0}`;runtime+development dependencies=none;future additions require exact recursively closed dependencies and reviewed immutable evidence.

## Public protocol

| Artifact | Path | Rule |
|---|---|---|
| Unscoped packument | `/<name>` | Minimal deterministic npm metadata;current admitted versions only;`200`. |
| Scoped packument | `/@scope%2fname` | Same contract;the scope separator is the one percent-encoding a request target may carry. |
| Archive route | `/v1/js/main/<sha256>` | Body delivery answers `200` with the exact archive bytes;redirect delivery answers `302` to the route's closed destination. |
| First-party object | `/packages/<sha256>.tgz` | Content-addressed immutable archive;`200` with the bytes in both delivery modes. |
| Index | `/` | No-JS HTML summary of the served source commit,delivery mode,and route counts. |

Every packument tarball URL is same-host `https://js.pkg.re/v1/js/main/<sha256>`. The npmjs route destination is the one canonical npm archive URL;the first-party route destination is the same-host content-addressed object. Unknown metadata/route→hard failure;no npmjs metadata passthrough. A rendered marker-v1 page is offline artifact bytes,not a response of the service.

Routes answer `GET`+`HEAD` only and any other method answers `405` with `Allow: GET, HEAD`. Raw targets are canonical ASCII origin-form only:no query,fragment,trailing slash,empty/`.`/`..` segment,non-ASCII,or percent-encoding except the single `%2f` of a scoped packument target;a noncanonical target answers `400` before method or route lookup,a repeated raw-target header answers `404`,an unknown route answers `404`,and a request that arrives before a snapshot is installed answers `503`. Packuments answer `200` with `ETag`+`Cache-Control: public, max-age=60, must-revalidate`;archives answer `200` with `public, max-age=31536000, immutable`;redirects and errors answer `no-store`. The service installs a snapshot before it binds either listener,so the unready state is not reachable on a running instance.

## Serving origin

`pkgre-js-serve` is the `js` flake output (`js/src/serve/`;`bin` entry `src/serve/main.js`) and takes one `CONFIG` argument. `CONFIG` is strict JSON,`"schema":1`,with exact keys and no defaults or coercion:

```json
{"schema":1,
 "public":{"bind":"127.0.0.1:8080"},
 "admin":{"bind":"127.0.0.1:8081"},
 "limits":{"max-concurrency":64},
 "registry":{"delivery":"body","archive-store":"ARCHIVES"},
 "watcher":{"origin":"ORIGIN","fullRef":"refs/heads/main","catalogPath":"registry/catalog.json","bootstrapCommit":"40HEX","statePath":"STATE","pollIntervalSeconds":30}}
```

- The public and admin binds must differ. The service listens on plain TCP and ignores Host;TLS and transport bounds are the deployment front end's concern.
- `registry.delivery` is `body` or `redirect`. `body` requires `archive-store` and answers every archive route with the store's digest-verified bytes;`redirect` answers every archive route with `302` and may omit the store only while no first-party record needs a body. Any absent body or digest mismatch fails the whole snapshot closed.
- Exactly one snapshot source is required:`registry.catalog` names a catalog file read once at startup,or `watcher` polls an accepted Git ref. The watcher form requires a relative `catalogPath`,`bootstrapCommit` as 40 lowercase hexadecimal characters,`statePath`,and a positive integer `pollIntervalSeconds`.
- `limits.max-concurrency` bounds concurrent route dispatch. An invalid argument list exits `2`;an invalid configuration exits `1` naming the failing key on standard error.

The watcher owns the accepted-ref record `statePath/accepted-ref.json` (canonical bytes,fsynced,and atomically renamed) and a bare Git mirror under `statePath/repository/`. Startup authority is the record alone:a present malformed or mismatched record fails the service,and `bootstrapCommit` is used only when the record is absent. Each poll compares the remote tip of `fullRef` once and accepts only a strictly forward descendant whose catalog validates,keeps every version entry the accepted catalog admits exactly as it is,and whose snapshot builds;the record is persisted before the snapshot is installed,and a failed fetch,validation,or persistence keeps the last-known-good snapshot+accepted ref. Every refusal is classified by what failed:a refusal of the candidate's own content,or of its relation to the accepted commit,is suppressed by hash until the tip moves or the process restarts,and one that cannot be classified is suppressed the same way and reported as unclassified. A local failure,such as a full disk,a Git time-out,a failed fsync,a host read error or an incomplete archive store,is retried after 1,2,4 and 8 minutes and then every 15 minutes,without a limit on attempts,while the last-known-good snapshot keeps serving. A newer commit is evaluated at once,a restart forgets the retry state,a remote failure leaves an entry as it is,and an acceptance drops the retrying entries. Polls run one at a time. Catalog bytes come from the accepted commit (`git show <commit>:<catalogPath>`),never from the network at request time;Git runs isolated:no hooks,no credential prompt,no proxy environment,`https` and local-file transport only,and bounded time and output.

The snapshot is built completely before it is installed:the accepted catalog re-validated,the candidate's catalog validated before the admission comparison and again inside the build,one rendered packument per package,one prepared response per route,and every required archive body read and digest-verified. Installation replaces the whole route map at once,so a request is answered from the snapshot's own frozen bytes,with no request-time catalog,upstream metadata,proxy,or refresh path.

The public listener serves the index,packuments,routes,and redirects and trusts at most one `X-Pkgre-Original-URI` header as the request target (a repeat answers `404`). The admin listener serves `/healthz` (`200` while the process runs),`/readyz` (`200` with an installed snapshot,`503` without),and `GET`-only `/status` (`schema`,`ready`,`mode`,route counts,uptime,and for a watched catalog a `watcher` member:the accepted commit,the observed tip,the last poll's decision,reason and age,and the last refused commit with its reason,failure code,class,attempts,age and seconds to the retry,`null` for a static catalog);unknown admin paths answer `404`. The `watcher` member carries codes only,with no error text,paths or wall-clock times,and its ages come from the watcher's own monotonic clock. Neither listener authenticates,so the admin listener belongs on a private address.

## Catalog contract

- The canonical file reader of `check`,`check-transition`,`render-routes`,`render-final` and `verify` takes canonical UTF-8 JSON;duplicate keys,noncanonical escaping/order,nonscalar ambiguity,unknown schema keys,unsafe names,and noncanonical SemVer fail. The serving origin parses a catalog with `JSON.parse` and validates the parsed structure instead,so a file the reader refuses can still serve.
- Identity=`name+exact version`;package+version arrays strictly sorted;`distTags.latest` must select an included version;duplicate identities/archive hashes fail.
- Source evidence=kind,canonical URL,bytes,SHA-1,SHA-256,SHA-512 SRI,published/admitted times;third-party adds npm-metadata SHA-256+fetch time;first-party adds repository,tag,tag object,commit.
- Third-party evidence order=`publishedAt≤fetchedAt≤admittedAt≤evaluationTime`;`admittedAt-publishedAt≥30d`;first-party order=`publishedAt≤admittedAt≤evaluationTime`.
- Install manifests retain an explicit bounded field allowlist;dependencies/optionalDependencies/peerDependencies require exact canonical versions;every target identity must exist in this catalog.
- URL,Git,file,directory,workspace,alias,and version-range dependencies fail;registry closure cannot escape through dependency metadata.
- Admission continuity:a successor must keep every admitted version entry (`admittedAt`,`manifest`,`publishedAt`,`source`,`version`) exactly as the accepted catalog has it,compared in canonical form;new packages+versions,and a changed package-level `distTags` or catalog-level `evaluationTime`,are accepted. A dropped or rewritten entry is refused.

## Archive contract

- Archive filename=`<source.sha256>.tgz`;archive directory contains exactly one file per catalog record and no extras.
- Verify compressed size+SHA-1+SHA-256+SHA-512 before content use;maximum archive=32MiB;bounded gzip/tar expansion+entry counts.
- Require one canonical `package/package.json`;selected manifest must exactly match reviewed catalog identity+install fields.
- Reject traversal,absolute/noncanonical paths,duplicates,links,special files,unsafe modes,package-local npm configuration,lifecycle scripts,and native-addon indicators.

## Offline rendering

The renderer is offline verification,not the serving path:it renders the two monotonic stages for a catalog and proves their inventories,and the `pkgre/js` `scripts/check-bootstrap.sh` re-renders the dormant bootstrap from the tagged source. Addition is two-stage and each command writes a new sibling directory atomically;output paths must not exist:

```console
$ pkgre-js check catalog.json archives
$ pkgre-js check-transition accepted.json catalog.json
$ pkgre-js render-routes catalog.json archives site-current site-routes
$ pkgre-js verify catalog.json site-routes
$ pkgre-js verify-monotonic site-current site-routes
# The routes stage proves the immutable bytes before any metadata changes.
$ pkgre-js render-final catalog.json site-routes site-final
$ pkgre-js verify catalog.json site-final
$ pkgre-js verify-monotonic site-routes site-final
# The final stage proves the metadata inventory;the service reads the catalog,not either tree.
```

- Routes stage adds immutable marker/object bytes while preserving the previous metadata inventory byte-for-byte.
- Final stage changes only inventoried packuments and binds the exact same catalog hash;it cannot add/change immutable bytes.
- `check-transition` applies the same version continuity rule to two catalog files:it loads and validates both,then refuses a candidate that drops or rewrites an admitted version,naming the package and the version. Its input reading is stricter than the serving origin's:the command takes canonical catalog files through the canonical file reader,while the watcher parses the committed file with `JSON.parse` and validates the parsed structure,so a change the origin accepts for a spacing or key-order reason alone is refused here. A catalog repository's CI can refuse such a change before it merges by running it from the pull request's base catalog to its head.
- Removal omits package metadata in the final stage;previous archive marker/object bytes remain forever immutable+retained,so frozen historical locks can stay cold-installable. The serving origin refuses a catalog that drops an admitted version,though:the JavaScript catalog records no removed state,so a removal is not supported until the catalog can record one,and the render stages stay offline verification.
- `.pkgre-js-site.json` binds catalog SHA-256,stage,and every managed metadata/route/object file hash;unlisted managed files fail verification.
- Linux filesystem operations reject symlinked inputs/ancestors,unsafe writable modes,file mutation during reads,unowned output parents,and nonregular files;temporary output is fsynced,read back,and atomically renamed.

## Client policy

Project `.npmrc`:

```ini
registry=https://js.pkg.re/
allow-directory=none
allow-file=none
allow-git=none
allow-remote=none
audit=false
fund=false
ignore-scripts=true
replace-registry-host=always
save-exact=true
strict-ssl=true
update-notifier=false
```

Commit this configuration;do not add a scope-specific npmjs override. Exact dependency versions are required by catalog policy;consumer lockfiles remain required for frozen/cold replay. `allow-*` settings are npm-specific defense-in-depth;Bun+Deno compatibility is proven by observed closed-registry behavior,redirect/integrity checks,and outbound network isolation rather than assuming they implement every npm option.

## Compatibility matrix

Pinned minimum policy:Node `24.15.0`+npm `12.0.2`;Bun `1.3.14`;Deno `2.9.5`. Pinned current snapshot at implementation:Node `26.7.0`+npm `12.0.2`;Bun `1.4.0`;Deno `2.9.5`. Minimum Node is selected by npm 12.0.2's engine floor;Bun/Deno floors are the earliest versions explicitly pinned+tested for this contract,not claims about older releases.

Each x86_64+aarch64 Nix check runs with network disabled except loopback and proves:scoped+unscoped recursive install;same-host fixture route+controlled `307`;fresh install;empty-cache frozen lock replay after metadata removal;unknown metadata failure without archive access;redirect-marker drift failure;route `404`/`503` failure;corrupt archive failure;bounded command time/output;expected methods,hosts,and paths only. `nix/js-compatibility-clients.nix` pins official archives+hashes;GitHub CI runs both native architectures.

Local full verification:

```console
$ nix develop -c node --test js/test/*.test.js
$ nix flake check --print-build-logs
$ nix build .#js
```

## Activation history

- `pkgre-js-serve` replaced the GitHub Pages origin and serves `https://js.pkg.re/`;`pkgre/js` no longer publishes a page,and a rendered stage is evidence,not the origin.
- The reviewed `pkgre/js` bootstrap (`catalog.json`,`archives/<sha256>.tgz`,`site-previous/`,`site-routes/`,`site-final/`) stays byte-identical as that evidence and as the watcher's first catalog input;`SHA256SUMS` binds every other file of the directory.
- Activation was an operator step:the service,its DNS record,its certificate,and its front end are operator-owned;nothing in this repository deploys them.
- An addition now needs its archive body in the configured archive store before the catalog commit that names it:the watcher validates the candidate snapshot and fails closed otherwise,so the previous catalog keeps serving. A body added after the commit is taken up at the next attempt,at most 15 minutes later,and adding the body first still avoids the wait. Removal is not supported by the JavaScript catalog yet:it records no removed state,so the serving origin and `check-transition` refuse a catalog that drops an admitted version,and the archive store plays no part in it. The two render stages still prove that route-first order offline.

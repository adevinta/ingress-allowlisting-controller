# Releases and versions

Releases are git tags `vX.Y.Z` with a GitHub release. The `v` is what Go modules expect
(`go get github.com/adevinta/ingress-allowlisting-controller@v0.1.6`).

## How a release is made

- **Patch releases are automatic.** Every commit on `main` is built (`build images`), and once its
  image is pushed, the `release` job tags the commit with the next patch version (`v0.1.6`,
  `v0.1.7`, …) and creates a GitHub release with notes from the merged PRs. A tag therefore never
  points at a commit without an image.
- **A commit that changes only CI, docs or tests is not released**: when everything changed since
  the last release is under `.github/`, `docs/`, `hack/` or `test/`, or a `*.md`, `*_test.go` or
  `.gitignore` file (`hack/next-release.sh`). Such changes go into the next release that changes
  the image or the chart.
- **A breaking change makes the next minor release automatically** (`v0.1.8` → `v0.2.0`; from
  `v1` on, the next major), so deployments following `v0.1.*` never get it. A change is breaking
  when a commit since the last release is marked so, in its title or in a body line (a squash
  merge lists every commit of the PR):
  - `type!:` or `type(scope)!:` (Conventional Commits), e.g. `fix(cidrs)!: …`,
  - `type(breaking):`, e.g. `feat(breaking): …`,
  - a line starting with `BREAKING`, e.g. `BREAKING: … now defaults to false`.

  Keep the marker when editing the squash commit message (the PR title is the commit title).
  Without it a breaking change is released as a patch.
- **Minor and major releases can also be tags pushed by hand**, on a `main` commit that is
  already released or built, e.g. to start a minor without a breaking change:

  ```bash
  git tag v0.2.0 <commit> && git push origin v0.2.0
  ```

  The workflow adds the image tag and the GitHub release; the next `main` commit becomes `v0.2.1`.

## Upgrading

Upgrade one minor version at a time when a release says so. **v0.4.0** drops what moved objects
written by older versions over: coming from before **v0.3.0**, run a v0.3.x release first, until
it has reconciled everything (it does right after it starts). Otherwise:

- merged AuthorizationPolicies under their pre-v0.3.0 name (the bare merge key) are left in place,
  still allowing their group's old CIDRs; delete them by hand;
- AuthorizationPolicies and Middlewares written before v0.2.11 (without the `owner-kind` label, or
  Gateway policies without any label) no longer count as the controller's: it refuses to update
  them, with an `AllowlistPolicyConflict` Event; delete them and the controller writes them again.

Find the labelled ones with
`kubectl get authorizationpolicies,middlewares -A -l 'app.kubernetes.io/managed-by=ingress-allowlisting-controller,!<prefix>/owner-kind'`;
a Gateway policy without labels is named after its Gateway and has it as owner.

**Only ClusterCIDRs may use `headersFrom`** from the release after v0.6.6, with
`--http-headers-enabled`. A namespaced CIDRs object with `headersFrom` fails its fetch (it keeps
its last list, and the `UpToDate` condition says `--namespaced-cidrs-headers-enabled is off`). The
chart then grants Secrets and ConfigMaps only in the ClusterCIDRs headers namespace (a Role in
`clusterCIDRsHeadersNamespace`, by default the release namespace), no longer in every namespace.
Look for affected objects with
`kubectl get cidrs -A -o jsonpath='{range .items[?(@.spec.location.headersFrom)]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}'`;
move them to ClusterCIDRs, or set `--namespaced-cidrs-headers-enabled` (Helm:
`namespacedCIDRsHeadersEnabled: true`), which grants Secrets and ConfigMaps in every namespace as
before. With your own RBAC, the controller checks `get`, `list` and `watch` on them in the headers
namespace only.

**A new object whose allowlist is too large is denied** from the release after v0.6.3. An object
over the 64-name or 50,000-CIDR limit (or an Ingress whose annotation would be over 256 KiB)
that has no allowlist from the controller yet gets the deny-all address `127.0.0.2/32`, with the
`AllowlistTooLarge` Event; before, it got nothing and, as an Ingress, Service, Gateway or route,
stayed open. An object that has an allowlist keeps it, as before.

**The controller watches namespaces** from the release after v0.6.2, with HTTPRoute support
enabled. It needs `list` and `watch` on `namespaces` (before, `get`): the chart's ClusterRole has
them; with your own RBAC, add them, or the controller stops at startup (`RBAC preflight failed`). The watch holds
namespace metadata only. A namespace label change, or a Gateway spec change, now reconciles the
routes it affects at once (before, a removed label took effect only at the route's next change).

**Remote sources are https only** from the release after v0.4.10. A CIDRs or ClusterCIDRs object
with an `http://` uri fails its fetch (it keeps its last list, and the `UpToDate` condition says
why), and an `http://` entry in `--cidr-source-allowlist` stops the controller at startup. A bare
host in the allowlist already meant https and keeps working. Before upgrading, look for http
sources with
`kubectl get cidrs,clustercidrs -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name} {.spec.location.uri}{"\n"}{end}' | grep ' http://'`,
and move them to https, or set `--cidr-source-allow-insecure-http` (Helm:
`cidrSource.allowInsecureHTTP: true`).

**YAML aliases are refused** from the release after v0.5.4. Undone from the release after v0.5.12. A source whose response uses a YAML
alias (`*name`) fails its fetch, keeps its last list, and its `UpToDate` condition says
`the response uses YAML aliases (*name), which are not accepted`. JSON feeds are not affected. If
you serve a YAML file of your own, write the aliased values out.

**An allowlist may name at most 64 objects and resolve to at most 50,000 CIDRs** from the
release after v0.5.6, counting both annotations of an object together. Over either, the object
keeps its last allowlist and gets a Warning Event `AllowlistTooLarge`. A name given twice counts
once. Find objects that hit it with
`kubectl get events -A --field-selector reason=AllowlistTooLarge`.

**`uri`, `cel` and `jsonPath` have a maximum length** from the release after v0.5.10: 2,048, 4,096
and 1,024 bytes. The limits are in the CRDs, so they apply only once the CRDs are applied again:
`helm upgrade` doesn't update CRDs from the chart's `crds/` directory, so run
`kubectl apply -f config/crd/bases` (or let Argo CD sync them). An existing object with a longer
value keeps working, but can't be updated until it's shortened. Find one with
`kubectl get cidrs,clustercidrs -A -o json | jq -r '.items[] | select((.spec.location.uri // "" | length) > 2048 or (.spec.location.cel // "" | length) > 4096 or (.spec.location.jsonPath // "" | length) > 1024) | "\(.metadata.namespace)/\(.metadata.name)"'`.

**Remote sources are refetched at most every 5 minutes, and a failing one less and less often**
from the release after v0.5.10. A `spec.requeueAfter` below `5m` is raised to `5m` (before, `1m`),
and the `UpToDate` condition says so. A failed fetch is retried after 5 minutes, then after as long
as the source has been failing, up to an hour; a shorter `requeueAfter` no longer makes a retry
sooner. Editing the object still reconciles it at once. Sources are also fetched 4 at a time per
kind (`--cidr-source-concurrent-fetches`), with responses processed one at a time.

**An HTTPRoute path ending in `*` is denied on Istio** from the release after v0.5.9. Istio reads
a trailing `*` as a wildcard, so `Exact /a*` allowed every path starting with `/a`. Such a path now
gets no access, as a `RegularExpression` path already did, and the route gets a Warning Event
`PathNotSupported`. That Event replaces `RegexPathNotSupported`, for both cases: update alerts that
match the old reason. Find affected routes with
`kubectl get events -A --field-selector reason=PathNotSupported`.

**A CEL expression works only with strings of at most 4 KiB** from the release after v0.5.9. Undone from the release after v0.5.12. A
source with a `cel` whose response has a longer string fails its fetch, keeps its last list, and
its `UpToDate` condition says `the response has a string of N bytes, at most 4096 are accepted with
a cel expression`; so does an expression with a longer literal. Building a longer string, and
comparing many long strings, now count against the CEL cost limit. Sources without `cel` are not
affected.

**JSONPath recursive descent (`..`) is refused** from the release after v0.5.8. Undone from the release after v0.5.12. A source whose
`jsonPath` uses `..` fails its fetch, keeps its last list, and its `UpToDate` condition says
`recursive descent (..) is not supported`. Name the path instead, e.g. `{.prefixes[*].ip_prefix}`
for AWS (see [cidrs.md](cidrs.md)), or use `cel`. If you need it, an admin can allow it with
`--cidr-source-jsonpath-recursive-descents=1` (Helm: `cidrSource.jsonPathRecursiveDescents: 1`);
it needs about 150 bytes of memory per byte of string in a response, so raise the memory limit with
it. Find such sources with
`kubectl get cidrs,clustercidrs -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name} {.spec.location.jsonPath}{"\n"}{end}' | grep -F '..'`.

**Routes outside `--httproute-label-selector` lose their policies** from the release after
v0.5.7. Before, the policies of a route that lost the label were kept when it was the last route of
a merge group, and after a restart with a new or changed selector, and no longer followed CIDR
changes. Now the first start after the upgrade deletes them, and removes the Traefik filter of a
route that lost the label or the annotation. Before upgrading, check that every route that should
keep its allowlist has the label.

**A mapping in a response may have at most 1,000 keys** from the release after v0.5.5. Undone from the release after v0.5.12. A source
whose response has a larger mapping (JSON object) fails its fetch and keeps its last list; lists
of any length are fine. A key defined twice in one mapping was already refused; the condition now
says `the response has a mapping key defined twice`.

**CEL `matches()` is removed** from the release after v0.5.4. Undone from the release after v0.5.12. An expression that uses it fails to
compile: the source keeps its last list, and its `UpToDate` condition says
`matches() is not available … use startsWith, endsWith or contains`. Find such sources with
`kubectl get cidrs,clustercidrs -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name} {.spec.location.cel}{"\n"}{end}' | grep 'matches('`.

**The limits on expressions and responses are gone, and `--cidr-source-jsonpath-recursive-descents`
with them** from the release after v0.5.12. Each response is processed in a child process with a
time and a memory limit (since v0.5.12), which stops whatever makes processing too expensive, so
the earlier limits are no longer needed: CEL `matches()` is back, JSONPath recursive descent (`..`)
and any number of blocks or unions are accepted, and so are YAML aliases, mappings with more than
1,000 keys, responses nested more than 32 levels, and strings over 4 KiB in CEL. The CEL cost
limit is cel-go's own again, without the charges for copies and comparisons. What stays: the CEL
cost limit, the size cap, the entry limit, the fetch timeout and the child's limits. **Remove
`--cidr-source-jsonpath-recursive-descents` (Helm: `cidrSource.jsonPathRecursiveDescents`) before
upgrading**: the flag no longer exists, and passing it stops the controller at startup.

## Images

`ghcr.io/adevinta/ingress-allowlisting-controller` has, for every built commit, `:<commit sha>`;
a released commit also has `:X.Y.Z` (no `v`). `:latest` is the last `main` build. Built are
`main` commits and release tags: a release tag is only built and released when its commit is on
`main`. A push to `main` always builds the commit's image, so an existing `:<sha>` someone else
pushed is never taken as its image. A release tag (or a dispatched run) reuses the `:<sha>` that
`main`'s build made, and builds it only when it is missing: a rebuild is not identical, and
`:<sha>` is what deployments run. Branches get no image; build one locally with
`make docker-build` instead.

The image contains the controller binary built with the Go of the Dockerfile's `golang` tag, on
`distroless/static:nonroot`, with the CA bundle of `ubuntu:latest` at build time.

## Security updates

- **Go modules change only for security.** Dependabot opens no version updates for them, only
  security updates for an advisory (repository setting "Dependabot security updates"), to the
  smallest fixing version. `dependabot-automerge` runs govulncheck on the base and on the PR, and
  merges the PR only when it fixes a vulnerability our code calls (reported on the base, gone
  with the PR). A PR for a vulnerability we don't call waits for a human. Fewer and smaller
  dependency changes leave less room for a compromised release.
- **The `golang` builder tag** (Go toolchain and standard library, where most findings are fixed):
  Dependabot proposes updates every Monday, and patch updates merge automatically.
- **GitHub Actions**: Dependabot proposes the updates every Monday in one PR, which waits for a
  review and makes no release.
- Automatic merges go through the merge queue: `dependabot-automerge` approves the PR, the queue
  merges it once `testGo` passes (vet, govulncheck, unit and kind tests).
- A merge started by a workflow token starts no workflow itself, so `release-pending` checks every
  hour that `main` is released and, if not, starts its build (and so its release).
- **govulncheck** also runs on `main` every Monday at 07:00 UTC, for vulnerabilities published
  after the last PR. A failure there means an update is needed.

Rebuilding an unchanged commit gives nothing new (same Go, same modules), so there are no
scheduled rebuilds: an update reaches the image through a commit, and so through a release.

## Argo CD

Follow the patch releases of one minor with a semver constraint on the git tags. A new minor
means breaking changes: read its release notes, then move `targetRevision` to it (`v0.2.*`).

```yaml
spec:
  source:
    repoURL: https://github.com/adevinta/ingress-allowlisting-controller.git
    path: helm-chart/ingress-allowlisting-controller
    targetRevision: v0.1.*
    helm:
      parameters:
        - name: image.fullyQualifiedURL
          value: ghcr.io/adevinta/ingress-allowlisting-controller:$ARGOCD_APP_REVISION
```

Argo CD picks the newest matching tag and renders the chart from its commit;
`$ARGOCD_APP_REVISION` is that commit's SHA, so the image tag is `:<commit sha>`, which exists
for every release. A job that waits for the image (needed with `targetRevision: HEAD`, where Argo
sees a commit before its image is built) is no longer needed.

Argo CD gives the chart the commit SHA only, not the tag name, which is why deployments use the
`:<commit sha>` image tag. `Chart.yaml`'s `version`/`appVersion` are not changed by releases.

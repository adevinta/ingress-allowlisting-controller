# Gateway API — Gateway & HTTPRoute

**Requires:** [Kubernetes Gateway API CRDs](https://gateway-api.sigs.k8s.io/) + Istio or Traefik

The controller supports `Gateway` and `HTTPRoute` resources from the Kubernetes Gateway API.
The output depends on which ingress controller is installed:

| Gateway controller | Gateway annotation → | HTTPRoute annotation → |
|---|---|---|
| Istio (`istio.io/gateway-controller`) | `AuthorizationPolicy` (L4) | `AuthorizationPolicy` (L7) |
| Traefik (`traefik.io/gateway-controller`) | _(not supported, annotate the HTTPRoutes)_ | `Middleware` (IPAllowList) |

**Auto-detection:** the controller checks at startup which CRDs are present (`AuthorizationPolicy`,
`Middleware`) and registers only the relevant writers. No flags are needed; both can be active
simultaneously on a cluster that runs both Istio and Traefik. On a cluster with the Traefik CRDs
but no Traefik Gateway, `--traefik-writer-enabled=false` (chart: `httproute.traefik: false`)
leaves the Traefik writer out, and with it the permissions only it needs: `patch` on every
HTTPRoute and write on `traefik.io` Middlewares. A route on a Traefik Gateway then gets no
allowlist, only an `AllowlistNotApplied` Event. `--istio-writer-enabled=false` (chart:
`httproute.istio: false`) does the same for routes on Istio Gateways, for example on a cluster
where only the Traefik routes should be allowlisted. The chart then grants no access to
AuthorizationPolicies, unless `gateway.enabled` needs it. Gateway-level policies don't follow the
flag: `--gateway-support-enabled` switches them. Turning a writer off doesn't delete what it wrote
before: its AuthorizationPolicies or Middlewares, and the Middleware filters on the routes, stay
and no longer follow CIDR changes. Delete them by hand.

Enable Gateway API support:
```yaml
# Helm
gateway:
  enabled: true
httproute:
  enabled: true
```
Or directly: `--gateway-support-enabled --httproute-support-enabled`.

---

## Annotations (same for all gateway controllers)

| Annotation | Scope | Description |
|---|---|---|
| `ipam.adevinta.com/allowlist-group` | namespace | Reference a `CIDRs` object in the same namespace |
| `ipam.adevinta.com/cluster-allowlist-group` | cluster | Reference a `ClusterCIDRs` object |

Both accept a comma-separated list. Apply them to the `Gateway` or `HTTPRoute` object.

Removing the annotation deletes the AuthorizationPolicy or Middleware the controller created for
the object, so its allowlist is lifted.

**An annotated object that gets no allowlist** is told so with a Warning Event
`AllowlistNotApplied` on the object, and a warning in the controller log:

- a Gateway whose GatewayClass the controller has no Gateway-level writer for (every Traefik
  Gateway: annotate its HTTPRoutes instead), or whose GatewayClass doesn't exist;
- an HTTPRoute without a Gateway parentRef, or for a parentRef whose Gateway or GatewayClass
  doesn't exist, whose controller isn't supported, or that doesn't accept the route
  (`allowedRoutes`, listener hostnames);
- an Istio HTTPRoute without `hostnames` (see below).

```bash
kubectl get events -A --field-selector reason=AllowlistNotApplied
```

Check them: unless another policy restricts the Gateway, such an object is served to every client
whatever its annotation says.

The Service the implementation creates for a Gateway inherits the Gateway's annotations (Istio),
but `--service-support-enabled` leaves it alone: `loadBalancerSourceRanges` there would apply at the
load balancer, before the HTTPRoutes' policies, and block what the routes allow. See
[Services generated for a Gateway](service.md#services-generated-for-a-gateway). See [Removing the allowlist annotation](architecture.md#removing-the-allowlist-annotation).

---

> **Istio checks the client IP as the gateway determines it.** Behind a load balancer that is only
> the real client IP with Proxy Protocol, or with a correct `numTrustedProxies`. A
> `numTrustedProxies` that is too high lets clients pass the allowlist with a forged
> `X-Forwarded-For` header. See
> [AWS: preserving client IP for IP-based filtering](security.md#aws-preserving-client-ip-for-ip-based-filtering-istio),
> including how to check it.

> **Istio ORs ALLOW policies.** A request is allowed when it matches any ALLOW policy on the
> Gateway, whatever route serves it: a policy can only add access, never narrow another one. This
> is behind the warnings below (Gateway vs HTTPRoute, shared hostnames, overlapping paths). See
> [Istio ALLOW-OR semantics](security.md#istio-allow-or-semantics).

## Gateway → Istio AuthorizationPolicy (L4)

The controller creates one `AuthorizationPolicy` per annotated Gateway, targeting the gateway
at the IP level (no hostname matching). Enable with `--gateway-support-enabled`.

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: my-gateway
  namespace: my-app
  annotations:
    ipam.adevinta.com/cluster-allowlist-group: office-ips
```

Generated in `my-app`:

```yaml
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: my-gateway
  namespace: my-app
spec:
  action: ALLOW
  rules:
  - from:
    - source:
        remoteIpBlocks:
        - 10.0.0.0/8
        - 192.168.0.0/16
  targetRef:
    group: gateway.networking.k8s.io
    kind: Gateway
    name: my-gateway
```

The AP is owned by the Gateway and garbage-collected automatically when the Gateway is deleted.

> **Do not mix Gateway-level and HTTPRoute-level allowlisting for Istio.** Istio evaluates
> multiple ALLOW policies with OR logic — an HTTPRoute AP would bypass the Gateway AP entirely.
> See [security considerations](security.md#gateway-vs-httproute-allowlisting--do-not-mix-istio).

---

## HTTPRoute → Istio AuthorizationPolicy (L7)

The controller creates one `AuthorizationPolicy` per HTTPRoute rule, scoped to the route's
hostnames and paths. Enable with `--httproute-support-enabled`.

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: my-route
  namespace: my-app
  annotations:
    ipam.adevinta.com/cluster-allowlist-group: office-ips
spec:
  parentRefs:
  - name: my-gateway
  hostnames:
  - app.example.com
```

**Same-namespace** (parentRef has no `namespace`): AP created in the HTTPRoute's namespace,
named `{gateway.Name}-{httproute.Name}`, with an ownerReference for automatic cleanup.

**Cross-namespace** (parentRef has a different `namespace`): AP created in the gateway's
namespace, named `{httproute.Namespace}.{gateway.Name}.{httproute.Name}.{hash8}` (see
[AP naming](architecture.md#authorizationpolicy-naming)). No ownerReference
(Kubernetes does not support cross-namespace owner refs). Orphaned APs are cleaned up at
controller startup.

**Multiple gateways**: one AP is created per parentRef, each prefixed with the gateway name.

**`hostnames` is required.** An HTTPRoute without `hostnames` gets no AP, with or without
paths, and an AP created for it earlier is deleted. Such an AP would have no `to.hosts`, and
paths alone don't limit it to a host. It would allow the route's CIDRs on every host of the
gateway, including hosts of other routes and namespaces. The controller logs a warning and
records a Warning Event `AllowlistNotApplied` on each reconcile of such a route. In merge mode, the route is left out of the merged AP, and the rest
of the group still applies. If the route's AP was the only ALLOW policy on that gateway, removing
it puts the gateway back to Istio's default, which allows all traffic.

**The Gateway must accept the route.** A policy is written only for a parentRef whose Gateway
accepts the route, as its listeners' `allowedRoutes` say. This applies to every route, in the
same namespace as the Gateway or not, and to Traefik too. Without the check, a route from any
namespace could get an AP into the gateway's namespace that applies to the gateway by host,
including other namespaces' hosts, even though the Gateway rejects the route itself. For the
listeners the parentRef targets (`sectionName`, `port`), the controller checks:

- `allowedRoutes.kinds`: must include `HTTPRoute`. Without kinds, only `HTTP` and `HTTPS`
  listeners accept HTTPRoutes.
- `allowedRoutes.namespaces`: `Same` (the default), `All`, `None`, or `Selector`. For `Selector`
  the controller reads the route namespace's labels from a watch on namespaces (metadata only).
  A label change reconciles the namespace's routes on a Gateway with a `Selector` listener, so
  labelling a namespace gives its routes their policies at once, and removing the label removes
  them.

**Hostnames another listener serves are left out.** A route's AP gets a hostname only if no
other `HTTP` or `HTTPS` listener of the Gateway, on any port, also matches it while not allowing
the route. A listener without `hostname` matches every hostname. Take a listener `*.example.com`
for all namespaces next to `admin.example.com` for one: a route of another namespace on the
wildcard listener with `admin.example.com`, or with `*.example.com`, would otherwise open the
admin hostname to its CIDRs. Gateway API sends that traffic to the admin listener, but the AP
applies to the whole Gateway by host. The route gets a Warning Event `AllowlistNotApplied` naming
the hostnames and the listener. If none is left, it is handled as not attached, below. `TLS` and
`TCP` listeners don't count: an AP rule with hosts only matches HTTP requests. This is for Istio
only: a Traefik Middleware is on the route itself, so a Traefik route keeps all its hostnames.

A route the Gateway doesn't accept gets no AP or Middleware on that Gateway, and one written
earlier is deleted. The controller logs a warning and records a Warning Event
`AllowlistNotApplied` on the route, and in merge mode the route is left out of the merged AP.
Things to know:

- The check runs when the route reconciles: on a change to the route or its CIDRs, to a
  Gateway it names (created, deleted, or its spec changed: listeners, hostnames,
  `allowedRoutes`; not its status), or to its namespace's labels when a Gateway it names selects
  namespaces by label. So a revoked route loses its policy at once.
- **An AP gets only the hostnames the Gateway routes for the route** (since v0.3.0): the route's
  hostnames that match the hostnames of the listeners accepting it (`allowedRoutes`, and the
  parentRef's `sectionName` / `port`), as Gateway API defines it. A listener without `hostname`
  matches all of them; a route wildcard on a more specific listener gives the listener's hostname.
  A route whose hostnames all fall outside its listeners isn't attached, so it gets no AP there,
  like a refused route. Before, an AP got every hostname of the route: on a shared Gateway with a
  listener per tenant (`*.team-a.example.com`, `*.team-b.example.com`), team-a could list
  `shop.team-b.example.com` on its route and allow its own CIDRs there, since Istio ORs ALLOW
  policies by host. A Gateway's listener hostnames are checked when the route reconciles, like
  `allowedRoutes`: changing them takes effect on the route's next reconcile.
- Routes on the **same** listener can still claim the same hostnames as each other, e.g. on a
  listener without `hostname` shared by tenants. A wildcard makes it wider: if team-a's route
  lists `shop.example.com` and team-b's route lists `*.example.com`, Gateway API sends the
  traffic for `shop.example.com` to team-a (an exact hostname wins over a wildcard), but team-b's
  AP allows its CIDRs on `shop.example.com` too, since Istio ORs ALLOW policies by host. The
  controller doesn't decide who owns a hostname: some clusters give each namespace its own
  subdomain, others let several namespaces share a domain on purpose, and no single rule fits
  both. Gateway API leaves hostname ownership to the implementation; give each tenant its own
  listener with a `hostname` (and `allowedRoutes` for its namespace), or protect the hostnames
  with a DENY policy (see
  [security.md](security.md#protecting-a-cross-namespace-gateway-with-a-deny-policy-istio)).

### Granularity

By default one AP is created per HTTPRoute rule (per path set). Use the
`ipam.adevinta.com/granularity` annotation to change this:

| Value | AP count | `to` block |
|---|---|---|
| absent / `rule` | one per rule | hosts + paths from that rule |
| `host` | one per route | hosts only, no path restriction |

The value is matched exactly. Any other value, such as `Host` or `hosts`, counts as `rule`, the
narrower one, and the route gets a Warning Event `InvalidGranularity` that says so:

```
granularity "Host" is not "rule" or "host": using "rule", one policy per rule
```

**Each AP of a route holds the route's whole CIDR list**, so a route with many rules stores the
list many times. On Istio, rules × CIDRs is limited to 50,000 per route and Gateway, what one
allowlist may have (see [Allowlist limits](cidrs.md)). Over it, the route keeps its last APs with
an `AllowlistTooLarge` Warning Event, or, when it has none yet, gets the deny-all address
`127.0.0.2/32` until it has fewer rules or CIDRs. Judged per Gateway: a Gateway the route is
newly attached to gets the deny-all address even when the route's other Gateways keep their last
APs. The kept APs stay even when the rules' paths change. `granularity: host` writes one AP, so only the allowlist limit applies. Real routes are far
below it: a few rules and a few hundred CIDRs.

The limit is per route, so it does not bound what a Gateway **accumulates**: every accepted route
adds its own up-to-50,000 CIDRs to the APs in the Gateway's namespace, all of which reach etcd,
the controller's cache, and the config pushed to the Gateway's proxies. What bounds the total is
how many routes a namespace may create — RBAC and quotas count objects, not bytes. Keep large
allowlists off shared Gateways.

### Path matches

With `granularity: rule`, each rule's path matches become the paths of its AP:

| HTTPRoute match | AP `to.paths` |
|---|---|
| `PathPrefix /` | `/*` |
| `PathPrefix /api` | `/api`, `/api/*` |
| `Exact /api` | `/api` |
| no `path` (e.g. headers or method only) | none: every path, as Gateway API defaults to `PathPrefix /` |
| `Exact /a*b`, `PathPrefix /a,b` | `/a*b`; `/a,b`, `/a,b/*`: a `*` in the middle and a `,` are literal |
| `RegularExpression` | **not supported**, see below |
| `Exact` or `PathPrefix` ending in `*`, e.g. `/a*` | **not supported**, see below |

An AuthorizationPolicy can't express regular expressions. Nor can it express a path ending in
`*`: Istio reads that as a prefix, so `Exact /a*`, which Gateway API routes only for the literal
path `/a*`, would allow `/admin`, `/api` and every other path starting with `/a`. Istio has no
way to escape the `*`. For both, the controller **fails closed**:

- A rule whose matches are all of these kinds gets no AP: its requests are denied to every
  client. If all rules of the route are like that, it gets one deny-all AP (`127.0.0.2/32`), so
  the Gateway keeps an ALLOW policy and Istio doesn't allow everything (see
  [ALLOW-OR semantics](security.md#istio-allow-or-semantics)).
- A rule that mixes them with other `PathPrefix` or `Exact` matches keeps only the latter: the
  unsupported paths are denied.
- Merge mode does the same per rule.

The route gets a Warning Event `PathNotSupported` listing the rules. Use `PathPrefix` or `Exact`
matches without a trailing `*` on allowlisted routes. Before, a regex-only rule got an AP without
paths, which allowed the route's CIDRs on every path of its hosts, including other routes' paths
there, and a trailing `*` became a wildcard. Traefik is not affected: its Middleware runs on the
route Traefik picked.

### The first ALLOW policy of a Gateway

Istio allows everything on a Gateway with no ALLOW policy, and denies every request none matches
once one exists ([ALLOW-OR semantics](security.md#istio-allow-or-semantics)). So the **first**
annotated route on a Gateway flips it: every other unannotated route on it, of any namespace, is
then denied (403), though nothing about those routes changed. Annotate the other routes too, or
give the Gateway its own allowlist policy from the start (the gateways chart sets one): it already
denies unmatched requests, so there is no flip.

### Overlapping paths on one host

Gateway API sends a request to one route: the most specific match (longest path prefix, then
exact hostname over wildcard, and so on). Istio's policies don't follow that routing: with the
[ALLOW-OR semantics](security.md#istio-allow-or-semantics), a request is allowed when **any**
ALLOW policy on the Gateway matches it. So when two routes on the same host have
nested paths, the broader route's policy also matches the paths of the narrower one:

| HTTPRoute | Path | Allowlist | Policy matches |
|---|---|---|---|
| `site` | `PathPrefix /` | everyone | `/*`, so `/admin` too |
| `admin` | `PathPrefix /admin` | office | `/admin`, `/admin/*` |

Every client allowed on `site` also reaches the `admin` backend: the `admin` allowlist restricts
nothing. The same happens with `PathPrefix /api` and `/api/admin`, with `granularity: host` on the
broader route (its policy has no paths at all), with a wildcard hostname next to an exact one
(`*.example.com` and `shop.example.com`), and between the rules of a merged policy. Traefik is not
affected: its Middleware runs on the route Traefik picked.

The controller doesn't change the policies for this. They can't follow Gateway API routing
fully, as routes also match on methods, headers and query parameters, which a policy can't
express. Instead, when it writes the policies of a route, it compares them with the other ALLOW
policies it manages on the same Gateway. If one opens the route's paths to addresses outside its
allowlist, or the route opens another route's paths, it logs a warning and records a Warning Event
`OverlappingAllowPolicies` on the route:

```
paths /admin,/admin/* on shop.example.com (gateway ns/gw) of this route are also open to CIDRs
outside its allowlist, by AuthorizationPolicy ns/gw-site-1a2b3c4d. Istio allows a request when any
ALLOW policy matches, whatever route serves it: ...
```

No warning when every address of the broader policy is also in the narrower allowlist. The check
uses the controller's cache and runs when a route reconciles: a route reconciled before the other
one existed is warned at its next reconcile. Policies the controller doesn't manage (your own
ALLOW policies) are not checked. The check only warns, so its work is limited: with very large
allowlists on one Gateway it can stop early, with a debug line in the log
(`overlap check of HTTPRoute … stopped`), and then warns only about what it found by then.

When the other policy belongs to a route of **another namespace**, the Event names nothing of it —
not its name, hosts or paths — so the route's owner learns nothing about other namespaces'
policies. That pair is also compared by hosts and paths only, not by CIDRs: whether the warning
appears says nothing about anyone's allowlist, so it can't be used to probe one. A deny-all
policy of the route itself is not warned about, as it opens nothing. The full detail, both
policies with their hosts and paths, is in the controller log at debug level, which only operators
read.

The check doesn't compare a route's policies with the **Gateway's own** allowlist policy
(Gateway-level allowlisting): that one opens every route's paths to the Gateway's CIDRs whatever
the routes say, so the warning would fire on most routes of such a Gateway. A route's policy can
never narrow a Gateway-level policy — ALLOW-OR again. Put fine-grained allowlists on the routes,
and keep the Gateway-level one to what every route may see.

What to do instead:

- **A hostname per audience**: `shop.example.com` for everyone, `admin.shop.example.com` for the
  office. Each policy then matches only its own host.
- **Don't allowlist the broader route**, if it is meant for everyone anyway: without its policy,
  only the narrower one is left. Note that once a Gateway has any ALLOW policy, Istio denies the
  requests no ALLOW policy matches, so the broader route's paths are then closed to everyone
  outside the narrower allowlist.
- **The same allowlist on both routes**, or one for the broader route whose CIDRs are all inside
  the narrower route's: then the overlap adds no one.

### Merge mode

For staging environments where multiple namespace-isolated instances of the same application
share a cross-namespace gateway, set `ipam.adevinta.com/merge` to a shared key. All HTTPRoutes
with the same key and the same target gateway are merged into a single AP.

Routes with the same sorted CIDR set share one `from` block; routes with different CIDR sets
each get their own `rule` (security isolation preserved).

The merged AP is named `merge.{gateway.Name}.{key}.{hash8}` (see
[AP naming](architecture.md#authorizationpolicy-naming)), so the key must be a valid Kubernetes
name: lowercase letters, digits, `-` and `.`, and each `.`-separated part starts and ends with a
letter or digit (`a.b` is valid, `a..b` and `a-.b` are not). An invalid key is ignored, with an `InvalidMergeKey` Warning Event on the
HTTPRoute: the route keeps its own APs, as without a key, until the key is fixed. When a route
joins a merge group, its own APs are deleted once the merged AP is written. If the merged AP
can't be written (an AP with that name exists and isn't the controller's, see the
`AllowlistPolicyConflict` Event), the route keeps its own APs.

**A merge group is one AP, so it changes as a whole.** When it can't be rebuilt, it keeps its last
state for every member of the group, and the changes of the other members wait too, revocations
included: a CIDR removed from one member's allowlist stays allowed until the AP is written again.
That happens when:

- a member's allowlist is too large (over 64 names or 50,000 CIDRs, see
  [Allowlist limits](cidrs.md)): an `AllowlistTooLarge` Warning Event on that member;
- the members together have more than 50,000 CIDRs in the AP (members with the same CIDR set
  count once): an `AllowlistTooLarge` Warning Event on every member. Above that, the AP could be
  larger than what the API server stores in one object (about 1.5 MiB), and every write would
  fail;
- a member's CIDRs can't be read, or the AP can't be written: the reconcile is retried.

Fix the member or the group, and the next reconcile writes the AP. Any namespace whose routes the
Gateway accepts can join a group by using its key (see the warning below), so it can also hold the
group in this state.

The Gateway is part of the merged AP's name, so the same key on two Gateways of a namespace gives
two merged APs, one per Gateway. So does the same key used by two controller instances with
different `--annotation-prefix` (the prefix is part of the hash). Each lives as long as routes of
the group point to its Gateway: the startup cleanup deletes a Gateway's merged AP once none do,
even if the key is still used on another Gateway. A route that leaves the group, by a new key, by
leaving a Gateway (a removed or moved parentRef), by being deleted, or while it is being deleted (finalizers), is taken
out at once: the group's other members rebuild the merged AP without it, and the last one leaving
deletes it — on the leaving route's own next reconcile, so a member that changes its key or moves
to another Gateway takes the old AP with it, without waiting for a restart.

**A route being deleted loses its allowlist at once.** When an HTTPRoute gets a
`deletionTimestamp`, the controller deletes its policies (and its Traefik filter) and takes it out
of its merge group, even while finalizers keep the object. If the gateway still routes it until it
is gone, it is served without its allowlist: denied when the Gateway has other ALLOW policies, such
as a Gateway-level allowlist; open on Istio if its policy was the Gateway's last one, and on
Traefik. Usually this lasts seconds. A finalizer that never goes away keeps it so until it is
removed.

> **A route annotated for two instances** (under both prefixes) gets an Istio AP from each, and
> Istio combines ALLOW policies with OR: the route allows the union of both allowlists. Annotate a
> route for one instance only.

```yaml
# ns-staging00
metadata:
  annotations:
    ipam.adevinta.com/cluster-allowlist-group: office-ips
    ipam.adevinta.com/merge: chaos-monkey
spec:
  parentRefs:
  - name: cross-namespace-public
    namespace: ns-infra
  hostnames:
  - chaos-monkey.public.ns-staging00.example.com
---
# ns-staging01
metadata:
  annotations:
    ipam.adevinta.com/cluster-allowlist-group: office-ips
    ipam.adevinta.com/merge: chaos-monkey   # same key → merged into one AP
spec:
  parentRefs:
  - name: cross-namespace-public
    namespace: ns-infra
  hostnames:
  - chaos-monkey.public.ns-staging01.example.com
```

> **Security warning:** merge mode is designed for staging only. Any namespace that uses the
> same merge key and gateway is pulled into the shared AP. Do not use in production.

### Label selector (performance)

To restrict the informer cache to only opted-in HTTPRoutes:

```yaml
httproute:
  enabled: true
  labelSelector: "ipam.adevinta.com/allowlisting=enabled"
```

Or: `--httproute-label-selector=ipam.adevinta.com/allowlisting=enabled`.

A route outside the selector is treated like a deleted route: its policies are deleted, and on
Traefik its `extensionRef` filter is removed. This holds when a route loses the label, for the last
route of a merge group too, and at startup, when the selector is new or changed: the startup
cleanup deletes the policies of the routes it no longer selects. Only if the selector matches no
route at all does the cleanup delete nothing, as with any empty read. Its CIDRs then lose access,
as when a route loses its allowlist annotation, and if it was the Gateway's last ALLOW policy, Istio
allows every request to that Gateway again (see
[ALLOW-OR semantics](security.md#istio-allow-or-semantics)).

**An annotated route without the label is invisible**, not just unmanaged: the controller never
caches it, so there is no policy for it, no `AllowlistNotApplied` Event and no log line — the
annotation alone does nothing. Whoever relies on the selector must remember the label on every
route, hand-written ones included. With a Gateway-level allowlist policy, such a route gets only
the Gateway's allowlist; without one, it is served to every client while its annotation says
otherwise.

The selector only filters what the controller caches: it is not a security boundary. If tenants
can set the label on their own routes, every tenant can opt in. See
[security.md](security.md#restricting-which-namespaces-can-attach-to-a-cross-namespace-gateway).

---

## HTTPRoute → Traefik Middleware (IPAllowList)

The controller creates one Traefik `Middleware` per HTTPRoute and patches the HTTPRoute's rules
to reference it via an `extensionRef` filter. Enable with `--httproute-support-enabled`.

The Middleware is always created in the **route's own namespace** (required because
`extensionRef` uses `LocalObjectReference` — no cross-namespace field).

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: my-route
  namespace: my-app
  labels:
    example.com/allowlisting: enabled   # required if --httproute-label-selector is set
  annotations:
    ipam.adevinta.com/cluster-allowlist-group: office-ips
spec:
  parentRefs:
  - name: traefik-gateway
    namespace: traefik
  hostnames:
  - app.example.com
  rules:
  - matches:
    - path:
        type: PathPrefix
        value: /
```

The controller generates in `my-app`:

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: my-route      # same as the HTTPRoute name
  namespace: my-app
  ownerReferences:
  - kind: HTTPRoute
    name: my-route
spec:
  ipAllowList:
    sourceRange:
    - 10.0.0.0/8
    - 192.168.0.0/16
```

And patches the HTTPRoute so every rule references it:

```yaml
spec:
  rules:
  - matches:
    - path:
        type: PathPrefix
        value: /
    filters:
    - type: ExtensionRef
      extensionRef:
        group: traefik.io
        kind: Middleware
        name: my-route   # ← injected by the controller
```

Removing the allowlist annotation deletes the Middleware **and** removes the `extensionRef`
filter from the HTTPRoute rules.

### Important: Traefik IPAllowList middleware chaining

When multiple IPAllowList Middlewares are stacked on the same route via separate `extensionRef`
filters, Traefik evaluates them **sequentially** — the order matters. If the first middleware
rejects the request (source IP not in its allowlist), the request is blocked immediately
regardless of subsequent middlewares. This is AND logic, not OR.

**Consequence:** do not stack independent IPAllowList Middlewares to achieve "allow either
set". The CIDRs must be merged into a single Middleware. The controller always writes one
Middleware per route containing the full union of all relevant CIDR sources.

---

### Declarative tooling conflict (ArgoCD, Flux, Helm)

The controller mutates `spec.rules[].filters` at runtime by injecting an `extensionRef` entry:

```yaml
filters:
- type: ExtensionRef
  extensionRef:
    group: traefik.io
    kind: Middleware
    name: my-route
```

If the HTTPRoute is managed by a declarative tool — such as **ArgoCD, Flux, or a Helm release**
— the tool may detect the injected `extensionRef` as drift from the declared manifest and
revert it on the next reconcile or `helm upgrade`. The controller then re-injects it, and the
cycle repeats. **During every reconcile window the allowlist filter is absent and the route is
unprotected** — a recurring security gap.

> **Note:** In practice, most modern tools do not revert fields that are absent from the
> declared manifest. Verify the behaviour of your specific tooling and version before assuming
> a conflict exists.

#### Fix: configure ArgoCD to ignore the injected filters

Add an `ignoreDifferences` rule to the ArgoCD `Application` that owns the HTTPRoute:

```yaml
spec:
  ignoreDifferences:
  - group: gateway.networking.k8s.io
    kind: HTTPRoute
    jqPathExpressions:
    - >
      .spec.rules[].filters[]?
      | select(
          .type == "ExtensionRef" and
          .extensionRef.group == "traefik.io" and
          .extensionRef.kind == "Middleware"
        )
```

To apply this cluster-wide for all ArgoCD Applications, add it to `argocd-cm` instead:

```yaml
# argocd-cm ConfigMap
data:
  resource.customizations.ignoreDifferences.gateway.networking.k8s.io_HTTPRoute: |
    jqPathExpressions:
    - >
      .spec.rules[].filters[]?
      | select(
          .type == "ExtensionRef" and
          .extensionRef.group == "traefik.io" and
          .extensionRef.kind == "Middleware"
        )
```

This tells ArgoCD to ignore only the controller-injected Traefik `extensionRef` entries while
still tracking all other changes to `spec.rules`.

For **Flux**, use a `kustomization.yaml` patch or a `substituteFrom` field exclusion targeting
`spec.rules[*].filters`. For **Helm**, add the HTTPRoute to a `lookup` or manage it outside
the chart so `helm upgrade` does not overwrite the field.

> **Security note:** if this configuration is missing, the allowlist is silently disabled on
> every declarative reconcile. See [security considerations](security.md#declarative-tooling-conflict--intermittent-allowlist-disable)
> for the full risk analysis.

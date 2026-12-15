# CIDRs & ClusterCIDRs

CIDR objects are the data source that the controller resolves when it reads an allowlist
annotation. Two kinds exist:

| Kind | API group | Scope | Referenced by annotation |
|---|---|---|---|
| `CIDRs` | `ipam.adevinta.com/v1alpha1` | namespace | `ipam.adevinta.com/allowlist-group` |
| `ClusterCIDRs` | `ipam.adevinta.com/v1alpha1` | cluster | `ipam.adevinta.com/cluster-allowlist-group` |

## Static CIDRs

```yaml
apiVersion: ipam.adevinta.com/v1alpha1
kind: CIDRs
metadata:
  name: team-ips
  namespace: my-app
spec:
  cidrs:
  - 1.2.3.4/32
  - 5.6.7.8/32
```

```yaml
apiVersion: ipam.adevinta.com/v1alpha1
kind: ClusterCIDRs
metadata:
  name: cloudfront
spec:
  cidrs:
  - 120.52.22.96/27
  - 205.251.249.0/24
  - 180.163.57.128/26
```

The annotation value can be a comma-separated list of object names:
`ipam.adevinta.com/cluster-allowlist-group: office-ips,cloudfront,partner-cidrs`

The result is the union of the named objects' CIDRs, sorted and without duplicates. A name given
twice counts once. Two limits apply to one object, for both annotations together:

- at most **64** distinct CIDRs and ClusterCIDRs objects named;
- at most **50,000** distinct CIDRs in the result (the full AWS feed has about 18,000).

Over either, the object is left as it is and keeps its last allowlist, which is never emptied.
It gets a Warning Event `AllowlistTooLarge` that names the limit, and the controller logs a
warning. Without these limits, one annotation naming a large group a few thousand times needed
gigabytes, and could OOM-kill the controller. Both are constants, not flags.

## Status

The controller writes the result to the object's status:

- `status.cidrs` — the CIDRs in use, sorted, from `spec.cidrs` and the source;
- `status.lastUpdate` — when `status.cidrs` last changed. A fetch that returns the same list
  doesn't change it; an object that had CIDRs before the field was set gets the time of its next
  reconcile;
- `status.state` and the `UpToDate` condition — how the last reconcile and fetch went, with the
  reason when they failed;
- `status.pending` — with `--cidr-source-apply-delay`, the CIDRs the source added that are not
  used yet. See [Delaying new CIDRs from a source](#delaying-new-cidrs-from-a-source);
- `status.sourceHash` — a hash of the source in the spec (`uri`, `cel`, `jsonPath`, `format`) as
  of the last successful fetch, so a change of the source in the spec can be told apart from a
  change of what it returns.

## Remote sources

CIDR objects can fetch their IP list from a remote HTTP endpoint and refresh it periodically.

```yaml
apiVersion: ipam.adevinta.com/v1alpha1
kind: CIDRs
metadata:
  name: aws-ec2
  namespace: my-app
spec:
  requeueAfter: 30m
  location:
    uri: https://ip-ranges.amazonaws.com/ip-ranges.json
    cel: 'data.prefixes.filter(p, p.service == "EC2" && has(p.ip_prefix)).map(p, p.ip_prefix)'
    headersFrom:
    - secretRef:
        name: aws-auth-headers
        namespace: my-app
      keys: [Authorization]        # optional: only these keys are sent
    - configMapRef:
        name: aws-extra-headers
        namespace: my-app
```

- `uri` — the remote URL to fetch. A request that fails (connection, TLS, redirects, the response
  headers) is shown in the `UpToDate` condition only as `the request failed (the details are in
  the controller log)`, because Go's error quotes what the target sent: the first line of a
  service that isn't HTTP, a malformed header, the names of a certificate. Two texts are kept:
  `the request was refused: <control>` when an access control refused it, and `the request took
  longer than the fetch timeout`. The controller log has the details, in a warning naming the
  source. At most 2,048 bytes
- `cel` — a [CEL](https://github.com/google/cel-spec) expression that transforms the HTTP
  response body into a `[]string` of CIDRs. It has CEL's standard library without `matches()`:
  one call of a regular expression runs in input length times pattern size, and neither the cost
  limit nor the deadline can stop a single call, so a short expression could hold the controller
  for hours. Use `startsWith`, `endsWith` or `contains`. With a `cel` expression, no string may be
  longer than 4 KiB: in the response, in the expression, or built by it (see
  [Resource limits](#resource-limits-on-remote-sources)). A mistake in the expression itself (a
  compile error) is shown as it is in the `UpToDate` condition. An expression that fails while running on a
  response is shown there only as `failed to evaluate CEL expression: it failed on the response
  (the details are in the controller log)`, or `…: cost limit exceeded`, because the details can
  quote the response: a key it did not find, a value it could not convert. The controller log has
  them (a warning, `the CEL expression failed on the response…`), so the log can hold parts of a
  response: treat it as sensitive. The previous list stays, as for any failed fetch.
  The same goes for a response that is not valid YAML or JSON (`failed to decode yaml: the
  response could not be decoded…`; an empty one says `failed to decode yaml: EOF`) and for a
  `jsonPath` that fails on the response (`failed to find results: the JSONPath expression failed
  on the response…`). The log warning names the source (`cidrs`, `namespace`, `uri`), and holds
  at most 2 KiB of the details, saying how much was left out: a JSONPath filter on a map, for
  example, prints the whole map
- `requeueAfter` — how often to re-fetch (e.g. `30m`, `1h`). At least `5m`: the CRD accepts `1m`
  and up, and a shorter value is raised to `5m`, which the `UpToDate` condition says. IP lists
  rarely change, so refetching more often buys nothing, and it takes a worker each time
- `headersFrom` — a list; each entry references a `secretRef` and/or a `configMapRef` whose keys
  are sent as HTTP request headers (the key is the header name, the value the header value). A
  key in both the ConfigMap and the Secret of one entry is sent once, with the **Secret's** value
- `headersFrom[].keys` — optional: only these keys of the entry's Secret or ConfigMap are sent.
  Without it **every key** is sent. A listed key found in none of the entry's objects fails the
  fetch (the `UpToDate` condition names the key, never a value)

  Values are trimmed, so a value created with `kubectl create secret --from-file` (which usually
  ends in a newline) works. Without `keys`, reference a Secret that holds only the headers: a
  Secret that also holds other credentials would send them all to the source.

  > **Update the CRDs before using `keys`.** With an older CRD the API server drops the unknown
  > field when the object is written, and every key is sent again. The chart ships the CRDs in
  > `crds/`: Argo CD applies them, `helm upgrade` does not (apply `config/crd/bases` yourself).

### Headers from Secrets and ConfigMaps (`headersFrom`)

`headersFrom` is off by default and ignored while it is off: no Secret or ConfigMap is read or
watched. When it is on (`--http-headers-enabled`, chart `httpHeadersEnabled: true`):

- **Only labelled Secrets and ConfigMaps can be read.** The controller caches and reads only the
  ones matching `--secret-label-selector` (chart `secretLabelSelector`), by default
  `<annotation-prefix>/cidr-header-source=true`, e.g. `ipam.adevinta.com/cidr-header-source=true`,
  or `example.com/cidr-header-source=true` with `--annotation-prefix=example.com`.
  Any other one is "not found", even though its RBAC allows more. Label the ones you reference:
  `kubectl label secret aws-auth-headers ipam.adevinta.com/cidr-header-source=true`.
- **`--cidr-source-allowlist` is required** (chart `cidrSource.allowlist`), or the controller
  refuses to start (and the chart to render). Header values only go to the listed origins, not to
  whatever host the author of an object writes in `uri`.

Where a reference may read from:

- a **`CIDRs`** object: only its own namespace (`namespace` may be left out, or must be the same);
- a **`ClusterCIDRs`**: only the namespace of `--cluster-cidrs-headers-namespace` (chart
  `clusterCIDRsHeadersNamespace`), by default the controller's own namespace. Left out,
  `namespace` means that one; any other namespace fails the fetch.

The headers are sent to the origin of `uri` only: a redirect to another scheme, host or port
drops them (the redirect is still followed if the allowlist allows it).

### Fetching from GitHub

```yaml
spec:
  requeueAfter: 30m
  location:
    uri: https://api.github.com/repos/my-org/my-repo/contents/path/to/cidrs.json
```

The GitHub Contents API wraps the file in a JSON object (base64 in `content`); the controller
unwraps it, so CEL or JSONPath see the file itself.

Other GitHub API responses are processed as they are, e.g. GitHub's own IP ranges from
[`/meta`](https://docs.github.com/en/rest/meta/meta), here its webhook senders:

```yaml
spec:
  requeueAfter: 1h
  location:
    uri: https://api.github.com/meta
    cel: data.hooks
```

### Breadth limit on remote sources

Every prefix from a remote fetch must be **no wider than a minimum mask**, per address family.
If any entry is wider, the fetch is **rejected wholesale** — the object keeps its previous
(last-known-good) status and the breach is logged.

| Family | Default minimum mask | Rejects anything wider than |
|---|---|---|
| IPv4 | `/8` | ~16.7 million addresses |
| IPv6 | `/20` | — |

This is a **guardrail against human mistakes, not an attacker defence.** We trust the sources we
fetch from (AWS, Akamai, …); a well-tailored single IP from a trusted feed is allowed by design,
and there is no defending against a source you have chosen to trust. What it catches is the far
more likely accident:

- a source that changes format or breaks and dumps the whole address space,
- a CEL/JSONPath expression that misfires and selects everything instead of a filtered subset,
- a feed that is simply misconfigured to return `0.0.0.0/0` (or a broad `/1`, `/3`, …).

In those cases the allowlist would silently widen to "the entire internet" and the firewall
would effectively be off. The check turns that failure into a rejected fetch that preserves the
last good allowlist instead.

Key properties:

- **Per-entry mask check.** Each prefix is compared against the minimum mask; nothing is summed.
  This catches every single-block blunder — including the `/1`/`/3` "split" blocks, whose masks
  are themselves too wide — but it does **not** add up coverage, so an aggregate built from many
  individually-narrow blocks is not caught. That is an accepted trade-off for a fast, simple,
  allocation-light check on the reconcile path.
- **Remote sources only.** The check applies exclusively to CIDRs fetched via `location.uri`.
  Inline `spec.cidrs` authored by a cluster admin is trusted and never limited — an admin may
  deliberately allow `0.0.0.0/0` there.
- **Calibrated against real feeds.** The widest prefix observed is `/11` for IPv4 (both AWS
  `ip-ranges.json` and Akamai) and `/24` for IPv6 (Akamai; AWS tops out at `/32`). The `/8` and
  `/20` defaults clear those with headroom while still rejecting internet-scale blocks.

### Resource limits on remote sources

The fetch and the processing of its result run inside one of a few reconcile workers, and
responses are processed one at a time (see
[Slow sources and concurrent fetches](#slow-sources-and-concurrent-fetches)), so one source that
is slow, huge, or paired with an expensive expression would otherwise stall **every** allowlist
update in the cluster (and a large enough body would get the pod OOM-killed).
These limits turn those cases into an ordinary failed fetch: the object keeps its last-known-good
status and the reason is reported in its `UpToDate` condition.

| Limit | Default | What it bounds |
|---|---|---|
| Fetch timeout | 30 s | Connecting, response headers and reading the body. Processing the response has its own limit, the next one |
| Processing time | 30 s | Processing one response: the GitHub unwrap, decoding, CEL or JSONPath. It runs in a child process, which is killed at this limit, whatever it is doing. See [Processing in a child process](#processing-in-a-child-process) |
| Response size | 5 MiB | Bytes read from the response body |
| CEL cost | 1,000,000 | Estimated cost (roughly: operations) of one CEL evaluation. Copies and comparisons of strings are charged by their bytes, a tenth per byte |
| CEL strings | 4 KiB | The longest string a `cel` expression may work with: in the response, as a literal, or built with `+`, `bytes()` or `string()`. A constant, not a flag |
| Entries | 25,000 | Distinct CIDRs one source may give, after dropping what isn't a CIDR or IP |
| Processing memory | 30x the cap, or half the free memory | How much memory processing one response may use, in its child process. See below and [Processing in a child process](#processing-in-a-child-process) |
| Nesting depth | 32 levels | How deeply the decoded response (JSON or YAML) may nest maps and lists. A constant, not a flag |
| Field lengths | `uri` 2,048, `cel` 4,096, `jsonPath` 1,024 bytes | Set in the CRD: the API server refuses a longer value when the object is created or updated |
| YAML aliases | refused | A response with a YAML alias (`*name`) fails. Anchors (`&name`) that no alias uses are fine. Not a flag |
| Mapping keys | 1,000 per mapping, no key twice | How many keys one mapping (JSON object) of the response may have, and a key defined twice in one mapping fails. A list of any length is fine. A constant, not a flag |
| JSONPath expression | no `..`, unions up to 8 | What a `jsonPath` expression may do: no recursive descent (`..`) unless `--cidr-source-jsonpath-recursive-descents` allows it, and its unions (`[a,b]`) together at most 8 results per match. The union limit is a constant |

Like the breadth guard, these are **guardrails against broken or misbehaving feeds, not a defence
against a hostile endpoint**. Pointing `location.uri` at a server you do not trust is still a
trust decision; see [Security considerations](security.md).

Key properties:

- **An oversized body is an error, never a truncation.** A truncated CSV or list would silently
  drop CIDRs from the allowlist, so a body larger than the cap fails the whole fetch.
- **Calibrated against real feeds.** AWS `ip-ranges.json` is about 2.7 MB, so the 5 MiB cap leaves
  roughly 2x headroom; Google's and GitHub's feeds are 0.1–0.2 MB. The documented AWS
  expression (`data.prefixes.filter(...).map(...)`) over ~10,000 prefixes costs about 130,000,
  so the cost limit leaves roughly 7x headroom. A nested comprehension over the same feed is
  aborted in well under a second instead of running for minutes.
- **Nesting depth and JSONPath.** The YAML decoder accepts 10,000 levels, and JSONPath has no cost
  limit. A repeated union term (`[0,0,0]`) returns the same value several times, and chained
  unions multiply. So a response nested more than 32 levels is refused before any expression runs
  (AWS's `ip-ranges.json` is 3 levels deep, GitHub's `/meta` 4), and so is a `jsonPath` with unions
  that multiply the results by more than 8. The condition says which; it names the expression,
  which is the author's own text, never the response. For anything more, use `cel`: it has the cost
  limit. The depth limit applies to CEL too.
- **Strings a CEL expression works with are at most 4 KiB.** Comparing strings (`in`, `==`, `<`)
  reads them byte by byte, cel-go charges a comparison one entry of the list or 1, and the deadline
  is only looked at between iterations of a comprehension. So with two strings of 2.4 MB in the
  response, `data.big2 in data.list.map(x, data.big)` read gigabytes in one call that nothing could
  interrupt, and 50 of them in a loop ran 25 seconds. Now a response with a longer string fails
  when a `cel` is set (`the response has a string of N bytes, at most 4096 are accepted with a cel
  expression`; the text names the length, never the string), so does an expression with a longer
  literal, and building a longer one stops the evaluation with `cost limit exceeded`. Comparisons
  are also charged by the bytes they read, a tenth per byte as for copies, so the cost limit
  bounds how much an expression compares. Real feeds have strings of a few dozen bytes. Without a
  `cel` (plain YAML, `jsonPath`, CSV), long strings are not limited by this.
- **No recursive descent (`..`) in JSONPath.** client-go's `..` walks every byte of every string of
  the response as if it were a list, so `{..ip_prefix}` on a response with one 4 MiB string takes
  610 MB, within every other limit. An expression with `..` is refused with
  `recursive descent (..) is not supported`. Name the path instead; for the known feeds it gives the
  same CIDRs:

  | Feed | `jsonPath` |
  |---|---|
  | AWS `ip-ranges.json`, IPv4 | `{.prefixes[*].ip_prefix}` |
  | AWS, IPv4 and IPv6 | `{.prefixes[*].ip_prefix}{.ipv6_prefixes[*].ipv6_prefix}` |
  | AWS, one service | `{.prefixes[?(@.service=="CLOUDFRONT")].ip_prefix}` |
  | CircleCI `ip-ranges-list.json`, all lists | `{.IPRanges.*}` |
  | A list under one key, e.g. `{"ips": [...]}` | `{.ips}` |

  For a feed whose depth varies, use `cel`.

  **An admin can allow it** with `--cidr-source-jsonpath-recursive-descents` (Helm:
  `cidrSource.jsonPathRecursiveDescents`): how many `..` one expression may use, from 0, the
  default, to 3. Then every source in the cluster may use them, so plan the memory for the worst
  response, not for your feeds:
  - one `..` needs about **150 bytes of memory per byte of string** in the response: about 750 MB
    for a 5 MiB response (`maxResponseBytes`), on top of what decoding it takes;
  - each further `..` multiplies that by the depth of the response (up to 32 levels);
  - so raise `resources.limits.memory` with it, or lower `maxResponseBytes` (1 MiB: about 150 MB
    for one `..`). The controller logs a warning at startup when the flag is above 0.
- **YAML aliases are refused.** Each alias builds its anchored value again, and a `!!binary` value
  is even base64-decoded into a new string each time. So a response of 1.5 MB with one large value
  aliased 4,000 times needs gigabytes. That happens after the whole body is read, where the
  processing-memory check no longer looks, and the YAML decoder's own check counts aliases, not
  their size. JSON can't have aliases, and no feed needs them: write the values out instead.
- **Mapping keys.** The YAML decoder compares every key of a mapping with every later one, so its
  time grows with the square of the keys (40,000 keys took 2.5 seconds, a 5 MiB response of them
  minutes), and for a key defined many times it keeps an error per pair (2,500 equal keys in 14 KB
  took 500 MB). A mapping with more than 1,000 keys, or with a key defined twice, is refused
  before that. Feeds have a few dozen keys per mapping at most: their entries are lists of small
  mappings, which this doesn't limit. A key defined twice was already refused by the decoder; the
  condition now says so without quoting the key.
- **The entry limit protects the status.** The size cap bounds bytes, not entries: 1 MB of
  `- a.b.c.d` lines is about 100,000 CIDRs. The API server refuses an object larger than about
  1.5 MiB, so a status that large would fail every update, and the consumers (Ingress annotations,
  NetworkPolicies, AuthorizationPolicies) would get an equally large list. The largest real feed,
  the whole AWS `ip-ranges.json` without a filter, has about 18,000 CIDRs (IPv4 and IPv6); with
  the [apply delay](#delaying-new-cidrs-from-a-source) `status.pending` can hold as many again,
  and 25,000 keeps both under about 1.25 MB. Select what you need with `cel` rather than raising
  the limit. An Ingress fails much earlier: all its annotations together may be at most 256 KiB,
  roughly 13,000 to 15,000 IPv4 CIDRs in `whitelist-source-range`, fewer for IPv6.
- **The cost limit measures CPU, not memory.** It stops most expensive expressions within
  milliseconds. What it misses, the processing child's time and memory limits stop.
- **Memory: a real feed needs about 15x its size, a hostile body 100x.** The AWS feed (2.6 MiB)
  takes about 40 MiB to decode. A body of many tiny values (`[[],[],…]`) takes 70 to 110 times
  its size, so a 5 MiB one would take about 500 MiB, kill the pod, and kill it again at every
  start. So decoding is guarded: if it makes the heap grow by more than the **smaller** of the two
  below, the fetch fails and the last list stays (never less than 16 MiB):
  - **30 times `--cidr-source-max-response-bytes`**, and
  - **half of the free memory under `GOMEMLIMIT`**, so a small pod is protected too. The chart sets
    `GOMEMLIMIT` from the container's limit. Without it only the first applies, and the controller
    warns at startup.
- **What you see when it trips.** Whoever wrote the object sees `Simplify the expression, use a
  smaller source, or ask the cluster admin` in the `UpToDate` condition. The admin sees an error in the controller log
  (`limit=processing-memory`) that says what to change: more memory, or a higher
  `--cidr-source-max-response-bytes` together with more memory. A real feed that trips it needs
  one of those.
- **Configurable, and validated at startup.** See [Configuring the guardrails](#configuring-the-guardrails).

### Processing in a child process

A limit inside the processing can only stop code that looks at it, and much of it doesn't: one
CEL `==` on lists of lists, a JSONPath that selects the same list many times, or a CSV of one long
line ran for minutes or took gigabytes within every other limit. And Go can't stop running code
from outside. So the response is processed in a **child process**: the controller starts its own
binary as `process-source`, gives it the response and gets the CIDRs back. The child does no
network and no API calls.

- **Time:** the child is killed after **30 s** (`--cidr-source-processing-timeout`, Helm:
  `cidrSource.processingTimeout`, 1s to 10m), whatever it is doing, and its CPU and memory are
  freed at once. Real feeds take well under a second, a few seconds at a CPU limit of 100m. The
  condition says `processing the response took longer than 30s: the expression may be too complex
  for this response. Simplify it, or ask the cluster admin`, and the log has
  `limit=processing-timeout`.
- **Memory:** the child stops once it uses more than its budget: the
  [processing-memory budget](#resource-limits-on-remote-sources) by default, or
  `--cidr-source-processing-memory-bytes` (Helm: `cidrSource.processingMemoryBytes`, at least
  16 MiB). On Linux it also asks to be the first process the out-of-memory killer picks, so a spike
  too fast for its own check kills the child and not the controller. The condition is the same as
  for the memory guard: `…needs too much memory: more than N MiB of memory to process…`.
- **One at a time.** Responses are still processed one at a time, so a source can make the others
  wait at most the processing time. A source that keeps failing is
  [retried less and less often](#retrying-a-failed-fetch).
- **Everything else stays.** The CEL cost limit, the string, JSONPath and YAML limits and the entry
  limit still apply inside the child, and stop most cases in milliseconds. The child's limits are
  for what they miss.
- **Cost:** starting the child takes some tens of milliseconds per fetch, at most every 5 minutes
  per source. The controller logs how long processing took in its debug line
  `fetched external CIDR source` (`processing`).
- **A child that crashes or answers nothing usable** fails the fetch with `processing the response
  failed (the details are in the controller log)`, and the log has what the child wrote to stderr.

### Retrying a failed fetch

When a fetch fails (network error, non-200 status, a tripped guardrail or access control), or
returns nothing usable so the update is refused as removing all CIDRs, the
object keeps its last-known-good status and is retried after **5 minutes**
(`--cidr-source-retry-interval`, Helm: `cidrSource.retryInterval`). A source that keeps failing
is retried **less and less often**: after as long as it has been failing, up to **1 hour** (or the
retry interval, if that is longer). For example, after 5, 5, 10, 20 and 40 minutes, then every
hour. How long it has been failing comes from the `lastTransitionTime` of its `UpToDate`
condition, so a restart doesn't reset it. A shorter `spec.requeueAfter` doesn't make a retry
sooner. Editing the object reconciles it at once, whatever the wait. Once a fetch succeeds
again, the object goes back to its normal `requeueAfter` schedule (or, without one, to being
reconciled only on changes).

Without retries, a failed fetch would only be retried on the next change to the object or the
periodic resync, which can be hours away, leaving the allowlist stale long after a short outage
of the feed. The back-off keeps a feed that is broken for days from taking a worker every few
minutes.

### Slow sources and concurrent fetches

All `CIDRs` objects share one controller, and all `ClusterCIDRs` another. Each fetches
**4 sources at the same time** (`--cidr-source-concurrent-fetches`, Helm:
`cidrSource.concurrentFetches`, 1 to 64). A source that answers slowly holds one of them for up
to the fetch timeout, 30 s. With a single one, whoever can create `CIDRs` objects could point a
few at a host that answers just under the timeout, and every other namespace's update would wait,
including the removal of a CIDR from its feed.

- **Only the waiting is parallel.** A response is read in full first, within the fetch timeout.
  Decoding it, JSONPath and CEL then run one at a time, across both controllers: the
  [processing-memory guard](#resource-limits-on-remote-sources) counts on the memory that is free
  when it starts, and two at once would each count on the same memory.
- **Memory:** each fetch can hold one response of up to `--cidr-source-max-response-bytes` while
  it waits for its turn, so 4 hold up to 20 MiB at the default size cap.
- **What still applies:** a `ClusterCIDRs` can only be created by an admin, and
  `--cidr-source-allowlist` decides which hosts can be fetched at all. With both, a tenant can
  only slow down other tenants' `CIDRs` objects, and only through an allowed host.

### Delaying new CIDRs from a source

`--cidr-source-apply-delay` (Helm: `cidrSource.applyDelay`, off by default) protects against a
compromised source: a feed whose host, repository or CDN was taken over to add someone else's
addresses. With it set, a CIDR **new** to the source is not used at once. It waits in
`status.pending`, and is used only when the delay has passed since it was first seen, and only if
the source still returns it then. That leaves time to see the change and stop it.

```bash
--cidr-source-apply-delay=24h   # a new CIDR is used one day after it first appears
```

The value is a Go duration: `30m`, `1h`, `24h` (there is no `d` unit). `0`, the default, uses new
CIDRs right away, as before.

**Only additions wait. Removals are never delayed.** A CIDR the source no longer returns is taken
out of `status.cidrs` at the next fetch, whatever the delay: removing tightens access, and a range
a provider gives up can soon belong to someone else.

**But the list never goes empty.** If the source drops every CIDR in use and returns only new ones,
the update is refused as for an empty response, and the last CIDRs stay: the condition is
`UpToDate=False` with `Refusing to update removing all CIDRs: every CIDR from the source is new, the
last CIDRs are kept until then`, and the fetch is retried like a failed one. A broken feed that
returns something else (an error page, a wrong file) must not lock out the traffic it allows, e.g.
a CDN's. The new CIDRs still wait in `status.pending`, with their clocks running: once the first is
due, it is used and the old CIDRs are removed.

How it works:

- **Each new CIDR waits from when it was first seen.** A feed that changes often, like AWS
  `ip-ranges.json`, still moves on: every CIDR has its own clock, a new change doesn't restart the
  others.
- **A pending CIDR the source drops is forgotten.** If it comes back later, it waits again from
  then.
- **What doesn't wait:** CIDRs already in `status.cidrs`, CIDRs that are also in `spec.cidrs`
  (written by people, checked by the API server), and the first list of a new object, which has
  nothing to compare with. Inline `spec.cidrs` is never delayed, neither additions nor removals.
- **A change of the source in the spec doesn't wait.** Editing `location.uri`, `location.cel`,
  `location.jsonPath` or `location.format` is a change made by whoever can edit the object, like
  `spec.cidrs`: the CIDRs of the new source are used at the next fetch, and what was pending for
  the old one is dropped. Changes to `headersFrom`, or to the Secrets and ConfigMaps it reads, are
  not part of this: they still wait.
- **A change behind the same spec waits.** New content, a redirect to somewhere else, a different
  response from the same `uri`: all of these are changes of the source, not of the spec, and wait
  for the delay. The controller tells the two apart with `status.sourceHash`; an object from before
  that field gets it at its next successful fetch, and its additions wait meanwhile.
- **A failed fetch keeps what is pending.** A pending CIDR is used only by a successful fetch
  that still returns it, never because time passed.
- **The object is reconciled again when the first pending CIDR is due**, even without
  `spec.requeueAfter` or with a longer one.
- **The state is in the status**, so a restart or a new leader doesn't reset the clocks. Changing
  the flag applies to what is already pending: `applyAfter` is recomputed from `firstSeen`.
- **It applies to `CIDRs` and `ClusterCIDRs` alike**, with one value for all of them.

What is waiting:

```yaml
status:
  cidrs:
  - 10.0.0.0/8
  pending:
  - firstSeen: "2026-11-10T10:00:00Z"
    applyAfter: "2026-11-11T10:00:00Z"
    cidrs:
    - 203.0.113.0/24
  conditions:
  - type: UpToDate
    status: "True"
    message: 'All CIDRs are up to date (1 new CIDRs from the source wait for --cidr-source-apply-delay
      24h0m0s, the first until 2026-11-11T10:00:00Z: see status.pending)'
```

A delay only helps if someone looks. Watch for it with:

- the metric `ingress_allowlisting_controller_cidr_source_pending_cidrs` (see
  [Metrics](metrics.md#ingress_allowlisting_controller_cidr_source_pending_cidrs)), for example
  an alert on `> 0`;
- the log line `the CIDR source added N CIDRs, held for --cidr-source-apply-delay: …` (warning,
  with the CIDRs, the object and the source), and `using N CIDRs held for
  --cidr-source-apply-delay: …` (info) when they are used;
- `kubectl get cidrs,clustercidrs -A -o yaml` and `status.pending`.

To stop a bad change, fix or remove the source before `applyAfter`: change `location.uri`, or
take the object out of use. Pending CIDRs are never used without a fetch that still returns them.
There is no way to approve a pending CIDR early: to use one at once, add it to `spec.cidrs`.

### Restricting where sources can be fetched from

`location.uri` is supplied by whoever creates the `CIDRs` object, but the request is made from the
controller pod, which can reach things that user cannot: cluster-internal services, the node's
cloud metadata endpoint, the kubelet. Three independent controls narrow where and how a fetch may
go.

**1. Destination guard — on by default.** A connection is refused if the address it resolves to is
not a public one: loopback, private (RFC 1918 and IPv6 unique-local), link-local (which includes
the cloud metadata address `169.254.169.254`), carrier-grade NAT, multicast, reserved ranges, the IPv6
blocks that are not globally reachable (the local-use NAT64 prefix `64:ff9b:1::/48`, Teredo
`2001::/32`, benchmarking `2001:2::/48`, and the documentation ranges `2001:db8::/32` and
`3fff::/20`, and `5f00::/16`), and the IPv6 forms that embed such an IPv4 address (v4-mapped,
NAT64 `64:ff9b::/96`, 6to4). The check runs on the address actually being dialled, *after* name
resolution, so a hostname that resolves to an internal address, a DNS change between check and
connect, and a redirect to an internal address are all covered. Feeds that really are internal
need `--cidr-source-allow-private-destinations`, which is logged as a warning at startup.

**The guard knows the internet's special ranges, not your cluster's.** An address is refused
because of what it is, never because of where the controller runs. On a cluster whose pods or
nodes have **global unicast IPv6 addresses** (for example EKS in IPv6 mode, with addresses from
the VPC's own prefix, or a dual-stack cluster that hands out public prefixes), those addresses look
like any public address and pass. So does a name that resolves to them, such as a pod's DNS name.
Whoever can create a `CIDRs` object can then make the controller send a GET to a pod or node
address, and read back whether it answered (the connection error or the HTTP status shows in the
`UpToDate` condition) and any IP addresses or CIDRs in the response. That is more than the
addresses the response lists: the same person writes the CEL expression, which can turn other
parts of the response into addresses, so a response that reaches the controller is not hidden from
them (see [Security considerations](security.md#resource-limits-on-remote-cidr-sources)). Clusters on IPv4 private or
CGNAT ranges, and IPv6 clusters with unique-local addresses, are not affected. If your pods or
nodes use global unicast addresses, set the origin allowlist below: it is the control that covers
this.

**2. Origin allowlist — optional.** With `--cidr-source-allowlist`, only the listed origins may be
fetched. When the list is empty, any host is allowed and the controller logs a warning at startup.

```
--cidr-source-allowlist=https://ip-ranges.amazonaws.com
--cidr-source-allowlist=api.github.com,https://feeds.example.org:8443
```

```yaml
# Helm
cidrSource:
  allowlist:
    - https://ip-ranges.amazonaws.com
    - api.github.com
```

How entries are matched:

- **An entry is `scheme://host[:port]`.** A bare `host[:port]` means `https`. The scheme is part of
  the entry, and an `http://` entry needs `--cidr-source-allow-insecure-http` (see 3 below):
  without it, the controller refuses to start. The port defaults to 443 for `https` and 80 for
  `http`.
- **Exact match on the parsed host.** The URL is parsed and its host compared; nothing is matched
  as a string prefix. `https://ip-ranges.amazonaws.com.evil.com/`, `https://evil.com/?u=…`, and
  `https://ip-ranges.amazonaws.com@evil.com/` are all refused for an entry of
  `https://ip-ranges.amazonaws.com`.
- **No wildcards, patterns or path matching.** Every host is listed explicitly, a subdomain is a
  different host, and entries with a path, query, fragment or credentials are rejected at startup.
  Host names are compared case-insensitively, and a trailing dot is ignored.
- **Every redirect hop is checked** against the list, and a chain is stopped after 10 redirects.
- **A refused source is never contacted,** and its `headersFrom` Secrets are not read.

**3. https only — on by default.** A source is fetched over `https` only. The response becomes an
IP allowlist, so over plain `http` anyone on the path between the cluster and the feed could add
their own addresses (each up to the [breadth limit](#breadth-limit-on-remote-sources)). So:

- **An `http://` uri fails the fetch,** before anything is sent. A uri without a scheme, or with
  another one, fails too: it must start with `https://`.
- **A redirect from `https` to `http` is always refused,** even with the flag below.
- **`headersFrom` values are never sent over `http`,** even with the flag below: such a source
  fails the fetch, and its Secrets are not read.

Feeds that only exist over `http` need `--cidr-source-allow-insecure-http` (Helm:
`cidrSource.allowInsecureHTTP: true`), which is logged as a warning at startup. Consider the
[apply delay](#delaying-new-cidrs-from-a-source) for them: it gives time to see addresses that
someone on the path added.

Notes:

- The failure is handled like the other guardrails: the object keeps its last-known-good status,
  the reason appears in its `UpToDate` condition (for a refusal while connecting or following a
  redirect, only which control refused it: not the address a host resolved to, nor where the
  redirect pointed), and the controller logs
  `…; rejecting external CIDR source: access refused…` with the `guard` field set to
  `cidr-source-allowlist`, `private-destinations` or `insecure-http`.
- **Proxies.** `HTTP_PROXY`/`HTTPS_PROXY` are still honoured. With a proxy, the destination guard
  applies to the connection to the proxy, so a proxy on a private address needs
  `--cidr-source-allow-private-destinations`; the allowlist is still checked against the request
  URL either way.
- **The source URI in logs and status.** Log lines and the `UpToDate` condition show a source as
  scheme, host and path only (`https://feeds.example.com/feed.json`), without user info, query or
  fragment: credentials in the URL (`?token=...`, `user:password@`) stay in the object's spec.
- **Custom headers on redirects.** Go drops only `Authorization` and `Cookie` when a redirect
  leaves the host. The controller also drops every header from `headersFrom` when a redirect
  leaves the origin of `uri` (scheme, host and port), so they never reach another host.
- **No `Referer` on redirects.** Go sends the previous URL, query included, as `Referer` on every
  redirect. The controller removes it, so a credential in the query (`?token=...`) isn't sent to
  the redirect target.

### Configuring the guardrails

The breadth guard, the resource limits, the retry interval and the apply delay are set with the `--cidr-source-*` flags listed
under [Controller flags](#controller-flags), or in the Helm chart under `cidrSource`:

```yaml
cidrSource:
  minMaskIPv4: 8
  minMaskIPv6: 20
  fetchTimeout: 30s
  maxResponseBytes: 5242880      # raise resources.limits.memory with it (~25-30x)
  celCostLimit: 1000000
  maxEntries: 25000
  jsonPathRecursiveDescents: 0   # see "No recursive descent"; more needs much more memory
  retryInterval: 5m              # see "Retrying a failed fetch"
  concurrentFetches: 4           # see "Slow sources and concurrent fetches"
  processingTimeout: 30s         # see "Processing in a child process"
  processingMemoryBytes: 0       # 0: the processing-memory budget
  applyDelay: 0s                 # see "Delaying new CIDRs from a source"
  allowlist: []                  # see "Restricting where sources can be fetched from"
  allowPrivateDestinations: false
  allowInsecureHTTP: false       # see "Restricting where sources can be fetched from"
```

Every key is optional; an unset key keeps the default. Things to know:

- **They apply only to remote sources.** Inline `spec.cidrs` is never checked, and they do not
  affect how Ingress, Service, NetworkPolicy or Gateway objects consume the result.
- **Invalid values stop the controller at startup.** A mask outside 1–32 (IPv4) or 1–128 (IPv6),
  a zero/negative timeout, size, cost limit, entry limit or retry interval, a negative apply delay,
  a number of recursive descents outside 0–3, a number of concurrent fetches outside 1–64, a processing timeout outside 1s–10m, a processing memory below 16 MiB (other than 0), or an allowlist entry that is not `scheme://host[:port]`
  (a wildcard, a path, credentials, another scheme, or `http://` without `--cidr-source-allow-insecure-http`) is rejected with a message naming the problem.
  Zero is *not* a way to switch a protection off, and it is not silently replaced by the default.
  The apply delay is the exception: it is off by default, and `0` keeps it off.
- **The effective values are logged at startup** as one `remote CIDR source guardrails` line with a field per setting (`minMaskIPv4`, `fetchTimeout`, `allowlist`, …).
- **A tripped limit is logged.** When the timeout, size cap, CEL cost limit or entry limit rejects a fetch, the
  controller logs `…; rejecting external CIDR source: limit exceeded, keeping last-known-good
  allowlist` (preceded by the underlying error) with the fields `cidrs`, `namespace`, `uri`, `limit` (`fetch-timeout`,
  `max-response-bytes`, `processing-timeout`, `processing-memory`, `cel-cost-limit` or `max-entries`) and `configured` (the value that was exceeded). The
  reason is also written to the object's `UpToDate` condition.
- **A CEL expression that fails on a response is logged.** The condition only says that it failed
  (see [Remote sources](#remote-sources)); the controller logs a warning `the CEL expression
  failed on the response of the CIDR source…` with the details and the fields `cidrs`,
  `namespace` and `uri`. The details can quote the response.
- **Debug logging shows each fetch.** At `debug` level the controller logs one
  `fetched external CIDR source` line per successful fetch (`bytes`, `entries`, `elapsed`, plus
  the object's `cidrs`, `namespace` and `uri`) and one `external CIDR source redirected` line for
  every redirect hop (`from`, `to`). Nothing is logged at `info` for a healthy fetch.
- **Loosening them is a trade-off.** A smaller minimum mask accepts wider blocks, and larger size,
  time or cost limits let a broken feed hold a worker longer before it is stopped. Raise them only for a feed you have measured.
- **They are global.** One set of values applies to all `CIDRs` and `ClusterCIDRs` objects; there
  is no per-object override.

## Controller flags

| Flag | Default | Description |
|---|---|---|
| `--annotation-prefix` | `ipam.adevinta.com` | Prefix for all controller annotations, and for the ownership labels on the resources it creates. Change this to run two instances of the controller side by side: each acts only on its own annotations and its own resources. |
| `--http-headers-enabled` | `false` | Enable reading Secrets and ConfigMaps as HTTP header sources for remote CIDR fetches (the `headersFrom` field; chart: `httpHeadersEnabled: true`). Requires `--cidr-source-allowlist`; only Secrets and ConfigMaps matching `--secret-label-selector` can be read. While it is off, `headersFrom` is ignored and no Secret or ConfigMap is read or watched. See [Headers from Secrets and ConfigMaps](#headers-from-secrets-and-configmaps-headersfrom). |
| `--cidr-source-min-mask-ipv4` | `8` | Widest IPv4 prefix accepted from a remote CIDR source (range 1–32). See [Breadth limit](#breadth-limit-on-remote-sources). |
| `--cidr-source-min-mask-ipv6` | `20` | Widest IPv6 prefix accepted from a remote CIDR source (range 1–128). |
| `--cidr-source-fetch-timeout` | `30s` | Maximum time for fetching one remote source: connect, response headers and reading the body. Processing the response has its own limit, `--cidr-source-processing-timeout`. See [Resource limits](#resource-limits-on-remote-sources). |
| `--cidr-source-processing-timeout` | `30s` | Maximum time for processing one remote source's response (decoding, CEL, JSONPath), 1s to 10m. It runs in a child process, killed at this limit. See [Processing in a child process](#processing-in-a-child-process). |
| `--cidr-source-processing-memory-bytes` | `0` *(the processing-memory budget)* | Maximum memory for processing one remote source's response, in its child process. 0 uses 30x `--cidr-source-max-response-bytes` or half of the free memory under `GOMEMLIMIT`, whichever is smaller. At least 16 MiB when set. |
| `--cidr-source-max-response-bytes` | `5242880` | Maximum size of a remote source response body (5 MiB). A larger body fails the fetch; it is never truncated. Decoding may use up to 30x this in memory (see [Resource limits](#resource-limits-on-remote-sources)). |
| `--cidr-source-cel-cost-limit` | `1000000` | Maximum estimated cost of one CEL expression evaluated on a remote source. |
| `--cidr-source-jsonpath-recursive-descents` | `0` *(refused)* | How many recursive descents (`..`) a `jsonPath` expression may use, 0 to 3. Each needs about 150 bytes of memory per byte of string in the response, times the depth for each further one: raise the memory limit with it. See [No recursive descent](#resource-limits-on-remote-sources). |
| `--cidr-source-max-entries` | `25000` | Maximum number of distinct CIDRs one remote source may give. More fail the fetch, and the last-known-good list is kept. See [Resource limits](#resource-limits-on-remote-sources). |
| `--cidr-source-retry-interval` | `5m` | How soon a failed remote fetch is first retried. A source that keeps failing is then retried after as long as it has been failing, up to 1h (or this interval, if longer). See [Retrying a failed fetch](#retrying-a-failed-fetch). |
| `--cidr-source-concurrent-fetches` | `4` | How many remote sources of one kind (`CIDRs`, `ClusterCIDRs`) are fetched at the same time, 1 to 64. Responses are still processed one at a time. Each fetch can hold one response of up to `--cidr-source-max-response-bytes` while it waits. See [Slow sources and concurrent fetches](#slow-sources-and-concurrent-fetches). |
| `--cidr-source-apply-delay` | `0` *(off)* | How long a CIDR new to a remote source waits in `status.pending` before it is used, e.g. `24h`. Only additions from the source's response wait: CIDRs the source removes are taken out right away, and `spec.cidrs`, the first list of a new object, and a source changed in the spec (`uri`, `cel`, `jsonPath`, `format`) are used right away. See [Delaying new CIDRs from a source](#delaying-new-cidrs-from-a-source). |
| `--cidr-source-allowlist` | *(empty: any host)* | Origin a remote CIDR source may be fetched from, as `scheme://host[:port]`; a bare `host[:port]` means https. Repeat the flag or comma-separate to allow several. See [Restricting where sources can be fetched from](#restricting-where-sources-can-be-fetched-from). |
| `--cidr-source-allow-insecure-http` | `false` | Allow remote sources over plain `http`, and `http://` allowlist entries. By default only `https` is fetched. `headersFrom` values are never sent over `http`, and a redirect from `https` to `http` is always refused. See [Restricting where sources can be fetched from](#restricting-where-sources-can-be-fetched-from). |
| `--cidr-source-allow-private-destinations` | `false` | Allow remote sources to connect to loopback, link-local (cloud metadata), private and other non-public addresses. By default such connections are refused. |
| `--secret-label-selector` | `<annotation-prefix>/cidr-header-source=true` | Label selector of the Secrets and ConfigMaps the controller caches and may read as headers. Others can't be read. Only used with `--http-headers-enabled`. |
| `--cluster-cidrs-headers-namespace` | *(the controller's namespace)* | The only namespace the `headersFrom` of a `ClusterCIDRs` may read from. A `CIDRs` object always reads from its own namespace. |

---

## Resolved CIDR behaviour

- The controller resolves all named objects, merges their `spec.cidrs` lists, deduplicates,
  and sorts the result before writing to any output resource.
- Each `spec.cidrs` entry must be a CIDR or an IP address: the CRD refuses anything else when the
  object is written (e.g. `10.0.0` without a mask, `192.0.2.0/33`, or IPv4-mapped IPv6 like
  `::ffff:10.0.0.1`, which should be written `10.0.0.1`). Surrounding spaces are allowed. At most
  10000 entries of at most 64 characters. Objects written before this check, with an invalid
  entry, keep it until their `spec.cidrs` is edited; the controller leaves it out of
  `status.cidrs`, and the `UpToDate` condition names it (the first five), e.g.
  `All CIDRs are up to date (invalid entries in spec.cidrs ignored: "10.0.0")`.
- Values from a remote source that are neither CIDRs nor IP addresses are dropped before they reach
  `status.cidrs`, so the status holds no text of the response, only what looks like an address. A
  CEL expression can still build addresses from other parts of the response, so this keeps the
  status from being a copy of the response, not the response from being read: see
  [Security considerations](security.md#resource-limits-on-remote-cidr-sources). The `UpToDate`
  condition and a log line say how many were dropped, never which. If nothing usable is left, the previous
  list is kept. CIDRs are kept as written (`10.0.0.5/8` is not changed to `10.0.0.0/8`).
- A bare IP address becomes a host route, `/32` for IPv4 and `/128` for IPv6, in both remote
  (YAML, JSON or CSV) and inline values. Valid inline CIDRs are kept as written.
- If none of the named objects exist, the controller logs a warning and writes the deny-all
  address `127.0.0.2/32` (no client has it) to fail safe.
- **Revoking inline CIDRs:** emptying `spec.cidrs` of an object without a source (or leaving only
  invalid entries in it) revokes access. The status gets `127.0.0.2/32`, the condition says
  `spec.cidrs has no valid entry and there is no source: nothing is allowed (127.0.0.2/32)`, and the
  destinations deny all. The address is written to the status only, never to the spec, so GitOps
  sees no drift; once `spec.cidrs` has entries again, or a source is added, the status is just
  those.
- **A source returning nothing is not a revocation:** an empty or unusable response is treated
  as a broken feed, and the last good list is kept (see
  [Retrying a failed fetch](#retrying-a-failed-fetch)). Whether a feed is still worth following
  is for the cluster admin to decide.
- **Keep inline entries and a source in separate objects.** While the source of an object fails,
  its whole last good status is kept, inline entries included, so changes to its `spec.cidrs`
  (removals too) only apply once the source works again; the condition says so. With the inline
  entries in their own CIDRs object, listed next to the source's in the annotation
  (`office-feed,office-exceptions`), they can be changed at any time.

---

## Prefer `ClusterCIDRs` for CIDRs shared across namespaces if possible

If the same IP set is referenced by routes in more than one namespace, use a single `ClusterCIDRs`
object instead of duplicating `CIDRs` objects per namespace. This depends on your tenancy model:
`ClusterCIDRs` is cluster-scoped and requires a `ClusterRole` with write access, so teams that only
hold namespace-level RBAC cannot create them and must use per-namespace `CIDRs` objects instead.

The chart adds `CIDRs` to the default roles: `edit` and `admin` can manage them, `view` can read
them. `ClusterCIDRs` are not added to `view`, so reading the objects needs the ClusterRole
`<release>-clustercidrs-viewer`: their spec (the feed URI, the CEL or JSONPath, the `headersFrom`
references) and their status (conditions, pending CIDRs).

**This doesn't keep a `ClusterCIDRs`' CIDRs secret.** Any namespace can name any `ClusterCIDRs` in
its annotations, and the controller writes the CIDRs into objects of that namespace, which its
users can read. See
[Security considerations](security.md#clustercidrs-cidrs-are-readable-by-every-namespace). Don't
put in a `ClusterCIDRs` CIDRs that the namespaces of the cluster must not see.

The controller caches CIDR resolutions within a single reconcile. When all routes in a merge group
share the same `cluster-allowlist-group` value, the cluster object is fetched **once** regardless
of how many namespaces are involved. Namespace-scoped `CIDRs` objects with the same content but
different namespaces each require an independent lookup and do not benefit from this cache.

**Instead of this:**

```yaml
apiVersion: ipam.adevinta.com/v1alpha1
kind: CIDRs
metadata:
  name: vpn
  namespace: ns-team-a
spec:
  cidrs: ["10.0.0.0/8"]
---
apiVersion: ipam.adevinta.com/v1alpha1
kind: CIDRs
metadata:
  name: vpn
  namespace: ns-team-b
spec:
  cidrs: ["10.0.0.0/8"]
```

**Prefer this:**

```yaml
apiVersion: ipam.adevinta.com/v1alpha1
kind: ClusterCIDRs
metadata:
  name: vpn
spec:
  cidrs: ["10.0.0.0/8"]
```

And reference it with `ipam.adevinta.com/cluster-allowlist-group: vpn` on all HTTPRoutes.

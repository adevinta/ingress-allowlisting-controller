# Ingress

> **⚠ Legacy — ingress-nginx is retiring**
>
> The Kubernetes project has [announced the retirement of ingress-nginx](https://www.kubernetes.dev/blog/2025/11/12/ingress-nginx-retirement/).
> Ingress support in this controller is considered **legacy** and will receive only critical fixes.
> **We strongly recommend migrating to the [Gateway API](gateway-api.md).**

**Requires:** [nginx Ingress Controller](https://kubernetes.github.io/ingress-nginx/)

The controller watches `Ingress` resources and maintains the
`nginx.ingress.kubernetes.io/whitelist-source-range` annotation with the resolved CIDR list.

## Annotations

| Annotation | Scope | Description |
|---|---|---|
| `ipam.adevinta.com/allowlist-group` | namespace | Reference a `CIDRs` object in the same namespace |
| `ipam.adevinta.com/cluster-allowlist-group` | cluster | Reference a `ClusterCIDRs` object |

Both annotations accept a comma-separated list of object names.

## Example

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: my-app
  namespace: my-app
  annotations:
    ipam.adevinta.com/cluster-allowlist-group: office-ips,cloudfront
spec:
  rules:
  - host: app.example.com
    http:
      paths:
      - path: /
        pathType: Prefix
        backend:
          service:
            name: my-app
            port:
              number: 80
```

The controller sets:

```yaml
annotations:
  nginx.ingress.kubernetes.io/whitelist-source-range: "10.0.0.0/8,192.168.0.0/16"
```

The controller checks that ingress-nginx actually serves an Ingress with an allowlist annotation,
from its class: `spec.ingressClassName`, else the legacy `kubernetes.io/ingress.class` annotation,
else the one default class. ingress-nginx is recognized from the IngressClass by itself: its
`spec.controller` starts with `k8s.io/ingress-nginx` (the default, and the usual
`k8s.io/ingress-nginx-<name>` of a second install), or it has the label
`app.kubernetes.io/name: ingress-nginx`, which ingress-nginx's Helm chart and manifests set. F5's
NGINX Ingress Controller (`nginx.org/ingress-controller`) uses other annotations and doesn't
match. For an install recognized neither way, list its controller value in
`--ingress-nginx-controllers`.

An Ingress of another controller (ALB, Traefik, …) gets no whitelist annotation and an
`AllowlistNotApplied` Warning Event: its controller would ignore the annotation, so the Ingress
would look allowlisted while it is served to every client. An Ingress without an allowlist
annotation is not checked and gets no Event.

A legacy annotation value without an IngressClass of that name has only its name to go by: it
counts as ingress-nginx only when it is `nginx`, ingress-nginx's default class, so `alb`, `gce`
or `traefik` there is another controller. Where the class isn't determinable — no class is given
and none is the default, or `spec.ingressClassName` names a class that doesn't exist — the
annotation is written as before. The class is read per reconcile, uncached; the chart's
`ingress.enabled` then also grants `get`/`list` on `ingressclasses`.

The CIDR list is always sorted and deduplicated. Removing the allowlist annotation does **not**
remove the whitelist annotation: the controller stops managing the Ingress, and the last list
stays and no longer follows CIDRs changes. Remove or edit `whitelist-source-range` yourself. See
[Removing the allowlist annotation](architecture.md#removing-the-allowlist-annotation).

## Controller flags

| Flag | Default | Description |
|---|---|---|
| `--ingress-support-enabled` | `false` | Enable Ingress support (chart: `ingress.enabled: true`). Off by default, like every other kind. |
| `--ingress-nginx-controllers` | — | Extra IngressClass controller values served by ingress-nginx, for an install not recognized by itself; repeat or comma-separate (chart: `ingress.nginxControllers`). |

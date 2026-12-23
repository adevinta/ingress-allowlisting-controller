/*


Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/manager/signals"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	log "github.com/adevinta/go-log-toolkit"
	"github.com/adevinta/ingress-allowlisting-controller/pkg/controllers"
	"github.com/adevinta/ingress-allowlisting-controller/pkg/controllers/writers"
	"github.com/adevinta/ingress-allowlisting-controller/pkg/resolvers"
	// +kubebuilder:scaffold:imports
)

var (
	setupLog    = log.DefaultLogger.WithField("setup", "bootstrap")
	mainContext = signals.SetupSignalHandler()
)

func main() {
	// The controller starts itself as a short-lived child to process each remote CIDR source's
	// response, so that it can be killed at its time limit (see cidr_processing_child.go).
	if len(os.Args) > 1 && os.Args[1] == controllers.ProcessingChildArg {
		os.Exit(controllers.RunProcessingChild(os.Stdin, os.Stdout))
	}
	ctx := mainContext
	var metricsAddr string
	var logLevel string
	var healthProbeAddr string
	var enableLeaderElection bool
	var leaderElectionNamespace string
	var ingressSupportEnabled bool
	var gatewaySupportEnabled bool
	var networkPolicySupportEnabled bool
	var serviceSupportEnabled bool
	var httpRouteSupportEnabled bool
	var httpRouteLabelSelector string
	istioWriterEnabled := true
	traefikWriterEnabled := true
	var secretLabelSelector string
	var as string
	var annotationPrefix string
	var httpHeadersEnabled bool
	cidrSource := controllers.DefaultCIDRSourceOptions()
	var allowlist stringListFlag
	var ingressNginxControllers stringListFlag
	flag.StringVar(&metricsAddr, "metrics-addr", ":8080", "The address the metric endpoint binds to.")
	flag.StringVar(&logLevel, "log-level", "info", "Log level: panic, fatal, error, warn, info, debug or trace.")
	flag.StringVar(&healthProbeAddr, "health-probe-bind-address", ":8081", "The address the /healthz and /readyz probe endpoints bind to. \"0\" disables them.")
	flag.BoolVar(&enableLeaderElection, "enable-leader-election", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	flag.StringVar(&leaderElectionNamespace, "leader-election-namespace", "",
		"Namespace of the leader election lease. Defaults to the controller's own namespace when it runs in a cluster.")
	flag.StringVar(&as, "as", "", "The user to impersonate to run this controller")
	flag.StringVar(&annotationPrefix, "annotation-prefix", "ipam.adevinta.com", "Prefix of the allowlist annotations the controller reads: <prefix>/allowlist-group and <prefix>/cluster-allowlist-group.")
	flagGroup("CIDRs / ClusterCIDRs", func() {
		flag.BoolVar(&httpHeadersEnabled, "http-headers-enabled", false, "Enable reading Secrets and ConfigMaps as HTTP header sources for CIDR URL fetches. Disabling removes secret/configmap access entirely and skips reactive re-reconciliation on their changes.")
		flag.StringVar(&secretLabelSelector, "secret-label-selector", "", "Label selector of the Secrets and ConfigMaps the controller caches and may read as HTTP header sources; others can't be read. Defaults to '<annotation-prefix>/cidr-header-source=true'. Only used with --http-headers-enabled.")
		flag.StringVar(&cidrSource.ClusterHeadersNamespace, "cluster-cidrs-headers-namespace", "", "The only namespace the headersFrom of a ClusterCIDRs may read Secrets and ConfigMaps from. Defaults to the controller's own namespace when it runs in a cluster.")
		flag.BoolVar(&cidrSource.NamespacedHeadersEnabled, "namespaced-cidrs-headers-enabled", false, "Let namespaced CIDRs objects use headersFrom, from their own namespace. It needs read access to Secrets and ConfigMaps in every namespace. Off: only ClusterCIDRs may use headersFrom, and the controller reads Secrets and ConfigMaps only in --cluster-cidrs-headers-namespace. Only used with --http-headers-enabled.")
		flag.IntVar(&cidrSource.MinMaskIPv4, "cidr-source-min-mask-ipv4", cidrSource.MinMaskIPv4, "Widest IPv4 prefix (smallest mask length) accepted from a remote CIDR source. A fetch containing a wider prefix is rejected and the last-known-good allowlist is kept. Range 1-32.")
		flag.IntVar(&cidrSource.MinMaskIPv6, "cidr-source-min-mask-ipv6", cidrSource.MinMaskIPv6, "Widest IPv6 prefix (smallest mask length) accepted from a remote CIDR source. A fetch containing a wider prefix is rejected and the last-known-good allowlist is kept. Range 1-128.")
		flag.DurationVar(&cidrSource.FetchTimeout, "cidr-source-fetch-timeout", cidrSource.FetchTimeout, "Maximum time for fetching one remote CIDR source (connect, response headers and reading the body). Processing the response has its own limit, --cidr-source-processing-timeout.")
		flag.DurationVar(&cidrSource.ProcessingTimeout, "cidr-source-processing-timeout", cidrSource.ProcessingTimeout, "Maximum time for processing one remote CIDR source's response (decoding it, CEL or JSONPath), 1s to 10m. It runs in a child process, which is killed at this limit: the fetch fails and the last-known-good allowlist is kept. Responses are processed one at a time, so this is also how long one source can make the others wait.")
		flag.Int64Var(&cidrSource.ProcessingMemoryBytes, "cidr-source-processing-memory-bytes", cidrSource.ProcessingMemoryBytes, "Maximum memory in bytes for processing one remote CIDR source's response, in its child process; more fails the fetch. 0, the default, uses 30x --cidr-source-max-response-bytes or half of the memory still free under GOMEMLIMIT, whichever is smaller. At least 16 MiB when set.")
		flag.Int64Var(&cidrSource.MaxResponseBytes, "cidr-source-max-response-bytes", cidrSource.MaxResponseBytes, "Maximum size in bytes of a remote CIDR source response body. A larger response fails the fetch; it is never truncated.")
		flag.Uint64Var(&cidrSource.CELCostLimit, "cidr-source-cel-cost-limit", cidrSource.CELCostLimit, "Maximum estimated cost of one CEL expression evaluated on a remote CIDR source. Exceeding it fails the fetch.")
		flag.IntVar(&cidrSource.MaxEntries, "cidr-source-max-entries", cidrSource.MaxEntries, "Maximum number of distinct CIDRs one remote CIDR source may give. More fail the fetch, and the last-known-good allowlist is kept: a status the API server refuses (about 1.5 MiB per object) would fail every update.")
		flag.DurationVar(&cidrSource.RetryInterval, "cidr-source-retry-interval", cidrSource.RetryInterval, "How soon a failed remote CIDR source fetch is first retried. A source that keeps failing is then retried after as long as it has been failing, up to 1h (or this interval, if longer). An edit of the object reconciles it at once.")
		flag.IntVar(&cidrSource.ConcurrentFetches, "cidr-source-concurrent-fetches", cidrSource.ConcurrentFetches, "How many remote CIDR sources of one kind (CIDRs, ClusterCIDRs) are fetched at the same time, 1 to 64, so a few slow sources don't delay every other object. Only the waiting is parallel: responses are decoded and processed one at a time. Each fetch can hold one response of up to --cidr-source-max-response-bytes in memory while it waits.")
		flag.DurationVar(&cidrSource.ApplyDelay, "cidr-source-apply-delay", cidrSource.ApplyDelay, "How long a CIDR new to a remote CIDR source waits in status.pending before it is used (e.g. 24h), so that a compromised source can be seen and stopped before it opens access. Only additions from the source's response wait: CIDRs the source removes are taken out right away, and spec.cidrs, the first list of a new object, and a source changed in spec.location (uri, cel, jsonPath, format) are used right away. 0 (the default) uses new CIDRs right away.")
		flag.Var(&allowlist, "cidr-source-allowlist", "Origin a remote CIDR source may be fetched from, as scheme://host[:port]; a bare host[:port] means https. Repeat the flag or comma-separate to allow several (e.g. ip-ranges.amazonaws.com,api.github.com). An http:// entry needs --cidr-source-allow-insecure-http. Exact host match: no wildcards, no path or prefix matching. Redirect targets are checked too. When empty, any host is allowed (a warning is logged at startup).")
		flag.BoolVar(&cidrSource.AllowInsecureHTTP, "cidr-source-allow-insecure-http", cidrSource.AllowInsecureHTTP, "Allow remote CIDR sources over plain http, and http:// entries in --cidr-source-allowlist. By default only https is fetched: anyone on the path of an http fetch can add their own addresses to the allowlist. headersFrom values are never sent over http, and a redirect from https to http is always refused.")
		flag.BoolVar(&cidrSource.AllowPrivateDestinations, "cidr-source-allow-private-destinations", cidrSource.AllowPrivateDestinations, "Allow remote CIDR sources to connect to non-public addresses (loopback, link-local incl. cloud metadata, private, CGNAT). By default such connections are refused. Enable only for feeds that are really internal.")
	})
	flagGroup("Gateway (Istio)", func() {
		flag.BoolVar(&gatewaySupportEnabled, "gateway-support-enabled", false, "Enable gateway support for the controller")
	})
	flagGroup("HTTPRoute (Istio / Traefik)", func() {
		flag.BoolVar(&httpRouteSupportEnabled, "httproute-support-enabled", false, "Enable HTTPRoute support for the controller")
		flag.StringVar(&httpRouteLabelSelector, "httproute-label-selector", "", "Label selector to filter HTTPRoutes watched by the controller (e.g. 'app.kubernetes.io/managed-by=my-team'). Restricts the informer cache at the API server level.")
		flag.BoolVar(&istioWriterEnabled, "istio-writer-enabled", istioWriterEnabled, "Write Istio AuthorizationPolicies for HTTPRoutes on Istio Gateways, when the security.istio.io CRDs are installed. false leaves the Istio HTTPRoute writer out (chart: httproute.istio); an HTTPRoute on an Istio Gateway then gets no allowlist, only an AllowlistNotApplied Event. Gateway-level policies follow --gateway-support-enabled.")
		flag.BoolVar(&traefikWriterEnabled, "traefik-writer-enabled", traefikWriterEnabled, "Write Traefik Middlewares for HTTPRoutes on Traefik Gateways, when the traefik.io CRDs are installed. false leaves the Traefik writer out, so the controller needs neither patch on HTTPRoutes nor write on Middlewares (chart: httproute.traefik); an HTTPRoute on a Traefik Gateway then gets no allowlist, only an AllowlistNotApplied Event.")
	})
	flagGroup("Ingress (nginx)", func() {
		flag.BoolVar(&ingressSupportEnabled, "ingress-support-enabled", false, "Enable Ingress support for the controller")
		flag.Var(&ingressNginxControllers, "ingress-nginx-controllers", "Extra IngressClass controller value (spec.controller) served by ingress-nginx; repeat the flag or comma-separate for several. Rarely needed: ingress-nginx is recognized by itself, from a controller value starting with k8s.io/ingress-nginx or the IngressClass label app.kubernetes.io/name=ingress-nginx. An annotated Ingress of a class not served by ingress-nginx gets no whitelist annotation and an AllowlistNotApplied Event.")
	})
	flagGroup("NetworkPolicy", func() {
		flag.BoolVar(&networkPolicySupportEnabled, "networkpolicy-support-enabled", false, "Enable networkpolicy support for the controller")
	})
	flagGroup("Service (LoadBalancer)", func() {
		flag.BoolVar(&serviceSupportEnabled, "service-support-enabled", false, "Enable Service loadBalancerSourceRanges support for the controller")
	})
	flag.Usage = func() { printUsage(flag.CommandLine, flagGroups) }
	flag.Parse()
	if err := setLogLevel(logLevel); err != nil {
		setupLog.Fatal(err, " <- invalid --log-level")
	}
	cidrSource.Allowlist = allowlist
	if err := validateHTTPHeaders(httpHeadersEnabled, allowlist); err != nil {
		setupLog.Fatal(err, " <- fix and restart")
	}
	secretLabelSelector = defaultSecretLabelSelector(httpHeadersEnabled, secretLabelSelector, annotationPrefix)
	cidrSource.ClusterHeadersNamespace = resolveClusterHeadersNamespace(httpHeadersEnabled, cidrSource.ClusterHeadersNamespace)
	ctrl.SetLogger(log.NewLogr(log.DefaultLogger))

	if err := cidrSource.Validate(); err != nil {
		setupLog.Fatal(err, " <- invalid --cidr-source-* flags, fix them and restart")
	}
	// These are protections: loosening them widens the blast radius of a broken feed, so the
	// effective values (and warnings about permissive ones) are always in the startup log.
	cidrSource.LogEffective()

	var err error
	scheme, err := controllers.Scheme()
	if err != nil {
		setupLog.Fatal(err, "unable to register Scheme")
	}

	restConfig := ctrl.GetConfigOrDie()

	if as != "" {
		restConfig.Impersonate.UserName = as
	}

	// Build a REST mapper from the rest config for pre-flight CRD detection.
	// This runs before the manager starts, so we can't use mgr.GetRESTMapper() yet.
	httpClient, err := rest.HTTPClientFor(restConfig)
	if err != nil {
		setupLog.Fatal(err, "unable to create http client for REST mapper")
	}
	preflightMapper, err := apiutil.NewDynamicRESTMapper(restConfig, httpClient)
	if err != nil {
		setupLog.Fatal(err, "unable to create REST mapper for preflight")
	}

	// nil client is fine here — writers are only used to call RequiredPermissions(), not for K8s ops.
	l4Writers, l7Writers := controllers.BuildWriterRegistries(nil, preflightMapper, "preflight", resolvers.CidrResolver{AnnotationPrefix: annotationPrefix}, istioWriterEnabled, traefikWriterEnabled)
	features := rbacFeatures{
		ingress:          ingressSupportEnabled,
		gateway:          gatewaySupportEnabled,
		networkPolicy:    networkPolicySupportEnabled,
		service:          serviceSupportEnabled,
		httpRoute:        httpRouteSupportEnabled,
		httpHeaders:      httpHeadersEnabled,
		headersNamespace: headersNamespace(cidrSource),
		leaderElection:   enableLeaderElection,
		// Resolved like controller-runtime does for the lease, so the preflight checks the
		// namespace the lease really lives in (the chart grants it with a namespaced Role).
		leaderElectionNamespace: resolveLeaderElectionNamespace(enableLeaderElection, leaderElectionNamespace),
	}
	warnIfNoDestination(features)
	checkRBAC(restConfig, requiredPermissions(features, l4Writers, l7Writers))

	mgrOptions := ctrl.Options{
		Scheme: scheme,
		Metrics: metricsserver.Options{
			BindAddress: metricsAddr,
		},
		HealthProbeBindAddress:  healthProbeAddr,
		LeaderElection:          enableLeaderElection,
		LeaderElectionNamespace: leaderElectionNamespace,
		LeaderElectionID:        leaderElectionID,
	}
	byObject := map[client.Object]cache.ByObject{}
	var httpRouteSelector labels.Selector
	if httpRouteSupportEnabled && httpRouteLabelSelector != "" {
		selector, err := labels.Parse(httpRouteLabelSelector)
		if err != nil {
			setupLog.Fatal(err, "invalid --httproute-label-selector")
		}
		httpRouteSelector = selector
		byObject[&gatewayApiv1.HTTPRoute{}] = cache.ByObject{Label: selector}
		setupLog.Infof("HTTPRoute informer cache restricted to label selector: %s", httpRouteLabelSelector)
	}
	if httpHeadersEnabled && secretLabelSelector != "" {
		selector, err := labels.Parse(secretLabelSelector)
		if err != nil {
			setupLog.Fatal(err, "invalid --secret-label-selector")
		}
		byObject[&corev1.Secret{}] = headersCache(selector, cidrSource)
		byObject[&corev1.ConfigMap{}] = headersCache(selector, cidrSource)
		setupLog.Infof("Secret/ConfigMap informer cache restricted to label selector %s, namespace %q (empty: all)", secretLabelSelector, headersNamespace(cidrSource))
	}
	if len(byObject) > 0 {
		mgrOptions.Cache = cache.Options{ByObject: byObject}
	}
	mgr, err := ctrl.NewManager(restConfig, mgrOptions)
	if err != nil {
		setupLog.Fatal(err, "unable to start manager")
	}
	// Liveness and readiness only say the process serves requests; they don't check that the
	// reconcile workers make progress.
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Fatal(err, "unable to set up health check")
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Fatal(err, "unable to set up ready check")
	}

	if err = controllers.SetupControllersWithManager(mgr, controllers.SetupOptions{
		IngressEnabled:          ingressSupportEnabled,
		IngressNginxControllers: ingressNginxControllers,
		GatewayEnabled:          gatewaySupportEnabled,
		NetworkPolicyEnabled:    networkPolicySupportEnabled,
		ServiceEnabled:          serviceSupportEnabled,
		HTTPRouteEnabled:        httpRouteSupportEnabled,
		HTTPHeadersEnabled:      httpHeadersEnabled,
		AnnotationPrefix:        annotationPrefix,
		CIDRSource:              cidrSource,
		HTTPRouteSelector:       httpRouteSelector,
		IstioWriterDisabled:     !istioWriterEnabled,
		TraefikWriterDisabled:   !traefikWriterEnabled,
	}); err != nil {
		setupLog.Fatal(err, "unable to setup controllers")
	}

	// +kubebuilder:scaffold:builder
	setupLog.Info("starting manager")
	if err := mgr.Start(ctx); err != nil {
		setupLog.Fatal(err, "problem running manager")
	}
}

// stringListFlag is a flag that can be repeated and also accepts comma-separated values.
type stringListFlag []string

func (f *stringListFlag) String() string { return strings.Join(*f, ",") }

func (f *stringListFlag) Set(value string) error {
	for _, part := range strings.Split(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			*f = append(*f, part)
		}
	}
	return nil
}

// rbacFeatures are the enabled features whose permissions the RBAC preflight checks.
type rbacFeatures struct {
	ingress, gateway, networkPolicy, service, httpRoute, httpHeaders, leaderElection bool
	// leaderElectionNamespace is where the lease and the leader election Events are written.
	leaderElectionNamespace string
	// headersNamespace is the only namespace Secrets and ConfigMaps are read from for headersFrom.
	// Empty: every namespace (--namespaced-cidrs-headers-enabled).
	headersNamespace string
}

// headersNamespace returns the only namespace the controller reads Secrets and ConfigMaps from:
// the ClusterCIDRs headers namespace, or "" (every namespace) when namespaced CIDRs may use
// headersFrom too.
func headersNamespace(o controllers.CIDRSourceOptions) string {
	if o.NamespacedHeadersEnabled {
		return ""
	}
	return o.ClusterHeadersNamespace
}

// headersCache restricts the cache of Secrets or ConfigMaps to the labelled ones, and to the
// headers namespace when only ClusterCIDRs may use headersFrom. A headers namespace is only
// missing outside a cluster without --cluster-cidrs-headers-namespace: no object can use
// headersFrom then, and the cache isn't restricted by namespace.
func headersCache(selector labels.Selector, o controllers.CIDRSourceOptions) cache.ByObject {
	byObject := cache.ByObject{Label: selector}
	if !o.NamespacedHeadersEnabled && o.ClusterHeadersNamespace != "" {
		byObject.Namespaces = map[string]cache.Config{o.ClusterHeadersNamespace: {}}
	}
	return byObject
}

// validateHTTPHeaders refuses --http-headers-enabled without an origin allowlist: header values
// only go to listed hosts, not to any host the author of a CIDRs object picks.
func validateHTTPHeaders(enabled bool, allowlist []string) error {
	if enabled && len(allowlist) == 0 {
		return errors.New("--http-headers-enabled requires --cidr-source-allowlist (header values only go to listed origins)")
	}
	return nil
}

// defaultSecretLabelSelector returns the label selector of the Secrets and ConfigMaps the controller
// may read for headersFrom: the flag value, or <annotation-prefix>/cidr-header-source=true. It is
// never empty while headers are on: the controller reads through its cache, so only labelled
// Secrets and ConfigMaps can be read at all.
func defaultSecretLabelSelector(httpHeadersEnabled bool, flagValue, annotationPrefix string) string {
	if !httpHeadersEnabled {
		return ""
	}
	if strings.TrimSpace(flagValue) != "" {
		return flagValue
	}
	return annotationPrefix + "/cidr-header-source=true"
}

// resolveClusterHeadersNamespace returns the namespace ClusterCIDRs may read headersFrom from: the
// flag value, or the controller's own namespace when it runs in a cluster. Without either, a
// ClusterCIDRs can't use headersFrom. While headers are off it is empty whatever the flag says, so
// the startup log doesn't show a restriction for a feature that is off.
func resolveClusterHeadersNamespace(httpHeadersEnabled bool, flagValue string) string {
	if !httpHeadersEnabled {
		return ""
	}
	if flagValue != "" {
		return flagValue
	}
	ns, ok := readInClusterNamespace()
	if !ok {
		setupLog.Warn("ClusterCIDRs can't use headersFrom: not running in a cluster and no --cluster-cidrs-headers-namespace is set")
	}
	return ns
}

// warnIfNoDestination warns at startup when every kind the controller writes allowlists to is
// disabled (the default): it then only reconciles CIDRs and ClusterCIDRs and allowlists nothing.
func warnIfNoDestination(f rbacFeatures) {
	if f.ingress || f.gateway || f.httpRoute || f.networkPolicy || f.service {
		return
	}
	setupLog.Warn("no allowlist destination is enabled, the controller only reconciles CIDRs and ClusterCIDRs and watches no Ingress, Gateway, HTTPRoute, NetworkPolicy or Service. Enable the ones you need: --ingress-support-enabled, --gateway-support-enabled, --httproute-support-enabled, --networkpolicy-support-enabled, --service-support-enabled")
}

// leaderElectionID is the name of the Lease the replicas compete for with --enable-leader-election.
// It must be a valid object name: the scaffolded "c72663fe.github.com/adevinta/..." contained '/',
// which client-go refuses, so no replica could ever take the lease and none reconciled.
const leaderElectionID = "c72663fe.ipam.adevinta.com"

// inClusterNamespaceFile holds the pod's namespace (the ServiceAccount token mount).
var inClusterNamespaceFile = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"

// readInClusterNamespace returns the pod's own namespace, and false when not running in a cluster.
func readInClusterNamespace() (string, bool) {
	ns, err := os.ReadFile(inClusterNamespaceFile)
	if err != nil || strings.TrimSpace(string(ns)) == "" {
		return "", false
	}
	return strings.TrimSpace(string(ns)), true
}

// resolveLeaderElectionNamespace returns the flag value, or, like controller-runtime, the pod's own
// namespace when running in a cluster. Without either, leader election can't start: the manager
// would fail later with a less clear message, so stop here.
func resolveLeaderElectionNamespace(enabled bool, flagValue string) string {
	if !enabled || flagValue != "" {
		return flagValue
	}
	ns, ok := readInClusterNamespace()
	if !ok {
		setupLog.Fatal(errors.New("--enable-leader-election needs --leader-election-namespace when not running in a cluster"), "RBAC preflight failed")
	}
	return ns
}

// watched is what a resource the controller reads through its cache needs: the informer lists and
// watches it, and gets go to the cache.
func watched(group string, resources ...string) []writers.Permission {
	var perms []writers.Permission
	for _, r := range resources {
		perms = append(perms, writers.Permissions(group, r, "get", "list", "watch")...)
	}
	return perms
}

// requiredPermissions lists every permission the enabled features use, so a ClusterRole that
// lacks one stops the controller at startup with a clear message instead of failing later (caches
// that never sync, forbidden writes).
func requiredPermissions(f rbacFeatures, l4Writers writers.L4WriterRegistry, l7Writers writers.L7WriterRegistry) []writers.Permission {
	perms := watched("ipam.adevinta.com", "cidrs", "clustercidrs")
	perms = append(perms,
		writers.Permission{Group: "ipam.adevinta.com", Resource: "cidrs", Subresource: "status", Verb: "update"},
		writers.Permission{Group: "ipam.adevinta.com", Resource: "clustercidrs", Subresource: "status", Verb: "update"},
	)
	// Events for missing CIDRs objects, written by the resolver's event recorder (no reads).
	perms = append(perms, writers.Permissions("events.k8s.io", "events", "create", "patch")...)
	if f.httpHeaders {
		// In the headers namespace only, unless namespaced CIDRs may use headersFrom too.
		for _, p := range watched("", "secrets", "configmaps") {
			p.Namespace = f.headersNamespace
			perms = append(perms, p)
		}
	}
	if f.leaderElection {
		// The lease, and the Events leader election records with the core Events API, live in one
		// namespace only.
		for _, p := range append(writers.Permissions("coordination.k8s.io", "leases", "get", "create", "update"),
			writers.Permissions("", "events", "create", "patch")...) {
			p.Namespace = f.leaderElectionNamespace
			perms = append(perms, p)
		}
	}
	if f.ingress {
		perms = append(perms, watched("networking.k8s.io", "ingresses")...)
		perms = append(perms, writers.Permissions("networking.k8s.io", "ingresses", "update")...)
		// The class of each Ingress, read uncached per reconcile: a cached read would start an
		// informer for it. The default class is found with a list over the is-default-class label.
		perms = append(perms, writers.Permissions("networking.k8s.io", "ingressclasses", "get", "list")...)
	}
	if f.gateway {
		perms = append(perms, watched("gateway.networking.k8s.io", "gateways", "gatewayclasses")...)
		for _, w := range l4Writers {
			if pp, ok := w.(writers.PermissionProvider); ok {
				perms = append(perms, pp.RequiredPermissions()...)
			}
		}
	}
	if f.httpRoute {
		// Namespaces: their labels, for the Gateways' allowedRoutes namespace selectors (metadata only).
		perms = append(perms, watched("gateway.networking.k8s.io", "httproutes", "gateways", "gatewayclasses")...)
		perms = append(perms, watched("", "namespaces")...)
		for _, w := range l7Writers {
			if pp, ok := w.(writers.PermissionProvider); ok {
				perms = append(perms, pp.RequiredPermissions()...)
			}
		}
	}
	if f.networkPolicy {
		perms = append(perms, watched("networking.k8s.io", "networkpolicies")...)
		perms = append(perms, writers.Permissions("networking.k8s.io", "networkpolicies", "update")...)
	}
	if f.service {
		perms = append(perms, watched("", "services")...)
		perms = append(perms, writers.Permissions("", "services", "update")...)
	}
	return perms
}

func checkRBAC(restConfig *rest.Config, perms []writers.Permission) {
	cs := kubernetes.NewForConfigOrDie(restConfig)

	// Deduplicate before checking.
	seen := map[writers.Permission]struct{}{}
	for _, p := range perms {
		if _, already := seen[p]; already {
			continue
		}
		seen[p] = struct{}{}

		resource := p.Resource
		if p.Subresource != "" {
			resource += "/" + p.Subresource
		}
		if p.Namespace != "" {
			resource += " in namespace " + p.Namespace
		}
		sar := &authorizationv1.SelfSubjectAccessReview{
			Spec: authorizationv1.SelfSubjectAccessReviewSpec{
				ResourceAttributes: &authorizationv1.ResourceAttributes{
					Verb:        p.Verb,
					Group:       p.Group,
					Resource:    p.Resource,
					Subresource: p.Subresource,
					Namespace:   p.Namespace,
				},
			},
		}
		result, err := cs.AuthorizationV1().SelfSubjectAccessReviews().Create(
			context.Background(), sar, metav1.CreateOptions{},
		)
		if err != nil {
			setupLog.Fatal(fmt.Errorf("RBAC preflight: cannot check %s %s/%s: %w", p.Verb, p.Group, resource, err), "preflight failed")
		}
		if !result.Status.Allowed {
			setupLog.Fatal(fmt.Errorf("missing permission: cannot %s %s/%s — fix ClusterRole and redeploy", p.Verb, p.Group, resource), "RBAC preflight failed")
		}
	}
}

// setLogLevel sets the level of the controller's logger, which controller-runtime logs through too.
// An unknown name is refused and leaves the level unchanged.
func setLogLevel(name string) error {
	level := log.DefaultLogger.GetLevel()
	if err := level.UnmarshalText([]byte(name)); err != nil {
		return fmt.Errorf("unknown log level %q, use panic, fatal, error, warn, info, debug or trace", name)
	}
	log.DefaultLogger.SetLevel(level)
	return nil
}

package controllers

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	netv1 "k8s.io/api/networking/v1"
	apivalidation "k8s.io/apimachinery/pkg/api/validation"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	log "github.com/adevinta/go-log-toolkit"
	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
	"github.com/adevinta/ingress-allowlisting-controller/pkg/controllers/writers"
	"github.com/adevinta/ingress-allowlisting-controller/pkg/resolvers"

	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
)

// IngressReconciler reconciles a Ingress object
type IngressReconciler struct {
	client.Client
	Scheme       *runtime.Scheme
	CidrResolver resolvers.CidrResolver
	// APIReader reads IngressClasses uncached: the class is resolved on each reconcile, and a
	// cached read would start an informer for it.
	APIReader client.Reader
	// NginxControllers are extra spec.controller values of IngressClasses that ingress-nginx serves
	// (--ingress-nginx-controllers), for an install that isNginxClass doesn't recognize by itself.
	NginxControllers []string
}

// ingress-nginx is recognized from its IngressClass without configuration: its controller value
// starts with nginxControllerPrefix (the default k8s.io/ingress-nginx, and the usual
// k8s.io/ingress-nginx-<name> of a second install), or ingress-nginx's Helm chart and manifests
// labelled it nginxNameLabel=ingress-nginx, whatever controller value the install chose. The
// k8s.io domain belongs to the Kubernetes project: F5's NGINX Ingress Controller
// (nginx.org/ingress-controller), which ignores the whitelist annotation, doesn't match.
const (
	nginxControllerPrefix = "k8s.io/ingress-nginx"
	nginxNameLabel        = "app.kubernetes.io/name"
	nginxName             = "ingress-nginx"
	// nginxLegacyClass is ingress-nginx's default --ingress-class: the only legacy
	// kubernetes.io/ingress.class value taken as ingress-nginx when no IngressClass of that name
	// exists, as there is nothing else to read then.
	nginxLegacyClass = "nginx"
	// ingressDefaultClassAnnotation marks the default IngressClass. It is an annotation, not a
	// label: a label lookup finds nothing, and every class-less Ingress then counts as nginx.
	ingressDefaultClassAnnotation = "ingressclass.kubernetes.io/is-default-class"
)

// +kubebuilder:rbac:groups=networking.k8s.io,resources=ingresses,verbs=get;list;watch;update
// +kubebuilder:rbac:groups=networking.k8s.io,resources=ingressclasses,verbs=get;list

func (r *IngressReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := log.DefaultLogger.WithContext(ctx).WithField("ingress", req.NamespacedName)

	var ingressMetadata metav1.ObjectMeta

	netV1Ingress := netv1.Ingress{}

	if err := r.Get(ctx, req.NamespacedName, &netV1Ingress); err != nil {
		if client.IgnoreNotFound(err) != nil {
			return ctrl.Result{}, err
		}
		// Deleted: no reconcile would update its metrics series any more.
		resolvers.ForgetObject(req.Namespace, "Ingress", req.Name)
		return ctrl.Result{}, nil
	}
	ingressMetadata = netV1Ingress.ObjectMeta

	if !ingressMetadata.DeletionTimestamp.IsZero() { // ingress being deleted
		return ctrl.Result{}, nil
	}

	// Only for an Ingress with an allowlist annotation: the others are no concern of this
	// controller, and checking them would warn on every Ingress of another controller in the
	// cluster, with an API read each. Without one, reconcileIngress returns below.
	isNginx := true
	if hasAllowlistAnnotation(r.CidrResolver.AnnotationPrefix, &netV1Ingress) {
		var err error
		if isNginx, err = r.servedByNginx(ctx, &netV1Ingress); err != nil {
			return ctrl.Result{}, err
		}
	}
	if !isNginx {
		// Another controller serves this Ingress (ALB, Traefik, …) and ignores the nginx whitelist
		// annotation: writing it would make the Ingress look allowlisted while it is served to
		// every client. Left as it is, with an Event on the Ingress, like the Gateway reconciler
		// reports a controller without a writer.
		msg := "allowlist not applied: this Ingress is not served by ingress-nginx, whose whitelist annotation this controller writes; its controller would ignore it. If ingress-nginx does serve its class, add the class's spec.controller to --ingress-nginx-controllers"
		log.Warnf("Ingress %s: %s", ingressMetadata.GetName(), msg)
		r.CidrResolver.WarningEvent(&netV1Ingress, writers.AllowlistNotAppliedReason, "UpdateIngress", msg)
		return ctrl.Result{}, nil
	}

	const whitelistAnnotation = "nginx.ingress.kubernetes.io/whitelist-source-range"
	originalWhitelist := netV1Ingress.Annotations[whitelistAnnotation]

	updatedIngress, err := r.reconcileIngress(ctx, netV1Ingress)
	if err != nil {
		if errors.Is(err, resolvers.ErrAnnotationNotFound) {
			return ctrl.Result{}, nil
		}
		if errors.Is(err, resolvers.ErrAllowlistTooLarge) {
			// The resolver logged it and recorded an Event. A retry can't fix it, only editing the
			// annotation or the CIDRs objects can, which reconciles it again: left as it is.
			return ctrl.Result{}, nil
		}
		log.Error(err, "Error creating or updating allowlist")
		return ctrl.Result{}, err
	}

	if originalWhitelist == updatedIngress.Annotations[whitelistAnnotation] {
		return ctrl.Result{}, nil
	}

	if err := apivalidation.ValidateAnnotationsSize(updatedIngress.Annotations); err != nil {
		// The API server would refuse the update, and every retry the same way: the Ingress keeps
		// its last allowlist, and its owner is told why. Editing the annotation or the CIDRs
		// objects reconciles it again. An Ingress without one yet would stay open, so it gets the
		// deny-all address instead.
		size := len(updatedIngress.Annotations[whitelistAnnotation])
		if originalWhitelist != "" {
			msg := fmt.Sprintf("allowlist not updated, it keeps its last CIDRs: the %s annotation would be %d bytes, more than all annotations of an object may have together (%v). Name fewer or smaller CIDRs objects",
				whitelistAnnotation, size, err)
			log.Warnf("Ingress %s: %s", ingressMetadata.GetName(), msg)
			r.CidrResolver.WarningEvent(&netV1Ingress, resolvers.AllowlistTooLargeReason, "UpdateIngress", msg)
			return ctrl.Result{}, nil
		}
		msg := fmt.Sprintf("allowlist denies every client: the %s annotation would be %d bytes, more than all annotations of an object may have together (%v), and it has no allowlist yet to keep. Name fewer or smaller CIDRs objects",
			whitelistAnnotation, size, err)
		log.Warnf("Ingress %s: %s", ingressMetadata.GetName(), msg)
		r.CidrResolver.WarningEvent(&netV1Ingress, resolvers.AllowlistTooLargeReason, "UpdateIngress", msg)
		updatedIngress.Annotations[whitelistAnnotation] = resolvers.DenyAllCIDR
	}

	log.Infof("Ingress %s allowlist changed; updating whitelist-source-range...", ingressMetadata.GetName())

	netV1Ingress.Annotations = updatedIngress.Annotations
	if err := r.Client.Update(ctx, &netV1Ingress); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	return ctrl.Result{}, nil
}

func (r *IngressReconciler) reconcileIngress(ctx context.Context, ingressMeta netv1.Ingress) (netv1.Ingress, error) {
	hasAllowlist := ingressMeta.Annotations["nginx.ingress.kubernetes.io/whitelist-source-range"] != ""
	ctx = resolvers.WithAllowlistExists(ctx, func(context.Context) (bool, error) { return hasAllowlist, nil })
	allowedIps, err := r.CidrResolver.GetCidrsFromObject(ctx, &ingressMeta)
	if errors.Is(err, resolvers.ErrAnnotationNotFound) {
		return ingressMeta, err
	}
	if err != nil {
		return netv1.Ingress{}, err
	}

	ipCsv := strings.Join(allowedIps, ",")
	ingressMeta.Annotations["nginx.ingress.kubernetes.io/whitelist-source-range"] = ipCsv
	return ingressMeta, nil
}

// servedByNginx reports whether ingress is served by ingress-nginx, from its IngressClass: the
// class name from spec.ingressClassName, the legacy kubernetes.io/ingress.class annotation, or the
// one default class, which isNginxClass then judges. False says another controller serves it; the
// whitelist annotation is theirs to ignore.
//
// A class named by the legacy annotation without an IngressClass object has only its name to go
// by: it is ingress-nginx only when it is nginxLegacyClass, so "alb", "gce" or "traefik" there is
// another controller. Otherwise undetermined — no class is given and none is the default, or
// spec.ingressClassName names a class that doesn't exist — counts as nginx, today's behaviour, so
// real nginx setups there get no Event noise. The reads go through APIReader (uncached, one GET or
// LIST per reconcile): a cached read would start an IngressClass informer.
func (r *IngressReconciler) servedByNginx(ctx context.Context, ingress *netv1.Ingress) (bool, error) {
	if r.APIReader == nil {
		// Not wired (in production SetupControllersWithManager always does): the class isn't
		// determinable, today's behaviour.
		return true, nil
	}
	className := ""
	legacy := false
	if ingress.Spec.IngressClassName != nil && *ingress.Spec.IngressClassName != "" {
		className = *ingress.Spec.IngressClassName
	} else if value := ingress.Annotations["kubernetes.io/ingress.class"]; value != "" {
		className, legacy = value, true
	} else {
		classes := &netv1.IngressClassList{}
		if err := r.APIReader.List(ctx, classes); err != nil {
			return false, err
		}
		// The default class is marked with an annotation, not a label: filtered here.
		var defaults []*netv1.IngressClass
		for i := range classes.Items {
			if classes.Items[i].Annotations[ingressDefaultClassAnnotation] == "true" {
				defaults = append(defaults, &classes.Items[i])
			}
		}
		if len(defaults) != 1 {
			return true, nil // none or several: the class isn't determinable
		}
		return r.isNginxClass(defaults[0]), nil
	}
	class := &netv1.IngressClass{}
	if err := r.APIReader.Get(ctx, client.ObjectKey{Name: className}, class); err != nil {
		if client.IgnoreNotFound(err) != nil {
			return false, err
		}
		if legacy {
			return className == nginxLegacyClass, nil
		}
		return true, nil // spec.ingressClassName names a class that doesn't exist: undetermined
	}
	return r.isNginxClass(class), nil
}

// isNginxClass reports whether ingress-nginx serves class: by its controller value or its label
// (see nginxControllerPrefix), or a controller value listed in NginxControllers.
func (r *IngressReconciler) isNginxClass(class *netv1.IngressClass) bool {
	return strings.HasPrefix(class.Spec.Controller, nginxControllerPrefix) ||
		class.Labels[nginxNameLabel] == nginxName ||
		slices.Contains(r.NginxControllers, class.Spec.Controller)
}

// +kubebuilder:rbac:groups=ipam.adevinta.com,resources=cidrs,verbs=get;list;watch
// +kubebuilder:rbac:groups=ipam.adevinta.com,resources=clustercidrs,verbs=get;list;watch

func (r *IngressReconciler) SetupWithManager(mgr ctrl.Manager, namePrefix string) error {
	var ing client.Object = &netv1.Ingress{}

	build := ctrl.NewControllerManagedBy(mgr).For(ing, builder.WithPredicates(logAnnotationRemoval("Ingress", r.CidrResolver.AnnotationPrefix)))
	if namePrefix != "" {
		build = build.Named(namePrefix + "-ingress")
	}
	build = build.Watches(&ipamv1alpha1.CIDRs{}, handler.EnqueueRequestsFromMapFunc(newIngressesFromCIDRFuncMap(r.Client, r.CidrResolver.Annotation())))
	build = build.Watches(&ipamv1alpha1.ClusterCIDRs{}, handler.EnqueueRequestsFromMapFunc(newIngressesFromCIDRFuncMap(r.Client, r.CidrResolver.ClusterAnnotation())))
	return build.Complete(r)
}

func newIngressesFromCIDRFuncMap(c client.Client, annotation string) handler.MapFunc {
	return newObjectsFromCIDRFuncMap(c, func() client.ObjectList { return &netv1.IngressList{} }, annotation)
}

package controllers

import (
	"context"
	"errors"
	"fmt"
	"strings"

	netv1 "k8s.io/api/networking/v1"
	apivalidation "k8s.io/apimachinery/pkg/api/validation"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	log "github.com/adevinta/go-log-toolkit"
	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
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
}

// +kubebuilder:rbac:groups=networking.k8s.io,resources=ingresses,verbs=get;list;watch;update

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

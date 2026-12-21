package controllers

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	corev1 "k8s.io/api/core/v1"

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

type ServiceReconciler struct {
	client.Client
	Scheme       *runtime.Scheme
	CidrResolver resolvers.CidrResolver
}

// +kubebuilder:rbac:groups="",resources=services,verbs=get;list;watch;update

func (r *ServiceReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := log.DefaultLogger.WithContext(ctx).WithField("service", req.NamespacedName)

	service := corev1.Service{}

	if err := r.Get(ctx, req.NamespacedName, &service); err != nil {
		if client.IgnoreNotFound(err) != nil {
			return ctrl.Result{}, err
		}
		// Deleted: no reconcile would update its metrics series any more.
		resolvers.ForgetObject(req.Namespace, "Service", req.Name)
		return ctrl.Result{}, nil
	}

	if !service.ObjectMeta.DeletionTimestamp.IsZero() { // service being deleted
		return ctrl.Result{}, nil
	}

	// A Service generated for a Gateway is the Gateway's infrastructure, and Istio copies the
	// Gateway's annotations onto it. Its allowlist is the Gateway's and its HTTPRoutes'
	// AuthorizationPolicies, which add up. loadBalancerSourceRanges would apply first, at the load
	// balancer, and drop every CIDR an HTTPRoute allows beyond the Gateway's.
	if gateway := gatewayOwnerName(&service); gateway != "" {
		log.Debugf("Service %s/%s belongs to Gateway %s: not managed, its allowlist is the Gateway's", service.Namespace, service.Name, gateway)
		resolvers.ForgetObject(service.Namespace, "Service", service.Name)
		return ctrl.Result{}, nil
	}

	updatedService, err := r.reconcileService(ctx, service)
	if err != nil {
		if errors.Is(err, resolvers.ErrAnnotationNotFound) {
			return ctrl.Result{}, nil
		}
		if errors.Is(err, resolvers.ErrAllowlistTooLarge) {
			// The resolver logged it and recorded an Event. A retry can't fix it, only editing the
			// annotation or the CIDRs objects can, which reconciles it again: left as it is.
			return ctrl.Result{}, nil
		}
		log.Error(err, "Error creating or updating service")
		return ctrl.Result{}, err
	}

	// Skip the Update (and its self-triggered reconcile) when the resolved
	// allowlist already matches what is on the object. This is what keeps a
	// single change from turning into a reconcile loop.
	if reflect.DeepEqual(service.Spec.LoadBalancerSourceRanges, updatedService.Spec.LoadBalancerSourceRanges) {
		return ctrl.Result{}, nil
	}

	log.Infof("Service %s allowlist changed; updating loadBalancerSourceRanges...", service.GetName())

	service = updatedService
	if err := r.Client.Update(ctx, &service); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	return ctrl.Result{}, nil
}

func (r *ServiceReconciler) reconcileService(ctx context.Context, service corev1.Service) (corev1.Service, error) {
	log := log.DefaultLogger.WithContext(ctx)

	// loadBalancerSourceRanges is only valid for type=LoadBalancer Services; the API
	// server rejects it on any other type. Skip other types before resolving CIDRs, so a
	// non-LoadBalancer Service never emits a not-found Event or sets the missing-CIDRs
	// metric for something we don't manage. The watch has no annotation filter, so every
	// non-LoadBalancer Service in the cluster reaches this; the Event is only for an
	// annotated one, whose owner expects an allowlist and sees none.
	if service.Spec.Type != corev1.ServiceTypeLoadBalancer {
		if hasAllowlistAnnotation(r.CidrResolver.AnnotationPrefix, &service) {
			msg := fmt.Sprintf("allowlist not applied: the Service is of type %s, and loadBalancerSourceRanges exists only on type LoadBalancer", service.Spec.Type)
			log.Warnf("Service %s/%s: %s", service.GetNamespace(), service.GetName(), msg)
			r.CidrResolver.WarningEvent(&service, writers.AllowlistNotAppliedReason, "UpdateService", msg)
		} else {
			log.Debugf("Service %s/%s is not of type LoadBalancer (%s); skipping loadBalancerSourceRanges", service.GetNamespace(), service.GetName(), service.Spec.Type)
		}
		return service, nil
	}

	hasAllowlist := len(service.Spec.LoadBalancerSourceRanges) > 0
	ctx = resolvers.WithAllowlistExists(ctx, func(context.Context) (bool, error) { return hasAllowlist, nil })
	cidrs, err := r.CidrResolver.GetCidrsFromObject(ctx, &service)
	if errors.Is(err, resolvers.ErrAnnotationNotFound) {
		return service, err
	}
	if err != nil {
		return corev1.Service{}, err
	}

	service.Spec.LoadBalancerSourceRanges = cidrs

	return service, nil
}

// +kubebuilder:rbac:groups=ipam.adevinta.com,resources=cidrs;clustercidrs,verbs=get;list;watch

func (r *ServiceReconciler) SetupWithManager(mgr ctrl.Manager, namePrefix string) error {
	build := ctrl.NewControllerManagedBy(mgr).
		For(&corev1.Service{}, builder.WithPredicates(logAnnotationRemoval("Service", r.CidrResolver.AnnotationPrefix))).
		Watches(
			&ipamv1alpha1.CIDRs{},
			handler.EnqueueRequestsFromMapFunc(newServicesFromCIDRFuncMap(r.Client, r.CidrResolver.Annotation()))).
		Watches(
			&ipamv1alpha1.ClusterCIDRs{},
			handler.EnqueueRequestsFromMapFunc(newServicesFromCIDRFuncMap(r.Client, r.CidrResolver.ClusterAnnotation())))
	if namePrefix != "" {
		build = build.Named(namePrefix + "-service")
	}
	return build.Complete(r)
}

func newServicesFromCIDRFuncMap(c client.Client, annotation string) handler.MapFunc {
	return newObjectsFromCIDRFuncMap(c, func() client.ObjectList { return &corev1.ServiceList{} }, annotation)
}

package controllers

import (
	"context"
	"errors"
	"fmt"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"

	istiosecurityv1 "istio.io/client-go/pkg/apis/security/v1"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	log "github.com/adevinta/go-log-toolkit"
	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
	"github.com/adevinta/ingress-allowlisting-controller/pkg/controllers/writers"
	"github.com/adevinta/ingress-allowlisting-controller/pkg/resolvers"
)

type GatewayAllowlistingReconciler struct {
	client.Client
	Scheme       *runtime.Scheme
	CidrResolver resolvers.CidrResolver
	L4Writers    writers.L4WriterRegistry
}

// +kubebuilder:rbac:groups=ipam.adevinta.com,resources=cidrs,verbs=get;list;watch
// +kubebuilder:rbac:groups=ipam.adevinta.com,resources=clustercidrs,verbs=get;list;watch
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=gateways,verbs=get;list;watch
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=gatewayclasses,verbs=get;list;watch
// +kubebuilder:rbac:groups=security.istio.io,resources=authorizationpolicies,verbs=get;list;watch;create;update;delete

func (r *GatewayAllowlistingReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := log.DefaultLogger.WithContext(ctx).WithField("gateway", req.NamespacedName)
	gateway := gatewayApiv1.Gateway{}
	if err := r.Get(ctx, req.NamespacedName, &gateway); err != nil {
		if client.IgnoreNotFound(err) != nil {
			return ctrl.Result{}, err
		}
		// Deleted: no reconcile would update its metrics series any more.
		resolvers.ForgetObject(req.Namespace, "Gateway", req.Name)
		return ctrl.Result{}, nil
	}
	if !gateway.DeletionTimestamp.IsZero() {
		// Being deleted (finalizers, foreground deletion): its policy has the Gateway as owner, so
		// the garbage collector removes it. Writing it again would only fight the collector.
		log.Debugf("Gateway %s is being deleted, nothing to write", gateway.GetName())
		return ctrl.Result{}, nil
	}
	log.Debugf("Gateway %s being reconciled. Creating/updating writers...", gateway.GetName())

	// Resolve GatewayClass and writer first — needed for both apply and delete paths.
	gwClass := &gatewayApiv1.GatewayClass{}
	if err := r.Get(ctx, types.NamespacedName{Name: string(gateway.Spec.GatewayClassName)}, gwClass); err != nil {
		if client.IgnoreNotFound(err) != nil {
			return ctrl.Result{}, err
		}
		// The class is missing: deleted, or a restore or a controller restart before it is back.
		// Deleting the policy would open the Gateway for as long as the class is gone: it keeps
		// its last state. Nothing deletes it while the class is missing; a policy for a Gateway
		// that no controller serves does nothing, and deleting the Gateway deletes it.
		log.Warnf("GatewayClass %s of gateway %s not found: the allowlist policy keeps its last state", gateway.Spec.GatewayClassName, gateway.Name)
		notApplied(ctx, r.CidrResolver, "Gateway", &gateway, fmt.Sprintf("GatewayClass %s not found: the allowlist policy keeps its last state", gateway.Spec.GatewayClassName))
		return ctrl.Result{}, nil
	}

	writer, ok := r.L4Writers[string(gwClass.Spec.ControllerName)]
	if !ok {
		notApplied(ctx, r.CidrResolver, "Gateway", &gateway, fmt.Sprintf(
			"Gateway-level allowlisting is not supported for controller %s (GatewayClass %s); annotate its HTTPRoutes instead",
			gwClass.Spec.ControllerName, gwClass.Name))
		return ctrl.Result{}, nil
	}

	var allowedIps []string
	var err error
	exists := func(ctx context.Context) (bool, error) {
		reader, ok := writer.(writers.L4PolicyReader)
		if !ok {
			return true, nil // can't tell: keep what there is
		}
		return reader.HasPolicy(ctx, &gateway)
	}
	allowedIps, err = r.CidrResolver.GetCidrsFromObject(resolvers.WithAllowlistExists(ctx, exists), &gateway)
	if errors.Is(err, resolvers.ErrAnnotationNotFound) {
		// Annotation removed — delete any previously created L4 AP.
		if err := writer.Delete(ctx, &gateway); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, nil
	}
	if errors.Is(err, resolvers.ErrAllowlistTooLarge) {
		// Logged, with an Event, by the resolver; the policy keeps its last CIDRs (see there).
		return ctrl.Result{}, nil
	}
	if err != nil {
		return ctrl.Result{}, err
	}

	if err := notManaged(ctx, r.CidrResolver, "Gateway", &gateway, writer.Apply(ctx, r.Scheme, &gateway, allowedIps)); err != nil {
		return ctrl.Result{}, err
	}
	log.Debugf("AuthorizationPolicy created/updated for gateway %s", gateway.GetName())

	return ctrl.Result{}, nil
}

// l4OwnedTypes are the types the Gateway controller watches as its own, so it repairs a policy
// someone deleted or changed: those of its writers. The writers exist only for the CRDs installed
// (BuildWriterRegistries), so the CRDs are checked in one place and writers and watches always match.
func l4OwnedTypes(l4 writers.L4WriterRegistry) []client.Object {
	var owned []client.Object
	if _, ok := l4[writers.IstioControllerName]; ok {
		owned = append(owned, &istiosecurityv1.AuthorizationPolicy{})
	}
	return owned
}

func (r *GatewayAllowlistingReconciler) SetupWithManager(mgr ctrl.Manager, namePrefix string) error {
	build := ctrl.NewControllerManagedBy(mgr).
		For(&gatewayApiv1.Gateway{})
	for _, owned := range l4OwnedTypes(r.L4Writers) {
		build = build.Owns(owned)
	}
	build = build.
		Watches(
			&ipamv1alpha1.CIDRs{},
			handler.EnqueueRequestsFromMapFunc(newGatewaysFromCIDRFuncMap(r.Client, r.CidrResolver.Annotation()))).
		Watches(
			&ipamv1alpha1.ClusterCIDRs{},
			handler.EnqueueRequestsFromMapFunc(newGatewaysFromCIDRFuncMap(r.Client, r.CidrResolver.ClusterAnnotation())))
	if namePrefix != "" {
		build = build.Named(namePrefix + "-gateway")
	}
	return build.Complete(r)
}

func newGatewaysFromCIDRFuncMap(c client.Client, annotation string) handler.MapFunc {
	return newObjectsFromCIDRFuncMap(c, func() client.ObjectList { return &gatewayApiv1.GatewayList{} }, annotation)
}

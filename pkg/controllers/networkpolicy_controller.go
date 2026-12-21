package controllers

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	netv1 "k8s.io/api/networking/v1"

	log "github.com/adevinta/go-log-toolkit"
	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
	"github.com/adevinta/ingress-allowlisting-controller/pkg/resolvers"

	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
)

type NetworkPolicyReconciler struct {
	client.Client
	Scheme       *runtime.Scheme
	CidrResolver resolvers.CidrResolver
}

var ErrMultipleRulesNotSupported = errors.New("networkpolicy with multiple egress or ingress rules is not supported")

// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;update

func (r *NetworkPolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := log.DefaultLogger.WithContext(ctx).WithField("networkpolicy", req.NamespacedName)

	networkpolicy := netv1.NetworkPolicy{}

	if err := r.Get(ctx, req.NamespacedName, &networkpolicy); err != nil {
		if client.IgnoreNotFound(err) != nil {
			return ctrl.Result{}, err
		}
		// Deleted: no reconcile would update its metrics series any more.
		resolvers.ForgetObject(req.Namespace, "NetworkPolicy", req.Name)
		return ctrl.Result{}, nil
	}
	if !networkpolicy.DeletionTimestamp.IsZero() { // np being deleted
		return ctrl.Result{}, nil
	}

	updatedNetworkPolicy, err := r.reconcileNetworkPolicy(ctx, networkpolicy)
	if err != nil {
		if errors.Is(err, resolvers.ErrAnnotationNotFound) {
			return ctrl.Result{}, nil
		}
		if errors.Is(err, resolvers.ErrAllowlistTooLarge) {
			// The resolver logged it and recorded an Event. A retry can't fix it, only editing the
			// annotation or the CIDRs objects can, which reconciles it again: left as it is.
			return ctrl.Result{}, nil
		}
		if errors.Is(err, ErrMultipleRulesNotSupported) {
			// A retry can't fix it, only editing the NetworkPolicy can, and that reconciles it again.
			// So no error (it would be retried forever and count as a controller error): a warning,
			// and a Warning Event on the object for whoever owns it.
			msg := fmt.Sprintf("has %d ingress and %d egress rules: the controller only manages a NetworkPolicy with at most one of each, left as it is. "+
				"Split it into NetworkPolicies of one rule each: they add up, so together they allow the same",
				len(networkpolicy.Spec.Ingress), len(networkpolicy.Spec.Egress))
			log.Warnf("NetworkPolicy %s/%s %s", networkpolicy.Namespace, networkpolicy.Name, msg)
			r.CidrResolver.WarningEvent(&networkpolicy, "MultipleRulesNotSupported", "UpdateNetworkPolicy", msg)
			return ctrl.Result{}, nil
		}
		log.Error(err, "Error creating or updating networkpolicy")
		return ctrl.Result{}, err
	}

	if reflect.DeepEqual(networkpolicy.Spec, updatedNetworkPolicy.Spec) {
		return ctrl.Result{}, nil
	}

	log.Infof("Networkpolicy %s allowlist changed; updating ipBlock rules...", networkpolicy.GetName())

	networkpolicy = updatedNetworkPolicy
	if err := r.Client.Update(ctx, &networkpolicy); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	return ctrl.Result{}, nil
}

// hasIPBlock reports whether a rule of the NetworkPolicy has an ipBlock peer: the allowlist the
// controller writes.
func hasIPBlock(np netv1.NetworkPolicy) bool {
	for _, rule := range np.Spec.Ingress {
		for _, peer := range rule.From {
			if peer.IPBlock != nil {
				return true
			}
		}
	}
	for _, rule := range np.Spec.Egress {
		for _, peer := range rule.To {
			if peer.IPBlock != nil {
				return true
			}
		}
	}
	return false
}

func (r *NetworkPolicyReconciler) reconcileNetworkPolicy(ctx context.Context, networkPolicy netv1.NetworkPolicy) (netv1.NetworkPolicy, error) {
	hasAllowlist := hasIPBlock(networkPolicy)
	ctx = resolvers.WithAllowlistExists(ctx, func(context.Context) (bool, error) { return hasAllowlist, nil })
	cidrs, err := r.CidrResolver.GetCidrsFromObject(ctx, &networkPolicy)
	if errors.Is(err, resolvers.ErrAnnotationNotFound) {
		return networkPolicy, err
	}
	if err != nil {
		return netv1.NetworkPolicy{}, err
	}
	if len(networkPolicy.Spec.Egress) > 1 || len(networkPolicy.Spec.Ingress) > 1 {
		return networkPolicy, ErrMultipleRulesNotSupported
	}

	var peers []netv1.NetworkPolicyPeer
	for _, cidr := range cidrs {
		block := netv1.IPBlock{CIDR: cidr}
		peers = append(peers, netv1.NetworkPolicyPeer{IPBlock: &block})
	}

	// policyTypes is yours to set (docs/networkpolicy.md): the controller writes one rule per type
	// it names. Without it, no rule is written here — on a real API server the object always has
	// policyTypes (defaulted to Ingress when unspecified), so an empty one only shows up in tests.
	policyTypes := networkPolicy.Spec.PolicyTypes

	// Preserve existing ports before recreating networkPolicy
	var existingEgressPorts []netv1.NetworkPolicyPort
	var existingIngressPorts []netv1.NetworkPolicyPort

	if len(networkPolicy.Spec.Egress) == 1 {
		existingEgressPorts = networkPolicy.Spec.Egress[0].Ports
	}

	if len(networkPolicy.Spec.Ingress) == 1 {
		existingIngressPorts = networkPolicy.Spec.Ingress[0].Ports
	}

	networkPolicy.Spec.PolicyTypes = policyTypes
	networkPolicy.Spec.Egress = nil
	networkPolicy.Spec.Ingress = nil

	for _, t := range policyTypes {
		switch t {
		case netv1.PolicyTypeEgress:
			networkPolicy.Spec.Egress = []netv1.NetworkPolicyEgressRule{
				{
					To:    peers,
					Ports: existingEgressPorts,
				},
			}
		case netv1.PolicyTypeIngress:
			networkPolicy.Spec.Ingress = []netv1.NetworkPolicyIngressRule{
				{
					From:  peers,
					Ports: existingIngressPorts,
				},
			}
		}
	}

	return networkPolicy, nil
}

// +kubebuilder:rbac:groups=ipam.adevinta.com,resources=cidrs;clustercidrs,verbs=get;list;watch

func (r *NetworkPolicyReconciler) SetupWithManager(mgr ctrl.Manager, namePrefix string) error {
	build := ctrl.NewControllerManagedBy(mgr).
		For(&netv1.NetworkPolicy{}, builder.WithPredicates(logAnnotationRemoval("NetworkPolicy", r.CidrResolver.AnnotationPrefix))).
		Watches(
			&ipamv1alpha1.CIDRs{},
			handler.EnqueueRequestsFromMapFunc(newNetworkPoliciesFromCIDRFuncMap(r.Client, r.CidrResolver.Annotation()))).
		Watches(
			&ipamv1alpha1.ClusterCIDRs{},
			handler.EnqueueRequestsFromMapFunc(newNetworkPoliciesFromCIDRFuncMap(r.Client, r.CidrResolver.ClusterAnnotation())))
	if namePrefix != "" {
		build = build.Named(namePrefix + "-networkpolicy")
	}
	return build.Complete(r)
}

func newNetworkPoliciesFromCIDRFuncMap(c client.Client, annotation string) handler.MapFunc {
	return newObjectsFromCIDRFuncMap(c, func() client.ObjectList { return &netv1.NetworkPolicyList{} }, annotation)
}

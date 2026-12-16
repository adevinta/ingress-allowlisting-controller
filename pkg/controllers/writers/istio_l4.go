package writers

import (
	"context"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	istioApiSecurityV1 "istio.io/api/security/v1"
	istioApiTypeV1beta1 "istio.io/api/type/v1beta1"
	istiosecurityv1 "istio.io/client-go/pkg/apis/security/v1"
)

// IstioL4Writer creates/deletes Istio AuthorizationPolicies for Gateway-level (L4) allowlisting.
type IstioL4Writer struct {
	client           client.Client
	managedBy        string
	annotationPrefix string
}

// NewIstioL4Writer returns a new IstioL4Writer. managedBy and annotationPrefix go into the
// ownership labels of the policies it creates (see ownership.go).
func NewIstioL4Writer(c client.Client, managedBy, annotationPrefix string) *IstioL4Writer {
	return &IstioL4Writer{client: c, managedBy: managedBy, annotationPrefix: annotationPrefix}
}

// RequiredPermissions returns the RBAC permissions needed by this writer.
func (w *IstioL4Writer) RequiredPermissions() []Permission {
	// list/watch: the policies are watched (Owns) and read through the cache.
	return Permissions("security.istio.io", "authorizationpolicies", "get", "list", "watch", "create", "update", "delete")
}

// Apply creates or updates an AuthorizationPolicy for the given Gateway and IPs.
func (w *IstioL4Writer) Apply(ctx context.Context, scheme *runtime.Scheme, gateway *gatewayApiv1.Gateway, ips []string) error {
	policy := &istiosecurityv1.AuthorizationPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      gateway.Name,
			Namespace: gateway.Namespace,
		},
	}
	op, err := createOrUpdatePolicy(ctx, w.client, policy, func() error {
		// ResourceVersion is set only when the policy exists.
		if policy.ResourceVersion != "" && !w.isOurs(policy, gateway) {
			return notOurs("AuthorizationPolicy", policy, "Gateway "+gateway.Name)
		}
		if err := ctrl.SetControllerReference(gateway, policy, scheme); err != nil {
			return err
		}
		setOwnerLabels(policy, w.annotationPrefix, w.managedBy, OwnerKindGateway, gateway.Namespace, gateway.Name)
		policy.Spec = istioApiSecurityV1.AuthorizationPolicy{
			Action: istioApiSecurityV1.AuthorizationPolicy_ALLOW,
			Rules: []*istioApiSecurityV1.Rule{
				{
					From: []*istioApiSecurityV1.Rule_From{
						{
							Source: &istioApiSecurityV1.Source{
								RemoteIpBlocks: ips,
							},
						},
					},
				},
			},
			TargetRefs: []*istioApiTypeV1beta1.PolicyTargetReference{
				{Name: gateway.Name, Kind: "Gateway", Group: "gateway.networking.k8s.io"},
			},
		}
		return nil
	})
	if err == nil {
		logChange(ctx, op, "AuthorizationPolicy", policy, "Gateway "+gateway.Name)
	}
	return err
}

// Delete removes the AuthorizationPolicy of the given Gateway, if it is ours.
func (w *IstioL4Writer) Delete(ctx context.Context, gateway *gatewayApiv1.Gateway) error {
	policy := &istiosecurityv1.AuthorizationPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      gateway.Name,
			Namespace: gateway.Namespace,
		},
	}
	ours := func(obj client.Object) bool { return w.isOurs(obj, gateway) }
	return deleteIfOurs(ctx, w.client, policy, ours, "AuthorizationPolicy", "Gateway "+gateway.Name)
}

// HasPolicy reports whether the Gateway has the policy this writer writes for it.
func (w *IstioL4Writer) HasPolicy(ctx context.Context, gateway *gatewayApiv1.Gateway) (bool, error) {
	policy := &istiosecurityv1.AuthorizationPolicy{}
	if err := w.client.Get(ctx, client.ObjectKey{Namespace: gateway.Namespace, Name: gateway.Name}, policy); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	return w.isOurs(policy, gateway), nil
}

// isOurs reports whether policy is the one this writer created for gateway (see isOurs).
func (w *IstioL4Writer) isOurs(policy client.Object, gateway *gatewayApiv1.Gateway) bool {
	return isOurs(policy, w.annotationPrefix, w.managedBy, OwnerKindGateway, gateway.Namespace, gateway.Name)
}

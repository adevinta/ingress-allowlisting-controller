package v1alpha1_test

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/yaml"
)

// TestLocationMaxLengthInCRDs verifies, with the API server's schema validation, that both CRDs
// accept spec.location.uri, cel and jsonPath up to their limits and refuse them one byte over.
func TestLocationMaxLengthInCRDs(t *testing.T) {
	limits := map[string]int{"uri": 2048, "cel": 4096, "jsonPath": 1024}
	for _, file := range []string{"ipam.adevinta.com_cidrs.yaml", "ipam.adevinta.com_clustercidrs.yaml"} {
		t.Run(file, func(t *testing.T) {
			b, err := os.ReadFile("../../../../config/crd/bases/" + file)
			require.NoError(t, err)
			var crd apiextensionsv1.CustomResourceDefinition
			require.NoError(t, yaml.Unmarshal(b, &crd))
			require.Len(t, crd.Spec.Versions, 1)
			internal := &apiextensions.JSONSchemaProps{}
			require.NoError(t, apiextensionsv1.Convert_v1_JSONSchemaProps_To_apiextensions_JSONSchemaProps(crd.Spec.Versions[0].Schema.OpenAPIV3Schema, internal, nil))
			validator, _, err := validation.NewSchemaValidator(internal)
			require.NoError(t, err)
			errorsFor := func(key, value string) field.ErrorList {
				obj := map[string]any{"apiVersion": "ipam.adevinta.com/v1alpha1", "kind": crd.Spec.Names.Kind,
					"metadata": map[string]any{"name": "x"},
					"spec":     map[string]any{"location": map[string]any{key: value}}}
				return validation.ValidateCustomResource(field.NewPath("root"), obj, validator)
			}

			for key, limit := range limits {
				assert.Empty(t, errorsFor(key, strings.Repeat("a", limit)), "%s of %d bytes is accepted", key, limit)
				errs := errorsFor(key, strings.Repeat("a", limit+1))
				if assert.Len(t, errs, 1, "%s of %d bytes is refused", key, limit+1) {
					assert.Contains(t, errs[0].Error(), "spec.location."+key)
					assert.Contains(t, errs[0].Error(), "Too long")
				}
			}
		})
	}
}

package controllers

import (
	"io"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

// applyProcessor is applyProcessorWithCostLimit with the default CEL cost limit.
func applyProcessor(reader io.Reader, processing ipamv1alpha1.Processing) ([]string, error) {
	return applyProcessorWithCostLimit(reader, processing, defaultCELCostLimit)
}

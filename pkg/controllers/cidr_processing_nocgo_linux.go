//go:build linux && !cgo

package controllers

// builtWithCgo says the binary uses cgo (see the cgo file). Without it, as the image is built, Go
// starts threads itself with stacks of a few KiB from its own heap.
const builtWithCgo = false

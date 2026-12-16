//go:build linux && cgo

package controllers

// builtWithCgo says the binary uses cgo. go test does on Linux when a C compiler is installed; the
// image is built without (see the Dockerfile). With cgo the C library starts the threads, and
// their stacks count towards the child's hard memory limit (see threadStackRoom).
const builtWithCgo = true

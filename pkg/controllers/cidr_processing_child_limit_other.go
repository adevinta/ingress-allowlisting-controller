//go:build !linux

package controllers

// limitChildData is a hard memory limit on Linux only (see the Linux file). Elsewhere watchMemory
// is the only limit.
func limitChildData(uint64) {}

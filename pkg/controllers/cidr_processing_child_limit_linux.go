package controllers

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

// limitChildData gives the processing child a hard memory limit: RLIMIT_DATA, what it maps now
// plus budget. The kernel then refuses the mapping that would cross it, and the Go runtime stops
// with "fatal error: runtime: out of memory" before the container runs out (see
// childOutOfMemory). watchMemory looks only every few milliseconds, and one allocation can be as
// large as all before it, so it alone let the child reach 2.6 times its budget; and on cgroup v2
// the kubelet kills every process of the container when it runs out, the controller too. The
// limit counts writable private mappings only, not the address space Go reserves and doesn't use.
func limitChildData(budget uint64) {
	if budget == 0 {
		return
	}
	now := vmDataBytes()
	if now == 0 {
		return
	}
	limit := now + budget
	_ = syscall.Setrlimit(syscall.RLIMIT_DATA, &syscall.Rlimit{Cur: limit, Max: limit})
}

// vmDataBytes is VmData of /proc/self/status: what RLIMIT_DATA counts. 0 if it can't be read.
func vmDataBytes() uint64 {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(status), "\n") {
		if rest, ok := strings.CutPrefix(line, "VmData:"); ok {
			fields := strings.Fields(rest) // "12345 kB"
			if len(fields) == 0 {
				return 0
			}
			kib, err := strconv.ParseUint(fields[0], 10, 64)
			if err != nil {
				return 0
			}
			return kib << 10
		}
	}
	return 0
}

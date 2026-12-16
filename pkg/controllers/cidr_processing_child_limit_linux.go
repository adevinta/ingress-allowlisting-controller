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
// In a cgo build it also counts the stacks of the threads the child still starts, so it leaves
// room for them (threadStackRoom).
func limitChildData(budget uint64) {
	if budget == 0 {
		return
	}
	now := vmDataBytes()
	if now == 0 {
		return
	}
	limit := now + budget + threadStackRoom(builtWithCgo, stackRlimit())
	_ = syscall.Setrlimit(syscall.RLIMIT_DATA, &syscall.Rlimit{Cur: limit, Max: limit})
}

const (
	// childMaxNewThreads is how many threads the child may still start after the limit is set,
	// with GOMAXPROCS childMaxProcs: one per P, plus the ones blocked in a system call or helping
	// the runtime.
	childMaxNewThreads = 8
	// unlimitedStackBytes is the stack of a new thread when RLIMIT_STACK is unlimited, as glibc
	// uses then on the largest architectures (32 MiB on x86-64, 8 MiB on arm64).
	unlimitedStackBytes = 32 << 20
)

// rlimInfinity is RLIM_INFINITY as the uint64 of syscall.Rlimit (all bits set).
const rlimInfinity = ^uint64(0)

// threadStackRoom is the room the hard limit leaves for the stacks of the threads the child still
// starts. Without cgo, none: Go takes their few KiB from its heap. With cgo, the C library maps a
// stack of RLIMIT_STACK (stack) for each, 8 MiB by default, and RLIMIT_DATA counts it: without
// room, three or four new threads used a budget of 30 MiB up, and a real feed failed.
func threadStackRoom(cgo bool, stack uint64) uint64 {
	if !cgo {
		return 0
	}
	if stack == 0 || stack == rlimInfinity {
		stack = unlimitedStackBytes
	}
	return childMaxNewThreads * stack
}

// stackRlimit is the soft RLIMIT_STACK, 0 if it can't be read.
func stackRlimit() uint64 {
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_STACK, &limit); err != nil {
		return 0
	}
	return limit.Cur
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

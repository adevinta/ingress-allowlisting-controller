package controllers

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestChildOutOfMemory verifies how the stderr of a child that stopped with a fatal runtime error
// is read: each way the Go runtime reports a refused mapping is running out of memory, a panic in
// Go code isn't.
func TestChildOutOfMemory(t *testing.T) {
	for stderr, want := range map[string]bool{
		"fatal error: runtime: out of memory\n\nruntime stack:":                                  true,
		"fatal error: runtime: cannot allocate memory\n\nruntime stack:":                         true,
		"fatal error: out of memory allocating heap arena metadata\n":                            true,
		"SIGSEGV: segmentation violation\nPC=0x42268 m=0 sigcode=1 addr=0x0\n":                   true,
		"runtime/cgo: pthread_create failed: Resource temporarily unavailable\nSIGABRT: abort\n": true,
		"runtime: failed to create new OS thread (have 7 already; errno=11)\n":                   true,
		"panic: runtime error: invalid memory address or nil pointer dereference":                false,
		"panic: boom": false,
		"":            false,
	} {
		assert.Equal(t, want, childOutOfMemory(stderr), "%q", stderr)
	}
}

func writeCgroup(t *testing.T, files map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := cgroupDir
	cgroupDir = dir
	t.Cleanup(func() { cgroupDir = old })
}

// TestCgroupHeadroom verifies what the container may still use: memory.max less what it uses
// other than file cache.
func TestCgroupHeadroom(t *testing.T) {
	t.Run("the file cache doesn't count", func(t *testing.T) {
		writeCgroup(t, map[string]string{
			"memory.max":     "268435456\n", // 256 MiB
			"memory.current": "167772160\n", // 160 MiB, of which 60 MiB file cache
			"memory.stat":    "anon 104857600\nfile 62914560\nkernel 0\n",
		})
		headroom, ok := cgroupHeadroom()
		assert.True(t, ok)
		assert.Equal(t, uint64(156<<20), headroom)
	})
	t.Run("no limit", func(t *testing.T) {
		writeCgroup(t, map[string]string{"memory.max": "max\n", "memory.current": "1000\n"})
		_, ok := cgroupHeadroom()
		assert.False(t, ok)
	})
	t.Run("no cgroup v2", func(t *testing.T) {
		writeCgroup(t, map[string]string{})
		_, ok := cgroupHeadroom()
		assert.False(t, ok)
	})
	t.Run("over the limit", func(t *testing.T) {
		writeCgroup(t, map[string]string{"memory.max": "100\n", "memory.current": "200\n"})
		headroom, ok := cgroupHeadroom()
		assert.True(t, ok)
		assert.Zero(t, headroom)
	})
}

// TestProcessingMemoryBudgetFromTheCgroup verifies that on cgroup v2 the budget is half of what
// the container has left after the child's fixed part, never less than the minimum.
func TestProcessingMemoryBudgetFromTheCgroup(t *testing.T) {
	setMemoryLimit(t, 1<<40) // GOMEMLIMIT doesn't set it here
	t.Run("a 256 MiB container using 60 MiB", func(t *testing.T) {
		writeCgroup(t, map[string]string{"memory.max": "268435456", "memory.current": "62914560", "memory.stat": "file 0\n"})
		budget, limited := processingMemoryBudget(5 << 20)
		assert.True(t, limited)
		assert.Equal(t, uint64((256-60-48)<<20/2), budget) // 74 MiB
	})
	t.Run("a 1 GiB container: the factor of the size cap sets it", func(t *testing.T) {
		writeCgroup(t, map[string]string{"memory.max": "1073741824", "memory.current": "62914560", "memory.stat": "file 0\n"})
		budget, limited := processingMemoryBudget(5 << 20)
		assert.False(t, limited)
		assert.Equal(t, uint64(150<<20), budget)
	})
	t.Run("a nearly full container gets the minimum", func(t *testing.T) {
		writeCgroup(t, map[string]string{"memory.max": "268435456", "memory.current": "260046848", "memory.stat": "file 0\n"})
		budget, _ := processingMemoryBudget(5 << 20)
		assert.Equal(t, uint64(minProcessingMemoryBudget), budget)
	})
}

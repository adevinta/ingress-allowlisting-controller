package controllers

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

// TestChildHardMemoryLimit verifies on Linux that the child's RLIMIT_DATA stops it as a memory
// error, not as a crash and not by the kernel's out-of-memory killer: a string doubled 30 times
// allocates its last doubling at once, faster than watchMemory looks.
func TestChildHardMemoryLimit(t *testing.T) {
	assert.Positive(t, vmDataBytes(), "VmData is readable")

	opts := DefaultCIDRSourceOptions()
	opts.ProcessingMemoryBytes = 64 << 20
	_, _, err := processInChildProcess(context.Background(), []byte(`{"s":"192.0.2.1"}`), "",
		ipamv1alpha1.Processing{CEL: `[data.s]` + strings.Repeat(`.map(a, a + a)`, 30) + `[0]`}, opts)

	var mem *processingMemoryError
	require.ErrorAs(t, err, &mem)
	assert.False(t, mem.killed, "stopped by its own limit, not killed from outside")
}

// rlimitHelperEnv makes TestChildDataLimitHelper allocate past a 32 MiB limit.
const rlimitHelperEnv = "IAC_TEST_RLIMIT_HELPER"

// TestChildDataLimitHelper is run as a separate process by TestChildDataLimit.
func TestChildDataLimitHelper(t *testing.T) {
	if os.Getenv(rlimitHelperEnv) != "1" {
		t.Skip("only run by TestChildDataLimit")
	}
	limitChildData(32 << 20)
	keep := make([][]byte, 0, 64)
	for range 64 { // 256 MiB
		b := make([]byte, 4<<20)
		for i := range b {
			b[i] = 1
		}
		keep = append(keep, b)
	}
	fmt.Println("allocated", len(keep))
}

// TestChildDataLimit verifies the hard limit itself: past its RLIMIT_DATA, the Go runtime stops
// with a fatal error that childOutOfMemory recognises, instead of using the memory.
func TestChildDataLimit(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestChildDataLimitHelper$")
	cmd.Env = append(os.Environ(), rlimitHelperEnv+"=1")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()

	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr, "the helper must fail, it printed %q", out)
	assert.Equal(t, childExitRuntime, exitErr.ExitCode())
	assert.True(t, childOutOfMemory(stderr.String()), "stderr: %.300s", stderr.String())
	assert.NotContains(t, string(out), "allocated")
}

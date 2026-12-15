package controllers

import (
	"context"
	"os"
	"os/exec"
	"testing"
)

// processingChildEnv makes the test binary run as a processing child instead of its tests.
const processingChildEnv = "IAC_TEST_PROCESSING_CHILD"

// TestMain lets the test binary be its own processing child, as the controller's binary is: the
// tests then go through the child exactly as the controller does.
func TestMain(m *testing.M) {
	if os.Getenv(processingChildEnv) == "1" {
		os.Exit(RunProcessingChild(os.Stdin, os.Stdout))
	}
	processingChildCommand = testProcessingChildCommand
	// The memory budget must not depend on the container the tests run in: the tests of the
	// cgroup set cgroupDir themselves (writeCgroup).
	cgroupDir = "/nonexistent-cgroup-for-tests"
	os.Exit(m.Run())
}

func testProcessingChildCommand(ctx context.Context) (*exec.Cmd, error) {
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), processingChildEnv+"=1")
	return cmd, nil
}

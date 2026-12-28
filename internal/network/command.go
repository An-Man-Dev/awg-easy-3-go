package network

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Run never returns subprocess output on failure: awg diagnostics can include keys.
func Run(ctx context.Context, input string, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	b, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s command failed: %w", name, err)
	}
	return b, nil
}

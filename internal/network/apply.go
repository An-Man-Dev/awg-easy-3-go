package network

import (
	"awg-panel/internal/artifact"
	"awg-panel/internal/atomicfile"
	"awg-panel/internal/model"
	"context"
	"os"
	"syscall"
)

func (n *Network) Configure(ctx context.Context, s model.State) error {
	if err := n.Down(ctx); err != nil {
		return err
	}
	if _, err := Run(ctx, "", "ip", "link", "set", "dev", Interface, "mtu", "1280"); err != nil {
		return err
	}
	return n.Apply(ctx, s)
}
func (n *Network) Apply(ctx context.Context, s model.State) error {
	s = s.Runtime()
	if err := n.Down(ctx); err != nil {
		return err
	}
	if err := privateRuntimeDir("/run/awg-panel"); err != nil {
		return err
	}
	path := "/run/awg-panel/server.conf"
	if err := atomicfile.Write(path, []byte(artifact.Server(s, n.Config, n.IPv6)), 0600); err != nil {
		return err
	}
	defer os.Remove(path)
	if err := n.installPolicy(ctx, n.render(s)); err != nil {
		return err
	}
	if _, err := Run(ctx, "", "awg", "syncconf", Interface, path); err != nil {
		return err
	}
	return n.Up(ctx)
}

// This directory holds both the temporary server config and the admin
// socket. MkdirAll alone leaves existing directory permissions unchanged.
func privateRuntimeDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	dir, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Chmod(0700)
}

package network

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"
)

func (n *Network) WaitInterface(ctx context.Context) error {
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	for {
		if _, err := os.Stat("/run/amneziawg/awg0.sock"); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return fmt.Errorf("AWG control socket did not become ready")
		case <-t.C:
		}
	}
}
func (n *Network) Down(ctx context.Context) error {
	_, err := Run(ctx, "", "ip", "link", "set", "dev", Interface, "down")
	return err
}
func (n *Network) Up(ctx context.Context) error {
	// Linux may flush static IPv6 addresses on a down event. Restore addresses
	// before every activation, including peer changes and watchdog repairs.
	if _, err := Run(ctx, "", "ip", "address", "replace", "10.8.0.1/24", "dev", Interface); err != nil {
		return err
	}
	if n.IPv6 {
		if _, err := Run(ctx, "", "ip", "-6", "address", "replace", "fd42:8::1/64", "dev", Interface, "nodad"); err != nil {
			return err
		}
	}
	_, err := Run(ctx, "", "ip", "link", "set", "dev", Interface, "up")
	return err
}
func (n *Network) linkUp(ctx context.Context) (bool, error) {
	b, err := Run(ctx, "", "ip", "-j", "link", "show", "dev", Interface)
	if err != nil {
		return false, err
	}
	var links []struct {
		Flags []string `json:"flags"`
	}
	if err = json.Unmarshal(b, &links); err != nil {
		return false, err
	}
	if len(links) != 1 {
		return false, fmt.Errorf("VPN interface is missing")
	}
	for _, flag := range links[0].Flags {
		if flag == "UP" {
			return true, nil
		}
	}
	return false, nil
}

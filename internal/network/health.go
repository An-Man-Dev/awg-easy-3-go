package network

import (
	"awg-panel/internal/model"
	"bytes"
	"context"
	"fmt"
)

func (n *Network) Reconcile(ctx context.Context, s model.State) (bool, error) {
	w4, err := route(ctx, false)
	if err != nil {
		return false, err
	}
	n.WAN4 = w4
	if n.IPv6 {
		w6, e := route(ctx, true)
		if e != nil {
			return false, fmt.Errorf("IPv6 route disappeared; restart to re-detect connectivity")
		}
		n.WAN6 = w6
	}
	want := n.render(s)
	fp, err := n.snapshot(ctx)
	if err == nil && want == n.policy && bytes.Equal(fp, n.fingerprint) {
		up, linkErr := n.linkUp(ctx)
		if linkErr != nil {
			return false, linkErr
		}
		if !up {
			return true, n.Up(ctx)
		}
		return false, nil
	}
	if err = n.Down(ctx); err != nil {
		return false, err
	}
	if err = n.installPolicy(ctx, want); err != nil {
		return false, err
	}
	return true, n.Up(ctx)
}
func (n *Network) Healthy(ctx context.Context) error {
	up, err := n.linkUp(ctx)
	if err != nil {
		return err
	}
	if !up {
		return fmt.Errorf("VPN interface is down")
	}
	if _, err := Run(ctx, "", "awg", "show", Interface, "public-key"); err != nil {
		return err
	}
	fp, err := n.snapshot(ctx)
	if err != nil {
		return err
	}
	if !bytes.Equal(fp, n.fingerprint) {
		return fmt.Errorf("firewall integrity check failed")
	}
	return nil
}

package network

import (
	"context"
	"encoding/json"
	"fmt"
)

func (n *Network) snapshot(ctx context.Context) ([]byte, error) {
	b, err := Run(ctx, "", "nft", "-j", "list", "table", "inet", table)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err = json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	items, ok := doc["nftables"].([]any)
	if !ok {
		return nil, fmt.Errorf("invalid nftables JSON")
	}
	var clean []any
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid nftables item")
		}
		if _, meta := m["metainfo"]; meta {
			continue
		}
		stripHandles(m)
		clean = append(clean, m)
	}
	return json.Marshal(clean)
}
func stripHandles(v any) {
	switch x := v.(type) {
	case map[string]any:
		delete(x, "handle")
		for _, v := range x {
			stripHandles(v)
		}
	case []any:
		for _, v := range x {
			stripHandles(v)
		}
	}
}
func (n *Network) installPolicy(ctx context.Context, policy string) error {
	// One transaction replaces only our own table. add is idempotent for an existing table.
	batch := "add table inet " + table + "\ndelete table inet " + table + "\n" + policy
	if _, err := Run(ctx, batch, "nft", "-f", "-"); err != nil {
		return err
	}
	fp, err := n.snapshot(ctx)
	if err != nil {
		return err
	}
	n.policy, n.fingerprint = policy, fp
	return nil
}

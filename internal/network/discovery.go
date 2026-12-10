package network

import (
	"awg-panel/internal/config"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
)

func route(ctx context.Context, v6 bool) (string, error) {
	family, dest := "-4", "1.1.1.1"
	if v6 {
		family, dest = "-6", "2606:4700:4700::1111"
	}
	b, err := Run(ctx, "", "ip", "-j", family, "route", "get", dest)
	if err != nil {
		return "", err
	}
	var rows []struct {
		Dev     string `json:"dev"`
		PrefSrc string `json:"prefsrc"`
		Src     string `json:"src"`
	}
	if err = json.Unmarshal(b, &rows); err != nil {
		return "", err
	}
	if len(rows) == 0 || !regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`).MatchString(rows[0].Dev) || rows[0].Dev == Interface || rows[0].Dev == "lo" {
		return "", fmt.Errorf("no usable default route")
	}
	if v6 {
		src := rows[0].PrefSrc
		if src == "" {
			src = rows[0].Src
		}
		ip, e := netip.ParseAddr(src)
		if e != nil || !ip.Is6() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
			return "", fmt.Errorf("no routed IPv6 source address")
		}
	}
	return rows[0].Dev, nil
}
func Detect(ctx context.Context, c config.Config) (*Network, error) {
	n := &Network{Config: c}
	var err error
	if n.WAN4, err = route(ctx, false); err != nil {
		return nil, fmt.Errorf("IPv4 route detection: %w", err)
	}
	if c.IPv6Mode != "disabled" {
		if n.WAN6, err = route(ctx, true); err == nil {
			n.IPv6 = true
		}
	}
	return n.PrepareAddresses(ctx, c)
}

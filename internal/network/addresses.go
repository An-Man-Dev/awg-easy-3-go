package network

import (
	"awg-panel/internal/config"
	"awg-panel/internal/model"
	"context"
	"fmt"
	"net"
	"net/url"
	"time"
)

func (n *Network) PrepareAddresses(ctx context.Context, c config.Config) (*Network, error) {
	next := *n
	next.Config = c
	next.protected4 = nil
	next.protected6 = nil
	hosts := []string{c.Host}
	if c.PublicOrigin != "" {
		u, _ := url.Parse(c.PublicOrigin)
		hosts = append(hosts, u.Hostname())
	}
	for _, host := range hosts {
		lookup, cancel := context.WithTimeout(ctx, 5*time.Second)
		ips, e := net.DefaultResolver.LookupNetIP(lookup, "ip", host)
		cancel()
		if e != nil || len(ips) == 0 {
			return nil, fmt.Errorf("cannot resolve protected server host %s", host)
		}
		for _, ip := range ips {
			ip = ip.Unmap()
			if ip.Is4() {
				next.protected4 = append(next.protected4, ip.String())
			} else if n.IPv6 {
				next.protected6 = append(next.protected6, ip.String())
			}
		}
	}
	return &next, nil
}
func (n *Network) ApplyAddresses(ctx context.Context, state model.State, prepared *Network) error {
	n.Config = prepared.Config
	n.protected4 = prepared.protected4
	n.protected6 = prepared.protected6
	return n.Apply(ctx, state)
}

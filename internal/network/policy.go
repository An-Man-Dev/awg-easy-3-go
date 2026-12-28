package network

import (
	"awg-panel/internal/model"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
)

func unique(v []string) []string {
	v = slices.Clone(v)
	sort.Strings(v)
	out := []string{}
	for _, x := range v {
		if len(out) == 0 || out[len(out)-1] != x {
			out = append(out, x)
		}
	}
	return out
}
func nftSet(b *strings.Builder, name, typ string, values []string, interval bool) {
	fmt.Fprintf(b, " set %s { type %s;", name, typ)
	if interval {
		b.WriteString(" flags interval;")
	}
	values = unique(values)
	if len(values) > 0 {
		fmt.Fprintf(b, " elements = { %s };", strings.Join(values, ", "))
	}
	b.WriteString(" }\n")
}
func (n *Network) render(s model.State) string {
	s = s.Runtime()
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", table)
	h4, g4, h6, g6 := []string{}, []string{}, []string{}, []string{}
	for _, p := range s.Peers {
		if !p.Enabled {
			continue
		}
		if p.Group == "home" {
			h4 = append(h4, p.Address4())
			h6 = append(h6, p.Address6())
		} else {
			g4 = append(g4, p.Address4())
			g6 = append(g6, p.Address6())
		}
	}
	nftSet(&b, "home4", "ipv4_addr", h4, false)
	nftSet(&b, "guest4", "ipv4_addr", g4, false)
	nftSet(&b, "active4", "ipv4_addr", append(append([]string{}, h4...), g4...), false)
	nftSet(&b, "protected4", "ipv4_addr", n.protected4, false)
	nftSet(&b, "private4", "ipv4_addr", []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4"}, true)
	if n.IPv6 {
		nftSet(&b, "home6", "ipv6_addr", h6, false)
		nftSet(&b, "guest6", "ipv6_addr", g6, false)
		nftSet(&b, "active6", "ipv6_addr", append(append([]string{}, h6...), g6...), false)
		nftSet(&b, "protected6", "ipv6_addr", n.protected6, false)
		nftSet(&b, "private6", "ipv6_addr", []string{"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"}, true)
	}
	ports := []string{strconv.Itoa(n.Config.PanelPort)}
	if n.Config.ExternalBind != "" {
		_, p, _ := net.SplitHostPort(n.Config.ExternalBind)
		ports = append(ports, p)
	}
	portSet := "{ " + strings.Join(unique(ports), ", ") + " }"
	b.WriteString(" chain input { type filter hook input priority -20; policy accept;\n")
	// All traffic from guest/unknown tunnel addresses to any local socket is denied.
	b.WriteString("  iifname \"awg0\" ip saddr @home4 accept\n")
	if n.IPv6 {
		b.WriteString("  iifname \"awg0\" ip6 saddr @home6 accept\n")
	}
	b.WriteString("  iifname \"awg0\" drop\n  iifname \"lo\" accept\n")
	// The VPN address is never an external administration endpoint.
	fmt.Fprintf(&b, "  ip daddr 10.8.0.1 tcp dport %s drop\n", portSet)
	if n.IPv6 {
		fmt.Fprintf(&b, "  ip6 daddr fd42:8::1 tcp dport %s drop\n", portSet)
	}
	if n.Config.ExternalBind == "" {
		fmt.Fprintf(&b, "  tcp dport %s drop\n", portSet)
	} else {
		host, p, _ := net.SplitHostPort(n.Config.ExternalBind)
		match := "meta nfproto ipv4"
		if host != "0.0.0.0" {
			match = "ip daddr " + host
		}
		fmt.Fprintf(&b, "  iifname %q %s tcp dport %s accept\n  tcp dport %s drop\n", n.WAN4, match, p, portSet)
	}
	b.WriteString(" }\n chain forward { type filter hook forward priority -20; policy accept;\n")
	b.WriteString("  iifname \"awg0\" ip saddr != @active4 drop\n  oifname \"awg0\" ip daddr != @active4 drop\n")
	if n.IPv6 {
		b.WriteString("  iifname \"awg0\" ip6 saddr != @active6 drop\n  oifname \"awg0\" ip6 daddr != @active6 drop\n")
	} else {
		b.WriteString("  iifname \"awg0\" meta nfproto ipv6 drop\n  oifname \"awg0\" meta nfproto ipv6 drop\n")
	}
	b.WriteString("  iifname \"awg0\" ip saddr @guest4 ip daddr @private4 drop\n  iifname \"awg0\" ip saddr @guest4 ip daddr @protected4 drop\n")
	fmt.Fprintf(&b, "  iifname \"awg0\" ip saddr @guest4 tcp dport %s drop\n", portSet)
	if n.IPv6 {
		b.WriteString("  iifname \"awg0\" ip6 saddr @guest6 ip6 daddr @private6 drop\n  iifname \"awg0\" ip6 saddr @guest6 ip6 daddr @protected6 drop\n")
		fmt.Fprintf(&b, "  iifname \"awg0\" ip6 saddr @guest6 tcp dport %s drop\n", portSet)
	}
	b.WriteString("  iifname \"awg0\" oifname \"awg0\" ip saddr @home4 ip daddr @home4 accept\n")
	if n.IPv6 {
		b.WriteString("  iifname \"awg0\" oifname \"awg0\" ip6 saddr @home6 ip6 daddr @home6 accept\n")
	}
	b.WriteString("  iifname \"awg0\" oifname \"awg0\" drop\n")
	fmt.Fprintf(&b, "  iifname \"awg0\" oifname %q ip saddr @active4 accept\n  iifname %q oifname \"awg0\" ip daddr @active4 ct state established,related accept\n", n.WAN4, n.WAN4)
	if n.IPv6 {
		fmt.Fprintf(&b, "  iifname \"awg0\" oifname %q ip6 saddr @active6 accept\n  iifname %q oifname \"awg0\" ip6 daddr @active6 ct state established,related accept\n", n.WAN6, n.WAN6)
	}
	b.WriteString("  iifname \"awg0\" drop\n  oifname \"awg0\" drop\n }\n chain postrouting { type nat hook postrouting priority srcnat; policy accept;\n")
	fmt.Fprintf(&b, "  oifname %q ip saddr 10.8.0.0/24 masquerade\n", n.WAN4)
	if n.IPv6 {
		fmt.Fprintf(&b, "  oifname %q ip6 saddr fd42:8::/64 masquerade\n", n.WAN6)
	}
	b.WriteString(" }\n}\n")
	return b.String()
}

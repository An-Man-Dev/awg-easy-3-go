package network

import (
	"awg-panel/internal/config"
)

const Interface = "awg0"
const table = "awg_panel"

type Network struct {
	Config                 config.Config
	IPv6                   bool
	WAN4, WAN6             string
	protected4, protected6 []string
	policy                 string
	fingerprint            []byte
}

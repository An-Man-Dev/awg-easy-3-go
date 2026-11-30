// Package clientassets embeds the browser-only profile builder produced by scripts/build-client.sh.
package clientassets

import "embed"

//go:embed bundle
var Files embed.FS

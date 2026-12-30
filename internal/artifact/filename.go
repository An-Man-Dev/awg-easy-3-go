package artifact

import (
	"regexp"
	"strings"

	"awg-panel/internal/config"
	"awg-panel/internal/model"
)

var (
	unsafeFilenameChars = regexp.MustCompile(`[^\pL\pN._-]+`)
	reservedFilename    = regexp.MustCompile(`(?i)^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)`)
)

// ConfigFilename keeps the display name intact in the link while producing a
// portable download name. A VPN hostname can be longer than a server label.
func ConfigFilename(s model.State, c config.Config) string {
	name := unsafeFilenameChars.ReplaceAllString(profileName(s, c), "-")
	name = strings.Trim(name, ".-")
	if name == "" {
		name = "awg"
	}
	if reservedFilename.MatchString(name) {
		name = "awg-" + name
	}
	// Leave room for the extension within a 255-byte filename.
	// Only ASCII hostnames can exceed the 64-byte label limit.
	if len(name) > 250 {
		name = strings.TrimRight(name[:250], ".-")
	}
	return name + ".conf"
}

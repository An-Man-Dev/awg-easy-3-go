package artifact

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"awg-panel/internal/config"
	"awg-panel/internal/model"
)

func TestOfficialLinkEnvelope(t *testing.T) {
	s, err := model.NewState()
	if err != nil {
		t.Fatal(err)
	}
	c := config.Config{Host: "2001:db8::123", Port: 51820}
	for _, v6 := range []bool{false, true} {
		t.Run(map[bool]string{false: "IPv4", true: "dual-stack"}[v6], func(t *testing.T) {
			uri, err := Link(s, s.Peers[0], c, v6)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(uri, "vpn://") || strings.Contains(uri, "=") {
				t.Fatal("invalid URI framing")
			}
			frame, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(uri, "vpn://"))
			if err != nil {
				t.Fatal(err)
			}
			zr, err := zlib.NewReader(bytes.NewReader(frame[4:]))
			if err != nil {
				t.Fatal(err)
			}
			defer zr.Close()
			raw, err := io.ReadAll(zr)
			if err != nil {
				t.Fatal(err)
			}
			if uint32(len(raw)) != binary.BigEndian.Uint32(frame[:4]) {
				t.Fatal("Qt uncompressed length differs")
			}
			var envelope struct {
				Description string `json:"description"`
				Default     string `json:"defaultContainer"`
				DNS2        string `json:"dns2"`
				Containers  []struct {
					Container string `json:"container"`
					AWG       struct {
						ThirdParty bool   `json:"isThirdPartyConfig"`
						Last       string `json:"last_config"`
					} `json:"awg"`
				} `json:"containers"`
			}
			if err = json.Unmarshal(raw, &envelope); err != nil {
				t.Fatal(err)
			}
			if envelope.Description != c.Host {
				t.Fatalf("default profile name = %q, want VPN host", envelope.Description)
			}
			if envelope.Default != "amnezia-awg" || len(envelope.Containers) != 1 || !envelope.Containers[0].AWG.ThirdParty {
				t.Fatal("invalid official container envelope")
			}
			var inner map[string]any
			if err = json.Unmarshal([]byte(envelope.Containers[0].AWG.Last), &inner); err != nil {
				t.Fatal(err)
			}
			conf := Client(s, s.Peers[0], c, v6)
			if inner["config"] != conf || inner["clientId"] != s.Peers[0].PublicKey || inner["psk_key"] != s.Peers[0].PresharedKey || inner["port"] != float64(51820) {
				t.Fatal("structured fields differ from configuration")
			}
			for key, value := range s.Profile {
				if inner[key] != value {
					t.Fatalf("AWG field %s lost", key)
				}
			}
			routes := inner["allowed_ips"].([]any)
			want := 1
			if v6 {
				want = 2
			}
			if len(routes) != want {
				t.Fatal("incorrect route count")
			}
			if !strings.Contains(conf, "Endpoint = [2001:db8::123]:51820") {
				t.Fatal("IPv6 endpoint is not bracketed")
			}
			for _, marker := range []string{"fd42:8::2/128", "::/0", "2606:4700:4700::1111"} {
				if strings.Contains(conf, marker) != v6 {
					t.Fatalf("incorrect family handling: %s", marker)
				}
			}
		})
	}
}
func TestServerExcludesDisabledPeersAndQuickFields(t *testing.T) {
	s, err := model.NewState()
	if err != nil {
		t.Fatal(err)
	}
	p, err := model.NewPeer("Disabled", "guest", 3, model.BootstrapAccountID)
	if err != nil {
		t.Fatal(err)
	}
	p.Enabled = false
	s.Peers = append(s.Peers, p)
	conf := Server(s, config.Config{Port: 51820}, true)
	if strings.Contains(conf, p.PublicKey) || strings.Contains(conf, "Address =") || strings.Contains(conf, "DNS =") {
		t.Fatal("server syncconf contains disabled peer or quick-only fields")
	}
	if !strings.Contains(conf, "AllowedIPs = 10.8.0.2/32, fd42:8::2/128") {
		t.Fatal("server peer routes are missing")
	}
}

func TestQRChunksQtFramingAndBoundaries(t *testing.T) {
	for _, size := range []int{5, 849, 850, 851, 1700, 1701, 850 * 255} {
		data := bytes.Repeat([]byte{0x42}, size)
		chunks, err := QRChunks("vpn://" + base64.RawURLEncoding.EncodeToString(data))
		if err != nil {
			t.Fatal(err)
		}
		var restored []byte
		for i, chunk := range chunks {
			frame, err := base64.RawURLEncoding.DecodeString(chunk)
			if err != nil || len(frame) < 8 {
				t.Fatalf("invalid QR frame: %v", err)
			}
			// QDataStream uses big-endian int16 1984, uint8 count/index,
			// and a uint32 length before each QByteArray's bytes.
			if frame[0] != 0x07 || frame[1] != 0xc0 || int(frame[2]) != len(chunks) || int(frame[3]) != i {
				t.Fatalf("invalid Qt header for size %d, part %d", size, i)
			}
			n := int(binary.BigEndian.Uint32(frame[4:8]))
			if n != len(frame)-8 || n > 850 || (i < len(chunks)-1 && n != 850) {
				t.Fatal("invalid QByteArray chunk length")
			}
			restored = append(restored, frame[8:]...)
		}
		if !bytes.Equal(restored, data) {
			t.Fatal("QR series lost configuration bytes")
		}
	}
	for _, link := range []string{"", "https://example.com", "vpn://!", "vpn://YQ", "vpn://" + base64.RawURLEncoding.EncodeToString(make([]byte, 850*255+1))} {
		if _, err := QRChunks(link); err == nil {
			t.Fatal("accepted invalid or oversized QR data")
		}
	}
}

func TestQRChunksPreserveConnectionLink(t *testing.T) {
	s, err := model.NewState()
	if err != nil {
		t.Fatal(err)
	}
	link, err := Link(s, s.Peers[0], config.Config{Host: "vpn.example.com", Port: 51820}, true)
	if err != nil {
		t.Fatal(err)
	}
	chunks, err := QRChunks(link)
	if err != nil {
		t.Fatal(err)
	}
	var joined []byte
	for _, chunk := range chunks {
		frame, err := base64.RawURLEncoding.DecodeString(chunk)
		if err != nil {
			t.Fatal(err)
		}
		joined = append(joined, frame[8:]...)
	}
	if "vpn://"+base64.RawURLEncoding.EncodeToString(joined) != link {
		t.Fatal("QR config differs from clipboard config")
	}
}

func TestGlobalClientSettingsMatchConfigAndLink(t *testing.T) {
	s, err := model.NewState()
	if err != nil {
		t.Fatal(err)
	}
	settings := model.DefaultSettings(true)
	settings.ServerName = "My server"
	settings.Client.MTU = 1360
	settings.Client.PersistentKeepalive = 0
	settings.Client.DNS = []string{"9.9.9.9"}
	settings.Client.AllowedIPs = []string{"10.8.0.0/24", "fd42:8::/64"}
	s.Settings = &settings
	c := config.Config{Host: "vpn.example.com", Port: 51820}
	conf := Client(s, s.Peers[0], c, true)
	link, err := Link(s, s.Peers[0], c, true)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(link, "vpn://"))
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zlib.NewReader(bytes.NewReader(frame[4:]))
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Description string `json:"description"`
		DNS1        string `json:"dns1"`
		Containers  []struct {
			AWG struct {
				Last string `json:"last_config"`
			} `json:"awg"`
		} `json:"containers"`
	}
	if err = json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	var inner map[string]any
	if err = json.Unmarshal([]byte(envelope.Containers[0].AWG.Last), &inner); err != nil {
		t.Fatal(err)
	}
	if inner["config"] != conf || inner["mtu"] != "1360" || inner["persistent_keep_alive"] != "0" || envelope.DNS1 != "9.9.9.9" || envelope.Description != "My server" {
		t.Fatal("link fields differ from saved settings")
	}
	if len(inner["allowed_ips"].([]any)) != 2 || !strings.Contains(conf, "AllowedIPs = 10.8.0.0/24, fd42:8::/64") {
		t.Fatal("custom routes lost")
	}
}

func TestConfigFilename(t *testing.T) {
	for _, tc := range []struct{ label, host, want string }{
		{"Germany", "vpn.example.com", "Germany.conf"},
		{"Мой сервер", "vpn.example.com", "Мой-сервер.conf"},
		{"AWG Panel", "vpn.example.com", "vpn.example.com.conf"},
		{"", "2001:db8::1", "2001-db8-1.conf"},
		{"../../test/path", "example.com", "test-path.conf"},
		{"NUL", "example.com", "awg-NUL.conf"},
		{"...", "example.com", "awg.conf"},
	} {
		s := model.State{Settings: &model.Settings{ServerName: tc.label}}
		if got := ConfigFilename(s, config.Config{Host: tc.host}); got != tc.want {
			t.Errorf("filename for %q and %q = %q, want %q", tc.label, tc.host, got, tc.want)
		}
	}
}

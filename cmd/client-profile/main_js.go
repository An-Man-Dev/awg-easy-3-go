package main

import (
	"awg-panel/internal/artifact"
	"awg-panel/internal/config"
	"awg-panel/internal/model"
	"encoding/base64"
	"encoding/json"
	qrcode "github.com/skip2/go-qrcode"
	"syscall/js"
)

// This program runs only in the browser. Private keys never enter an HTTP request.
func main() {
	js.Global().Set("awgLocalKeys", js.FuncOf(func(js.Value, []js.Value) any {
		private, public, err := model.Keys()
		if err != nil {
			return `{"error":"Key generation failed"}`
		}
		b, _ := json.Marshal(map[string]string{"privateKey": private, "publicKey": public})
		return string(b)
	}))
	js.Global().Set("awgLocalProfile", js.FuncOf(func(_ js.Value, args []js.Value) any {
		var input struct {
			State  model.State
			Peer   model.Peer
			Config config.Config
			IPv6   bool
		}
		if len(args) != 1 || json.Unmarshal([]byte(args[0].String()), &input) != nil {
			return `{"error":"Invalid profile data"}`
		}
		link, err := artifact.Link(input.State, input.Peer, input.Config, input.IPv6)
		if err != nil {
			return `{"error":"Profile generation failed"}`
		}
		frames := []string{}
		chunks, err := artifact.QRChunks(link)
		if err == nil {
			for _, chunk := range chunks {
				png, e := qrcode.Encode(chunk, qrcode.Low, 768)
				if e != nil {
					break
				}
				frames = append(frames, base64.StdEncoding.EncodeToString(png))
			}
		}
		b, _ := json.Marshal(map[string]any{"config": artifact.Client(input.State, input.Peer, input.Config, input.IPv6), "link": link, "qrFrames": frames})
		return string(b)
	}))
	select {}
}

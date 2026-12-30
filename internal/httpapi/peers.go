package httpapi

import (
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"awg-panel/internal/artifact"

	qrcode "github.com/skip2/go-qrcode"
)

func (a *API) peer(w http.ResponseWriter, r *http.Request, sess session) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/peers/"), "/")
	id := parts[0]
	if id == "" || !a.service.CanAccessDevice(sess.AccountID, id) {
		problem(w, 404, "Device not found")
		return
	}
	if len(parts) == 1 {
		if r.Method == "DELETE" {
			if err := a.service.ChangeFor(r.Context(), sess.AccountID, id, "", "", nil, true); err != nil {
				operationProblem(w, err, 400)
				return
			}
			jsonReply(w, 200, map[string]bool{"ok": true})
			return
		}
		if r.Method == "PATCH" {
			var v struct {
				Name    string `json:"name"`
				Group   string `json:"group"`
				Enabled *bool  `json:"enabled"`
			}
			if !decode(w, r, &v) {
				return
			}
			if err := a.service.ChangeFor(r.Context(), sess.AccountID, id, v.Name, v.Group, v.Enabled, false); err != nil {
				operationProblem(w, err, 400)
				return
			}
			jsonReply(w, 200, map[string]bool{"ok": true})
			return
		}
	}
	if len(parts) == 2 && parts[1] == "export" && r.Method == "POST" {
		issued, err := a.service.ExportFor(sess.AccountID, id)
		if err != nil {
			operationProblem(w, err, 400)
			return
		}
		issuanceReply(w, 200, issued)
		return
	}
	if len(parts) == 2 && parts[1] == "reissue" && r.Method == "POST" {
		a.reissue(w, r, id, sess.AccountID)
		return
	}
	if len(parts) != 2 || r.Method != "GET" {
		problem(w, 404, "Endpoint not found")
		return
	}
	kind := parts[1]
	if kind != "config" && kind != "link" && kind != "qr" {
		problem(w, 404, "Export not found")
		return
	}
	snapshot, err := a.service.ExportFor(sess.AccountID, id)
	if err != nil {
		operationProblem(w, err, 400)
		return
	}
	if version := r.URL.Query().Get("version"); version != "" && version != snapshot.Version {
		problem(w, 409, "Configuration changed; close and reopen Connect to export the current profile")
		return
	}
	value := snapshot.Link
	if kind == "config" {
		value = snapshot.Config
	}
	switch kind {
	case "config":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": snapshot.Filename}))
		_, _ = io.WriteString(w, value)
	case "link":
		// A profile too large for QR must still offer the clipboard link.
		chunks, _ := artifact.QRChunks(value)
		jsonReply(w, 200, map[string]any{"link": value, "qrParts": len(chunks), "version": snapshot.Version})
	case "qr":
		chunks, err := artifact.QRChunks(value)
		if err != nil {
			problem(w, 422, "QR is unavailable for this profile")
			return
		}
		part := 0
		if raw := r.URL.Query().Get("part"); raw != "" {
			part, err = strconv.Atoi(raw)
		}
		if err != nil || part < 0 || part >= len(chunks) {
			problem(w, 400, "Invalid QR part")
			return
		}
		png, err := qrcode.Encode(chunks[part], qrcode.Low, 768)
		if err != nil {
			problem(w, 422, "This profile is too large for a QR code; use the link or configuration file")
			return
		}
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(png)
	}
}

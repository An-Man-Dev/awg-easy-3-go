package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"time"

	"awg-panel/internal/clientassets"
)

func (a *API) static(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" && r.Method != "HEAD" {
		problem(w, 405, "Method not allowed")
		return
	}
	if r.URL.Path == "/profile.wasm" || r.URL.Path == "/wasm_exec.js" {
		name := strings.TrimPrefix(r.URL.Path, "/")
		file, err := clientassets.Files.Open("bundle/" + name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer file.Close()
		data, ok := file.(io.ReadSeeker)
		if !ok {
			http.Error(w, "Cannot seek embedded asset", http.StatusInternalServerError)
			return
		}
		if name == "profile.wasm" {
			w.Header().Set("Content-Type", "application/wasm")
		} else {
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		}
		http.ServeContent(w, r, name, time.Time{}, data)
		return
	}
	files := map[string]string{"/": "index.html", "/index.html": "index.html", "/app.js": "app.js", "/styles.css": "styles.css", "/logo.svg": "logo.svg", "/favicon.svg": "favicon.svg"}
	for _, module := range []string{"api", "i18n", "navigation", "confirmation", "network-status", "local-profile", "settings", "accounts", "transfer", "security", "devices", "key-policy"} {
		files["/modules/"+module+".js"] = "modules/" + module + ".js"
	}
	for _, lang := range []string{"en", "ru"} {
		files["/locales/"+lang+".js"] = "locales/" + lang + ".js"
	}
	name, ok := files[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	f, err := a.root.Open(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 2<<20 {
		http.NotFound(w, r)
		return
	}
	b, err := io.ReadAll(io.LimitReader(f, 2<<20))
	if err != nil {
		problem(w, 500, "Cannot read web asset")
		return
	}
	h := sha256.Sum256(b)
	w.Header().Set("ETag", `"`+hex.EncodeToString(h[:])+`"`)
	if name == "index.html" || strings.HasSuffix(name, ".js") {
		w.Header().Set("Cache-Control", "no-cache")
	} else {
		w.Header().Set("Cache-Control", "public, max-age=3600, must-revalidate")
	}
	switch {
	case name == "index.html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	case strings.HasSuffix(name, ".js"):
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	case name == "logo.svg" || name == "favicon.svg":
		w.Header().Set("Content-Type", "image/svg+xml")
	case name == "styles.css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	}
	http.ServeContent(w, r, name, info.ModTime(), bytes.NewReader(b))
}

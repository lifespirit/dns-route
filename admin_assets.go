package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
	"time"
)

// Serve only the explicit, embedded UI assets; never expose template files or
// filesystem paths. Version-independent URLs are revalidated on each load.
func serveAdminAsset(w http.ResponseWriter, r *http.Request) {
	var name, contentType string
	switch r.URL.Path {
	case "/assets/bootstrap.min.css":
		name, contentType = "static/bootstrap.min.css", "text/css; charset=utf-8"
	case "/assets/admin.css":
		name, contentType = "static/admin.css", "text/css; charset=utf-8"
	case "/assets/bootstrap.LICENSE":
		name, contentType = "static/bootstrap.LICENSE", "text/plain; charset=utf-8"
	default:
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data, err := templateFS.ReadFile(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", fmt.Sprintf("\"%x\"", sha256.Sum256(data)))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
}

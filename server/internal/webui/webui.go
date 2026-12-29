package webui

import (
	"embed"
	"net/http"
	"os"
	"path/filepath"
)

//go:embed index.html join.html install.ps1 install.sh
var assets embed.FS

var allowedPluginFiles = map[string]string{
	"/plugin/main.js":       "application/javascript; charset=utf-8",
	"/plugin/manifest.json": "application/json; charset=utf-8",
	"/plugin/styles.css":    "text/css; charset=utf-8",
}

func Handler(pluginDistDir string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		switch r.URL.Path {
		case "/", "/index.html":
			serveEmbedded(w, "index.html", "text/html; charset=utf-8")
			return
		case "/join", "/join.html":
			serveEmbedded(w, "join.html", "text/html; charset=utf-8")
			return
		case "/install.ps1":
			serveEmbedded(w, "install.ps1", "text/plain; charset=utf-8")
			return
		case "/install.sh":
			serveEmbedded(w, "install.sh", "text/x-shellscript; charset=utf-8")
			return
		}

		if ct, ok := allowedPluginFiles[r.URL.Path]; ok {
			if pluginDistDir == "" {
				http.NotFound(w, r)
				return
			}
			fileName := filepath.Base(r.URL.Path)
			data, err := os.ReadFile(filepath.Join(pluginDistDir, fileName))
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", ct)
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
			return
		}

		http.NotFound(w, r)
	})
}

func serveEmbedded(w http.ResponseWriter, name, contentType string) {
	data, err := assets.ReadFile(name)
	if err != nil {
		http.Error(w, "ui asset missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

package web

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed assets
var embeddedAssets embed.FS

func serveEmbeddedAsset(w http.ResponseWriter, r *http.Request, name string) {
	if !requireMethod(w, r, http.MethodGet, http.MethodHead) {
		return
	}
	if name == "" || name == "." || strings.HasSuffix(name, "/") || !fs.ValidPath(name) {
		writeError(w, http.StatusNotFound, codeNotFound, "资源不存在")
		return
	}
	data, err := embeddedAssets.ReadFile("assets/" + name)
	if err != nil {
		writeError(w, http.StatusNotFound, codeNotFound, "资源不存在")
		return
	}
	w.Header().Set("Content-Type", assetContentType(name))
	w.Header().Set("Content-Length", assetLength(data))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

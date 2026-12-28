package webui

import (
	"embed"
	"io/fs"
)

//go:embed static/*
var embeddedStatic embed.FS

// FS returns the embedded static Web UI rooted at static/.
func FS() fs.FS {
	sub, err := fs.Sub(embeddedStatic, "static")
	if err != nil {
		return embeddedStatic
	}
	return sub
}

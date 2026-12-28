package toolkitassets

import "embed"

// EmbeddedFiles embeds the canonical PowerShell 5.1 security engine scripts,
// baseline config.json, example local override, and CHANGELOG directly into
// WindowsSecurityToolkit.exe so 1-click self-updates upgrade both UI & engine atomically.
//
//go:embed win-client-hardening/scripts/*.ps1
//go:embed win-client-hardening/config.json
//go:embed win-client-hardening/config.local.example.json
//go:embed win-client-hardening/CHANGELOG.md
var EmbeddedFiles embed.FS

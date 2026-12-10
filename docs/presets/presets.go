// Package presets embeds the preset APIs, so that a config can name one
// instead of copying it (ADR 0023).
package presets

import "embed"

//go:embed *.yaml
var Files embed.FS

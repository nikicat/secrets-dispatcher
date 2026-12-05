//go:build !dev

package api

import "embed"

// The built frontend from web/dist/.
//
//go:embed web/dist/*
var WebAssets embed.FS

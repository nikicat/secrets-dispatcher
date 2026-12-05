//go:build dev

package api

import "embed"

// Empty in dev builds, where the Vite dev server serves the frontend.
var WebAssets embed.FS

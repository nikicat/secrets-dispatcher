package api

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
)

// The build's version, a hash of the embedded assets, which the web UI compares
// to reload after an upgrade. Empty in dev builds, which embed none.
// TEST_BUILD_VERSION overrides it for tests.
var BuildVersion string

func init() {
	if override := os.Getenv("TEST_BUILD_VERSION"); override != "" {
		BuildVersion = override
	} else {
		BuildVersion = computeVersion()
	}
}

func computeVersion() string {
	content, err := fs.ReadFile(WebAssets, "web/dist/index.html")
	if err != nil {
		return "" // Empty version = dev mode, skip checks
	}
	hash := sha256.Sum256(content)
	return hex.EncodeToString(hash[:])[:12]
}

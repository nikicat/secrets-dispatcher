package httpproxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
)

// Returns every API's CA certificate, in PEM, from the proxy at the URL
// (ADR 0022). Errors when the proxy answers other than 200.
func FetchCAs(ctx context.Context, proxyURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, proxyURL+caBundlePath, nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // read in full
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", resp.Status, body)
	}
	return body, nil
}

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/deepakbharadwaj/merklog/merkle"
)

// Client talks to a merklog server. It does not trust the server: callers
// verify everything it returns against signed checkpoints.
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

func (c *Client) get(ctx context.Context, path string, query url.Values) ([]byte, error) {
	u := strings.TrimSuffix(c.BaseURL, "/") + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server: GET %s: %s: %s", path, resp.Status, strings.TrimSpace(string(body)))
	}
	return body, nil
}

// Add submits an entry and returns its index.
func (c *Client) Add(ctx context.Context, data []byte) (AddResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(c.BaseURL, "/")+"/add", bytes.NewReader(data))
	if err != nil {
		return AddResponse{}, err
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return AddResponse{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return AddResponse{}, fmt.Errorf("server: POST /add: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	var out AddResponse
	return out, json.Unmarshal(body, &out)
}

// Checkpoint fetches the signed checkpoint (unverified).
func (c *Client) Checkpoint(ctx context.Context) ([]byte, error) {
	return c.get(ctx, "/checkpoint", nil)
}

// Entry fetches entry i.
func (c *Client) Entry(ctx context.Context, i uint64) ([]byte, error) {
	return c.get(ctx, "/entry/"+strconv.FormatUint(i, 10), nil)
}

// InclusionProof fetches the proof for entry index in tree size.
func (c *Client) InclusionProof(ctx context.Context, index, size uint64) ([]merkle.Hash, error) {
	body, err := c.get(ctx, "/proof/inclusion", url.Values{"index": {strconv.FormatUint(index, 10)}, "size": {strconv.FormatUint(size, 10)}})
	if err != nil {
		return nil, err
	}
	var r InclusionResponse
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, err
	}
	return DecodeHashes(r.Hashes)
}

// ConsistencyProof fetches the proof that tree first is a prefix of tree second.
func (c *Client) ConsistencyProof(ctx context.Context, first, second uint64) ([]merkle.Hash, error) {
	body, err := c.get(ctx, "/proof/consistency", url.Values{"first": {strconv.FormatUint(first, 10)}, "second": {strconv.FormatUint(second, 10)}})
	if err != nil {
		return nil, err
	}
	var r ConsistencyResponse
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, err
	}
	return DecodeHashes(r.Hashes)
}

package proxy

import (
	"biubo-waf/internal/config"
	"biubo-waf/internal/utils"
	"bytes"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var httpClient = &http.Client{
	Transport: &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 20,
		IdleConnTimeout:     90 * time.Second,
	},
	Timeout: 30 * time.Second,
}

type ForwardResponse struct {
	Body       []byte
	StatusCode int
	Headers    []HeaderTuple
}

type HeaderTuple struct {
	Key   string
	Value string
}

func ForwardRequest(
	targetBase string,
	path string,
	method string,
	headers http.Header,
	body []byte,
	cookies map[string]string,
	queryString string,
) (*ForwardResponse, error) {
	targetURL := strings.TrimSuffix(targetBase, "/") + "/" + strings.TrimPrefix(path, "/")
	if queryString != "" {
		targetURL += "?" + queryString
	}

	req, err := http.NewRequest(method, targetURL, bytes.NewBuffer(body))
	if err != nil {
		return nil, err
	}

	for key, values := range headers {
		for _, value := range values {
			if !utils.IsWSGIForbiddenHeader(key) {
				req.Header.Set(key, value)
			}
		}
	}

	if !config.Settings.Security.HostForward {
		parsedURL, _ := url.Parse(targetBase)
		if parsedURL != nil {
			req.Host = parsedURL.Host
		}
	}

	req.Header.Set("Accept-Encoding", "gzip, deflate, br")

	for key, value := range cookies {
		req.AddCookie(&http.Cookie{Name: key, Value: value})
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	filteredHeaders := make([]HeaderTuple, 0)
	for key, values := range resp.Header {
		for _, value := range values {
			if !utils.IsStripResponseHeader(key) {
				filteredHeaders = append(filteredHeaders, HeaderTuple{Key: key, Value: value})
			}
		}
	}

	return &ForwardResponse{
		Body:       respBody,
		StatusCode: resp.StatusCode,
		Headers:    filteredHeaders,
	}, nil
}

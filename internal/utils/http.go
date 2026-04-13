package utils

import (
	"regexp"
	"strings"
)

var (
	wsgiForbiddenHeaders = map[string]bool{
		"transfer-encoding": true,
		"connection":        true,
		"keep-alive":        true,
		"te":                true,
		"trailers":          true,
		"upgrade":           true,
	}

	stripResponseHeaders = map[string]bool{
		"content-encoding":  true,
		"content-length":    true,
		"transfer-encoding": true,
		"connection":        true,
	}

	staticExtensions = []string{
		".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg",
		".woff", ".woff2", ".ttf", ".eot", ".map", ".zip", ".tar", ".gz",
		".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
		".mp3", ".mp4", ".avi", ".mov", ".webm", ".ogg",
		".xml", ".json", ".yaml", ".yml", ".txt", ".md",
		".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp",
		".avi", ".mpg", ".mpeg", ".webm",
	}

	staticPathPrefixes = []string{
		"/static/", "/assets/", "/public/", "/media/",
		"/images/", "/css/", "/js/", "/fonts/",
	}

	staticRegex = regexp.MustCompile(`(?i)\.(css|js|png|jpg|jpeg|gif|ico|svg|woff|woff2|ttf|eot|map|zip|tar|gz|pdf|doc|docx|xls|xlsx|ppt|pptx|mp3|mp4|avi|mov|webm|ogg|xml|json|yaml|yml|txt|md|bmp|webp|mpg|mpeg)$`)
)

func IsStaticResource(url string) bool {
	if url == "" {
		return false
	}

	lowerURL := strings.ToLower(url)
	noQueryURL := strings.Split(lowerURL, "?")[0]

	for _, prefix := range staticPathPrefixes {
		if strings.HasPrefix(noQueryURL, prefix) {
			return true
		}
	}

	return staticRegex.MatchString(noQueryURL)
}

func IsWSGIForbiddenHeader(key string) bool {
	return wsgiForbiddenHeaders[strings.ToLower(key)]
}

func IsStripResponseHeader(key string) bool {
	return stripResponseHeaders[strings.ToLower(key)]
}

var WSGIForbiddenHeaders = wsgiForbiddenHeaders
var StripResponseHeaders = stripResponseHeaders

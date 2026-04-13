package utils

import (
	"regexp"
	"strings"
)

type UAParser struct {
	browser        string
	browserVersion string
	os             string
	osVersion      string
	isMobile       bool
	isBot          bool
}

var (
	botPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(bot|spider|crawler|scraper|curl|python|requests|go-http|java|libwww|apache-http)`),
		regexp.MustCompile(`(?i)(googlebot|bingbot|slurp|duckduckbot|yandexbot|baiduspider|facebookexternalhit|twitterbot)`),
		regexp.MustCompile(`(?i)(presto|playstation|	xbox|ipad|iphone|android)`),
		regexp.MustCompile(`(?i)(nikto|dirbuster| gobuster|wfuzz|sqlmap|nmap|metasploit)`),
	}

	browserPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)Edg/([0-9.]+)`),
		regexp.MustCompile(`(?i)Chrome/([0-9.]+)`),
		regexp.MustCompile(`(?i)Firefox/([0-9.]+)`),
		regexp.MustCompile(`(?i)Safari/([0-9.]+)`),
		regexp.MustCompile(`(?i)Opera|OPR/([0-9.]+)`),
		regexp.MustCompile(`(?i)MSIE|Trident/([0-9.]+)`),
	}

	osPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)Windows NT 10`),
		regexp.MustCompile(`(?i)Windows NT 6\.3`),
		regexp.MustCompile(`(?i)Windows`),
		regexp.MustCompile(`(?i)Mac OS X ([0-9_.]+)`),
		regexp.MustCompile(`(?i)Linux`),
		regexp.MustCompile(`(?i)Android ([0-9.]+)`),
		regexp.MustCompile(`(?i)iPhone OS ([0-9_]+)`),
	}
)

func ParseUA(ua string) *UAParser {
	if ua == "" {
		return &UAParser{}
	}

	p := &UAParser{}

	for _, pattern := range botPatterns {
		if pattern.MatchString(ua) {
			p.isBot = true
			break
		}
	}

	for _, pattern := range browserPatterns {
		matches := pattern.FindStringSubmatch(ua)
		if len(matches) > 1 {
			p.browser = strings.TrimSpace(matches[1])
			if p.browser == "14.1" && strings.Contains(ua, "Safari") {
				continue
			}
			break
		}
	}

	for _, pattern := range osPatterns {
		if pattern.MatchString(ua) {
			p.os = strings.TrimSpace(pattern.FindString(ua))
			break
		}
	}

	mobilePatterns := []*regexp.Regexp{
		regexp.MustCompile(`(?i)Mobile|iPhone|iPad|Android|webOS|BlackBerry|IEMobile|Opera Mini`),
	}
	for _, pattern := range mobilePatterns {
		if pattern.MatchString(ua) {
			p.isMobile = true
			break
		}
	}

	return p
}

func (p *UAParser) IsBot() bool {
	return p.isBot
}

func (p *UAParser) IsMobile() bool {
	return p.isMobile
}

func (p *UAParser) GetBrowser() string {
	return p.browser
}

func (p *UAParser) GetOS() string {
	return p.os
}

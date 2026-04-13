package security

import (
	"biubo-waf/internal/config"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"
)

func GetChallengeToken(ip string, userAgent string) string {
	hourTimestamp := int(time.Now().Unix() / 3600)
	raw := fmt.Sprintf("%s|%s|%d", ip, userAgent, hourTimestamp)

	h := hmac.New(sha256.New, []byte(config.Settings.Security.ChallengeSecret))
	h.Write([]byte(raw))
	signature := hex.EncodeToString(h.Sum(nil))

	return fmt.Sprintf("%d|%s", hourTimestamp, signature)
}

type TokenStatus string

const (
	TokenStatusValid   TokenStatus = "valid"
	TokenStatusInvalid TokenStatus = "invalid"
	TokenStatusExpired TokenStatus = "expired"
	TokenStatusMissing TokenStatus = "missing"
)

func VerifyChallengeToken(token string, ip string, userAgent string) TokenStatus {
	if token == "" {
		return TokenStatusMissing
	}

	parts := make([]string, 0)
	currentPart := ""
	for i := 0; i < len(token); i++ {
		if token[i] == '|' {
			parts = append(parts, currentPart)
			currentPart = ""
		} else {
			currentPart += string(token[i])
		}
	}
	parts = append(parts, currentPart)

	if len(parts) != 2 {
		return TokenStatusInvalid
	}

	tsStr := parts[0]
	signature := parts[1]

	currentHour := int(time.Now().Unix() / 3600)
	ts, err := strconv.Atoi(tsStr)
	if err != nil {
		return TokenStatusInvalid
	}

	if ts != currentHour && ts != currentHour-1 {
		return TokenStatusExpired
	}

	raw := fmt.Sprintf("%s|%s|%d", ip, userAgent, ts)
	h := hmac.New(sha256.New, []byte(config.Settings.Security.ChallengeSecret))
	h.Write([]byte(raw))
	expectedSignature := hex.EncodeToString(h.Sum(nil))

	if !hmac.Equal([]byte(expectedSignature), []byte(signature)) {
		return TokenStatusInvalid
	}

	return TokenStatusValid
}

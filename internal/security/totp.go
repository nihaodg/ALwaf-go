package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"strings"
	"sync"
	"time"
)

type TOTP struct {
	Secret   string
	Issuer   string
	Accounts map[string]*TOTPAccount
}

type TOTPAccount struct {
	Username      string
	Secret        string
	CreatedAt     time.Time
	LastUsed      time.Time
	scratchTokens []string
}

var defaultTOTP *TOTP

func init() {
	defaultTOTP = NewTOTP("ALwaf-go")
}

func NewTOTP(issuer string) *TOTP {
	return &TOTP{
		Issuer:   issuer,
		Accounts: make(map[string]*TOTPAccount),
	}
}

func GetTOTP() *TOTP {
	return defaultTOTP
}

func (t *TOTP) GenerateSecret() (string, error) {
	secret := make([]byte, 20)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}

	encoded := base32.StdEncoding.EncodeToString(secret)
	return strings.TrimRight(encoded, "="), nil
}

func (t *TOTP) GenerateProvisioningURI(accountName, secret string) string {
	encodedIssuer := base32.StdEncoding.EncodeToString([]byte(t.Issuer))
	encodedAccount := base32.StdEncoding.EncodeToString([]byte(accountName))

	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30",
		encodedIssuer, encodedAccount, secret, encodedIssuer)
}

func (t *TOTP) AddAccount(username, secret string) *TOTPAccount {
	account := &TOTPAccount{
		Username:  username,
		Secret:    secret,
		CreatedAt: time.Now(),
	}
	t.Accounts[username] = account
	return account
}

func (t *TOTP) GetAccount(username string) *TOTPAccount {
	return t.Accounts[username]
}

func (t *TOTP) ValidateToken(username, token string) bool {
	account, exists := t.Accounts[username]
	if !exists {
		return false
	}

	expectedToken := t.generateToken(account.Secret)

	if token == expectedToken {
		account.LastUsed = time.Now()
		return true
	}

	for _, scratch := range account.scratchTokens {
		if token == scratch {
			account.LastUsed = time.Now()
			return true
		}
	}

	return false
}

func (t *TOTP) GenerateScratchTokens(username string, count int) []string {
	account, exists := t.Accounts[username]
	if !exists {
		return nil
	}

	tokens := make([]string, count)
	for i := 0; i < count; i++ {
		token := make([]byte, 8)
		rand.Read(token)
		tokens[i] = fmt.Sprintf("%08d", binary.BigEndian.Uint64(token)%100000000)
		account.scratchTokens = append(account.scratchTokens, tokens[i])
	}

	return tokens
}

func (t *TOTP) generateToken(secret string) string {
	secretBytes, err := base32.StdEncoding.DecodeString(secret)
	if err != nil {
		return ""
	}

	counter := uint64(time.Now().Unix() / 30)

	hash := hmac.New(sha1.New, secretBytes)
	hash.Write([]byte{
		byte(counter >> 56),
		byte(counter >> 48),
		byte(counter >> 40),
		byte(counter >> 32),
		byte(counter >> 24),
		byte(counter >> 16),
		byte(counter >> 8),
		byte(counter),
	})

	h := hash.Sum(nil)

	offset := h[len(h)-1] & 0x0f
	binary.BigEndian.PutUint32(h[offset:offset+4], binary.BigEndian.Uint32(h[offset:offset+4])&0x7fffffff)

	otp := binary.BigEndian.Uint32(h[offset:offset+4]) % uint32(math.Pow10(6))

	return fmt.Sprintf("%06d", otp)
}

func (t *TOTP) IsEnabled() bool {
	return len(t.Accounts) > 0
}

func (t *TOTP) IsConfigured() bool {
	return len(t.Accounts) > 0
}

func ValidateIP(ip string, allowedIPs []string) bool {
	if len(allowedIPs) == 0 {
		return true
	}

	for _, allowed := range allowedIPs {
		if allowed == ip {
			return true
		}
		if strings.Contains(allowed, "/") {
			if isIPInCIDR(ip, allowed) {
				return true
			}
		}
	}

	return false
}

func isIPInCIDR(ipStr, cidrStr string) bool {
	_, ipNet, err := net.ParseCIDR(cidrStr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	return ipNet.Contains(ip)
}

type RateLimiterSliding struct {
	requests map[string]*slidingWindowRate
	mu       sync.RWMutex
	limit    int
	window   time.Duration
}

type slidingWindowRate struct {
	timestamps []int64
}

func NewRateLimiterSliding(limit int, window time.Duration) *RateLimiterSliding {
	return &RateLimiterSliding{
		requests: make(map[string]*slidingWindowRate),
		limit:    limit,
		window:   window,
	}
}

func (r *RateLimiterSliding) Allow(ip string) bool {
	now := time.Now().Unix()
	windowStart := now - int64(r.window.Seconds())

	r.mu.Lock()
	defer r.mu.Unlock()

	entry, exists := r.requests[ip]
	if !exists {
		entry = &slidingWindowRate{
			timestamps: make([]int64, 0),
		}
		r.requests[ip] = entry
	}

	valid := make([]int64, 0)
	for _, ts := range entry.timestamps {
		if ts > windowStart {
			valid = append(valid, ts)
		}
	}
	entry.timestamps = valid

	if len(entry.timestamps) >= r.limit {
		return false
	}

	entry.timestamps = append(entry.timestamps, now)
	return true
}

func (r *RateLimiterSliding) GetRemaining(ip string) int {
	now := time.Now().Unix()
	windowStart := now - int64(r.window.Seconds())

	r.mu.RLock()
	defer r.mu.RUnlock()

	entry, exists := r.requests[ip]
	if !exists {
		return r.limit
	}

	count := 0
	for _, ts := range entry.timestamps {
		if ts > windowStart {
			count++
		}
	}

	remaining := r.limit - count
	if remaining < 0 {
		return 0
	}
	return remaining
}

package handlers

import (
	"biubo-waf/internal/config"
	"biubo-waf/internal/security"
	"encoding/json"
	"net/http"
)

func TOTPStatusHandler(w http.ResponseWriter, r *http.Request) {
	totp := security.GetTOTP()

	sendJSON(w, map[string]interface{}{
		"enabled": totp.IsEnabled(),
		"issuer":  config.Settings.Security.TOTPIssuer,
	}, 200)
}

func TOTPSetupHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		sendJSON(w, map[string]interface{}{"error": "Invalid request"}, 400)
		return
	}

	if req.Username == "" {
		sendJSON(w, map[string]interface{}{"error": "Username required"}, 400)
		return
	}

	totp := security.GetTOTP()
	secret, err := totp.GenerateSecret()
	if err != nil {
		sendJSON(w, map[string]interface{}{"error": "Failed to generate secret"}, 500)
		return
	}

	provisioningURI := totp.GenerateProvisioningURI(req.Username, secret)

	sendJSON(w, map[string]interface{}{
		"secret": secret,
		"qr":     "https://api.qrserver.com/v1/create-qr-code/?size=200x200&data=" + provisioningURI,
	}, 200)
}

func TOTPVerifyHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Code     string `json:"code"`
		Secret   string `json:"secret"`
		Action   string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		sendJSON(w, map[string]interface{}{"error": "Invalid request"}, 400)
		return
	}

	totp := security.GetTOTP()

	if req.Action == "enable" {
		if !totp.ValidateToken(req.Username, req.Code) {
			sendJSON(w, map[string]interface{}{"success": false, "error": "Invalid code"}, 401)
			return
		}

		totp.AddAccount(req.Username, req.Secret)
		tokens := totp.GenerateScratchTokens(req.Username, 10)

		sendJSON(w, map[string]interface{}{
			"success":        true,
			"scratch_tokens": tokens,
		}, 200)
		return
	}

	if !totp.ValidateToken(req.Username, req.Code) {
		sendJSON(w, map[string]interface{}{"success": false}, 401)
		return
	}

	sendJSON(w, map[string]interface{}{"success": true}, 200)
}

func TOTPDisableHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Code     string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		sendJSON(w, map[string]interface{}{"error": "Invalid request"}, 400)
		return
	}

	totp := security.GetTOTP()
	if !totp.ValidateToken(req.Username, req.Code) {
		sendJSON(w, map[string]interface{}{"success": false, "error": "Invalid code"}, 401)
		return
	}

	sendJSON(w, map[string]interface{}{"success": true}, 200)
}

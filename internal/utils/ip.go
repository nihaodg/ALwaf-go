package utils

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

var httpClient = &http.Client{
	Timeout: 5 * time.Second,
}

type IPInfo struct {
	Country     string `json:"country"`
	CountryName string `json:"countryName"`
	City        string `json:"city"`
	CityName    string `json:"cityName"`
	IP          string `json:"ip"`
}

func GetIPInfo(ip string) *IPInfo {
	if ip == "" || ip == "127.0.0.1" || ip == "::1" || ip == "0.0.0.0" {
		return &IPInfo{Country: "Local", City: "Local"}
	}

	resp, err := httpClient.Get(fmt.Sprintf("http://ip-api.com/json/%s?fields=country,countryCode,city", ip))
	if err != nil {
		return &IPInfo{}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return &IPInfo{}
	}

	var result struct {
		Country     string `json:"country"`
		CountryCode string `json:"countryCode"`
		City        string `json:"city"`
	}

	if err := json.Unmarshal(body, &result); err != nil {
		return &IPInfo{}
	}

	return &IPInfo{
		Country: result.Country,
		City:    result.City,
	}
}

func GetCountryFromIP(ip string) string {
	info := GetIPInfo(ip)
	return info.Country
}

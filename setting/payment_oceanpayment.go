/*
Copyright (C) 2023-2026 QuantumNous
Added 2026-12-17: Native Oceanpayment Hosted Checkout (Credit Card) configuration and validation.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.
*/
package setting

import (
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

const (
	OceanpaymentMaxTopUpUSD       = 10000
	OceanpaymentLiveMinTopUpFloor = 25
	OceanpaymentDefaultMinTopUp   = 25
	OceanpaymentDefaultUnitPrice  = 1.0
	OceanpaymentDefaultCurrency   = "USD"
	OceanpaymentDefaultProduct    = "API Compute Credits"
	OceanpaymentEnvLive           = "live"
	OceanpaymentEnvSandbox        = "sandbox"
)

var (
	oceanpaymentConfigMu sync.RWMutex

	OceanpaymentEnabled = false
	OceanpaymentSandbox = false
	OceanpaymentAccount = ""
	OceanpaymentTerminal = ""
	// OceanpaymentSecureCodeSecret intentionally ends with "Secret" so GET /api/option/ strips it.
	OceanpaymentSecureCodeSecret = ""
	OceanpaymentApplePayEnabled  = false
	OceanpaymentApplePayTerminal = ""
	// OceanpaymentApplePaySecureCodeSecret intentionally ends with "Secret" so GET /api/option/ strips it.
	OceanpaymentApplePaySecureCodeSecret = ""
	OceanpaymentGooglePayEnabled         = false
	OceanpaymentGooglePayTerminal        = ""
	// OceanpaymentGooglePaySecureCodeSecret intentionally ends with "Secret" so GET /api/option/ strips it.
	OceanpaymentGooglePaySecureCodeSecret = ""
	OceanpaymentCurrency                  = OceanpaymentDefaultCurrency
	OceanpaymentUnitPrice                 = OceanpaymentDefaultUnitPrice
	OceanpaymentMinTopUp                  = OceanpaymentDefaultMinTopUp
	OceanpaymentProductName               = OceanpaymentDefaultProduct
	OceanpaymentReturnUrl                 = ""
	OceanpaymentNoticeUrl                 = ""
	OceanpaymentEnforceWebhookIP          = false
)

// OceanpaymentTerminalConfig describes a single configured Oceanpayment payment channel/terminal.
type OceanpaymentTerminalConfig struct {
	PaymentMethod string // "oceanpayment", "oceanpayment_applepay", "oceanpayment_googlepay"
	GatewayMethod string // "Credit Card", "ApplePay", "GooglePay"
	DisplayName   string // "Credit Card", "Apple Pay", "Google Pay"
	Enabled       bool
	Terminal      string
	SecureCode    string
}

// OceanpaymentConfigSnapshot is an immutable point-in-time copy of all Oceanpayment runtime settings.
type OceanpaymentConfigSnapshot struct {
	Enabled             bool
	Sandbox             bool
	Environment         string
	Account             string
	Terminal            string
	SecureCode          string
	ApplePayEnabled     bool
	ApplePayTerminal    string
	ApplePaySecureCode  string
	GooglePayEnabled    bool
	GooglePayTerminal   string
	GooglePaySecureCode string
	Currency            string
	UnitPrice           float64
	MinTopUp            int
	ProductName         string
	ReturnUrl           string
	NoticeUrl           string
	EnforceWebhookIP    bool
}

// ResolvePaymentMethod maps a wallet payment_method identifier to its Oceanpayment terminal profile.
func (s OceanpaymentConfigSnapshot) ResolvePaymentMethod(paymentMethod string) (OceanpaymentTerminalConfig, bool) {
	switch strings.ToLower(strings.TrimSpace(paymentMethod)) {
	case "", "oceanpayment", "credit_card", "credit card":
		return OceanpaymentTerminalConfig{
			PaymentMethod: "oceanpayment",
			GatewayMethod: "Credit Card",
			DisplayName:   "Credit Card",
			Enabled:       s.Enabled,
			Terminal:      s.Terminal,
			SecureCode:    s.SecureCode,
		}, true
	case "oceanpayment_applepay", "applepay", "apple_pay", "apple pay":
		return OceanpaymentTerminalConfig{
			PaymentMethod: "oceanpayment_applepay",
			GatewayMethod: "ApplePay",
			DisplayName:   "Apple Pay",
			Enabled:       s.ApplePayEnabled,
			Terminal:      s.ApplePayTerminal,
			SecureCode:    s.ApplePaySecureCode,
		}, true
	case "oceanpayment_googlepay", "googlepay", "google_pay", "google pay":
		return OceanpaymentTerminalConfig{
			PaymentMethod: "oceanpayment_googlepay",
			GatewayMethod: "GooglePay",
			DisplayName:   "Google Pay",
			Enabled:       s.GooglePayEnabled,
			Terminal:      s.GooglePayTerminal,
			SecureCode:    s.GooglePaySecureCode,
		}, true
	default:
		return OceanpaymentTerminalConfig{}, false
	}
}

// ResolveTerminal finds the configured Oceanpayment terminal matching an incoming webhook, return, or order terminal ID.
func (s OceanpaymentConfigSnapshot) ResolveTerminal(terminal string) (OceanpaymentTerminalConfig, bool) {
	t := strings.TrimSpace(terminal)
	if t == "" {
		return OceanpaymentTerminalConfig{}, false
	}
	candidates := []OceanpaymentTerminalConfig{
		{
			PaymentMethod: "oceanpayment",
			GatewayMethod: "Credit Card",
			DisplayName:   "Credit Card",
			Enabled:       s.Enabled,
			Terminal:      s.Terminal,
			SecureCode:    s.SecureCode,
		},
		{
			PaymentMethod: "oceanpayment_applepay",
			GatewayMethod: "ApplePay",
			DisplayName:   "Apple Pay",
			Enabled:       s.ApplePayEnabled,
			Terminal:      s.ApplePayTerminal,
			SecureCode:    s.ApplePaySecureCode,
		},
		{
			PaymentMethod: "oceanpayment_googlepay",
			GatewayMethod: "GooglePay",
			DisplayName:   "Google Pay",
			Enabled:       s.GooglePayEnabled,
			Terminal:      s.GooglePayTerminal,
			SecureCode:    s.GooglePaySecureCode,
		},
	}
	for _, cand := range candidates {
		if cand.Terminal != "" && cand.SecureCode != "" && cand.Terminal == t {
			return cand, true
		}
	}
	return OceanpaymentTerminalConfig{}, false
}

// WithTerminal returns a copy of the snapshot scoped to one specific terminal's Terminal and SecureCode.
func (s OceanpaymentConfigSnapshot) WithTerminal(term OceanpaymentTerminalConfig) OceanpaymentConfigSnapshot {
	cp := s
	cp.Terminal = term.Terminal
	cp.SecureCode = term.SecureCode
	return cp
}

// HasAnyConfiguredTerminal reports whether at least one Oceanpayment terminal has both Terminal and SecureCode configured.
func (s OceanpaymentConfigSnapshot) HasAnyConfiguredTerminal() bool {
	return (s.Terminal != "" && s.SecureCode != "") ||
		(s.ApplePayTerminal != "" && s.ApplePaySecureCode != "") ||
		(s.GooglePayTerminal != "" && s.GooglePaySecureCode != "")
}

// HasAnyEnabledTerminal reports whether at least one Oceanpayment terminal is both enabled and fully configured.
func (s OceanpaymentConfigSnapshot) HasAnyEnabledTerminal() bool {
	if s.Account == "" {
		return false
	}
	return (s.Enabled && s.Terminal != "" && s.SecureCode != "") ||
		(s.ApplePayEnabled && s.ApplePayTerminal != "" && s.ApplePaySecureCode != "") ||
		(s.GooglePayEnabled && s.GooglePayTerminal != "" && s.GooglePaySecureCode != "")
}

// GetOceanpaymentConfigSnapshot returns a coherent read-locked snapshot of the active Oceanpayment config.
func GetOceanpaymentConfigSnapshot() OceanpaymentConfigSnapshot {
	oceanpaymentConfigMu.RLock()
	defer oceanpaymentConfigMu.RUnlock()

	env := OceanpaymentEnvLive
	if OceanpaymentSandbox {
		env = OceanpaymentEnvSandbox
	}
	currency := strings.ToUpper(strings.TrimSpace(OceanpaymentCurrency))
	if currency == "" {
		currency = OceanpaymentDefaultCurrency
	}
	unitPrice := OceanpaymentUnitPrice
	if math.IsNaN(unitPrice) || math.IsInf(unitPrice, 0) || unitPrice <= 0 {
		unitPrice = OceanpaymentDefaultUnitPrice
	}
	minTopUp := OceanpaymentMinTopUp
	if !OceanpaymentSandbox && minTopUp < OceanpaymentLiveMinTopUpFloor {
		minTopUp = OceanpaymentLiveMinTopUpFloor
	}
	if minTopUp < 1 {
		minTopUp = 1
	}
	if minTopUp > OceanpaymentMaxTopUpUSD {
		minTopUp = OceanpaymentMaxTopUpUSD
	}
	productName := strings.TrimSpace(OceanpaymentProductName)
	if productName == "" {
		productName = OceanpaymentDefaultProduct
	}

	return OceanpaymentConfigSnapshot{
		Enabled:             OceanpaymentEnabled,
		Sandbox:             OceanpaymentSandbox,
		Environment:         env,
		Account:             strings.TrimSpace(OceanpaymentAccount),
		Terminal:            strings.TrimSpace(OceanpaymentTerminal),
		SecureCode:          strings.TrimSpace(OceanpaymentSecureCodeSecret),
		ApplePayEnabled:     OceanpaymentApplePayEnabled,
		ApplePayTerminal:    strings.TrimSpace(OceanpaymentApplePayTerminal),
		ApplePaySecureCode:  strings.TrimSpace(OceanpaymentApplePaySecureCodeSecret),
		GooglePayEnabled:    OceanpaymentGooglePayEnabled,
		GooglePayTerminal:   strings.TrimSpace(OceanpaymentGooglePayTerminal),
		GooglePaySecureCode: strings.TrimSpace(OceanpaymentGooglePaySecureCodeSecret),
		Currency:            currency,
		UnitPrice:           unitPrice,
		MinTopUp:            minTopUp,
		ProductName:         productName,
		ReturnUrl:           strings.TrimSpace(OceanpaymentReturnUrl),
		NoticeUrl:           strings.TrimSpace(OceanpaymentNoticeUrl),
		EnforceWebhookIP:    OceanpaymentEnforceWebhookIP,
	}
}

// ApplyOceanpaymentOptionsBulk applies multiple Oceanpayment options atomically under a single write lock.
func ApplyOceanpaymentOptionsBulk(values map[string]string) {
	if len(values) == 0 {
		return
	}
	oceanpaymentConfigMu.Lock()
	defer oceanpaymentConfigMu.Unlock()
	for key, value := range values {
		applyOceanpaymentOptionLocked(key, value)
	}
}

// ApplyOceanpaymentOption applies one validated Oceanpayment option under write lock.
func ApplyOceanpaymentOption(key, value string) {
	oceanpaymentConfigMu.Lock()
	defer oceanpaymentConfigMu.Unlock()
	applyOceanpaymentOptionLocked(key, value)
}

func applyOceanpaymentOptionLocked(key, value string) {

	switch key {
	case "OceanpaymentEnabled":
		OceanpaymentEnabled = strings.TrimSpace(value) == "true"
	case "OceanpaymentSandbox":
		OceanpaymentSandbox = strings.TrimSpace(value) == "true"
	case "OceanpaymentAccount":
		OceanpaymentAccount = strings.TrimSpace(value)
	case "OceanpaymentTerminal":
		OceanpaymentTerminal = strings.TrimSpace(value)
	case "OceanpaymentSecureCodeSecret":
		OceanpaymentSecureCodeSecret = strings.TrimSpace(value)
	case "OceanpaymentApplePayEnabled":
		OceanpaymentApplePayEnabled = strings.TrimSpace(value) == "true"
	case "OceanpaymentApplePayTerminal":
		OceanpaymentApplePayTerminal = strings.TrimSpace(value)
	case "OceanpaymentApplePaySecureCodeSecret":
		OceanpaymentApplePaySecureCodeSecret = strings.TrimSpace(value)
	case "OceanpaymentGooglePayEnabled":
		OceanpaymentGooglePayEnabled = strings.TrimSpace(value) == "true"
	case "OceanpaymentGooglePayTerminal":
		OceanpaymentGooglePayTerminal = strings.TrimSpace(value)
	case "OceanpaymentGooglePaySecureCodeSecret":
		OceanpaymentGooglePaySecureCodeSecret = strings.TrimSpace(value)
	case "OceanpaymentCurrency":
		c := strings.ToUpper(strings.TrimSpace(value))
		if c == "" {
			c = OceanpaymentDefaultCurrency
		}
		OceanpaymentCurrency = c
	case "OceanpaymentUnitPrice":
		if parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64); err == nil && !math.IsNaN(parsed) && !math.IsInf(parsed, 0) && parsed > 0 {
			OceanpaymentUnitPrice = parsed
		}
	case "OceanpaymentMinTopUp":
		if parsed, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && parsed >= 1 {
			OceanpaymentMinTopUp = parsed
		}
	case "OceanpaymentProductName":
		v := strings.TrimSpace(value)
		if v == "" {
			v = OceanpaymentDefaultProduct
		}
		OceanpaymentProductName = v
	case "OceanpaymentReturnUrl":
		OceanpaymentReturnUrl = strings.TrimSpace(value)
	case "OceanpaymentNoticeUrl":
		OceanpaymentNoticeUrl = strings.TrimSpace(value)
	case "OceanpaymentEnforceWebhookIP":
		OceanpaymentEnforceWebhookIP = strings.TrimSpace(value) == "true"
	}
}

// IsOceanpaymentOptionKey reports whether key belongs to the Oceanpayment configuration group.
func IsOceanpaymentOptionKey(key string) bool {
	switch key {
	case "OceanpaymentEnabled", "OceanpaymentSandbox", "OceanpaymentAccount",
		"OceanpaymentTerminal", "OceanpaymentSecureCodeSecret",
		"OceanpaymentApplePayEnabled", "OceanpaymentApplePayTerminal", "OceanpaymentApplePaySecureCodeSecret",
		"OceanpaymentGooglePayEnabled", "OceanpaymentGooglePayTerminal", "OceanpaymentGooglePaySecureCodeSecret",
		"OceanpaymentCurrency", "OceanpaymentUnitPrice", "OceanpaymentMinTopUp",
		"OceanpaymentProductName", "OceanpaymentReturnUrl", "OceanpaymentNoticeUrl",
		"OceanpaymentEnforceWebhookIP":
		return true
	default:
		return false
	}
}

// ValidateOceanpaymentURL ensures optional callback/return URLs are strict absolute https:// URLs without credentials, fragments, or control characters.
func ValidateOceanpaymentURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if strings.ContainsAny(raw, "\r\n\t") {
		return fmt.Errorf("URL must not contain control characters")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("URL must be an absolute https:// URL without userinfo or fragment")
	}
	return nil
}

func isValidOceanpaymentID(v string, minLen, maxLen int) bool {
	if len(v) < minLen || len(v) > maxLen {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// ValidateOceanpaymentOptionSet validates a set of incoming Oceanpayment option updates merged over the current snapshot.
func ValidateOceanpaymentOptionSet(overrides map[string]string) error {
	if len(overrides) == 0 {
		return nil
	}
	snap := GetOceanpaymentConfigSnapshot()
	enabled := snap.Enabled
	sandbox := snap.Sandbox
	account := snap.Account
	terminal := snap.Terminal
	secureCode := snap.SecureCode
	applePayEnabled := snap.ApplePayEnabled
	applePayTerminal := snap.ApplePayTerminal
	applePaySecureCode := snap.ApplePaySecureCode
	googlePayEnabled := snap.GooglePayEnabled
	googlePayTerminal := snap.GooglePayTerminal
	googlePaySecureCode := snap.GooglePaySecureCode
	currency := snap.Currency
	unitPrice := snap.UnitPrice
	minTopUp := snap.MinTopUp
	productName := snap.ProductName
	returnUrl := snap.ReturnUrl
	noticeUrl := snap.NoticeUrl

	for k, v := range overrides {
		trimmed := strings.TrimSpace(v)
		switch k {
		case "OceanpaymentEnabled":
			if trimmed != "true" && trimmed != "false" {
				return fmt.Errorf("OceanpaymentEnabled must be true or false")
			}
			enabled = trimmed == "true"
		case "OceanpaymentSandbox":
			if trimmed != "true" && trimmed != "false" {
				return fmt.Errorf("OceanpaymentSandbox must be true or false")
			}
			sandbox = trimmed == "true"
		case "OceanpaymentAccount":
			if trimmed != "" && !isValidOceanpaymentID(trimmed, 4, 32) {
				return fmt.Errorf("OceanpaymentAccount must be 4-32 alphanumeric characters")
			}
			account = trimmed
		case "OceanpaymentTerminal":
			if trimmed != "" && !isValidOceanpaymentID(trimmed, 6, 32) {
				return fmt.Errorf("OceanpaymentTerminal must be 6-32 alphanumeric characters")
			}
			terminal = trimmed
		case "OceanpaymentSecureCodeSecret":
			if trimmed != "" && len(trimmed) < 16 {
				return fmt.Errorf("OceanpaymentSecureCodeSecret looks too short")
			}
			secureCode = trimmed
		case "OceanpaymentApplePayEnabled":
			if trimmed != "true" && trimmed != "false" {
				return fmt.Errorf("OceanpaymentApplePayEnabled must be true or false")
			}
			applePayEnabled = trimmed == "true"
		case "OceanpaymentApplePayTerminal":
			if trimmed != "" && !isValidOceanpaymentID(trimmed, 6, 32) {
				return fmt.Errorf("OceanpaymentApplePayTerminal must be 6-32 alphanumeric characters")
			}
			applePayTerminal = trimmed
		case "OceanpaymentApplePaySecureCodeSecret":
			if trimmed != "" && len(trimmed) < 16 {
				return fmt.Errorf("OceanpaymentApplePaySecureCodeSecret looks too short")
			}
			applePaySecureCode = trimmed
		case "OceanpaymentGooglePayEnabled":
			if trimmed != "true" && trimmed != "false" {
				return fmt.Errorf("OceanpaymentGooglePayEnabled must be true or false")
			}
			googlePayEnabled = trimmed == "true"
		case "OceanpaymentGooglePayTerminal":
			if trimmed != "" && !isValidOceanpaymentID(trimmed, 6, 32) {
				return fmt.Errorf("OceanpaymentGooglePayTerminal must be 6-32 alphanumeric characters")
			}
			googlePayTerminal = trimmed
		case "OceanpaymentGooglePaySecureCodeSecret":
			if trimmed != "" && len(trimmed) < 16 {
				return fmt.Errorf("OceanpaymentGooglePaySecureCodeSecret looks too short")
			}
			googlePaySecureCode = trimmed
		case "OceanpaymentCurrency":
			c := strings.ToUpper(trimmed)
			if c == "" {
				c = OceanpaymentDefaultCurrency
			}
			if c != "USD" {
				return fmt.Errorf("OceanpaymentCurrency must be USD")
			}
			currency = c
		case "OceanpaymentUnitPrice":
			parsed, err := strconv.ParseFloat(trimmed, 64)
			if err != nil || math.IsNaN(parsed) || math.IsInf(parsed, 0) || parsed <= 0 || parsed > 1000 {
				return fmt.Errorf("OceanpaymentUnitPrice must be a number between 0 and 1000")
			}
			unitPrice = parsed
		case "OceanpaymentMinTopUp":
			parsed, err := strconv.Atoi(trimmed)
			if err != nil || parsed < 1 || parsed > OceanpaymentMaxTopUpUSD {
				return fmt.Errorf("OceanpaymentMinTopUp must be between 1 and %d", OceanpaymentMaxTopUpUSD)
			}
			minTopUp = parsed
		case "OceanpaymentProductName":
			if len(trimmed) > 120 {
				return fmt.Errorf("OceanpaymentProductName cannot exceed 120 characters")
			}
			productName = trimmed
		case "OceanpaymentReturnUrl":
			if err := ValidateOceanpaymentURL(trimmed); err != nil {
				return fmt.Errorf("OceanpaymentReturnUrl: %w", err)
			}
			returnUrl = trimmed
		case "OceanpaymentNoticeUrl":
			if err := ValidateOceanpaymentURL(trimmed); err != nil {
				return fmt.Errorf("OceanpaymentNoticeUrl: %w", err)
			}
			noticeUrl = trimmed
		case "OceanpaymentEnforceWebhookIP":
			if trimmed != "true" && trimmed != "false" {
				return fmt.Errorf("OceanpaymentEnforceWebhookIP must be true or false")
			}
		}
	}

	if currency != "USD" {
		return fmt.Errorf("OceanpaymentCurrency must be USD")
	}
	if math.IsNaN(unitPrice) || math.IsInf(unitPrice, 0) || unitPrice <= 0 || unitPrice > 1000 {
		return fmt.Errorf("OceanpaymentUnitPrice must be positive")
	}
	minFloor := 1
	if !sandbox {
		minFloor = OceanpaymentLiveMinTopUpFloor
	}
	if minTopUp < minFloor || minTopUp > OceanpaymentMaxTopUpUSD {
		return fmt.Errorf("OceanpaymentMinTopUp must be between %d and %d USD", minFloor, OceanpaymentMaxTopUpUSD)
	}
	if len(productName) > 120 {
		return fmt.Errorf("OceanpaymentProductName cannot exceed 120 characters")
	}
	if err := ValidateOceanpaymentURL(returnUrl); err != nil {
		return fmt.Errorf("OceanpaymentReturnUrl: %w", err)
	}
	if err := ValidateOceanpaymentURL(noticeUrl); err != nil {
		return fmt.Errorf("OceanpaymentNoticeUrl: %w", err)
	}
	if enabled {
		if account == "" || terminal == "" || secureCode == "" {
			return fmt.Errorf("Oceanpayment Account, Terminal, and Secure Code are required before enabling Credit Card")
		}
	}
	if applePayEnabled {
		if account == "" || applePayTerminal == "" || applePaySecureCode == "" {
			return fmt.Errorf("Oceanpayment Account, Apple Pay Terminal, and Apple Pay Secure Code are required before enabling Apple Pay")
		}
	}
	if googlePayEnabled {
		if account == "" || googlePayTerminal == "" || googlePaySecureCode == "" {
			return fmt.Errorf("Oceanpayment Account, Google Pay Terminal, and Google Pay Secure Code are required before enabling Google Pay")
		}
	}
	// Ensure distinct terminal IDs across configured payment methods so webhook routing is unambiguous
	if terminal != "" && applePayTerminal != "" && terminal == applePayTerminal {
		return fmt.Errorf("Credit Card and Apple Pay terminals must use distinct terminal IDs")
	}
	if terminal != "" && googlePayTerminal != "" && terminal == googlePayTerminal {
		return fmt.Errorf("Credit Card and Google Pay terminals must use distinct terminal IDs")
	}
	if applePayTerminal != "" && googlePayTerminal != "" && applePayTerminal == googlePayTerminal {
		return fmt.Errorf("Apple Pay and Google Pay terminals must use distinct terminal IDs")
	}
	return nil
}

// ValidateOceanpaymentOption validates a single Oceanpayment option update merged over the current snapshot.
func ValidateOceanpaymentOption(key, value string) error {
	return ValidateOceanpaymentOptionSet(map[string]string{key: value})
}

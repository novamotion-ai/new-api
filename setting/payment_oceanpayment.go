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
	OceanpaymentCurrency         = OceanpaymentDefaultCurrency
	OceanpaymentUnitPrice        = OceanpaymentDefaultUnitPrice
	OceanpaymentMinTopUp         = OceanpaymentDefaultMinTopUp
	OceanpaymentProductName      = OceanpaymentDefaultProduct
	OceanpaymentReturnUrl        = ""
	OceanpaymentNoticeUrl        = ""
	OceanpaymentEnforceWebhookIP = false
)

// OceanpaymentConfigSnapshot is an immutable point-in-time copy of all Oceanpayment runtime settings.
type OceanpaymentConfigSnapshot struct {
	Enabled          bool
	Sandbox          bool
	Environment      string
	Account          string
	Terminal         string
	SecureCode       string
	Currency         string
	UnitPrice        float64
	MinTopUp         int
	ProductName      string
	ReturnUrl        string
	NoticeUrl        string
	EnforceWebhookIP bool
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
		Enabled:          OceanpaymentEnabled,
		Sandbox:          OceanpaymentSandbox,
		Environment:      env,
		Account:          strings.TrimSpace(OceanpaymentAccount),
		Terminal:         strings.TrimSpace(OceanpaymentTerminal),
		SecureCode:       strings.TrimSpace(OceanpaymentSecureCodeSecret),
		Currency:         currency,
		UnitPrice:        unitPrice,
		MinTopUp:         minTopUp,
		ProductName:      productName,
		ReturnUrl:        strings.TrimSpace(OceanpaymentReturnUrl),
		NoticeUrl:        strings.TrimSpace(OceanpaymentNoticeUrl),
		EnforceWebhookIP: OceanpaymentEnforceWebhookIP,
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
			return fmt.Errorf("Oceanpayment Account, Terminal, and Secure Code are required before enabling")
		}
	}
	return nil
}

// ValidateOceanpaymentOption validates a single Oceanpayment option update merged over the current snapshot.
func ValidateOceanpaymentOption(key, value string) error {
	return ValidateOceanpaymentOptionSet(map[string]string{key: value})
}

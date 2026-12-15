/*
Copyright (C) 2023-2026 QuantumNous
Modified 2026-12-14: Added native PayPal Orders v2 payment configuration and validation.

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
	"sync/atomic"
)

const (
	PayPalMaxTopUpUSD       = 10000
	PayPalLiveMinTopUpFloor = 25
	PayPalDefaultMinTopUp   = 25
	PayPalDefaultUnitPrice  = 1.0
	PayPalDefaultCurrency   = "USD"
	PayPalEnvLive           = "live"
	PayPalEnvSandbox        = "sandbox"
)

var (
	payPalConfigMu  sync.RWMutex
	payPalCredVer   atomic.Uint64
	PayPalEnabled   = false
	PayPalSandbox   = false
	PayPalClientId  = ""
	// PayPalClientSecret intentionally ends with "Secret" so GET /api/option/ strips it.
	PayPalClientSecret = ""
	PayPalWebhookId    = ""
	PayPalMerchantId   = ""
	PayPalCurrency     = PayPalDefaultCurrency
	PayPalUnitPrice    = PayPalDefaultUnitPrice
	PayPalMinTopUp     = PayPalDefaultMinTopUp
	PayPalBrandName    = ""
	PayPalReturnUrl    = ""
)

// PayPalConfigSnapshot is an immutable point-in-time copy of all PayPal runtime settings.
type PayPalConfigSnapshot struct {
	Enabled      bool
	Sandbox      bool
	Environment  string
	ClientId     string
	ClientSecret string
	WebhookId    string
	MerchantId   string
	Currency     string
	UnitPrice    float64
	MinTopUp     int
	BrandName    string
	ReturnUrl    string
	CredVersion  uint64
}

// GetPayPalConfigSnapshot returns a coherent read-locked snapshot of the active PayPal config.
func GetPayPalConfigSnapshot() PayPalConfigSnapshot {
	payPalConfigMu.RLock()
	defer payPalConfigMu.RUnlock()

	env := PayPalEnvLive
	if PayPalSandbox {
		env = PayPalEnvSandbox
	}
	currency := strings.ToUpper(strings.TrimSpace(PayPalCurrency))
	if currency == "" {
		currency = PayPalDefaultCurrency
	}
	unitPrice := PayPalUnitPrice
	if math.IsNaN(unitPrice) || math.IsInf(unitPrice, 0) || unitPrice <= 0 {
		unitPrice = PayPalDefaultUnitPrice
	}
	minTopUp := PayPalMinTopUp
	if !PayPalSandbox && minTopUp < PayPalLiveMinTopUpFloor {
		minTopUp = PayPalLiveMinTopUpFloor
	}
	if minTopUp < 1 {
		minTopUp = 1
	}
	if minTopUp > PayPalMaxTopUpUSD {
		minTopUp = PayPalMaxTopUpUSD
	}

	return PayPalConfigSnapshot{
		Enabled:      PayPalEnabled,
		Sandbox:      PayPalSandbox,
		Environment:  env,
		ClientId:     strings.TrimSpace(PayPalClientId),
		ClientSecret: strings.TrimSpace(PayPalClientSecret),
		WebhookId:    strings.TrimSpace(PayPalWebhookId),
		MerchantId:   strings.TrimSpace(PayPalMerchantId),
		Currency:     currency,
		UnitPrice:    unitPrice,
		MinTopUp:     minTopUp,
		BrandName:    strings.TrimSpace(PayPalBrandName),
		ReturnUrl:    strings.TrimSpace(PayPalReturnUrl),
		CredVersion:  payPalCredVer.Load(),
	}
}

// ApplyPayPalOption applies one validated PayPal option under write lock and bumps the credential version.
func ApplyPayPalOption(key, value string) {
	payPalConfigMu.Lock()
	defer payPalConfigMu.Unlock()

	switch key {
	case "PayPalEnabled":
		PayPalEnabled = value == "true"
	case "PayPalSandbox":
		PayPalSandbox = value == "true"
		payPalCredVer.Add(1)
	case "PayPalClientId":
		PayPalClientId = strings.TrimSpace(value)
		payPalCredVer.Add(1)
	case "PayPalClientSecret":
		PayPalClientSecret = strings.TrimSpace(value)
		payPalCredVer.Add(1)
	case "PayPalWebhookId":
		PayPalWebhookId = strings.TrimSpace(value)
	case "PayPalMerchantId":
		PayPalMerchantId = strings.TrimSpace(value)
	case "PayPalCurrency":
		c := strings.ToUpper(strings.TrimSpace(value))
		if c == "" {
			c = PayPalDefaultCurrency
		}
		PayPalCurrency = c
	case "PayPalUnitPrice":
		if parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64); err == nil && !math.IsNaN(parsed) && !math.IsInf(parsed, 0) && parsed > 0 {
			PayPalUnitPrice = parsed
		}
	case "PayPalMinTopUp":
		if parsed, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && parsed >= 1 {
			PayPalMinTopUp = parsed
		}
	case "PayPalBrandName":
		PayPalBrandName = strings.TrimSpace(value)
	case "PayPalReturnUrl":
		PayPalReturnUrl = strings.TrimSpace(value)
	}
}

// IsPayPalOptionKey reports whether key belongs to the PayPal configuration group.
func IsPayPalOptionKey(key string) bool {
	switch key {
	case "PayPalEnabled", "PayPalSandbox", "PayPalClientId", "PayPalClientSecret",
		"PayPalWebhookId", "PayPalMerchantId", "PayPalCurrency", "PayPalUnitPrice",
		"PayPalMinTopUp", "PayPalBrandName", "PayPalReturnUrl":
		return true
	default:
		return false
	}
}

// ValidatePayPalOptionSet validates a set of incoming PayPal option updates merged over the current snapshot.
// Works identically for both single-key PUT /api/option/ and atomic bulk POST /api/option/paypal/save.
func ValidatePayPalOptionSet(overrides map[string]string) error {
	if len(overrides) == 0 {
		return nil
	}
	snap := GetPayPalConfigSnapshot()
	enabled := snap.Enabled
	sandbox := snap.Sandbox
	clientId := snap.ClientId
	clientSecret := snap.ClientSecret
	webhookId := snap.WebhookId
	merchantId := snap.MerchantId
	currency := snap.Currency
	unitPrice := snap.UnitPrice
	minTopUp := snap.MinTopUp
	brandName := snap.BrandName
	returnUrl := snap.ReturnUrl

	for key, raw := range overrides {
		if !IsPayPalOptionKey(key) {
			continue
		}
		trimmed := strings.TrimSpace(raw)
		switch key {
		case "PayPalEnabled":
			if trimmed != "true" && trimmed != "false" {
				return fmt.Errorf("PayPalEnabled must be true or false")
			}
			enabled = trimmed == "true"
		case "PayPalSandbox":
			if trimmed != "true" && trimmed != "false" {
				return fmt.Errorf("PayPalSandbox must be true or false")
			}
			sandbox = trimmed == "true"
		case "PayPalClientId":
			clientId = trimmed
		case "PayPalClientSecret":
			clientSecret = trimmed
		case "PayPalWebhookId":
			webhookId = trimmed
		case "PayPalMerchantId":
			merchantId = trimmed
		case "PayPalCurrency":
			if trimmed != "" && strings.ToUpper(trimmed) != "USD" {
				return fmt.Errorf("PayPalCurrency must be USD")
			}
			if trimmed == "" {
				currency = PayPalDefaultCurrency
			} else {
				currency = strings.ToUpper(trimmed)
			}
		case "PayPalUnitPrice":
			parsed, err := strconv.ParseFloat(trimmed, 64)
			if err != nil || math.IsNaN(parsed) || math.IsInf(parsed, 0) || parsed <= 0 || parsed > 1000 {
				return fmt.Errorf("PayPalUnitPrice must be a finite number between 0 and 1000")
			}
			unitPrice = parsed
		case "PayPalMinTopUp":
			parsed, err := strconv.Atoi(trimmed)
			if err != nil || parsed < 1 || parsed > PayPalMaxTopUpUSD {
				return fmt.Errorf("PayPalMinTopUp must be an integer between 1 and %d", PayPalMaxTopUpUSD)
			}
			minTopUp = parsed
		case "PayPalBrandName":
			if len(trimmed) > 127 {
				return fmt.Errorf("PayPalBrandName cannot exceed 127 characters")
			}
			brandName = trimmed
		case "PayPalReturnUrl":
			if trimmed != "" {
				if err := ValidatePayPalReturnURL(trimmed); err != nil {
					return err
				}
			}
			returnUrl = trimmed
		}
	}

	_ = currency
	_ = unitPrice
	_ = brandName
	_ = returnUrl

	if !sandbox && minTopUp < PayPalLiveMinTopUpFloor {
		return fmt.Errorf("live PayPalMinTopUp cannot be less than %d USD", PayPalLiveMinTopUpFloor)
	}
	if enabled {
		if clientId == "" || clientSecret == "" || webhookId == "" {
			return fmt.Errorf("cannot enable PayPal before Client ID, Client Secret, and Webhook ID are configured")
		}
		if !sandbox && merchantId == "" {
			return fmt.Errorf("live PayPal requires PayPalMerchantId to be pinned before enabling")
		}
	}
	return nil
}

// ValidatePayPalOption validates single-key updates to PayPal options.
func ValidatePayPalOption(key, value string) error {
	if !IsPayPalOptionKey(key) {
		return nil
	}
	return ValidatePayPalOptionSet(map[string]string{key: value})
}

// ValidatePayPalReturnURL requires an explicit https:// URL without embedded credentials or fragments.
func ValidatePayPalReturnURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid PayPalReturnUrl: %w", err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("PayPalReturnUrl must be an absolute https:// URL")
	}
	if u.User != nil || u.Fragment != "" {
		return fmt.Errorf("PayPalReturnUrl must not contain userinfo or fragment")
	}
	return nil
}

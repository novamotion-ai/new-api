package controller

import (
	"strings"

	"github.com/QuantumNous/new-api/setting"
	"github.com/QuantumNous/new-api/setting/operation_setting"
)

func isPaymentComplianceConfirmed() bool {
	return operation_setting.IsPaymentComplianceConfirmed()
}

func isStripeTopUpEnabled() bool {
	if !isPaymentComplianceConfirmed() {
		return false
	}
	return strings.TrimSpace(setting.StripeApiSecret) != "" &&
		strings.TrimSpace(setting.StripeWebhookSecret) != "" &&
		strings.TrimSpace(setting.StripePriceId) != ""
}

func isStripeWebhookConfigured() bool {
	return strings.TrimSpace(setting.StripeWebhookSecret) != ""
}

func isStripeWebhookEnabled() bool {
	return isStripeTopUpEnabled()
}

func isCreemTopUpEnabled() bool {
	if !isPaymentComplianceConfirmed() {
		return false
	}
	products := strings.TrimSpace(setting.CreemProducts)
	return strings.TrimSpace(setting.CreemApiKey) != "" &&
		products != "" &&
		products != "[]"
}

func isCreemWebhookConfigured() bool {
	return strings.TrimSpace(setting.CreemWebhookSecret) != ""
}

func isCreemWebhookEnabled() bool {
	return isCreemTopUpEnabled() && isCreemWebhookConfigured()
}

func isWaffoTopUpEnabled() bool {
	if !isPaymentComplianceConfirmed() {
		return false
	}
	if !setting.WaffoEnabled {
		return false
	}

	return isWaffoWebhookConfigured()
}

func isWaffoWebhookConfigured() bool {
	if setting.WaffoSandbox {
		return strings.TrimSpace(setting.WaffoSandboxApiKey) != "" &&
			strings.TrimSpace(setting.WaffoSandboxPrivateKey) != "" &&
			strings.TrimSpace(setting.WaffoSandboxPublicCert) != ""
	}

	return strings.TrimSpace(setting.WaffoApiKey) != "" &&
		strings.TrimSpace(setting.WaffoPrivateKey) != "" &&
		strings.TrimSpace(setting.WaffoPublicCert) != ""
}

func isWaffoWebhookEnabled() bool {
	return isWaffoTopUpEnabled()
}

func isWaffoPancakeTopUpEnabled() bool {
	if !isPaymentComplianceConfirmed() {
		return false
	}
	// Presence-of-credentials = enabled. Webhook public keys ship inside
	// the SDK; mode (test/prod) is read from each event.
	return strings.TrimSpace(setting.WaffoPancakeMerchantID) != "" &&
		strings.TrimSpace(setting.WaffoPancakePrivateKey) != "" &&
		strings.TrimSpace(setting.WaffoPancakeProductID) != ""
}

func isWaffoPancakeWebhookConfigured() bool {
	return isWaffoPancakeTopUpEnabled()
}

func isWaffoPancakeWebhookEnabled() bool {
	return isWaffoPancakeTopUpEnabled()
}

func isEpayTopUpEnabled() bool {
	if !isPaymentComplianceConfirmed() {
		return false
	}
	return isEpayWebhookConfigured() && len(operation_setting.PayMethods) > 0
}

func isEpayWebhookConfigured() bool {
	if strings.TrimSpace(operation_setting.PayAddress) == "" || strings.TrimSpace(operation_setting.EpayId) == "" {
		return false
	}
	if paymentSetting := operation_setting.GetPaymentSetting(); paymentSetting.EpaySignType == operation_setting.EpaySignTypeRSA {
		return strings.TrimSpace(paymentSetting.EpayMerchantPrivateKey) != "" &&
			strings.TrimSpace(paymentSetting.EpayPlatformPublicKey) != ""
	}
	return strings.TrimSpace(operation_setting.EpayKey) != ""
}

func isEpayWebhookEnabled() bool {
	return isEpayTopUpEnabled()
}

// isPayPalWebhookConfigured reports whether PayPal API credentials + webhook ID are present
// so existing orders, returns, webhooks, and refunds can always be verified and reconciled
// even if new sales are paused via PayPalEnabled=false (Codex P1-3).
func isPayPalWebhookConfigured() bool {
	cfg := setting.GetPayPalConfigSnapshot()
	return cfg.ClientId != "" && cfg.ClientSecret != "" && cfg.WebhookId != ""
}

func isPayPalWebhookOperational() bool {
	return isPayPalWebhookConfigured()
}

func isPayPalWebhookEnabled() bool {
	return isPayPalWebhookOperational()
}

func isPayPalTopUpEnabled() bool {
	if !isPaymentComplianceConfirmed() {
		return false
	}
	cfg := setting.GetPayPalConfigSnapshot()
	if !cfg.Enabled {
		return false
	}
	if !isPayPalWebhookConfigured() {
		return false
	}
	if !cfg.Sandbox && cfg.MerchantId == "" {
		return false
	}
	return true
}

func isOceanpaymentWebhookConfigured() bool {
	cfg := setting.GetOceanpaymentConfigSnapshot()
	return cfg.Account != "" && cfg.HasAnyConfiguredTerminal()
}

func isOceanpaymentTopUpEnabled() bool {
	if !isPaymentComplianceConfirmed() {
		return false
	}
	cfg := setting.GetOceanpaymentConfigSnapshot()
	return cfg.Enabled && cfg.Account != "" && cfg.Terminal != "" && cfg.SecureCode != ""
}

func isOceanpaymentApplePayTopUpEnabled() bool {
	if !isPaymentComplianceConfirmed() {
		return false
	}
	cfg := setting.GetOceanpaymentConfigSnapshot()
	return cfg.ApplePayEnabled && cfg.Account != "" && cfg.ApplePayTerminal != "" && cfg.ApplePaySecureCode != ""
}

func isOceanpaymentGooglePayTopUpEnabled() bool {
	if !isPaymentComplianceConfirmed() {
		return false
	}
	cfg := setting.GetOceanpaymentConfigSnapshot()
	return cfg.GooglePayEnabled && cfg.Account != "" && cfg.GooglePayTerminal != "" && cfg.GooglePaySecureCode != ""
}

func isOceanpaymentAnyTopUpEnabled() bool {
	if !isPaymentComplianceConfirmed() {
		return false
	}
	return setting.GetOceanpaymentConfigSnapshot().HasAnyEnabledTerminal()
}

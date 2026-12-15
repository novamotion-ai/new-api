/*
Copyright (C) 2023-2026 QuantumNous
Modified 2026-12-14: Added hardened PayPal Orders v2 & Webhooks REST client with versioned OAuth cache and authoritative capture verifier.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.
*/
package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/setting"
	"github.com/shopspring/decimal"
)

const (
	payPalLiveAPIBase      = "https://api-m.paypal.com"
	payPalSandboxAPIBase   = "https://api-m.sandbox.paypal.com"
	payPalLiveWebOrigin    = "https://www.paypal.com"
	payPalSandboxWebOrigin = "https://www.sandbox.paypal.com"
	payPalMaxRespBytes     = 2 << 20 // 2 MiB hard response body ceiling
	payPalHTTPTimeout      = 15 * time.Second
	payPalTokenSafetySkew  = 60 * time.Second
)

var (
	payPalStrictMoneyRe = regexp.MustCompile(`^\d+(\.\d{2})?$`)

	ErrPayPalNotConfigured      = errors.New("paypal credentials are not configured")
	ErrPayPalAlreadyCaptured    = errors.New("paypal order already captured")
	ErrPayPalOrderNotApproved   = errors.New("paypal order is not approved for capture")
	ErrPayPalCapturePending     = errors.New("paypal capture is pending")
	ErrPayPalCaptureDeclined    = errors.New("paypal capture was declined")
	ErrPayPalVerificationFailed = errors.New("paypal authoritative capture verification failed")
	ErrPayPalReviewRequired     = errors.New("paypal capture requires manual reconciliation")
	ErrPayPalWebhookInvalid     = errors.New("paypal webhook signature verification failed")
	ErrPayPalWebhookUnavailable = errors.New("paypal webhook verification endpoint unavailable")
	ErrPayPalRiskBlocked        = errors.New("paypal order rejected by automated risk controls")
)

type PayPalAPIError struct {
	StatusCode int
	Name       string
	Issue      string
	Message    string
	DebugID    string
	IsClient   bool
}

func (e *PayPalAPIError) Error() string {
	return fmt.Sprintf("paypal api error status=%d name=%s issue=%s debug_id=%s msg=%s",
		e.StatusCode, e.Name, e.Issue, e.DebugID, e.Message)
}

type PayPalAmount struct {
	CurrencyCode string `json:"currency_code"`
	Value        string `json:"value"`
}

type PayPalPayee struct {
	EmailAddress string `json:"email_address,omitempty"`
	MerchantID   string `json:"merchant_id,omitempty"`
}

type PayPalCapture struct {
	ID           string       `json:"id"`
	Status       string       `json:"status"`
	Amount       PayPalAmount `json:"amount"`
	FinalCapture *bool        `json:"final_capture,omitempty"`
	CustomID     string       `json:"custom_id,omitempty"`
	InvoiceID    string       `json:"invoice_id,omitempty"`
	StatusDetail *struct {
		Reason string `json:"reason,omitempty"`
	} `json:"status_details,omitempty"`
	SupplementaryData *struct {
		RelatedIDs *struct {
			OrderID string `json:"order_id,omitempty"`
		} `json:"related_ids,omitempty"`
	} `json:"supplementary_data,omitempty"`
}

type PayPalPurchaseUnit struct {
	ReferenceID string       `json:"reference_id,omitempty"`
	CustomID    string       `json:"custom_id,omitempty"`
	InvoiceID   string       `json:"invoice_id,omitempty"`
	Amount      PayPalAmount `json:"amount"`
	Payee       *PayPalPayee `json:"payee,omitempty"`
	Payments    *struct {
		Captures []PayPalCapture `json:"captures,omitempty"`
	} `json:"payments,omitempty"`
}

type PayPalLink struct {
	Href   string `json:"href"`
	Rel    string `json:"rel"`
	Method string `json:"method,omitempty"`
}

type PayPalAddress struct {
	CountryCode string `json:"country_code,omitempty"`
}

type PayPalPayer struct {
	EmailAddress string         `json:"email_address,omitempty"`
	PayerID      string         `json:"payer_id,omitempty"`
	Address      *PayPalAddress `json:"address,omitempty"`
}

type PayPalPaymentSource struct {
	PayPal *struct {
		EmailAddress  string         `json:"email_address,omitempty"`
		AccountID     string         `json:"account_id,omitempty"`
		AccountStatus string         `json:"account_status,omitempty"`
		Address       *PayPalAddress `json:"address,omitempty"`
	} `json:"paypal,omitempty"`
	Card *struct {
		Name           string         `json:"name,omitempty"`
		LastDigits     string         `json:"last_digits,omitempty"`
		Brand          string         `json:"brand,omitempty"`
		Type           string         `json:"type,omitempty"`
		BillingAddress *PayPalAddress `json:"billing_address,omitempty"`
	} `json:"card,omitempty"`
	Venmo *struct {
		EmailAddress string         `json:"email_address,omitempty"`
		AccountID    string         `json:"account_id,omitempty"`
		Address      *PayPalAddress `json:"address,omitempty"`
	} `json:"venmo,omitempty"`
	ApplePay *struct {
		Card *struct {
			BillingAddress *PayPalAddress `json:"billing_address,omitempty"`
		} `json:"card,omitempty"`
	} `json:"apple_pay,omitempty"`
}

type PayPalOrderResponse struct {
	ID            string               `json:"id"`
	Status        string               `json:"status"`
	Intent        string               `json:"intent,omitempty"`
	PurchaseUnits []PayPalPurchaseUnit `json:"purchase_units,omitempty"`
	Payer         *PayPalPayer         `json:"payer,omitempty"`
	PaymentSource *PayPalPaymentSource `json:"payment_source,omitempty"`
	Links         []PayPalLink         `json:"links,omitempty"`
}

type PayPalPayerProfile struct {
	PayerID       string
	PayerEmail    string
	CountryCode   string
	AccountStatus string
	FundingSource string
}

// ExtractPayPalPayerProfile normalizes payer identity, country, and verification metadata from a PayPal Orders v2 response.
func ExtractPayPalPayerProfile(order *PayPalOrderResponse) PayPalPayerProfile {
	var p PayPalPayerProfile
	if order == nil {
		return p
	}
	if order.PaymentSource != nil {
		if ps := order.PaymentSource.PayPal; ps != nil {
			p.FundingSource = "PAYPAL"
			p.PayerID = strings.ToUpper(strings.TrimSpace(ps.AccountID))
			p.PayerEmail = strings.ToLower(strings.TrimSpace(ps.EmailAddress))
			p.AccountStatus = strings.ToUpper(strings.TrimSpace(ps.AccountStatus))
			if ps.Address != nil {
				p.CountryCode = strings.ToUpper(strings.TrimSpace(ps.Address.CountryCode))
			}
		} else if card := order.PaymentSource.Card; card != nil {
			p.FundingSource = "CARD"
			p.AccountStatus = "UNVERIFIED_CARD"
			if card.BillingAddress != nil {
				p.CountryCode = strings.ToUpper(strings.TrimSpace(card.BillingAddress.CountryCode))
			}
		} else if venmo := order.PaymentSource.Venmo; venmo != nil {
			p.FundingSource = "VENMO"
			p.PayerID = strings.ToUpper(strings.TrimSpace(venmo.AccountID))
			p.PayerEmail = strings.ToLower(strings.TrimSpace(venmo.EmailAddress))
			if venmo.Address != nil {
				p.CountryCode = strings.ToUpper(strings.TrimSpace(venmo.Address.CountryCode))
			}
		} else if ap := order.PaymentSource.ApplePay; ap != nil {
			p.FundingSource = "APPLE_PAY"
			if ap.Card != nil && ap.Card.BillingAddress != nil {
				p.CountryCode = strings.ToUpper(strings.TrimSpace(ap.Card.BillingAddress.CountryCode))
			}
		}
	}
	if order.Payer != nil {
		if p.PayerID == "" {
			p.PayerID = strings.ToUpper(strings.TrimSpace(order.Payer.PayerID))
		}
		if p.PayerEmail == "" {
			p.PayerEmail = strings.ToLower(strings.TrimSpace(order.Payer.EmailAddress))
		}
		if p.CountryCode == "" && order.Payer.Address != nil {
			p.CountryCode = strings.ToUpper(strings.TrimSpace(order.Payer.Address.CountryCode))
		}
	}
	return p
}

type PayPalWebhookHeaders struct {
	TransmissionID   string
	TransmissionTime string
	TransmissionSig  string
	CertURL          string
	AuthAlgo         string
}

type PayPalWebhookEventPayload struct {
	ID           string          `json:"id"`
	EventType    string          `json:"event_type"`
	ResourceType string          `json:"resource_type,omitempty"`
	Summary      string          `json:"summary,omitempty"`
	Resource     json.RawMessage `json:"resource"`
}

type PayPalVerifiedCaptureResult struct {
	OrderID       string
	CaptureID     string
	CaptureStatus string
	GrossCents    int64
	Currency      string
	MerchantID    string
	PayerID       string
	PayerEmail    string
	PayerCountry  string
	PayerStatus   string
}

type payPalTokenEntry struct {
	cacheKey  string
	credVer   uint64
	token     string
	expiresAt time.Time
}

type PayPalClient struct {
	httpClient      *http.Client
	apiBaseOverride string // strictly for unit tests
	webOrigOverride string // strictly for unit tests

	tokenMu    sync.Mutex
	tokenCache payPalTokenEntry
	refreshing bool
	refreshCh  chan struct{}
}

var defaultPayPalClient = NewPayPalClient(nil)

func DefaultPayPalClient() *PayPalClient {
	return defaultPayPalClient
}

func NewPayPalClient(hc *http.Client) *PayPalClient {
	if hc == nil {
		hc = &http.Client{Timeout: payPalHTTPTimeout}
	}
	return &PayPalClient{httpClient: hc}
}

// SetTestEndpoints overrides PayPal API & web origins strictly for automated tests.
func (c *PayPalClient) SetTestEndpoints(apiBase, webOrigin string) {
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	c.apiBaseOverride = strings.TrimRight(apiBase, "/")
	c.webOrigOverride = strings.TrimRight(webOrigin, "/")
	c.tokenCache = payPalTokenEntry{}
}

func (c *PayPalClient) apiBaseURL(cfg setting.PayPalConfigSnapshot) string {
	if c.apiBaseOverride != "" {
		return c.apiBaseOverride
	}
	if cfg.Sandbox {
		return payPalSandboxAPIBase
	}
	return payPalLiveAPIBase
}

func (c *PayPalClient) expectedWebOrigin(cfg setting.PayPalConfigSnapshot) string {
	if c.webOrigOverride != "" {
		return c.webOrigOverride
	}
	if cfg.Sandbox {
		return payPalSandboxWebOrigin
	}
	return payPalLiveWebOrigin
}

func payPalCredKey(baseURL string, cfg setting.PayPalConfigSnapshot) string {
	h := sha256.Sum256([]byte(baseURL + "\x00" + cfg.ClientId + "\x00" + cfg.ClientSecret))
	return hex.EncodeToString(h[:])
}

func (c *PayPalClient) getAccessToken(ctx context.Context, cfg setting.PayPalConfigSnapshot, forceRefresh bool) (string, error) {
	if cfg.ClientId == "" || cfg.ClientSecret == "" {
		return "", ErrPayPalNotConfigured
	}
	baseURL := c.apiBaseURL(cfg)
	key := payPalCredKey(baseURL, cfg)

	for {
		c.tokenMu.Lock()
		now := time.Now()
		if !forceRefresh &&
			c.tokenCache.token != "" &&
			c.tokenCache.cacheKey == key &&
			c.tokenCache.credVer == cfg.CredVersion &&
			now.Before(c.tokenCache.expiresAt) {
			tok := c.tokenCache.token
			c.tokenMu.Unlock()
			return tok, nil
		}
		if c.refreshing {
			ch := c.refreshCh
			c.tokenMu.Unlock()
			select {
			case <-ch:
				forceRefresh = false
				continue
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}
		c.refreshing = true
		ch := make(chan struct{})
		c.refreshCh = ch
		c.tokenMu.Unlock()

		tok, ttl, err := c.fetchOAuthToken(ctx, baseURL, cfg.ClientId, cfg.ClientSecret)

		c.tokenMu.Lock()
		c.refreshing = false
		close(ch)
		if err == nil {
			// Discard stale refresh if credentials rotated while request was in flight
			latest := setting.GetPayPalConfigSnapshot()
			if c.apiBaseOverride != "" || (latest.CredVersion == cfg.CredVersion && payPalCredKey(baseURL, latest) == key) {
				margin := payPalTokenSafetySkew
				if ttl <= margin*2 {
					margin = ttl / 4
				}
				c.tokenCache = payPalTokenEntry{
					cacheKey:  key,
					credVer:   cfg.CredVersion,
					token:     tok,
					expiresAt: time.Now().Add(ttl - margin),
				}
			}
		}
		c.tokenMu.Unlock()
		return tok, err
	}
}

func (c *PayPalClient) fetchOAuthToken(ctx context.Context, baseURL, clientID, clientSecret string) (string, time.Duration, error) {
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		baseURL+"/v1/oauth2/token",
		strings.NewReader("grant_type=client_credentials"),
	)
	if err != nil {
		return "", 0, err
	}
	req.SetBasicAuth(clientID, clientSecret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, payPalMaxRespBytes))
	if err != nil {
		return "", 0, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", 0, parsePayPalAPIError(resp.StatusCode, body)
	}

	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || parsed.AccessToken == "" {
		return "", 0, errors.New("paypal oauth returned empty access_token")
	}
	ttl := time.Duration(parsed.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return parsed.AccessToken, ttl, nil
}

func parsePayPalAPIError(status int, body []byte) *PayPalAPIError {
	apiErr := &PayPalAPIError{
		StatusCode: status,
		IsClient:   status >= 400 && status < 500 && status != http.StatusTooManyRequests && status != http.StatusRequestTimeout,
	}
	var payload struct {
		Name    string `json:"name"`
		Message string `json:"message"`
		DebugID string `json:"debug_id"`
		Details []struct {
			Issue       string `json:"issue"`
			Description string `json:"description"`
		} `json:"details"`
	}
	if json.Unmarshal(body, &payload) == nil {
		apiErr.Name = payload.Name
		apiErr.Message = payload.Message
		apiErr.DebugID = payload.DebugID
		if len(payload.Details) > 0 {
			apiErr.Issue = payload.Details[0].Issue
			if apiErr.Message == "" {
				apiErr.Message = payload.Details[0].Description
			}
		}
	}
	return apiErr
}

// doJSON performs one authenticated PayPal JSON call with at most one controlled 401 token refresh retry
// reusing the exact same PayPal-Request-Id idempotency key.
func (c *PayPalClient) doJSON(ctx context.Context, cfg setting.PayPalConfigSnapshot, method, endpoint string, reqBody []byte, requestID string, preferRep bool) (int, []byte, error) {
	baseURL := c.apiBaseURL(cfg)
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		tok, err := c.getAccessToken(ctx, cfg, attempt == 1)
		if err != nil {
			return 0, nil, err
		}
		var bodyReader io.Reader
		if reqBody != nil {
			bodyReader = bytes.NewReader(reqBody)
		}
		req, err := http.NewRequestWithContext(ctx, method, baseURL+endpoint, bodyReader)
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Accept", "application/json")
		if reqBody != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if requestID != "" {
			req.Header.Set("PayPal-Request-Id", requestID)
		}
		if preferRep {
			req.Header.Set("Prefer", "return=representation")
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return 0, nil, err
		}
		respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, payPalMaxRespBytes))
		_ = resp.Body.Close()
		if readErr != nil {
			return 0, nil, readErr
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			lastErr = parsePayPalAPIError(resp.StatusCode, respBytes)
			continue
		}
		return resp.StatusCode, respBytes, nil
	}
	return http.StatusUnauthorized, nil, lastErr
}

type PayPalCreateOrderParams struct {
	TradeNo     string
	Currency    string
	AmountStr   string
	Description string
	BrandName   string
	ReturnURL   string
	CancelURL   string
}

// CreateOrder creates a PayPal Orders v2 CAPTURE order and extracts the validated approve/payer-action URL.
func (c *PayPalClient) CreateOrder(ctx context.Context, cfg setting.PayPalConfigSnapshot, p PayPalCreateOrderParams) (*PayPalOrderResponse, string, error) {
	expCtx := map[string]any{
		"shipping_preference": "NO_SHIPPING",
		"user_action":         "PAY_NOW",
		"return_url":          p.ReturnURL,
		"cancel_url":          p.CancelURL,
	}
	if p.BrandName != "" {
		expCtx["brand_name"] = p.BrandName
	}

	pu := map[string]any{
		"reference_id": p.TradeNo,
		"custom_id":    p.TradeNo,
		"invoice_id":   p.TradeNo,
		"description":  p.Description,
		"amount": map[string]string{
			"currency_code": p.Currency,
			"value":         p.AmountStr,
		},
	}
	if cfg.MerchantId != "" {
		pu["payee"] = map[string]string{
			"merchant_id": cfg.MerchantId,
		}
	}

	bodyMap := map[string]any{
		"intent":         "CAPTURE",
		"purchase_units": []any{pu},
		"payment_source": map[string]any{
			"paypal": map[string]any{
				"experience_context": expCtx,
			},
		},
	}
	raw, err := json.Marshal(bodyMap)
	if err != nil {
		return nil, "", err
	}

	status, respBytes, err := c.doJSON(ctx, cfg, http.MethodPost, "/v2/checkout/orders", raw, "create-"+p.TradeNo, true)
	if err != nil {
		return nil, "", err
	}
	if status < 200 || status >= 300 {
		return nil, "", parsePayPalAPIError(status, respBytes)
	}

	var order PayPalOrderResponse
	if err := json.Unmarshal(respBytes, &order); err != nil {
		return nil, "", fmt.Errorf("decode paypal create order response: %w", err)
	}
	if order.ID == "" {
		return nil, "", errors.New("paypal create order response missing id")
	}

	approveURL, err := c.extractValidatedApproveURL(cfg, order.Links)
	if err != nil {
		return nil, "", err
	}
	return &order, approveURL, nil
}

func (c *PayPalClient) extractValidatedApproveURL(cfg setting.PayPalConfigSnapshot, links []PayPalLink) (string, error) {
	expectedOrigin := c.expectedWebOrigin(cfg)
	var candidate string
	for _, rel := range []string{"payer-action", "approve"} {
		for _, l := range links {
			if strings.EqualFold(l.Rel, rel) && strings.TrimSpace(l.Href) != "" {
				candidate = strings.TrimSpace(l.Href)
				break
			}
		}
		if candidate != "" {
			break
		}
	}
	if candidate == "" {
		return "", errors.New("paypal create order response missing payer-action/approve link")
	}
	u, err := url.Parse(candidate)
	if err != nil {
		return "", fmt.Errorf("invalid paypal checkout url: %w", err)
	}
	origin := strings.ToLower(u.Scheme + "://" + u.Host)
	if origin != strings.ToLower(expectedOrigin) {
		return "", fmt.Errorf("paypal checkout url origin mismatch: got %q want %q", origin, expectedOrigin)
	}
	return u.String(), nil
}

func (c *PayPalClient) GetOrder(ctx context.Context, cfg setting.PayPalConfigSnapshot, orderID string) (*PayPalOrderResponse, error) {
	status, respBytes, err := c.doJSON(ctx, cfg, http.MethodGet, "/v2/checkout/orders/"+url.PathEscape(orderID), nil, "", false)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, parsePayPalAPIError(status, respBytes)
	}
	var order PayPalOrderResponse
	if err := json.Unmarshal(respBytes, &order); err != nil {
		return nil, fmt.Errorf("decode paypal get order response: %w", err)
	}
	return &order, nil
}

func (c *PayPalClient) CaptureOrder(ctx context.Context, cfg setting.PayPalConfigSnapshot, orderID, tradeNo string) (*PayPalOrderResponse, error) {
	status, respBytes, err := c.doJSON(ctx, cfg, http.MethodPost, "/v2/checkout/orders/"+url.PathEscape(orderID)+"/capture", []byte("{}"), "capture-"+tradeNo, true)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		apiErr := parsePayPalAPIError(status, respBytes)
		if apiErr.Issue == "ORDER_ALREADY_CAPTURED" {
			return nil, ErrPayPalAlreadyCaptured
		}
		return nil, apiErr
	}
	var order PayPalOrderResponse
	if err := json.Unmarshal(respBytes, &order); err != nil {
		return nil, fmt.Errorf("decode paypal capture response: %w", err)
	}
	return &order, nil
}

func (c *PayPalClient) GetCapture(ctx context.Context, cfg setting.PayPalConfigSnapshot, captureID string) (*PayPalCapture, error) {
	status, respBytes, err := c.doJSON(ctx, cfg, http.MethodGet, "/v2/payments/captures/"+url.PathEscape(captureID), nil, "", false)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, parsePayPalAPIError(status, respBytes)
	}
	var capObj PayPalCapture
	if err := json.Unmarshal(respBytes, &capObj); err != nil {
		return nil, fmt.Errorf("decode paypal capture detail: %w", err)
	}
	return &capObj, nil
}

// VerifyWebhookSignature calls PayPal's authoritative postback verification endpoint preserving raw webhook_event bytes.
func (c *PayPalClient) VerifyWebhookSignature(ctx context.Context, cfg setting.PayPalConfigSnapshot, h PayPalWebhookHeaders, rawEventBody []byte) error {
	if cfg.WebhookId == "" {
		return ErrPayPalNotConfigured
	}
	if strings.TrimSpace(h.TransmissionID) == "" ||
		strings.TrimSpace(h.TransmissionTime) == "" ||
		strings.TrimSpace(h.TransmissionSig) == "" ||
		strings.TrimSpace(h.CertURL) == "" ||
		strings.TrimSpace(h.AuthAlgo) == "" {
		return ErrPayPalWebhookInvalid
	}
	if !json.Valid(rawEventBody) {
		return ErrPayPalWebhookInvalid
	}

	reqPayload := struct {
		AuthAlgo         string          `json:"auth_algo"`
		CertURL          string          `json:"cert_url"`
		TransmissionID   string          `json:"transmission_id"`
		TransmissionSig  string          `json:"transmission_sig"`
		TransmissionTime string          `json:"transmission_time"`
		WebhookID        string          `json:"webhook_id"`
		WebhookEvent     json.RawMessage `json:"webhook_event"`
	}{
		AuthAlgo:         strings.TrimSpace(h.AuthAlgo),
		CertURL:          strings.TrimSpace(h.CertURL),
		TransmissionID:   strings.TrimSpace(h.TransmissionID),
		TransmissionSig:  strings.TrimSpace(h.TransmissionSig),
		TransmissionTime: strings.TrimSpace(h.TransmissionTime),
		WebhookID:        cfg.WebhookId,
		WebhookEvent:     json.RawMessage(rawEventBody),
	}
	raw, err := json.Marshal(reqPayload)
	if err != nil {
		return err
	}

	status, respBytes, err := c.doJSON(ctx, cfg, http.MethodPost, "/v1/notifications/verify-webhook-signature", raw, "", false)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPayPalWebhookUnavailable, err)
	}
	if status >= 500 || status == http.StatusTooManyRequests {
		return fmt.Errorf("%w: status=%d", ErrPayPalWebhookUnavailable, status)
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("%w: status=%d", ErrPayPalWebhookInvalid, status)
	}

	var verifyResp struct {
		VerificationStatus string `json:"verification_status"`
	}
	if err := json.Unmarshal(respBytes, &verifyResp); err != nil {
		return fmt.Errorf("%w: invalid response", ErrPayPalWebhookUnavailable)
	}
	if verifyResp.VerificationStatus != "SUCCESS" {
		return fmt.Errorf("%w: status=%s", ErrPayPalWebhookInvalid, verifyResp.VerificationStatus)
	}
	return nil
}

// ParseStrictUSDCents parses a canonical decimal currency string into exact integer cents.
func ParseStrictUSDCents(val string) (int64, error) {
	trimmed := strings.TrimSpace(val)
	if !payPalStrictMoneyRe.MatchString(trimmed) {
		return 0, fmt.Errorf("invalid USD money format %q", val)
	}
	d, err := decimal.NewFromString(trimmed)
	if err != nil || d.IsNegative() {
		return 0, fmt.Errorf("invalid USD money value %q", val)
	}
	centsDec := d.Shift(2)
	if !centsDec.IsInteger() {
		return 0, fmt.Errorf("non-cent precision in %q", val)
	}
	return centsDec.IntPart(), nil
}

// FormatUSDCents formats exact integer cents as "25.00".
func FormatUSDCents(cents int64) string {
	return decimal.New(cents, -2).StringFixed(2)
}

// VerifyAuthoritativeCapture validates every PayPal order + capture invariant against the frozen local PayPalOrder.
// If the order response was minimal and omitted capture fields, it fetches authoritative details via GET.
func (c *PayPalClient) VerifyAuthoritativeCapture(ctx context.Context, cfg setting.PayPalConfigSnapshot, order *PayPalOrderResponse, local *model.PayPalOrder) (*PayPalVerifiedCaptureResult, error) {
	if order == nil || local == nil {
		return nil, ErrPayPalVerificationFailed
	}

	// If minimal representation omitted purchase_units/captures, fetch full authoritative order
	if len(order.PurchaseUnits) == 0 || order.PurchaseUnits[0].Payments == nil || len(order.PurchaseUnits[0].Payments.Captures) == 0 {
		if local.PayPalOrderId == nil || *local.PayPalOrderId == "" {
			return nil, ErrPayPalVerificationFailed
		}
		fetched, err := c.GetOrder(ctx, cfg, *local.PayPalOrderId)
		if err != nil {
			return nil, err
		}
		order = fetched
	}

	if local.PayPalOrderId != nil && *local.PayPalOrderId != "" && order.ID != *local.PayPalOrderId {
		return nil, fmt.Errorf("%w: order id mismatch", ErrPayPalVerificationFailed)
	}
	if len(order.PurchaseUnits) != 1 {
		return nil, fmt.Errorf("%w: expected 1 purchase unit, got %d", ErrPayPalReviewRequired, len(order.PurchaseUnits))
	}

	pu := order.PurchaseUnits[0]
	if pu.ReferenceID != local.TradeNo || pu.CustomID != local.TradeNo || pu.InvoiceID != local.TradeNo {
		return nil, fmt.Errorf("%w: purchase unit trade reference mismatch", ErrPayPalVerificationFailed)
	}

	merchantID := ""
	if pu.Payee != nil {
		merchantID = strings.TrimSpace(pu.Payee.MerchantID)
	}
	if local.MerchantId != "" && merchantID != local.MerchantId {
		return nil, fmt.Errorf("%w: payee merchant mismatch", ErrPayPalVerificationFailed)
	}

	if pu.Payments == nil || len(pu.Payments.Captures) == 0 {
		return nil, fmt.Errorf("%w: order has no captures (order_status=%s)", ErrPayPalOrderNotApproved, order.Status)
	}
	if len(pu.Payments.Captures) != 1 {
		return nil, fmt.Errorf("%w: expected 1 capture, got %d", ErrPayPalReviewRequired, len(pu.Payments.Captures))
	}

	capObj := pu.Payments.Captures[0]
	if capObj.ID == "" {
		return nil, fmt.Errorf("%w: capture missing id", ErrPayPalVerificationFailed)
	}
	// If capture amount or status is missing, fetch authoritative capture directly
	if capObj.Status == "" || capObj.Amount.Value == "" || capObj.Amount.CurrencyCode == "" {
		fetchedCap, err := c.GetCapture(ctx, cfg, capObj.ID)
		if err != nil {
			return nil, err
		}
		capObj = *fetchedCap
	}

	if capObj.FinalCapture != nil && !*capObj.FinalCapture {
		return nil, fmt.Errorf("%w: non-final partial capture", ErrPayPalReviewRequired)
	}

	capCurrency := strings.ToUpper(strings.TrimSpace(capObj.Amount.CurrencyCode))
	if capCurrency != strings.ToUpper(local.Currency) {
		return nil, fmt.Errorf("%w: currency mismatch got %q want %q", ErrPayPalVerificationFailed, capCurrency, local.Currency)
	}

	grossCents, err := ParseStrictUSDCents(capObj.Amount.Value)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPayPalVerificationFailed, err)
	}
	if grossCents != local.QuotedAmountCents {
		return nil, fmt.Errorf("%w: gross cents got %d want %d", ErrPayPalReviewRequired, grossCents, local.QuotedAmountCents)
	}

	profile := ExtractPayPalPayerProfile(order)

	res := &PayPalVerifiedCaptureResult{
		OrderID:       order.ID,
		CaptureID:     capObj.ID,
		CaptureStatus: strings.ToUpper(strings.TrimSpace(capObj.Status)),
		GrossCents:    grossCents,
		Currency:      capCurrency,
		MerchantID:    merchantID,
		PayerID:       profile.PayerID,
		PayerEmail:    profile.PayerEmail,
		PayerCountry:  profile.CountryCode,
		PayerStatus:   profile.AccountStatus,
	}

	switch res.CaptureStatus {
	case "COMPLETED":
		return res, nil
	case "PENDING":
		return res, ErrPayPalCapturePending
	case "DECLINED", "FAILED":
		return res, ErrPayPalCaptureDeclined
	default:
		return res, fmt.Errorf("%w: unexpected capture status %q", ErrPayPalReviewRequired, res.CaptureStatus)
	}
}

/*
Copyright (C) 2023-2026 QuantumNous
Added 2026-12-17: Native Oceanpayment Hosted Checkout (sendTrade), XML callback/webhook verification, and Order Query client.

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
	"crypto/subtle"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/setting"
	"github.com/shopspring/decimal"
)

const (
	oceanpaymentLiveTradeBaseURL    = "https://secure.oceanpayment.com"
	oceanpaymentSandboxTradeBaseURL = "https://test-secure.oceanpayment.com"
	oceanpaymentLiveQueryBaseURL    = "https://query.oceanpayment.com"
	oceanpaymentSandboxQueryBaseURL = "https://test-query.oceanpayment.com"

	OceanpaymentMethodCreditCard = "Credit Card"
	OceanpaymentMethodApplePay   = "ApplePay"
	OceanpaymentMethodGooglePay  = "GooglePay"
	oceanpaymentMaxRespBytes     = 512 << 10 // 512 KiB
)

// Official Oceanpayment webhook egress IPv4 addresses published in developer documentation.
var oceanpaymentEgressIPs = map[string]struct{}{
	"153.254.110.82": {},
	"218.213.69.2":   {},
	"202.65.201.10":  {},
	"52.77.42.94":    {},
	"52.220.14.99":   {},
	"183.47.51.150":  {},
	"47.76.241.251":  {},
	"18.139.11.187":  {},
	"3.74.26.198":    {},
	"63.177.6.240":   {},
	"63.181.154.245": {},
	"52.214.185.162": {},
	"18.203.58.70":   {},
}

// IsOceanpaymentEgressIP returns true if rawIP matches one of Oceanpayment's published egress IPs.
func IsOceanpaymentEgressIP(rawIP string) bool {
	parsed := net.ParseIP(strings.TrimSpace(rawIP))
	if parsed == nil {
		return false
	}
	_, ok := oceanpaymentEgressIPs[parsed.String()]
	return ok
}

// SanitizeOceanpaymentField implements Oceanpayment's required OceanHtmlSpecialChars rule idempotently:
// trim whitespace, replace <, >, ', " with a single space, and trim again so whitespace-only inputs collapse to "".
func SanitizeOceanpaymentField(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	replacer := strings.NewReplacer("<", " ", ">", " ", "'", " ", "\"", " ")
	return strings.TrimSpace(replacer.Replace(s))
}

// ParseOceanpaymentAmountCents strictly parses a positive decimal USD amount string (e.g. "25.00", "25", "0.1")
// into exact integer cents. Rejects negative, zero, NaN, malformed, or >2 decimal places.
func ParseOceanpaymentAmountCents(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("empty amount")
	}
	if strings.ContainsAny(s, "eE+-\t\r\n ") {
		return 0, fmt.Errorf("invalid amount format: %q", s)
	}
	d, err := decimal.NewFromString(s)
	if err != nil {
		return 0, fmt.Errorf("invalid decimal amount %q: %w", s, err)
	}
	if !d.IsPositive() {
		return 0, fmt.Errorf("amount must be positive: %q", s)
	}
	if d.Exponent() < -2 {
		return 0, fmt.Errorf("amount has more than 2 decimal places: %q", s)
	}
	shifted := d.Shift(2)
	if !shifted.IsInteger() {
		return 0, fmt.Errorf("amount does not represent integer cents: %q", s)
	}
	return shifted.IntPart(), nil
}

func sha256HexLower(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func constantTimeSignEqual(expectedHexLower, received string) bool {
	rec := strings.ToLower(strings.TrimSpace(received))
	if len(rec) != len(expectedHexLower) || len(expectedHexLower) != 64 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expectedHexLower), []byte(rec)) == 1
}

// SignOceanpaymentSendTrade computes the SHA-256 request signValue for Hosted Checkout sendTrade.
// Spec: account + terminal + backUrl + order_number + order_currency + order_amount
//     + billing_firstName + billing_lastName + billing_email + secureCode
func SignOceanpaymentSendTrade(account, terminal, backUrl, orderNumber, currency, amount, firstName, lastName, email, secureCode string) string {
	return sha256HexLower(
		account,
		terminal,
		backUrl,
		orderNumber,
		currency,
		amount,
		firstName,
		lastName,
		email,
		secureCode,
	)
}

// SignOceanpaymentSendTradeResponse computes the expected signValue for sendTrade real-time XML response.
// Spec: account + terminal + order_number + order_currency + order_amount + order_notes
//     + payment_id + pay_url + pay_results + pay_details + secureCode
func SignOceanpaymentSendTradeResponse(r *OceanpaymentSendTradeXML, secureCode string) string {
	return sha256HexLower(
		r.Account,
		r.Terminal,
		r.OrderNumber,
		r.OrderCurrency,
		r.OrderAmount,
		r.OrderNotes,
		r.PaymentID,
		r.PayURL,
		r.PayResults,
		r.PayDetails,
		secureCode,
	)
}

// VerifyOceanpaymentSendTradeResponse verifies the real-time XML response signature in constant time.
func VerifyOceanpaymentSendTradeResponse(r *OceanpaymentSendTradeXML, secureCode string) bool {
	if r == nil || strings.TrimSpace(secureCode) == "" {
		return false
	}
	return constantTimeSignEqual(SignOceanpaymentSendTradeResponse(r, secureCode), r.SignValue)
}

// SignOceanpaymentTransactionCallback computes the SHA-256 signature for both backUrl synchronous returns
// and noticeUrl asynchronous transaction notifications (notice_type == "transaction").
// Spec: account + terminal + order_number + order_currency + order_amount + order_notes
//     + card_number + payment_id + payment_authType + payment_status + payment_details + payment_risk + secureCode
func SignOceanpaymentTransactionCallback(cb *OceanpaymentTransactionNotification, secureCode string) string {
	return sha256HexLower(
		cb.Account,
		cb.Terminal,
		cb.OrderNumber,
		cb.OrderCurrency,
		cb.OrderAmount,
		cb.OrderNotes,
		cb.CardNumber,
		cb.PaymentID,
		cb.PaymentAuthType,
		cb.PaymentStatus,
		cb.PaymentDetails,
		cb.PaymentRisk,
		secureCode,
	)
}

// VerifyOceanpaymentTransactionCallback validates a backUrl or transaction webhook signature in constant time.
func VerifyOceanpaymentTransactionCallback(cb *OceanpaymentTransactionNotification, secureCode string) bool {
	if cb == nil || strings.TrimSpace(secureCode) == "" {
		return false
	}
	return constantTimeSignEqual(SignOceanpaymentTransactionCallback(cb, secureCode), cb.SignValue)
}

// SignOceanpaymentBusinessNotice computes the SHA-256 signature for Oceanpayment business-order anomaly webhooks
// (refund, partialRefund, chargeBack, re-presentment, retrieval, reversal-retrieval, fraud, ARN, highRisk).
// Spec: account + terminal + order_number + payment_id + refund_number + push_id + push_status + push_details + secureCode
func SignOceanpaymentBusinessNotice(cb *OceanpaymentBusinessNotification, secureCode string) string {
	return sha256HexLower(
		cb.Account,
		cb.Terminal,
		cb.OrderNumber,
		cb.PaymentID,
		cb.RefundNumber,
		cb.PushID,
		cb.PushStatus,
		cb.PushDetails,
		secureCode,
	)
}

// VerifyOceanpaymentBusinessNotice validates a business-order anomaly webhook signature in constant time.
func VerifyOceanpaymentBusinessNotice(cb *OceanpaymentBusinessNotification, secureCode string) bool {
	if cb == nil || strings.TrimSpace(secureCode) == "" {
		return false
	}
	return constantTimeSignEqual(SignOceanpaymentBusinessNotice(cb, secureCode), cb.SignValue)
}

// SignOceanpaymentOrderQuery computes the SHA-256 request signValue for POST /service/check/normal.
// Spec: account + terminal + order_number + secureCode
func SignOceanpaymentOrderQuery(account, terminal, orderNumber, secureCode string) string {
	return sha256HexLower(account, terminal, orderNumber, secureCode)
}

// SignOceanpaymentOrderQueryResponse computes the expected signValue for /service/check/normal XML response.
// Spec: account + terminal + order_number + order_currency + order_amount + order_sourceUrl
//     + payment_id + payment_results + payment_dateTime + auth_status + secureCode
func SignOceanpaymentOrderQueryResponse(info *OceanpaymentOrderQueryInfo, secureCode string) string {
	return sha256HexLower(
		info.Account,
		info.Terminal,
		info.OrderNumber,
		info.OrderCurrency,
		info.OrderAmount,
		info.OrderSourceURL,
		info.PaymentID,
		info.PaymentResults,
		info.PaymentDateTime,
		info.AuthStatus,
		secureCode,
	)
}

// VerifyOceanpaymentOrderQueryResponse validates an order query XML response signature in constant time.
func VerifyOceanpaymentOrderQueryResponse(info *OceanpaymentOrderQueryInfo, secureCode string) bool {
	if info == nil || strings.TrimSpace(secureCode) == "" {
		return false
	}
	return constantTimeSignEqual(SignOceanpaymentOrderQueryResponse(info, secureCode), info.SignValue)
}

// IsTrustedOceanpaymentPayURL strictly verifies the hosted checkout redirect URL returned by Oceanpayment.
func IsTrustedOceanpaymentPayURL(raw string, sandbox bool) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "https") || u.User != nil {
		return false
	}
	if port := u.Port(); port != "" && port != "443" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if sandbox {
		return host == "test-secure.oceanpayment.com"
	}
	return host == "secure.oceanpayment.com"
}

// OceanpaymentSendTradeRequest contains sanitized parameters submitted to /gateway/service/sendTrade.
type OceanpaymentSendTradeRequest struct {
	Methods          string // "Credit Card" (default), "ApplePay", or "GooglePay"
	OrderNumber      string
	OrderCurrency    string
	OrderAmount      string
	OrderNotes       string
	BackURL          string
	NoticeURL        string
	BillingFirstName string
	BillingLastName  string
	BillingEmail     string
	BillingCountry   string
	BillingState     string
	BillingCity      string
	BillingAddress   string
	BillingZip       string
	BillingPhone     string
	BillingIP        string
	ProductName      string
	ProductNum       string
	ProductSKU       string
	ProductPrice     string
	PayWebsite       string
}

// OceanpaymentSendTradeXML matches Oceanpayment's real-time XML response (<respon> or <response>).
type OceanpaymentSendTradeXML struct {
	Account       string `xml:"account"`
	Terminal      string `xml:"terminal"`
	SignValue     string `xml:"signValue"`
	OrderNumber   string `xml:"order_number"`
	OrderCurrency string `xml:"order_currency"`
	OrderAmount   string `xml:"order_amount"`
	OrderNotes    string `xml:"order_notes"`
	PaymentID     string `xml:"payment_id"`
	PayURL        string `xml:"pay_url"`
	PayResults    string `xml:"pay_results"`
	PayDetails    string `xml:"pay_details"`
}

// OceanpaymentTransactionNotification represents both backUrl POST fields and transaction XML webhooks.
type OceanpaymentTransactionNotification struct {
	NoticeType                   string `xml:"notice_type"`
	PushDateTime                 string `xml:"push_dateTime"`
	ResponseType                 string `xml:"response_type"`
	Account                      string `xml:"account"`
	Terminal                     string `xml:"terminal"`
	SignValue                    string `xml:"signValue"`
	Methods                      string `xml:"methods"`
	OrderNumber                  string `xml:"order_number"`
	CardCountry                  string `xml:"card_country"`
	OrderCurrency                string `xml:"order_currency"`
	OrderAmount                  string `xml:"order_amount"`
	OrderNotes                   string `xml:"order_notes"`
	CardNumber                   string `xml:"card_number"`
	CardType                     string `xml:"card_type"`
	PaymentCountry               string `xml:"payment_country"`
	PaymentID                    string `xml:"payment_id"`
	PaymentAuthType              string `xml:"payment_authType"`
	PaymentStatus                string `xml:"payment_status"`
	PaymentDetails               string `xml:"payment_details"`
	PaymentSolutions             string `xml:"payment_solutions"`
	PaymentRisk                  string `xml:"payment_risk"`
	PaymentAmount                string `xml:"payment_amount"`
	PaymentExchangeRate          string `xml:"payment_exchangeRate"`
	AuthCode                     string `xml:"auth_code"`
	PaymentTransactionNetworkID  string `xml:"payment_transactionNetworkId"`
	PaymentTransactionLinkID     string `xml:"payment_transactionLinkId"`
}

// OceanpaymentBusinessNotification represents Oceanpayment post-payment anomaly XML webhooks
// (refund, partialRefund, chargeBack, fraud, highRisk, retrieval, re-presentment, reversal-retrieval, ARN).
type OceanpaymentBusinessNotification struct {
	Account          string `xml:"account"`
	Terminal         string `xml:"terminal"`
	SignValue        string `xml:"signValue"`
	PaymentDateTime  string `xml:"payment_dateTime"`
	PaymentDebitTime string `xml:"payment_debitTime"`
	PushDateTime     string `xml:"push_dateTime"`
	OrderNumber      string `xml:"order_number"`
	OrderCurrency    string `xml:"order_currency"`
	OrderAmount      string `xml:"order_amount"`
	OrderNotes       string `xml:"order_notes"`
	CardType         string `xml:"card_type"`
	CardCountry      string `xml:"card_country"`
	PaymentID        string `xml:"payment_id"`
	RefundNumber     string `xml:"refund_number"`
	RefundReference  string `xml:"refund_reference"`
	RefundAmount     string `xml:"refund_amount"`
	NoticeType       string `xml:"notice_type"`
	PushStatus       string `xml:"push_status"`
	PushDetails      string `xml:"push_details"`
	PushID           string `xml:"push_id"`
	PaymentCPDTime   string `xml:"payment_cpdTime"`
}

// OceanpaymentOrderQueryXML is the envelope returned by POST /service/check/normal.
// Retried orders may return multiple <paymentInfo> entries.
type OceanpaymentOrderQueryXML struct {
	PaymentInfos []OceanpaymentOrderQueryInfo `xml:"paymentInfo"`
}

// OceanpaymentOrderQueryInfo holds the signed order details inside <paymentInfo>.
type OceanpaymentOrderQueryInfo struct {
	Account          string `xml:"account"`
	Terminal         string `xml:"terminal"`
	SignValue        string `xml:"signValue"`
	OrderNumber      string `xml:"order_number"`
	OrderCurrency    string `xml:"order_currency"`
	OrderAmount      string `xml:"order_amount"`
	OrderSourceURL   string `xml:"order_sourceUrl"`
	OrderNotes       string `xml:"order_notes"`
	Methods          string `xml:"methods"`
	PaymentID        string `xml:"payment_id"`
	PaymentResults   string `xml:"payment_results"`
	PaymentDetails   string `xml:"payment_details"`
	PaymentRisk      string `xml:"payment_risk"`
	PaymentAuthCode  string `xml:"payment_authCode"`
	PaymentECI       string `xml:"payment_eci"`
	PaymentDateTime  string `xml:"payment_dateTime"`
	AuthStatus       string `xml:"auth_status"`
	PaymentDebitTime string `xml:"payment_debitTime"`
	RefundStatus     string `xml:"refund_status"`
	ChargeBackStatus string `xml:"chargeBack_status"`
}

func rejectUnsafeXML(raw []byte) error {
	upper := bytes.ToUpper(raw)
	if bytes.Contains(upper, []byte("<!DOCTYPE")) || bytes.Contains(upper, []byte("<!ENTITY")) {
		return errors.New("XML DTD/ENTITY declarations are not allowed")
	}
	return nil
}

// ParseOceanpaymentWebhookXML safely parses an incoming Oceanpayment XML webhook and detects whether
// it is a transaction status notice or a business-order anomaly notice.
func ParseOceanpaymentWebhookXML(raw []byte) (noticeType string, txNotice *OceanpaymentTransactionNotification, bizNotice *OceanpaymentBusinessNotification, err error) {
	if err := rejectUnsafeXML(raw); err != nil {
		return "", nil, nil, err
	}
	var probe struct {
		NoticeType    string `xml:"notice_type"`
		PaymentStatus string `xml:"payment_status"`
		PushID        string `xml:"push_id"`
	}
	if err := xml.Unmarshal(raw, &probe); err != nil {
		return "", nil, nil, fmt.Errorf("invalid oceanpayment webhook XML: %w", err)
	}
	nt := strings.TrimSpace(probe.NoticeType)
	// Business-order anomaly notices carry a non-"transaction" notice_type (e.g. chargeBack, fraud, refund, highRisk, retrieval)
	// OR omit notice_type while carrying push_id without payment_status.
	if (nt != "" && !strings.EqualFold(nt, "transaction")) ||
		(nt == "" && strings.TrimSpace(probe.PushID) != "" && strings.TrimSpace(probe.PaymentStatus) == "") {
		var b OceanpaymentBusinessNotification
		if err := xml.Unmarshal(raw, &b); err != nil {
			return "", nil, nil, fmt.Errorf("failed to parse oceanpayment business notice XML: %w", err)
		}
		if nt == "" {
			nt = strings.TrimSpace(b.NoticeType)
		}
		return nt, nil, &b, nil
	}
	var t OceanpaymentTransactionNotification
	if err := xml.Unmarshal(raw, &t); err != nil {
		return "", nil, nil, fmt.Errorf("failed to parse oceanpayment transaction XML: %w", err)
	}
	if nt == "" {
		nt = "transaction"
	}
	return nt, &t, nil, nil
}

// OceanpaymentClient performs S2S HTTP calls to Oceanpayment Hosted Checkout and Order Query endpoints.
type OceanpaymentClient struct {
	HTTPClient       *http.Client
	TestTradeBaseURL string
	TestQueryBaseURL string
}

// DefaultOceanpaymentClient returns a hardened HTTP client for Oceanpayment S2S calls.
func DefaultOceanpaymentClient() *OceanpaymentClient {
	return &OceanpaymentClient{
		HTTPClient: &http.Client{
			Timeout: 25 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (c *OceanpaymentClient) httpClient() *http.Client {
	if c != nil && c.HTTPClient != nil {
		return c.HTTPClient
	}
	return DefaultOceanpaymentClient().HTTPClient
}

func (c *OceanpaymentClient) tradeBaseURL(sandbox bool) string {
	if c != nil && strings.TrimSpace(c.TestTradeBaseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(c.TestTradeBaseURL), "/")
	}
	if sandbox {
		return oceanpaymentSandboxTradeBaseURL
	}
	return oceanpaymentLiveTradeBaseURL
}

func (c *OceanpaymentClient) queryBaseURL(sandbox bool) string {
	if c != nil && strings.TrimSpace(c.TestQueryBaseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(c.TestQueryBaseURL), "/")
	}
	if sandbox {
		return oceanpaymentSandboxQueryBaseURL
	}
	return oceanpaymentLiveQueryBaseURL
}

// OceanpaymentAPIError describes a non-success response returned by Oceanpayment S2S gateways.
type OceanpaymentAPIError struct {
	StatusCode int
	PayResults string
	PayDetails string
	ClientSafe bool
}

func (e *OceanpaymentAPIError) Error() string {
	return fmt.Sprintf("oceanpayment error status=%d results=%s details=%s", e.StatusCode, e.PayResults, e.PayDetails)
}

// SendTrade submits a Hosted Checkout merchant-controlled redirect request and verifies the signed XML response.
func (c *OceanpaymentClient) SendTrade(ctx context.Context, cfg setting.OceanpaymentConfigSnapshot, req OceanpaymentSendTradeRequest) (*OceanpaymentSendTradeXML, error) {
	if cfg.Account == "" || cfg.Terminal == "" || cfg.SecureCode == "" {
		return nil, errors.New("oceanpayment credentials are not configured")
	}
	firstName := SanitizeOceanpaymentField(req.BillingFirstName)
	lastName := SanitizeOceanpaymentField(req.BillingLastName)
	email := SanitizeOceanpaymentField(req.BillingEmail)
	backURL := strings.TrimSpace(req.BackURL)
	noticeURL := strings.TrimSpace(req.NoticeURL)
	currency := strings.ToUpper(strings.TrimSpace(req.OrderCurrency))
	amount := strings.TrimSpace(req.OrderAmount)
	orderNo := strings.TrimSpace(req.OrderNumber)

	signValue := SignOceanpaymentSendTrade(
		cfg.Account,
		cfg.Terminal,
		backURL,
		orderNo,
		currency,
		amount,
		firstName,
		lastName,
		email,
		cfg.SecureCode,
	)

	form := url.Values{}
	form.Set("account", cfg.Account)
	form.Set("terminal", cfg.Terminal)
	form.Set("signValue", signValue)
	form.Set("backUrl", backURL)
	if noticeURL != "" {
		form.Set("noticeUrl", noticeURL)
	}
	methods := strings.TrimSpace(req.Methods)
	if methods == "" {
		methods = OceanpaymentMethodCreditCard
	}
	form.Set("methods", methods)
	form.Set("order_number", orderNo)
	form.Set("order_currency", currency)
	form.Set("order_amount", amount)
	form.Set("order_notes", SanitizeOceanpaymentField(req.OrderNotes))
	form.Set("billing_firstName", firstName)
	form.Set("billing_lastName", lastName)
	form.Set("billing_email", email)
	form.Set("billing_country", strings.ToUpper(strings.TrimSpace(req.BillingCountry)))
	form.Set("billing_state", SanitizeOceanpaymentField(req.BillingState))
	if v := SanitizeOceanpaymentField(req.BillingCity); v != "" {
		form.Set("billing_city", v)
	}
	if v := SanitizeOceanpaymentField(req.BillingAddress); v != "" {
		form.Set("billing_address", v)
	}
	if v := SanitizeOceanpaymentField(req.BillingZip); v != "" {
		form.Set("billing_zip", v)
	}
	if v := SanitizeOceanpaymentField(req.BillingPhone); v != "" {
		form.Set("billing_phone", v)
	}
	if v := strings.TrimSpace(req.BillingIP); v != "" {
		form.Set("billing_ip", v)
	}
	form.Set("productName", SanitizeOceanpaymentField(req.ProductName))
	form.Set("productNum", strings.TrimSpace(req.ProductNum))
	form.Set("productSku", SanitizeOceanpaymentField(req.ProductSKU))
	form.Set("productPrice", strings.TrimSpace(req.ProductPrice))
	if v := strings.TrimSpace(req.PayWebsite); v != "" {
		form.Set("pay_website", v)
	}

	endpoint := c.tradeBaseURL(cfg.Sandbox) + "/gateway/service/sendTrade"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
	httpReq.Header.Set("Accept", "application/xml, text/xml")

	resp, err := c.httpClient().Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, oceanpaymentMaxRespBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &OceanpaymentAPIError{
			StatusCode: resp.StatusCode,
			PayDetails: fmt.Sprintf("HTTP %d from Oceanpayment gateway", resp.StatusCode),
			ClientSafe: resp.StatusCode >= 400 && resp.StatusCode < 500,
		}
	}
	if err := rejectUnsafeXML(body); err != nil {
		return nil, err
	}

	var parsed OceanpaymentSendTradeXML
	if err := xml.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("failed to parse sendTrade XML response: %w", err)
	}

	if strings.TrimSpace(parsed.Account) != cfg.Account ||
		strings.TrimSpace(parsed.Terminal) != cfg.Terminal ||
		strings.TrimSpace(parsed.OrderNumber) != orderNo {
		return nil, errors.New("sendTrade response account/terminal/order_number mismatch")
	}
	if !VerifyOceanpaymentSendTradeResponse(&parsed, cfg.SecureCode) {
		return nil, errors.New("sendTrade response signature verification failed")
	}
	if !strings.EqualFold(strings.TrimSpace(parsed.OrderCurrency), currency) {
		return nil, errors.New("sendTrade response currency mismatch")
	}
	reqCents, reqCErr := ParseOceanpaymentAmountCents(amount)
	respCents, respCErr := ParseOceanpaymentAmountCents(parsed.OrderAmount)
	if reqCErr != nil || respCErr != nil || reqCents != respCents {
		return nil, errors.New("sendTrade response amount mismatch")
	}
	if strings.TrimSpace(parsed.PayResults) != "1" {
		return nil, &OceanpaymentAPIError{
			StatusCode: resp.StatusCode,
			PayResults: strings.TrimSpace(parsed.PayResults),
			PayDetails: strings.TrimSpace(parsed.PayDetails),
			ClientSafe: true,
		}
	}
	if strings.TrimSpace(parsed.PayURL) == "" {
		return nil, errors.New("sendTrade succeeded without pay_url")
	}
	// In unit tests with TestTradeBaseURL set, allow the test server's pay_url host too;
	// in real runtime (TestTradeBaseURL == ""), enforce strict Oceanpayment host pinning.
	if strings.TrimSpace(c.TestTradeBaseURL) == "" && !IsTrustedOceanpaymentPayURL(parsed.PayURL, cfg.Sandbox) {
		return nil, errors.New("sendTrade returned untrusted pay_url host")
	}
	return &parsed, nil
}

// QueryOrder queries Oceanpayment's authoritative Order Status Query API (/service/check/normal).
// Note: Oceanpayment requires the merchant server's egress IP to be whitelisted for order-query endpoints.
func (c *OceanpaymentClient) QueryOrder(ctx context.Context, cfg setting.OceanpaymentConfigSnapshot, orderNumber string) (*OceanpaymentOrderQueryInfo, error) {
	if cfg.Account == "" || cfg.Terminal == "" || cfg.SecureCode == "" {
		return nil, errors.New("oceanpayment credentials are not configured")
	}
	orderNo := strings.TrimSpace(orderNumber)
	if orderNo == "" {
		return nil, errors.New("order_number is required")
	}

	signValue := SignOceanpaymentOrderQuery(cfg.Account, cfg.Terminal, orderNo, cfg.SecureCode)
	form := url.Values{}
	form.Set("account", cfg.Account)
	form.Set("terminal", cfg.Terminal)
	form.Set("signValue", signValue)
	form.Set("order_number", orderNo)

	endpoint := c.queryBaseURL(cfg.Sandbox) + "/service/check/normal"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
	httpReq.Header.Set("Accept", "application/xml, text/xml")

	resp, err := c.httpClient().Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, oceanpaymentMaxRespBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &OceanpaymentAPIError{
			StatusCode: resp.StatusCode,
			PayDetails: fmt.Sprintf("HTTP %d from Oceanpayment query gateway", resp.StatusCode),
		}
	}
	if err := rejectUnsafeXML(body); err != nil {
		return nil, err
	}

	var env OceanpaymentOrderQueryXML
	if err := xml.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("failed to parse order query XML response: %w", err)
	}
	if len(env.PaymentInfos) == 0 {
		return nil, errors.New("order query response contained no paymentInfo elements")
	}
	// Prefer a verified paid entry (payment_results == "1") if multiple attempts exist; otherwise use the last entry.
	var selected *OceanpaymentOrderQueryInfo
	for i := range env.PaymentInfos {
		cand := &env.PaymentInfos[i]
		if strings.TrimSpace(cand.Account) != cfg.Account ||
			strings.TrimSpace(cand.Terminal) != cfg.Terminal ||
			strings.TrimSpace(cand.OrderNumber) != orderNo {
			return nil, errors.New("order query response account/terminal/order_number mismatch")
		}
		if !VerifyOceanpaymentOrderQueryResponse(cand, cfg.SecureCode) {
			return nil, errors.New("order query response signature verification failed")
		}
		if strings.TrimSpace(cand.PaymentResults) == "1" {
			selected = cand
			break
		}
		selected = cand
	}
	return selected, nil
}

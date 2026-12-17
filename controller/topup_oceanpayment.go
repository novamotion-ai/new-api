/*
Copyright (C) 2023-2026 QuantumNous
Added 2026-12-17: Native Oceanpayment Hosted Checkout (Credit Card) controller with signed S2S sendTrade,
hardened UX-only backUrl redirect, strict S2S dual-signature XML webhook settlement, shared cross-channel
tiered anti-fraud, automated Kill Switch on chargebacks/fraud/highRisk, and admin order-query reconciliation.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.
*/
package controller

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting"
	"github.com/QuantumNous/new-api/setting/operation_setting"
	"github.com/QuantumNous/new-api/setting/system_setting"
	"github.com/gin-gonic/gin"
	"github.com/shopspring/decimal"
)

const oceanpaymentWebhookMaxBodyBytes = 1 << 20 // 1 MiB hard ingress cap

var (
	oceanpaymentClient   = service.DefaultOceanpaymentClient()
	oceanpaymentTradeRe  = regexp.MustCompile(`^op_[0-9a-f]{24}$`)
)

// SetOceanpaymentClientForTest swaps the Oceanpayment HTTP client in tests.
func SetOceanpaymentClientForTest(c *service.OceanpaymentClient) {
	if c == nil {
		oceanpaymentClient = service.DefaultOceanpaymentClient()
		return
	}
	oceanpaymentClient = c
}

type OceanpaymentAmountRequest struct {
	Amount        int64  `json:"amount"`
	PaymentMethod string `json:"payment_method,omitempty"`
}

type OceanpaymentCreateRequest struct {
	Amount           int64   `json:"amount"`
	PaymentMethod    string  `json:"payment_method,omitempty"`
	AttemptKey       string  `json:"attempt_key,omitempty"`
	ExpectedCents    *int64  `json:"expected_cents,omitempty"`
	ExpectedAmount   *string `json:"expected_amount,omitempty"`
	BillingFirstName string  `json:"billing_first_name"`
	BillingLastName  string  `json:"billing_last_name"`
	BillingEmail     string  `json:"billing_email"`
	BillingCountry   string  `json:"billing_country"`
	BillingState     string  `json:"billing_state"`
	BillingCity      string  `json:"billing_city,omitempty"`
	BillingAddress   string  `json:"billing_address,omitempty"`
	BillingZip       string  `json:"billing_zip,omitempty"`
	BillingPhone     string  `json:"billing_phone,omitempty"`
}

type SaveOceanpaymentConfigRequest struct {
	Enabled             bool    `json:"enabled"`
	Sandbox             bool    `json:"sandbox"`
	Account             string  `json:"account"`
	Terminal            string  `json:"terminal"`
	SecureCode          string  `json:"secure_code"`
	ClearSecret         bool    `json:"clear_secret,omitempty"`
	ApplePayEnabled     *bool   `json:"apple_pay_enabled,omitempty"`
	ApplePayTerminal    *string `json:"apple_pay_terminal,omitempty"`
	ApplePaySecureCode  string  `json:"apple_pay_secure_code,omitempty"`
	ClearApplePaySecret bool    `json:"clear_apple_pay_secret,omitempty"`
	GooglePayEnabled    *bool   `json:"google_pay_enabled,omitempty"`
	GooglePayTerminal   *string `json:"google_pay_terminal,omitempty"`
	GooglePaySecureCode string  `json:"google_pay_secure_code,omitempty"`
	ClearGooglePaySecret bool   `json:"clear_google_pay_secret,omitempty"`
	Currency            string  `json:"currency"`
	UnitPrice           float64 `json:"unit_price"`
	MinTopUp            int     `json:"min_topup"`
	ProductName         string  `json:"product_name"`
	ReturnUrl           string  `json:"return_url"`
	NoticeUrl           string  `json:"notice_url"`
	EnforceWebhookIP    bool    `json:"enforce_webhook_ip"`
}

type oceanpaymentQuote struct {
	FaceAmountUSD int64
	GrossCents    int64
	AmountStr     string
	PromisedQuota int
	Currency      string
}

func computeOceanpaymentQuote(amountUSD int64, group string, cfg setting.OceanpaymentConfigSnapshot) (*oceanpaymentQuote, error) {
	minTopUp := int64(cfg.MinTopUp)
	if !cfg.Sandbox && minTopUp < setting.OceanpaymentLiveMinTopUpFloor {
		minTopUp = setting.OceanpaymentLiveMinTopUpFloor
	}
	if amountUSD < minTopUp {
		return nil, common.NewMessage("Top-up amount cannot be less than {{min}}", map[string]any{"min": minTopUp})
	}
	if amountUSD > setting.OceanpaymentMaxTopUpUSD {
		return nil, common.NewMessage("Top-up amount cannot exceed {{max}}", map[string]any{"max": setting.OceanpaymentMaxTopUpUSD})
	}
	if math.IsNaN(cfg.UnitPrice) || math.IsInf(cfg.UnitPrice, 0) || cfg.UnitPrice <= 0 {
		return nil, common.NewMessage("Invalid credit card unit price configuration")
	}

	topupGroupRatio := common.GetTopupGroupRatio(group)
	if math.IsNaN(topupGroupRatio) || math.IsInf(topupGroupRatio, 0) || topupGroupRatio <= 0 {
		topupGroupRatio = 1.0
	}

	discount := 1.0
	if ds, ok := operation_setting.GetPaymentSetting().AmountDiscount[int(amountUSD)]; ok {
		if math.IsNaN(ds) || math.IsInf(ds, 0) || ds <= 0 || ds > 1.0 {
			return nil, common.NewMessage("Invalid discount configuration")
		}
		discount = ds
	}

	dGross := decimal.NewFromInt(amountUSD).
		Mul(decimal.NewFromFloat(cfg.UnitPrice)).
		Mul(decimal.NewFromFloat(topupGroupRatio)).
		Mul(decimal.NewFromFloat(discount)).
		Round(2)

	grossCents := dGross.Shift(2).IntPart()
	minCents := minTopUp * 100
	maxCents := int64(setting.OceanpaymentMaxTopUpUSD) * 100
	if grossCents < minCents {
		return nil, common.NewMessage("Payment amount after discount cannot be less than {{min}} USD", map[string]any{"min": minTopUp})
	}
	if grossCents > maxCents {
		return nil, common.NewMessage("Payment amount cannot exceed {{max}} USD", map[string]any{"max": setting.OceanpaymentMaxTopUpUSD})
	}

	quotaDec := decimal.NewFromInt(amountUSD).Mul(decimal.NewFromFloat(common.QuotaPerUnit))
	promisedQuota, err := common.WalletQuotaFromDecimalStrict(quotaDec)
	if err != nil || promisedQuota <= 0 {
		return nil, common.NewMessage("Invalid top-up quota")
	}

	return &oceanpaymentQuote{
		FaceAmountUSD: amountUSD,
		GrossCents:    grossCents,
		AmountStr:     service.FormatUSDCents(grossCents),
		PromisedQuota: promisedQuota,
		Currency:      cfg.Currency,
	}, nil
}

func generateOceanpaymentTradeNo() (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "op_" + hex.EncodeToString(buf), nil
}

func resolveOceanpaymentOrigin(requireHTTPS bool) (string, error) {
	origin := strings.TrimRight(strings.TrimSpace(system_setting.ServerAddress), "/")
	if origin == "" {
		return "", errors.New("server address is not configured")
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.User != nil {
		return "", errors.New("server address is invalid")
	}
	if requireHTTPS {
		if !strings.EqualFold(u.Scheme, "https") {
			return "", errors.New("live Oceanpayment requires an https:// ServerAddress")
		}
	} else if !strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "http") {
		return "", errors.New("server address must use http or https")
	}
	return origin, nil
}

func buildOceanpaymentGatewayURLs(cfg setting.OceanpaymentConfigSnapshot) (backURL, noticeURL, payWebsite string, err error) {
	origin, oErr := resolveOceanpaymentOrigin(!cfg.Sandbox)
	if oErr != nil {
		return "", "", "", oErr
	}
	backURL = origin + "/api/oceanpayment/return"
	if u, uErr := url.Parse(origin); uErr == nil {
		payWebsite = u.Hostname()
	}
	if strings.TrimSpace(cfg.NoticeUrl) != "" {
		if err := setting.ValidateOceanpaymentURL(cfg.NoticeUrl); err != nil {
			return "", "", "", err
		}
		noticeURL = strings.TrimSpace(cfg.NoticeUrl)
	} else {
		noticeURL = origin + "/api/oceanpayment/webhook"
	}
	return backURL, noticeURL, payWebsite, nil
}

func buildOceanpaymentWalletRedirectURL(cfg setting.OceanpaymentConfigSnapshot, tradeNo, status string) string {
	base := "/wallet"
	if candidate := strings.TrimSpace(cfg.ReturnUrl); candidate != "" {
		// P1-8: Always re-validate runtime ReturnUrl to prevent open redirects if DB option is malformed.
		if err := setting.ValidateOceanpaymentURL(candidate); err == nil {
			base = candidate
		}
	} else if origin, err := resolveOceanpaymentOrigin(false); err == nil {
		base = origin + "/wallet"
	}
	u, err := url.Parse(base)
	if err != nil {
		return "/wallet"
	}
	q := u.Query()
	q.Set("oceanpayment_return", "1")
	if cleanTrade := strings.TrimSpace(tradeNo); oceanpaymentTradeRe.MatchString(cleanTrade) {
		q.Set("trade_no", cleanTrade)
	}
	switch status {
	case "credited", "processing", "failed", "pending", "review":
		q.Set("status", status)
	default:
		q.Set("status", "pending")
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func isValidISO2Country(code string) bool {
	if len(code) != 2 {
		return false
	}
	return code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z'
}

func isPlausibleEmail(email string) bool {
	at := strings.IndexByte(email, '@')
	if at <= 0 || at >= len(email)-3 {
		return false
	}
	domain := email[at+1:]
	return strings.Contains(domain, ".") && !strings.ContainsAny(email, " \t\r\n")
}

// RequestOceanpaymentAmount returns the exact USD charge for a whole-USD Oceanpayment top-up (Card / Apple Pay / Google Pay) and shared risk tier metadata.
func RequestOceanpaymentAmount(c *gin.Context) {
	if !isOceanpaymentAnyTopUpEnabled() {
		paymentError(c, common.NewMessage("Credit card payment is not enabled"))
		return
	}
	var req OceanpaymentAmountRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		paymentError(c, common.NewMessage("Invalid parameters"))
		return
	}
	opCfg := setting.GetOceanpaymentConfigSnapshot()
	channelLabel := "credit card"
	if strings.TrimSpace(req.PaymentMethod) != "" {
		termCfg, ok := opCfg.ResolvePaymentMethod(req.PaymentMethod)
		if !ok || !termCfg.Enabled || opCfg.Account == "" || termCfg.Terminal == "" || termCfg.SecureCode == "" {
			paymentError(c, common.NewMessage("Selected payment method is not enabled"))
			return
		}
		if termCfg.PaymentMethod == model.PaymentMethodOceanpaymentApplePay {
			channelLabel = "Apple Pay"
		} else if termCfg.PaymentMethod == model.PaymentMethodOceanpaymentGooglePay {
			channelLabel = "Google Pay"
		}
	}
	id := c.GetInt("id")
	group, err := model.GetUserGroup(id, true)
	if err != nil {
		paymentError(c, common.NewMessage("Failed to get the user group"))
		return
	}
	quote, err := computeOceanpaymentQuote(req.Amount, group, opCfg)
	if err != nil {
		paymentError(c, err)
		return
	}
	if err := model.ValidateTopUpQuotaCapacity(id, quote.PromisedQuota); err != nil {
		paymentError(c, err)
		return
	}

	riskCfg := setting.GetPayPalConfigSnapshot()
	riskCfg.Environment = opCfg.Environment
	clientIP := strings.ToLower(strings.TrimSpace(c.ClientIP()))
	riskDecision, riskErr := evaluatePreOrderRiskWithChannel(id, quote.FaceAmountUSD, clientIP, riskCfg, false, channelLabel)
	if riskErr != nil {
		logger.LogError(c.Request.Context(), common.LogText("Oceanpayment pre-quote risk evaluation failed user_id=%d err=%q", id, riskErr.Error()))
		paymentError(c, common.NewMessage("Unable to verify payment eligibility right now. Please try again shortly."))
		return
	}
	if !riskDecision.Allowed {
		logger.LogWarn(c.Request.Context(), common.LogText("Oceanpayment quote blocked user_id=%d amount=%d code=%s client_ip=%q", id, quote.FaceAmountUSD, riskDecision.Code, clientIP))
		paymentError(c, common.NewMessage(riskDecision.Message))
		return
	}
	resp := gin.H{
		"message":     "success",
		"data":        quote.AmountStr,
		"gross_cents": quote.GrossCents,
		"currency":    quote.Currency,
	}
	if riskDecision.TierState != nil {
		resp["risk_tier"] = riskDecision.TierState.Tier
		resp["single_max_usd"] = riskDecision.TierState.SingleMaxUSD
		resp["daily_remaining_usd"] = riskDecision.TierState.DailyRemainingUSD
		resp["weekly_remaining_usd"] = riskDecision.TierState.WeeklyRemainingUSD
	}
	c.JSON(http.StatusOK, resp)
}

// RequestOceanpaymentPay atomically reserves shared tiered spend limits, creates TopUp + OceanpaymentOrder,
// calls Oceanpayment's Hosted Checkout sendTrade S2S API, binds payment_id + pay_url, and returns pay_url.
func RequestOceanpaymentPay(c *gin.Context) {
	ctx := c.Request.Context()
	if !isOceanpaymentAnyTopUpEnabled() {
		paymentError(c, common.NewMessage("Credit card payment is not enabled"))
		return
	}

	var req OceanpaymentCreateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		paymentError(c, common.NewMessage("Invalid parameters"))
		return
	}

	id := c.GetInt("id")
	lockPayPalUserRisk(id)
	defer unlockPayPalUserRisk(id)

	group, err := model.GetUserGroup(id, true)
	if err != nil {
		paymentError(c, common.NewMessage("Failed to get the user group"))
		return
	}

	opCfg := setting.GetOceanpaymentConfigSnapshot()
	termCfg, termOK := opCfg.ResolvePaymentMethod(req.PaymentMethod)
	if !termOK || !termCfg.Enabled || opCfg.Account == "" || termCfg.Terminal == "" || termCfg.SecureCode == "" {
		paymentError(c, common.NewMessage("Selected payment method is not enabled"))
		return
	}
	quote, err := computeOceanpaymentQuote(req.Amount, group, opCfg)
	if err != nil {
		paymentError(c, err)
		return
	}

	if req.ExpectedCents != nil && *req.ExpectedCents != quote.GrossCents {
		paymentError(c, common.NewMessage("Payment quote has changed. Please review the updated amount and try again."))
		return
	}
	if req.ExpectedAmount != nil && strings.TrimSpace(*req.ExpectedAmount) != "" {
		expCents, pErr := service.ParseOceanpaymentAmountCents(*req.ExpectedAmount)
		if pErr != nil || expCents != quote.GrossCents {
			paymentError(c, common.NewMessage("Payment quote has changed. Please review the updated amount and try again."))
			return
		}
	}

	if err := model.ValidateTopUpQuotaCapacity(id, quote.PromisedQuota); err != nil {
		paymentError(c, err)
		return
	}

	// Validate mandatory settlement billing details (sanitized idempotently so whitespace-only inputs fail)
	firstName := service.SanitizeOceanpaymentField(req.BillingFirstName)
	lastName := service.SanitizeOceanpaymentField(req.BillingLastName)
	billingEmail := service.SanitizeOceanpaymentField(strings.ToLower(req.BillingEmail))
	billingCountry := strings.ToUpper(strings.TrimSpace(req.BillingCountry))
	billingState := service.SanitizeOceanpaymentField(req.BillingState)

	if billingEmail == "" {
		if user, uErr := model.GetUserById(id, false); uErr == nil && user != nil {
			billingEmail = service.SanitizeOceanpaymentField(strings.ToLower(user.Email))
		}
	}
	if firstName == "" || len(firstName) > 50 {
		paymentError(c, common.NewMessage("Billing first name is required (1-50 characters)"))
		return
	}
	if lastName == "" || len(lastName) > 50 {
		paymentError(c, common.NewMessage("Billing last name is required (1-50 characters)"))
		return
	}
	if billingEmail == "" || len(billingEmail) > 100 || !isPlausibleEmail(billingEmail) {
		paymentError(c, common.NewMessage("A valid billing email address is required"))
		return
	}
	if !isValidISO2Country(billingCountry) {
		paymentError(c, common.NewMessage("Billing country must be a valid 2-letter ISO country code (e.g. US, GB, SG)"))
		return
	}
	if billingState == "" || len(billingState) > 100 {
		paymentError(c, common.NewMessage("Billing state / province is required"))
		return
	}

	backURL, noticeURL, payWebsite, err := buildOceanpaymentGatewayURLs(opCfg)
	if err != nil {
		logger.LogError(ctx, common.LogText("Oceanpayment gateway URL config error: %q", err.Error()))
		paymentError(c, common.NewMessage("Credit card gateway callback URL is not properly configured"))
		return
	}

	tradeNo, err := generateOceanpaymentTradeNo()
	if err != nil {
		paymentError(c, common.NewMessage("Failed to generate order reference"))
		return
	}

	var attemptKeyPtr *string
	if ak := strings.TrimSpace(req.AttemptKey); ak != "" {
		if len(ak) > 96 {
			ak = ak[:96]
		}
		attemptKeyPtr = &ak
	}

	now := common.GetTimestamp()
	clientIP := strings.ToLower(strings.TrimSpace(c.ClientIP()))
	fullName := strings.TrimSpace(firstName + " " + lastName)
	if len(fullName) > 128 {
		fullName = fullName[:128]
	}

	intent := &model.OceanpaymentOrder{
		TradeNo:           tradeNo,
		UserId:            id,
		AttemptKey:        attemptKeyPtr,
		Environment:       opCfg.Environment,
		Account:           opCfg.Account,
		Terminal:          termCfg.Terminal,
		Currency:          quote.Currency,
		FaceAmountUSD:     quote.FaceAmountUSD,
		QuotedAmountCents: quote.GrossCents,
		PromisedQuota:     quote.PromisedQuota,
		BillingName:       fullName,
		BillingEmail:      billingEmail,
		BillingCountry:    billingCountry,
		ClientIp:          clientIP,
		Status:            model.OceanpaymentOrderStatusCreating,
		CreateTime:        now,
		UpdateTime:        now,
	}
	topUp := &model.TopUp{
		UserId:          id,
		Amount:          quote.FaceAmountUSD,
		Money:           decimal.New(quote.GrossCents, -2).InexactFloat64(),
		TradeNo:         tradeNo,
		PaymentMethod:   termCfg.PaymentMethod,
		PaymentProvider: model.PaymentProviderOceanpayment,
		CreateTime:      now,
		Status:          common.TopUpStatusPending,
	}

	riskCfg := setting.GetPayPalConfigSnapshot()
	riskCfg.Environment = opCfg.Environment

	existing, reused, reject, err := model.ReserveAndCreateOceanpaymentOrderIntent(model.OceanpaymentReserveParams{
		Intent:              intent,
		TopUp:               topUp,
		RiskConfig:          riskCfg,
		ClientIP:            clientIP,
		BillingEmail:        billingEmail,
		BillingCountry:      billingCountry,
		IsDisposableEmailFn: isDisposableEmail,
	})
	if err != nil {
		if errors.Is(err, model.ErrOceanpaymentAttemptConflict) {
			paymentError(c, common.NewMessage("This checkout attempt conflicts with an existing order. Please refresh and try again."))
			return
		}
		logger.LogError(ctx, common.LogText("Oceanpayment intent reserve failed user_id=%d err=%q", id, err.Error()))
		paymentError(c, common.NewMessage("Failed to create payment order"))
		return
	}
	if reject != nil {
		logger.LogWarn(ctx, common.LogText("Oceanpayment pay blocked user_id=%d amount=%d code=%s country=%s client_ip=%q",
			id, quote.FaceAmountUSD, reject.Code, billingCountry, clientIP))
		paymentError(c, common.NewMessage(reject.Message))
		return
	}

	// Idempotent retry reuse: return existing pay_url if already bound in pending state
	if reused && existing.PayUrl != "" && existing.Status == model.OceanpaymentOrderStatusPending {
		pid := ""
		if existing.PaymentId != nil {
			pid = *existing.PaymentId
		}
		c.JSON(http.StatusOK, gin.H{
			"message": "success",
			"data": gin.H{
				"trade_no":   existing.TradeNo,
				"payment_id": pid,
				"pay_url":    existing.PayUrl,
				"amount_usd": service.FormatUSDCents(existing.QuotedAmountCents),
				"currency":   existing.Currency,
			},
		})
		return
	}

	activeTradeNo := existing.TradeNo
	amountStr := service.FormatUSDCents(existing.QuotedAmountCents)
	productName := opCfg.ProductName
	if productName == "" {
		productName = setting.OceanpaymentDefaultProduct
	}

	respXML, sendErr := oceanpaymentClient.SendTrade(ctx, opCfg.WithTerminal(termCfg), service.OceanpaymentSendTradeRequest{
		Methods:          termCfg.GatewayMethod,
		OrderNumber:      activeTradeNo,
		OrderCurrency:    existing.Currency,
		OrderAmount:      amountStr,
		OrderNotes:       fmt.Sprintf("uid:%d", id),
		BackURL:          backURL,
		NoticeURL:        noticeURL,
		BillingFirstName: firstName,
		BillingLastName:  lastName,
		BillingEmail:     billingEmail,
		BillingCountry:   billingCountry,
		BillingState:     billingState,
		BillingCity:      req.BillingCity,
		BillingAddress:   req.BillingAddress,
		BillingZip:       req.BillingZip,
		BillingPhone:     req.BillingPhone,
		BillingIP:        clientIP,
		ProductName:      fmt.Sprintf("%s ($%d USD)", productName, existing.FaceAmountUSD),
		ProductNum:       "1",
		ProductSKU:       fmt.Sprintf("API-CREDITS-%dUSD", existing.FaceAmountUSD),
		ProductPrice:     amountStr,
		PayWebsite:       payWebsite,
	})
	if sendErr != nil {
		var apiErr *service.OceanpaymentAPIError
		markFailed := errors.As(sendErr, &apiErr) && apiErr.ClientSafe
		model.RecordOceanpaymentCreateError(activeTradeNo, sendErr.Error(), markFailed)
		logger.LogError(ctx, common.LogText("Oceanpayment sendTrade failed user_id=%d trade_no=%s err=%q", id, activeTradeNo, sendErr.Error()))
		paymentError(c, common.NewMessage("Unable to initialize credit card checkout right now. Please try again."))
		return
	}

	bound, bindErr := model.BindOceanpaymentRemoteOrder(activeTradeNo, opCfg.Environment, respXML.PaymentID, respXML.PayURL)
	if bindErr != nil {
		logger.LogError(ctx, common.LogText("Oceanpayment bind failed trade_no=%s payment_id=%q err=%q", activeTradeNo, respXML.PaymentID, bindErr.Error()))
		paymentError(c, common.NewMessage("Failed to finalize credit card checkout session"))
		return
	}

	pid := ""
	if bound.PaymentId != nil {
		pid = *bound.PaymentId
	}
	logger.LogInfo(ctx, common.LogText("Oceanpayment checkout created user_id=%d trade_no=%s payment_id=%s env=%s cents=%d",
		id, bound.TradeNo, pid, opCfg.Environment, bound.QuotedAmountCents))

	c.JSON(http.StatusOK, gin.H{
		"message": "success",
		"data": gin.H{
			"trade_no":   bound.TradeNo,
			"payment_id": pid,
			"pay_url":    bound.PayUrl,
			"amount_usd": service.FormatUSDCents(bound.QuotedAmountCents),
			"currency":   bound.Currency,
		},
	})
}

func parseOceanpaymentReturnForm(c *gin.Context) *service.OceanpaymentTransactionNotification {
	get := func(key string) string {
		if v := c.PostForm(key); v != "" {
			return v
		}
		return c.Query(key)
	}
	return &service.OceanpaymentTransactionNotification{
		ResponseType:     get("response_type"),
		Account:          get("account"),
		Terminal:         get("terminal"),
		SignValue:        get("signValue"),
		Methods:          get("methods"),
		OrderNumber:      get("order_number"),
		CardCountry:      get("card_country"),
		OrderCurrency:    get("order_currency"),
		OrderAmount:      get("order_amount"),
		OrderNotes:       get("order_notes"),
		CardNumber:       get("card_number"),
		CardType:         get("card_type"),
		PaymentCountry:   get("payment_country"),
		PaymentID:        get("payment_id"),
		PaymentAuthType:  get("payment_authType"),
		PaymentStatus:    get("payment_status"),
		PaymentDetails:   get("payment_details"),
		PaymentSolutions: get("payment_solutions"),
		PaymentRisk:      get("payment_risk"),
		PaymentAmount:    get("payment_amount"),
	}
}

// OceanpaymentReturn handles Oceanpayment's synchronous browser POST/GET redirect back from the hosted page.
// P0-1: Because Oceanpayment's transaction signValue does NOT cover card_country/payment_country/card_type,
// browser-relayed backUrl parameters are NEVER trusted to settle/credit wallet balances. Settlement happens
// exclusively via authoritative S2S noticeUrl webhooks. This endpoint performs a clean 303 UX redirect only.
func OceanpaymentReturn(c *gin.Context) {
	ctx := c.Request.Context()
	c.Header("Cache-Control", "no-store")
	c.Header("Referrer-Policy", "no-referrer")
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, oceanpaymentWebhookMaxBodyBytes)

	opCfg := setting.GetOceanpaymentConfigSnapshot()
	cb := parseOceanpaymentReturnForm(c)
	tradeNo := strings.TrimSpace(cb.OrderNumber)
	uiStatus := "pending"

	termCfg, termOK := opCfg.ResolveTerminal(cb.Terminal)
	if termOK &&
		strings.TrimSpace(cb.Account) == opCfg.Account &&
		oceanpaymentTradeRe.MatchString(tradeNo) &&
		service.VerifyOceanpaymentTransactionCallback(cb, termCfg.SecureCode) {
		switch strings.TrimSpace(cb.PaymentStatus) {
		case "1":
			// Check if authoritative S2S webhook already settled; otherwise tell UI to poll briefly.
			if ord, err := model.GetOceanpaymentOrderByTradeNo(tradeNo); err == nil && ord != nil && ord.Credited {
				uiStatus = "credited"
			} else {
				uiStatus = "processing"
			}
		case "-1":
			uiStatus = "processing"
		case "0":
			uiStatus = "failed"
		}
	} else if tradeNo != "" {
		logger.LogWarn(ctx, common.LogText("Oceanpayment return signature/format check did not verify trade_no=%q", tradeNo))
	}

	target := buildOceanpaymentWalletRedirectURL(opCfg, tradeNo, uiStatus)
	c.Redirect(http.StatusSeeOther, target)
}

func writeOceanpaymentAck(c *gin.Context) {
	// Per Oceanpayment spec: MUST return exact plain text "receive-ok" with zero trailing whitespace/newline.
	c.Data(http.StatusOK, "text/plain; charset=utf-8", []byte("receive-ok"))
}

// OceanpaymentWebhook receives authoritative server-to-server XML notifications for both transaction status updates
// (notice_type=transaction) and post-payment business anomalies (chargeBack, fraud, highRisk, refund, retrieval).
func OceanpaymentWebhook(c *gin.Context) {
	ctx := c.Request.Context()
	opCfg := setting.GetOceanpaymentConfigSnapshot()
	if !isOceanpaymentWebhookConfigured() {
		logger.LogWarn(ctx, common.LogText("Oceanpayment webhook received while credentials are unconfigured"))
		c.String(http.StatusServiceUnavailable, "not configured")
		return
	}

	if opCfg.EnforceWebhookIP && !service.IsOceanpaymentEgressIP(c.ClientIP()) {
		logger.LogWarn(ctx, common.LogText("Oceanpayment webhook rejected non-whitelisted ip=%q", c.ClientIP()))
		c.String(http.StatusForbidden, "forbidden")
		return
	}

	// P1-4: Enforce hard body size limit returning 413, and 400 on malformed/DTD XML so transport/config bugs surface cleanly.
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, oceanpaymentWebhookMaxBodyBytes)
	rawBody, err := io.ReadAll(c.Request.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			c.String(http.StatusRequestEntityTooLarge, "payload too large")
			return
		}
		logger.LogWarn(ctx, common.LogText("Oceanpayment webhook read failed ip=%q err=%q", c.ClientIP(), err.Error()))
		c.String(http.StatusBadRequest, "invalid body")
		return
	}
	if len(rawBody) == 0 {
		c.String(http.StatusBadRequest, "empty body")
		return
	}

	noticeType, txNotice, bizNotice, parseErr := service.ParseOceanpaymentWebhookXML(rawBody)
	if parseErr != nil {
		logger.LogWarn(ctx, common.LogText("Oceanpayment webhook XML parse failed ip=%q err=%q", c.ClientIP(), parseErr.Error()))
		c.String(http.StatusBadRequest, "invalid xml")
		return
	}

	if txNotice != nil {
		handleOceanpaymentTransactionWebhook(c, opCfg, txNotice)
		return
	}
	if bizNotice != nil {
		handleOceanpaymentBusinessWebhook(c, opCfg, noticeType, bizNotice)
		return
	}
	c.String(http.StatusBadRequest, "unsupported webhook payload")
}

func handleOceanpaymentTransactionWebhook(c *gin.Context, opCfg setting.OceanpaymentConfigSnapshot, cb *service.OceanpaymentTransactionNotification) {
	ctx := c.Request.Context()
	// P1-4: Return 401 on account/terminal mismatch or invalid signature so misconfigured credentials are never silently lost.
	termCfg, termOK := opCfg.ResolveTerminal(cb.Terminal)
	if strings.TrimSpace(cb.Account) != opCfg.Account || !termOK {
		logger.LogWarn(ctx, common.LogText("Oceanpayment tx webhook account/terminal mismatch got=%q/%q", cb.Account, cb.Terminal))
		c.String(http.StatusUnauthorized, "account mismatch")
		return
	}
	if !service.VerifyOceanpaymentTransactionCallback(cb, termCfg.SecureCode) {
		logger.LogWarn(ctx, common.LogText("Oceanpayment tx webhook signature verification failed order=%q payment_id=%q terminal=%q", cb.OrderNumber, cb.PaymentID, cb.Terminal))
		c.String(http.StatusUnauthorized, "invalid signature")
		return
	}

	tradeNo := strings.TrimSpace(cb.OrderNumber)
	paymentID := strings.TrimSpace(cb.PaymentID)
	payStatus := strings.TrimSpace(cb.PaymentStatus)
	eventKey := fmt.Sprintf("tx:%s:%s:%s:%s", opCfg.Environment, tradeNo, paymentID, payStatus)

	dup, claimErr := model.ClaimOceanpaymentWebhookEvent(eventKey, "transaction", opCfg.Environment, tradeNo, paymentID)
	if claimErr != nil {
		logger.LogError(ctx, common.LogText("Oceanpayment tx webhook claim failed key=%q err=%q", eventKey, claimErr.Error()))
		c.String(http.StatusInternalServerError, "temporary error")
		return
	}
	if dup {
		writeOceanpaymentAck(c)
		return
	}

	uiStatus, procErr := processVerifiedOceanpaymentTransaction(ctx, opCfg, cb, "", "webhook")
	if procErr != nil {
		if isOceanpaymentTransientError(procErr) {
			model.ReleaseOceanpaymentWebhookEvent(eventKey)
			logger.LogError(ctx, common.LogText("Oceanpayment tx webhook transient error key=%q err=%q", eventKey, procErr.Error()))
			c.String(http.StatusInternalServerError, "temporary error")
			return
		}
		model.FinalizeOceanpaymentWebhookEvent(eventKey, "error", procErr.Error())
		logger.LogWarn(ctx, common.LogText("Oceanpayment tx webhook non-retryable error key=%q err=%q", eventKey, procErr.Error()))
		writeOceanpaymentAck(c)
		return
	}

	model.FinalizeOceanpaymentWebhookEvent(eventKey, "processed", "status="+uiStatus)
	writeOceanpaymentAck(c)
}

func isOceanpaymentTransientError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, model.ErrOceanpaymentOrderNotFound) ||
		errors.Is(err, model.ErrOceanpaymentEnvMismatch) ||
		errors.Is(err, model.ErrOceanpaymentAccountMismatch) ||
		errors.Is(err, model.ErrOceanpaymentCurrencyMismatch) ||
		errors.Is(err, model.ErrOceanpaymentAmountMismatch) ||
		errors.Is(err, model.ErrOceanpaymentPaymentIDConflict) ||
		errors.Is(err, model.ErrOceanpaymentFundedUncredited) ||
		errors.Is(err, model.ErrOceanpaymentRiskHeld) ||
		errors.Is(err, model.ErrOceanpaymentPreAuthHold) ||
		errors.Is(err, model.ErrOceanpaymentInvalidPayload) ||
		errors.Is(err, model.ErrPaymentMethodMismatch) ||
		errors.Is(err, model.ErrInvalidTopUpQuota) {
		return false
	}
	return true
}

func processVerifiedOceanpaymentTransaction(ctx context.Context, opCfg setting.OceanpaymentConfigSnapshot, cb *service.OceanpaymentTransactionNotification, callerIP, source string) (string, error) {
	tradeNo := strings.TrimSpace(cb.OrderNumber)
	paymentID := strings.TrimSpace(cb.PaymentID)
	payStatus := strings.TrimSpace(cb.PaymentStatus)
	if tradeNo == "" {
		return "", fmt.Errorf("%w: missing order_number", model.ErrOceanpaymentInvalidPayload)
	}

	LockOrder(tradeNo)
	defer UnlockOrder(tradeNo)

	switch payStatus {
	case "1":
		if paymentID == "" {
			return "review", fmt.Errorf("%w: missing payment_id", model.ErrOceanpaymentInvalidPayload)
		}
		paidCents, err := service.ParseOceanpaymentAmountCents(cb.OrderAmount)
		if err != nil {
			return "review", fmt.Errorf("%w: invalid order_amount %q: %v", model.ErrOceanpaymentInvalidPayload, cb.OrderAmount, err)
		}
		riskCfg := setting.GetPayPalConfigSnapshot()
		riskCfg.Environment = opCfg.Environment

		alreadyDone, creditedQuota, heldReason, settleErr := model.SettleOceanpaymentOrder(model.OceanpaymentSettleParams{
			TradeNo:         tradeNo,
			Environment:     opCfg.Environment,
			Account:         strings.TrimSpace(cb.Account),
			Terminal:        strings.TrimSpace(cb.Terminal),
			Currency:        strings.TrimSpace(cb.OrderCurrency),
			PaidCents:       paidCents,
			PaymentID:       paymentID,
			PaymentAuthType: strings.TrimSpace(cb.PaymentAuthType),
			PaymentDetails:  strings.TrimSpace(cb.PaymentDetails),
			PaymentRisk:     strings.TrimSpace(cb.PaymentRisk),
			CardNumber:      strings.TrimSpace(cb.CardNumber),
			CardType:        strings.TrimSpace(cb.CardType),
			CardCountry:     strings.TrimSpace(cb.CardCountry),
			PaymentCountry:  strings.TrimSpace(cb.PaymentCountry),
			CallerIP:        callerIP,
			RiskConfig:      riskCfg,
		})
		if settleErr != nil {
			if errors.Is(settleErr, model.ErrOceanpaymentPreAuthHold) {
				logger.LogWarn(ctx, common.LogText("Oceanpayment pre-auth held without crediting source=%s trade_no=%q payment_id=%q reason=%s",
					source, tradeNo, paymentID, heldReason))
				if ev, eErr := model.BuildOceanpaymentOrderEvidence(tradeNo, "OCEANPAYMENT_PREAUTH_HOLD", heldReason); eErr == nil && ev != nil {
					sendPayPalRiskAlertAsync(ctx, riskCfg, ev)
				}
				return "review", settleErr
			}
			if errors.Is(settleErr, model.ErrOceanpaymentRiskHeld) {
				logger.LogWarn(ctx, common.LogText("Oceanpayment payment held by post-payment risk gate source=%s trade_no=%q payment_id=%q reason=%s",
					source, tradeNo, paymentID, heldReason))
				if ev, eErr := model.BuildOceanpaymentOrderEvidence(tradeNo, "OCEANPAYMENT_SETTLEMENT_RISK_HELD", heldReason); eErr == nil && ev != nil {
					sendPayPalRiskAlertAsync(ctx, riskCfg, ev)
				}
				return "review", settleErr
			}
			if errors.Is(settleErr, model.ErrOceanpaymentFundedUncredited) || errors.Is(settleErr, model.ErrOceanpaymentPaymentIDConflict) {
				logger.LogError(ctx, common.LogText("Oceanpayment settlement anomaly source=%s trade_no=%q payment_id=%q err=%q",
					source, tradeNo, paymentID, settleErr.Error()))
				if ev, eErr := model.BuildOceanpaymentOrderEvidence(tradeNo, "OCEANPAYMENT_SETTLEMENT_EXCEPTION", settleErr.Error()); eErr == nil && ev != nil {
					sendPayPalRiskAlertAsync(ctx, riskCfg, ev)
				}
				return "review", settleErr
			}
			return "review", settleErr
		}
		if !alreadyDone {
			logger.LogInfo(ctx, common.LogText("Oceanpayment order settled source=%s trade_no=%s payment_id=%s auth_type=%s card_country=%s cents=%d quota=%d",
				source, tradeNo, paymentID, cb.PaymentAuthType, cb.CardCountry, paidCents, creditedQuota))
		}
		return "credited", nil

	case "-1":
		if err := model.MarkOceanpaymentOrderProcessing(
			opCfg.Environment, strings.TrimSpace(cb.Account), strings.TrimSpace(cb.Terminal),
			tradeNo, paymentID, cb.PaymentAuthType, cb.PaymentDetails, cb.PaymentRisk,
			cb.CardNumber, cb.CardType, cb.CardCountry, cb.PaymentCountry,
		); err != nil {
			return "pending", err
		}
		return "processing", nil

	case "0":
		if err := model.MarkOceanpaymentOrderFailed(
			opCfg.Environment, strings.TrimSpace(cb.Account), strings.TrimSpace(cb.Terminal),
			tradeNo, paymentID, cb.PaymentAuthType, cb.PaymentDetails, cb.PaymentRisk,
			cb.CardNumber, cb.CardType, cb.CardCountry, cb.PaymentCountry,
		); err != nil {
			return "failed", err
		}
		return "failed", nil

	default:
		return "pending", fmt.Errorf("%w: unknown payment_status=%q", model.ErrOceanpaymentInvalidPayload, payStatus)
	}
}

func handleOceanpaymentBusinessWebhook(c *gin.Context, opCfg setting.OceanpaymentConfigSnapshot, noticeType string, cb *service.OceanpaymentBusinessNotification) {
	ctx := c.Request.Context()
	termCfg, termOK := opCfg.ResolveTerminal(cb.Terminal)
	if strings.TrimSpace(cb.Account) != opCfg.Account || !termOK {
		logger.LogWarn(ctx, common.LogText("Oceanpayment biz webhook account/terminal mismatch got=%q/%q", cb.Account, cb.Terminal))
		c.String(http.StatusUnauthorized, "account mismatch")
		return
	}
	if !service.VerifyOceanpaymentBusinessNotice(cb, termCfg.SecureCode) {
		logger.LogWarn(ctx, common.LogText("Oceanpayment biz webhook signature verification failed type=%q order=%q push_id=%q terminal=%q",
			noticeType, cb.OrderNumber, cb.PushID, cb.Terminal))
		c.String(http.StatusUnauthorized, "invalid signature")
		return
	}

	normType := strings.ToLower(strings.TrimSpace(noticeType))
	tradeNo := strings.TrimSpace(cb.OrderNumber)
	paymentID := strings.TrimSpace(cb.PaymentID)
	pushID := strings.TrimSpace(cb.PushID)
	pushStatus := strings.TrimSpace(cb.PushStatus)
	if pushID == "" {
		pushID = paymentID + "_" + strings.TrimSpace(cb.PushDateTime)
	}
	eventKey := fmt.Sprintf("biz:%s:%s:%s:%s", opCfg.Environment, normType, pushID, pushStatus)

	dup, claimErr := model.ClaimOceanpaymentWebhookEvent(eventKey, noticeType, opCfg.Environment, tradeNo, paymentID)
	if claimErr != nil {
		logger.LogError(ctx, common.LogText("Oceanpayment biz webhook claim failed key=%q err=%q", eventKey, claimErr.Error()))
		c.String(http.StatusInternalServerError, "temporary error")
		return
	}
	if dup {
		writeOceanpaymentAck(c)
		return
	}

	riskCfg := setting.GetPayPalConfigSnapshot()
	riskCfg.Environment = opCfg.Environment

	var orderCents int64
	if strings.TrimSpace(cb.OrderAmount) != "" {
		if parsed, pErr := service.ParseOceanpaymentAmountCents(cb.OrderAmount); pErr == nil {
			orderCents = parsed
		}
	}
	note := fmt.Sprintf("type=%s status=%s details=%s cpd=%s", noticeType, pushStatus, cb.PushDetails, cb.PaymentCPDTime)

	switch normType {
	case "chargeback", "fraud", "highrisk":
		if pushStatus != "" && pushStatus != "1" {
			model.FinalizeOceanpaymentWebhookEvent(eventKey, "ignored", "non-active push_status="+pushStatus)
			writeOceanpaymentAck(c)
			return
		}
		deductQuota := normType == "chargeback" || normType == "fraud"
		_, adjErr := model.ApplyOceanpaymentAdjustment(
			opCfg.Environment, opCfg.Account, tradeNo, paymentID, pushID, normType, cb.OrderCurrency, note, orderCents, deductQuota, true,
		)
		if adjErr != nil && !errors.Is(adjErr, model.ErrOceanpaymentOrderNotFound) && !errors.Is(adjErr, model.ErrOceanpaymentCurrencyMismatch) {
			model.ReleaseOceanpaymentWebhookEvent(eventKey)
			logger.LogError(ctx, common.LogText("Oceanpayment %s adjustment error order=%q err=%q", normType, tradeNo, adjErr.Error()))
			c.String(http.StatusInternalServerError, "temporary error")
			return
		}
		// P1-1: Always invoke Kill Switch idempotently even if adjustment already existed from a prior partial retry!
		ev, kErr := model.EnforceOceanpaymentDisputeKillSwitch(
			opCfg.Environment, tradeNo, paymentID, pushID,
			"OCEANPAYMENT_"+strings.ToUpper(normType),
			strings.TrimSpace(cb.PushDetails),
			riskCfg.RiskAutoBanOnDispute,
		)
		if kErr != nil {
			if errors.Is(kErr, model.ErrOceanpaymentOrderNotFound) {
				unmatched := buildUnmatchedDisputeEvidence(
					"OCEANPAYMENT_"+strings.ToUpper(normType), pushID, pushStatus, cb.PushDetails,
					[]string{paymentID}, []string{tradeNo}, opCfg.Currency,
				)
				unmatched.Channel = "Oceanpayment"
				sendPayPalRiskAlertAsync(ctx, riskCfg, unmatched)
			} else {
				model.ReleaseOceanpaymentWebhookEvent(eventKey)
				logger.LogError(ctx, common.LogText("Oceanpayment kill-switch error order=%q err=%q", tradeNo, kErr.Error()))
				c.String(http.StatusInternalServerError, "temporary error")
				return
			}
		} else if ev != nil {
			sendPayPalRiskAlertAsync(ctx, riskCfg, ev)
		}
		logger.LogWarn(ctx, common.LogText("Oceanpayment %s kill-switch executed order=%q payment_id=%q push_id=%q",
			normType, tradeNo, paymentID, pushID))
		model.FinalizeOceanpaymentWebhookEvent(eventKey, "processed", "kill_switch="+normType)
		writeOceanpaymentAck(c)

	case "retrieval":
		if pushStatus != "" && pushStatus != "1" {
			model.FinalizeOceanpaymentWebhookEvent(eventKey, "ignored", "non-active push_status="+pushStatus)
			writeOceanpaymentAck(c)
			return
		}
		adjDup, adjErr := model.ApplyOceanpaymentAdjustment(
			opCfg.Environment, opCfg.Account, tradeNo, paymentID, pushID, normType, cb.OrderCurrency, note, 0, false, true,
		)
		if adjErr != nil && !errors.Is(adjErr, model.ErrOceanpaymentOrderNotFound) {
			model.ReleaseOceanpaymentWebhookEvent(eventKey)
			c.String(http.StatusInternalServerError, "temporary error")
			return
		}
		if !adjDup {
			ev, eErr := model.BuildOceanpaymentOrderEvidence(tradeNo, "OCEANPAYMENT_RETRIEVAL_INQUIRY", cb.PushDetails)
			if eErr != nil {
				unmatched := buildUnmatchedDisputeEvidence(
					"OCEANPAYMENT_RETRIEVAL_INQUIRY", pushID, pushStatus, cb.PushDetails,
					[]string{paymentID}, []string{tradeNo}, opCfg.Currency,
				)
				unmatched.Channel = "Oceanpayment"
				sendPayPalRiskAlertAsync(ctx, riskCfg, unmatched)
			} else if ev != nil {
				ev.DisputeID = pushID
				sendPayPalRiskAlertAsync(ctx, riskCfg, ev)
			}
		}
		model.FinalizeOceanpaymentWebhookEvent(eventKey, "processed", "retrieval_alert_sent")
		writeOceanpaymentAck(c)

	case "refund":
		// Voluntary full refund: recover corresponding unspent quota cleanly; NEVER auto-ban user.
		if pushStatus != "1" {
			model.FinalizeOceanpaymentWebhookEvent(eventKey, "ignored", "refund push_status="+pushStatus)
			writeOceanpaymentAck(c)
			return
		}
		_, adjErr := model.ApplyOceanpaymentAdjustment(
			opCfg.Environment, opCfg.Account, tradeNo, paymentID, pushID, normType, cb.OrderCurrency, note, orderCents, true, false,
		)
		if adjErr != nil {
			if errors.Is(adjErr, model.ErrOceanpaymentCurrencyMismatch) {
				if ev, eErr := model.BuildOceanpaymentOrderEvidence(tradeNo, "OCEANPAYMENT_REFUND_CURRENCY_MISMATCH", note); eErr == nil && ev != nil {
					sendPayPalRiskAlertAsync(ctx, riskCfg, ev)
				}
				model.FinalizeOceanpaymentWebhookEvent(eventKey, "review", "refund currency mismatch")
				writeOceanpaymentAck(c)
				return
			}
			if !errors.Is(adjErr, model.ErrOceanpaymentOrderNotFound) {
				model.ReleaseOceanpaymentWebhookEvent(eventKey)
				c.String(http.StatusInternalServerError, "temporary error")
				return
			}
		}
		model.FinalizeOceanpaymentWebhookEvent(eventKey, "processed", "refund_applied")
		writeOceanpaymentAck(c)

	case "partialrefund":
		// P0-6: Oceanpayment business webhooks carry original <order_amount>, not partial refund amount.
		// Only auto-deduct if an explicit <refund_amount> is provided; otherwise record review_required and alert ops.
		if pushStatus != "1" {
			model.FinalizeOceanpaymentWebhookEvent(eventKey, "ignored", "partialrefund push_status="+pushStatus)
			writeOceanpaymentAck(c)
			return
		}
		if strings.TrimSpace(cb.RefundAmount) != "" {
			if refCents, pErr := service.ParseOceanpaymentAmountCents(cb.RefundAmount); pErr == nil && refCents > 0 {
				_, adjErr := model.ApplyOceanpaymentAdjustment(
					opCfg.Environment, opCfg.Account, tradeNo, paymentID, pushID, normType, cb.OrderCurrency, note, refCents, true, false,
				)
				if adjErr != nil && !errors.Is(adjErr, model.ErrOceanpaymentOrderNotFound) && !errors.Is(adjErr, model.ErrOceanpaymentCurrencyMismatch) {
					model.ReleaseOceanpaymentWebhookEvent(eventKey)
					c.String(http.StatusInternalServerError, "temporary error")
					return
				}
				model.FinalizeOceanpaymentWebhookEvent(eventKey, "processed", "partial_refund_applied")
				writeOceanpaymentAck(c)
				return
			}
		}
		adjDup, adjErr := model.ApplyOceanpaymentAdjustmentWithStatus(
			opCfg.Environment, opCfg.Account, tradeNo, paymentID, pushID, normType, cb.OrderCurrency, note, "review_required", 0, false, false,
		)
		if adjErr != nil && !errors.Is(adjErr, model.ErrOceanpaymentOrderNotFound) {
			model.ReleaseOceanpaymentWebhookEvent(eventKey)
			c.String(http.StatusInternalServerError, "temporary error")
			return
		}
		if !adjDup {
			if ev, eErr := model.BuildOceanpaymentOrderEvidence(tradeNo, "OCEANPAYMENT_PARTIAL_REFUND_REVIEW", "Partial refund amount not included in webhook; review exact amount in Oceanpayment portal. "+note); eErr == nil && ev != nil {
				ev.DisputeID = pushID
				sendPayPalRiskAlertAsync(ctx, riskCfg, ev)
			}
		}
		model.FinalizeOceanpaymentWebhookEvent(eventKey, "review", "partial_refund_review_required")
		writeOceanpaymentAck(c)

	default:
		_, _ = model.ApplyOceanpaymentAdjustment(
			opCfg.Environment, opCfg.Account, tradeNo, paymentID, pushID, normType, cb.OrderCurrency, note, 0, false, false,
		)
		model.FinalizeOceanpaymentWebhookEvent(eventKey, "processed", "audit="+normType)
		writeOceanpaymentAck(c)
	}
}

// GetOceanpaymentOrderStatus returns the strictly read-only owner-scoped status of an Oceanpayment order.
// P0-2: Never mutates balance or triggers outbound Oceanpayment QueryOrder calls from a wallet:read endpoint.
func GetOceanpaymentOrderStatus(c *gin.Context) {
	id := c.GetInt("id")
	tradeNo := strings.TrimSpace(c.Param("trade_no"))
	order, err := model.GetOceanpaymentOrderForUser(id, tradeNo)
	if err != nil {
		if errors.Is(err, model.ErrOceanpaymentOrderNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"message": "Order not found"})
			return
		}
		paymentError(c, common.NewMessage("Failed to query payment status"))
		return
	}

	pid := ""
	if order.PaymentId != nil {
		pid = *order.PaymentId
	}
	c.JSON(http.StatusOK, gin.H{
		"message": "success",
		"data": gin.H{
			"trade_no":   order.TradeNo,
			"payment_id": pid,
			"status":     order.Status,
			"credited":   order.Credited,
			"amount_usd": service.FormatUSDCents(order.QuotedAmountCents),
			"currency":   order.Currency,
		},
	})
}

// ReconcileOceanpaymentTopUp is admin-only (invoked via AdminCompleteTopUp).
// Queries Oceanpayment's authoritative Order Query API (/service/check/normal), verifies non-refunded /
// non-disputed / non-preauth state, and respects risk-held / sanctions invariants.
func ReconcileOceanpaymentTopUp(ctx context.Context, tradeNo, callerIP string) error {
	opCfg := setting.GetOceanpaymentConfigSnapshot()
	if !isOceanpaymentWebhookConfigured() {
		return common.NewMessage("Oceanpayment gateway is not configured")
	}
	local, err := model.GetOceanpaymentOrderByTradeNo(tradeNo)
	if err != nil {
		return err
	}
	if local.Credited {
		return nil
	}
	if local.Status == model.OceanpaymentOrderStatusFundedUncredited {
		return common.NewMessage("Order is held by automated risk controls ({{reason}}) and cannot be auto-credited", map[string]any{"reason": local.RiskReason})
	}
	if local.Environment != opCfg.Environment {
		return common.NewMessage("Order environment does not match active Oceanpayment configuration")
	}

	termCfg, termOK := opCfg.ResolveTerminal(local.Terminal)
	if !termOK {
		return common.NewMessage("Oceanpayment terminal credentials are not configured for this order")
	}

	info, err := oceanpaymentClient.QueryOrder(ctx, opCfg.WithTerminal(termCfg), local.TradeNo)
	if err != nil {
		return err
	}

	// P0-2: Fail closed if refunded, charged back, or uncaptured pre-auth
	if rs := strings.TrimSpace(info.RefundStatus); rs != "" && rs != "0" {
		return common.NewMessage("Order has refund status {{status}} at Oceanpayment and cannot be credited", map[string]any{"status": rs})
	}
	if cs := strings.TrimSpace(info.ChargeBackStatus); cs != "" && cs != "0" {
		return common.NewMessage("Order has chargeback status {{status}} at Oceanpayment and cannot be credited", map[string]any{"status": cs})
	}
	if as := strings.TrimSpace(info.AuthStatus); as == "1" || as == "3" {
		return common.NewMessage("Order is an uncaptured pre-authorization (auth_status={{status}}) at Oceanpayment", map[string]any{"status": as})
	}

	payResult := strings.TrimSpace(info.PaymentResults)
	cb := &service.OceanpaymentTransactionNotification{
		Account:         info.Account,
		Terminal:        info.Terminal,
		OrderNumber:     info.OrderNumber,
		OrderCurrency:   info.OrderCurrency,
		OrderAmount:     info.OrderAmount,
		OrderNotes:      info.OrderNotes,
		PaymentID:       info.PaymentID,
		PaymentAuthType: info.AuthStatus,
		PaymentStatus:   payResult,
		PaymentDetails:  info.PaymentDetails,
		PaymentRisk:     info.PaymentRisk,
		// Preserve any card metadata previously captured on local row (query API does not return card_country/card_number)
		CardNumber:     local.CardNumber,
		CardType:       local.CardType,
		CardCountry:    local.CardCountry,
		PaymentCountry: local.PaymentCountry,
	}

	switch payResult {
	case "1":
		// P0-2: In live mode with RiskEnabled, require card metadata (or prior webhook delivery) before auto-crediting via query
		riskCfg := setting.GetPayPalConfigSnapshot()
		if riskCfg.RiskEnabled && !opCfg.Sandbox && local.CardCountry == "" && local.CardNumber == "" {
			return common.NewMessage("Order is paid at Oceanpayment but awaiting signed webhook card/country metadata before crediting")
		}
		_, pErr := processVerifiedOceanpaymentTransaction(ctx, opCfg, cb, callerIP, "reconcile")
		return pErr
	case "-1", "14":
		// -1 = pending / processing; 14 (50000:Unpaid transaction) = shopper has not paid yet — do NOT mark failed!
		if payResult == "-1" {
			_, _ = processVerifiedOceanpaymentTransaction(ctx, opCfg, cb, callerIP, "reconcile")
		}
		return common.NewMessage("Order is still pending/unpaid at Oceanpayment ({{details}})", map[string]any{"details": strings.TrimSpace(info.PaymentDetails)})
	case "0":
		_, _ = processVerifiedOceanpaymentTransaction(ctx, opCfg, cb, callerIP, "reconcile")
		return common.NewMessage("Order failed at Oceanpayment: {{details}}", map[string]any{"details": strings.TrimSpace(info.PaymentDetails)})
	default:
		return common.NewMessage("Order is not paid at Oceanpayment (status={{status}}): {{details}}", map[string]any{"status": payResult, "details": strings.TrimSpace(info.PaymentDetails)})
	}
}

// SaveOceanpayment atomically validates and persists the entire Oceanpayment configuration profile via UpdateOptionsBulk.
// Blank SecureCode preserves the existing stored secret unless ClearSecret=true is explicitly passed.
func SaveOceanpayment(c *gin.Context) {
	ctx := c.Request.Context()
	var req SaveOceanpaymentConfigRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		paymentError(c, common.NewMessage("Invalid parameters"))
		return
	}

	current := setting.GetOceanpaymentConfigSnapshot()
	account := strings.TrimSpace(req.Account)
	terminal := strings.TrimSpace(req.Terminal)
	secureCode := strings.TrimSpace(req.SecureCode)
	if req.ClearSecret {
		secureCode = ""
	} else if secureCode == "" {
		secureCode = current.SecureCode
	}

	applePayEnabled := current.ApplePayEnabled
	if req.ApplePayEnabled != nil {
		applePayEnabled = *req.ApplePayEnabled
	}
	applePayTerminal := current.ApplePayTerminal
	if req.ApplePayTerminal != nil {
		applePayTerminal = strings.TrimSpace(*req.ApplePayTerminal)
	}
	applePaySecureCode := strings.TrimSpace(req.ApplePaySecureCode)
	if req.ClearApplePaySecret {
		applePaySecureCode = ""
	} else if applePaySecureCode == "" {
		applePaySecureCode = current.ApplePaySecureCode
	}

	googlePayEnabled := current.GooglePayEnabled
	if req.GooglePayEnabled != nil {
		googlePayEnabled = *req.GooglePayEnabled
	}
	googlePayTerminal := current.GooglePayTerminal
	if req.GooglePayTerminal != nil {
		googlePayTerminal = strings.TrimSpace(*req.GooglePayTerminal)
	}
	googlePaySecureCode := strings.TrimSpace(req.GooglePaySecureCode)
	if req.ClearGooglePaySecret {
		googlePaySecureCode = ""
	} else if googlePaySecureCode == "" {
		googlePaySecureCode = current.GooglePaySecureCode
	}

	currency := strings.ToUpper(strings.TrimSpace(req.Currency))
	if currency == "" {
		currency = setting.OceanpaymentDefaultCurrency
	}
	productName := strings.TrimSpace(req.ProductName)
	if productName == "" {
		productName = setting.OceanpaymentDefaultProduct
	}
	returnURL := strings.TrimSpace(req.ReturnUrl)
	noticeURL := strings.TrimSpace(req.NoticeUrl)

	updates := map[string]string{
		"OceanpaymentSandbox":                   strconv.FormatBool(req.Sandbox),
		"OceanpaymentAccount":                   account,
		"OceanpaymentTerminal":                  terminal,
		"OceanpaymentSecureCodeSecret":          secureCode,
		"OceanpaymentApplePayEnabled":           strconv.FormatBool(applePayEnabled),
		"OceanpaymentApplePayTerminal":          applePayTerminal,
		"OceanpaymentApplePaySecureCodeSecret":  applePaySecureCode,
		"OceanpaymentGooglePayEnabled":          strconv.FormatBool(googlePayEnabled),
		"OceanpaymentGooglePayTerminal":         googlePayTerminal,
		"OceanpaymentGooglePaySecureCodeSecret": googlePaySecureCode,
		"OceanpaymentCurrency":                  currency,
		"OceanpaymentUnitPrice":                 strconv.FormatFloat(req.UnitPrice, 'f', -1, 64),
		"OceanpaymentMinTopUp":                  strconv.Itoa(req.MinTopUp),
		"OceanpaymentProductName":               productName,
		"OceanpaymentReturnUrl":                 returnURL,
		"OceanpaymentNoticeUrl":                 noticeURL,
		"OceanpaymentEnforceWebhookIP":          strconv.FormatBool(req.EnforceWebhookIP),
		"OceanpaymentEnabled":                   strconv.FormatBool(req.Enabled),
	}

	if err := setting.ValidateOceanpaymentOptionSet(updates); err != nil {
		paymentError(c, common.NewMessage(err.Error()))
		return
	}
	if err := model.UpdateOptionsBulk(updates); err != nil {
		logger.LogError(ctx, common.LogText("Oceanpayment config atomic save failed actor_id=%d err=%q", c.GetInt("id"), err.Error()))
		paymentError(c, common.NewMessage("Failed to save Oceanpayment configuration"))
		return
	}

	logger.LogInfo(ctx, common.LogText("Oceanpayment configuration updated actor_id=%d enabled=%v apple_pay=%v google_pay=%v sandbox=%v account=%s terminal=%s apple_terminal=%s google_terminal=%s min_topup=%d unit_price=%.4f",
		c.GetInt("id"), req.Enabled, applePayEnabled, googlePayEnabled, req.Sandbox, account, terminal, applePayTerminal, googlePayTerminal, req.MinTopUp, req.UnitPrice))

	c.JSON(http.StatusOK, gin.H{
		"message": "success",
		"data": gin.H{
			"enabled":                     req.Enabled,
			"apple_pay_enabled":           applePayEnabled,
			"google_pay_enabled":          googlePayEnabled,
			"sandbox":                     req.Sandbox,
			"secret_configured":           secureCode != "",
			"apple_pay_secret_configured": applePaySecureCode != "",
			"google_pay_secret_configured": googlePaySecureCode != "",
		},
	})
}

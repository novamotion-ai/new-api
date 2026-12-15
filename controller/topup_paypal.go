/*
Copyright (C) 2023-2026 QuantumNous
Modified 2026-12-14: Added native PayPal Orders v2 checkout, capture, webhook, reconciliation, and atomic admin configuration handlers.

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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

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

const payPalWebhookMaxBodyBytes = 1 << 20 // 1 MiB hard ingress cap

var payPalClient = service.DefaultPayPalClient()

// SetPayPalClientForTest swaps the PayPal REST client in tests.
func SetPayPalClientForTest(c *service.PayPalClient) {
	if c == nil {
		payPalClient = service.DefaultPayPalClient()
		return
	}
	payPalClient = c
}

type PayPalAmountRequest struct {
	Amount int64 `json:"amount"`
}

type PayPalCreateRequest struct {
	Amount         int64   `json:"amount"`
	AttemptKey     string  `json:"attempt_key,omitempty"`
	ExpectedCents  *int64  `json:"expected_cents,omitempty"`
	ExpectedAmount *string `json:"expected_amount,omitempty"`
}

type PayPalCaptureRequest struct {
	OrderID string `json:"order_id"`
	TradeNo string `json:"trade_no,omitempty"`
}

type SavePayPalConfigRequest struct {
	Enabled      bool    `json:"enabled"`
	Sandbox      bool    `json:"sandbox"`
	ClientId     string  `json:"client_id"`
	ClientSecret string  `json:"client_secret"`
	ClearSecret  bool    `json:"clear_secret,omitempty"`
	WebhookId    string  `json:"webhook_id"`
	MerchantId   string  `json:"merchant_id"`
	Currency     string  `json:"currency"`
	UnitPrice    float64 `json:"unit_price"`
	MinTopUp     int     `json:"min_topup"`
	BrandName    string  `json:"brand_name"`
	ReturnUrl    string  `json:"return_url"`
}

type payPalQuote struct {
	FaceAmountUSD int64
	GrossCents    int64
	AmountStr     string
	PromisedQuota int
	Currency      string
}

func computePayPalQuote(amountUSD int64, group string, cfg setting.PayPalConfigSnapshot) (*payPalQuote, error) {
	minTopUp := int64(cfg.MinTopUp)
	if !cfg.Sandbox && minTopUp < setting.PayPalLiveMinTopUpFloor {
		minTopUp = setting.PayPalLiveMinTopUpFloor
	}
	if amountUSD < minTopUp {
		return nil, common.NewMessage("Top-up amount cannot be less than {{min}}", map[string]any{"min": minTopUp})
	}
	if amountUSD > setting.PayPalMaxTopUpUSD {
		return nil, common.NewMessage("Top-up amount cannot exceed {{max}}", map[string]any{"max": setting.PayPalMaxTopUpUSD})
	}

	if math.IsNaN(cfg.UnitPrice) || math.IsInf(cfg.UnitPrice, 0) || cfg.UnitPrice <= 0 {
		return nil, common.NewMessage("Invalid PayPal unit price configuration")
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

	// Exact decimal arithmetic with commercial half-up rounding to USD cents
	dGross := decimal.NewFromInt(amountUSD).
		Mul(decimal.NewFromFloat(cfg.UnitPrice)).
		Mul(decimal.NewFromFloat(topupGroupRatio)).
		Mul(decimal.NewFromFloat(discount)).
		Round(2)

	grossCents := dGross.Shift(2).IntPart()
	minCents := minTopUp * 100
	maxCents := int64(setting.PayPalMaxTopUpUSD) * 100
	if grossCents < minCents {
		return nil, common.NewMessage("Payment amount after discount cannot be less than {{min}} USD", map[string]any{"min": minTopUp})
	}
	if grossCents > maxCents {
		return nil, common.NewMessage("Payment amount cannot exceed {{max}} USD", map[string]any{"max": setting.PayPalMaxTopUpUSD})
	}

	// Whole-USD face value -> frozen integer wallet quota (independent of dashboard display mode!)
	quotaDec := decimal.NewFromInt(amountUSD).Mul(decimal.NewFromFloat(common.QuotaPerUnit))
	promisedQuota, err := common.WalletQuotaFromDecimalStrict(quotaDec)
	if err != nil || promisedQuota <= 0 {
		return nil, common.NewMessage("Invalid top-up quota")
	}

	return &payPalQuote{
		FaceAmountUSD: amountUSD,
		GrossCents:    grossCents,
		AmountStr:     service.FormatUSDCents(grossCents),
		PromisedQuota: promisedQuota,
		Currency:      cfg.Currency,
	}, nil
}

func generatePayPalTradeNo() (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "pp_" + hex.EncodeToString(buf), nil
}

func buildPayPalReturnURLs(cfg setting.PayPalConfigSnapshot, tradeNo string) (returnURL, cancelURL string, err error) {
	base := strings.TrimSpace(cfg.ReturnUrl)
	if base == "" {
		origin := strings.TrimRight(strings.TrimSpace(system_setting.ServerAddress), "/")
		if origin == "" {
			return "", "", errors.New("server address is not configured")
		}
		base = origin + "/wallet"
	}
	if err := setting.ValidatePayPalReturnURL(base); err != nil {
		return "", "", err
	}
	uRet, err := url.Parse(base)
	if err != nil {
		return "", "", err
	}
	qRet := uRet.Query()
	qRet.Set("paypal_return", "1")
	qRet.Set("trade_no", tradeNo)
	uRet.RawQuery = qRet.Encode()

	uCan, err := url.Parse(base)
	if err != nil {
		return "", "", err
	}
	qCan := uCan.Query()
	qCan.Set("paypal_cancel", "1")
	qCan.Set("trade_no", tradeNo)
	uCan.RawQuery = qCan.Encode()

	return uRet.String(), uCan.String(), nil
}

// RequestPayPalAmount returns the exact USD charge for a whole-USD face-value top-up.
func RequestPayPalAmount(c *gin.Context) {
	if !isPayPalTopUpEnabled() {
		paymentError(c, common.NewMessage("PayPal payment is not enabled"))
		return
	}
	var req PayPalAmountRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		paymentError(c, common.NewMessage("Invalid parameters"))
		return
	}
	id := c.GetInt("id")
	group, err := model.GetUserGroup(id, true)
	if err != nil {
		paymentError(c, common.NewMessage("Failed to get the user group"))
		return
	}
	cfg := setting.GetPayPalConfigSnapshot()
	quote, err := computePayPalQuote(req.Amount, group, cfg)
	if err != nil {
		paymentError(c, err)
		return
	}
	if err := model.ValidateTopUpQuotaCapacity(id, quote.PromisedQuota); err != nil {
		paymentError(c, err)
		return
	}
	riskDecision, riskErr := evaluatePayPalPreOrderRisk(id, quote.FaceAmountUSD, c.ClientIP(), cfg, false)
	if riskErr != nil {
		logger.LogError(c.Request.Context(), common.LogText("PayPal pre-quote risk evaluation failed user_id=%d err=%q", id, riskErr.Error()))
		paymentError(c, common.NewMessage("Unable to verify payment eligibility right now. Please try again shortly."))
		return
	}
	if !riskDecision.Allowed {
		logger.LogWarn(c.Request.Context(), common.LogText("PayPal quote blocked user_id=%d amount=%d code=%s client_ip=%s", id, quote.FaceAmountUSD, riskDecision.Code, c.ClientIP()))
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

// RequestPayPalPay persists the local intent BEFORE calling PayPal, binds the returned order ID, and returns approve_url.
func RequestPayPalPay(c *gin.Context) {
	ctx := c.Request.Context()
	if !isPayPalTopUpEnabled() {
		paymentError(c, common.NewMessage("PayPal payment is not enabled"))
		return
	}

	var req PayPalCreateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		paymentError(c, common.NewMessage("Invalid parameters"))
		return
	}

	id := c.GetInt("id")
	group, err := model.GetUserGroup(id, true)
	if err != nil {
		paymentError(c, common.NewMessage("Failed to get the user group"))
		return
	}
	cfg := setting.GetPayPalConfigSnapshot()
	if !cfg.Sandbox && cfg.MerchantId == "" {
		logger.LogError(ctx, "PayPal live request blocked: PayPalMerchantId is not pinned")
		paymentError(c, common.NewMessage("PayPal merchant configuration is incomplete"))
		return
	}

	quote, err := computePayPalQuote(req.Amount, group, cfg)
	if err != nil {
		paymentError(c, err)
		return
	}
	if req.ExpectedCents != nil && *req.ExpectedCents != quote.GrossCents {
		paymentError(c, common.NewMessage("The quoted payment amount has changed. Please review and confirm again."))
		return
	}
	if req.ExpectedAmount != nil && strings.TrimSpace(*req.ExpectedAmount) != "" {
		expCents, parseErr := service.ParseStrictUSDCents(*req.ExpectedAmount)
		if parseErr != nil || expCents != quote.GrossCents {
			paymentError(c, common.NewMessage("The quoted payment amount has changed. Please review and confirm again."))
			return
		}
	}
	if err := model.ValidateTopUpQuotaCapacity(id, quote.PromisedQuota); err != nil {
		paymentError(c, err)
		return
	}

	var attemptPtr *string
	if trimmedKey := strings.TrimSpace(req.AttemptKey); trimmedKey != "" {
		if len(trimmedKey) > 96 {
			paymentError(c, common.NewMessage("Invalid parameters"))
			return
		}
		attemptPtr = &trimmedKey
	}

	// Serialize per-user order creation to prevent parallel velocity bypasses.
	lockPayPalUserRisk(id)
	defer unlockPayPalUserRisk(id)

	enforceVelocity := true
	if attemptPtr != nil {
		var existing model.PayPalOrder
		qErr := model.DB.Where("user_id = ? AND attempt_key = ?", id, *attemptPtr).First(&existing).Error
		if qErr == nil {
			if existing.Status != model.PayPalOrderStatusCreating && existing.Status != model.PayPalOrderStatusPending {
				c.JSON(http.StatusConflict, gin.H{"message": "error", "data": "Previous payment attempt is no longer active; please start a new payment"})
				return
			}
			enforceVelocity = false
		}
	}

	clientIP := strings.TrimSpace(c.ClientIP())
	riskDecision, riskErr := evaluatePayPalPreOrderRisk(id, quote.FaceAmountUSD, clientIP, cfg, enforceVelocity)
	if riskErr != nil {
		logger.LogError(ctx, common.LogText("PayPal pre-order risk check failed user_id=%d err=%q", id, riskErr.Error()))
		paymentError(c, common.NewMessage("Unable to verify payment eligibility right now. Please try again shortly."))
		return
	}
	if !riskDecision.Allowed {
		logger.LogWarn(ctx, common.LogText("PayPal order creation blocked user_id=%d amount=%d code=%s client_ip=%s", id, quote.FaceAmountUSD, riskDecision.Code, clientIP))
		paymentError(c, common.NewMessage(riskDecision.Message))
		return
	}

	tradeNo, err := generatePayPalTradeNo()
	if err != nil {
		paymentError(c, common.NewMessage("Failed to create order"))
		return
	}

	now := common.GetTimestamp()
	payMoneyFloat := decimal.New(quote.GrossCents, -2).InexactFloat64()
	intent := &model.PayPalOrder{
		TradeNo:           tradeNo,
		UserId:            id,
		AttemptKey:        attemptPtr,
		Environment:       cfg.Environment,
		MerchantId:        cfg.MerchantId,
		Currency:          quote.Currency,
		FaceAmountUSD:     quote.FaceAmountUSD,
		QuotedAmountCents: quote.GrossCents,
		PromisedQuota:     quote.PromisedQuota,
		ClientIp:          strings.ToLower(clientIP),
		Status:            model.PayPalOrderStatusCreating,
		CreateTime:        now,
		UpdateTime:        now,
	}
	topUp := &model.TopUp{
		UserId:          id,
		Amount:          quote.FaceAmountUSD,
		Money:           payMoneyFloat,
		TradeNo:         tradeNo,
		PaymentMethod:   model.PaymentMethodPayPal,
		PaymentProvider: model.PaymentProviderPayPal,
		CreateTime:      now,
		Status:          common.TopUpStatusPending,
	}

	bound, reused, err := model.CreatePayPalOrderIntent(intent, topUp)
	if err != nil {
		if errors.Is(err, model.ErrPayPalAttemptConflict) {
			c.JSON(http.StatusConflict, gin.H{"message": "error", "data": "Conflicting payment attempt parameters"})
			return
		}
		logger.LogError(ctx, common.LogText("PayPal failed to persist local intent user_id=%d error=%q", id, err.Error()))
		paymentError(c, common.NewMessage("Failed to create order"))
		return
	}

	// If an identical attempt already has a bound remote PayPal order and approve URL, reuse it directly
	if reused && bound.PayPalOrderId != nil && *bound.PayPalOrderId != "" && bound.ApproveUrl != "" {
		c.JSON(http.StatusOK, gin.H{
			"message": "success",
			"data": gin.H{
				"order_id":    *bound.PayPalOrderId,
				"approve_url": bound.ApproveUrl,
				"trade_no":    bound.TradeNo,
				"amount_usd":  service.FormatUSDCents(bound.QuotedAmountCents),
				"currency":    bound.Currency,
			},
		})
		return
	}

	// If retrying an unresolved intent beyond PayPal's 6h idempotency retention window, do not blindly create a second payable order
	if reused && bound.PayPalOrderId == nil && (now-bound.CreateTime) > 5*3600 {
		paymentError(c, common.NewMessage("Previous payment attempt expired; please start a new payment"))
		return
	}

	retURL, canURL, err := buildPayPalReturnURLs(cfg, bound.TradeNo)
	if err != nil {
		model.RecordPayPalCreateError(bound.TradeNo, err.Error(), true)
		logger.LogError(ctx, common.LogText("PayPal invalid return URL configuration trade_no=%s error=%q", bound.TradeNo, err.Error()))
		paymentError(c, common.NewMessage("Payment return URL is not properly configured"))
		return
	}

	brandName := cfg.BrandName
	if brandName == "" {
		brandName = strings.TrimSpace(common.SystemName)
	}
	if len(brandName) > 127 {
		brandName = brandName[:127]
	}

	remoteOrder, approveURL, err := payPalClient.CreateOrder(ctx, cfg, service.PayPalCreateOrderParams{
		TradeNo:     bound.TradeNo,
		Currency:    bound.Currency,
		AmountStr:   service.FormatUSDCents(bound.QuotedAmountCents),
		Description: fmt.Sprintf("Account balance top-up ($%d USD)", bound.FaceAmountUSD),
		BrandName:   brandName,
		ReturnURL:   retURL,
		CancelURL:   canURL,
	})
	if err != nil {
		var apiErr *service.PayPalAPIError
		markFailed := errors.As(err, &apiErr) && apiErr.IsClient
		model.RecordPayPalCreateError(bound.TradeNo, err.Error(), markFailed)
		logger.LogError(ctx, common.LogText("PayPal CreateOrder failed user_id=%d trade_no=%s client_err=%v error=%q", id, bound.TradeNo, markFailed, err.Error()))
		paymentError(c, common.NewMessage("Failed to start payment"))
		return
	}

	bound, err = model.BindPayPalRemoteOrder(bound.TradeNo, cfg.Environment, remoteOrder.ID, approveURL)
	if err != nil {
		logger.LogError(ctx, common.LogText("PayPal BindPayPalRemoteOrder failed user_id=%d trade_no=%s order_id=%s error=%q", id, bound.TradeNo, remoteOrder.ID, err.Error()))
		paymentError(c, common.NewMessage("Failed to create order"))
		return
	}

	logger.LogInfo(ctx, common.LogText("PayPal order created user_id=%d trade_no=%s order_id=%s env=%s cents=%d", id, bound.TradeNo, remoteOrder.ID, cfg.Environment, bound.QuotedAmountCents))
	c.JSON(http.StatusOK, gin.H{
		"message": "success",
		"data": gin.H{
			"order_id":    remoteOrder.ID,
			"approve_url": approveURL,
			"trade_no":    bound.TradeNo,
			"amount_usd":  service.FormatUSDCents(bound.QuotedAmountCents),
			"currency":    bound.Currency,
		},
	})
}

// CapturePayPalPay verifies local ownership BEFORE making any PayPal call, then executes shared capture+settlement.
func CapturePayPalPay(c *gin.Context) {
	ctx := c.Request.Context()
	if !isPayPalWebhookConfigured() {
		paymentError(c, common.NewMessage("PayPal payment is not configured"))
		return
	}

	var req PayPalCaptureRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		paymentError(c, common.NewMessage("Invalid parameters"))
		return
	}
	orderID := strings.TrimSpace(req.OrderID)
	tradeNo := strings.TrimSpace(req.TradeNo)
	if orderID == "" && tradeNo == "" {
		paymentError(c, common.NewMessage("Invalid parameters"))
		return
	}

	userID := c.GetInt("id")
	// P0-3: Strict local owner lookup BEFORE any PayPal API call.
	// Unknown and foreign orders produce the exact same generic error and ZERO provider calls.
	local, err := model.GetPayPalOrderForUser(userID, orderID, tradeNo)
	if err != nil {
		paymentError(c, common.NewMessage("Order not found"))
		return
	}

	if local.Credited {
		c.JSON(http.StatusOK, gin.H{
			"message": "success",
			"data": gin.H{
				"status":     model.PayPalOrderStatusCredited,
				"trade_no":   local.TradeNo,
				"amount_usd": service.FormatUSDCents(local.QuotedAmountCents),
				"currency":   local.Currency,
			},
		})
		return
	}

	cfg := setting.GetPayPalConfigSnapshot()
	if local.Environment != cfg.Environment {
		logger.LogWarn(ctx, common.LogText("PayPal capture environment mismatch user_id=%d trade_no=%s local_env=%s active_env=%s", userID, local.TradeNo, local.Environment, cfg.Environment))
		paymentError(c, common.NewMessage("Order not found"))
		return
	}

	status, err := captureAndSettlePayPalOrder(ctx, cfg, local, c.ClientIP(), true, true)
	if err != nil {
		logger.LogWarn(ctx, common.LogText("PayPal browser capture incomplete user_id=%d trade_no=%s status=%s error=%q", userID, local.TradeNo, status, err.Error()))
		if status == model.PayPalOrderStatusProcessing {
			c.JSON(http.StatusOK, gin.H{
				"message": "success",
				"data": gin.H{
					"status":     model.PayPalOrderStatusProcessing,
					"trade_no":   local.TradeNo,
					"amount_usd": service.FormatUSDCents(local.QuotedAmountCents),
					"currency":   local.Currency,
				},
			})
			return
		}
		if errors.Is(err, model.ErrPayPalFundedUncredited) {
			paymentError(c, common.NewMessage("Payment was received by PayPal, but wallet crediting requires support review. Reference: {{trade_no}}", map[string]any{"trade_no": local.TradeNo}))
			return
		}
		if errors.Is(err, service.ErrPayPalRiskBlocked) {
			paymentError(c, common.NewMessage("This payment was declined by automated security controls. No funds were captured."))
			return
		}
		paymentError(c, common.NewMessage("Payment has not been completed yet"))
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "success",
		"data": gin.H{
			"status":     status,
			"trade_no":   local.TradeNo,
			"amount_usd": service.FormatUSDCents(local.QuotedAmountCents),
			"currency":   local.Currency,
		},
	})
}

// GetPayPalOrderStatus returns owner-scoped local status for a PayPal purchase (wallet:read).
func GetPayPalOrderStatus(c *gin.Context) {
	tradeNo := strings.TrimSpace(c.Param("trade_no"))
	if tradeNo == "" {
		paymentError(c, common.NewMessage("Invalid parameters"))
		return
	}
	userID := c.GetInt("id")
	local, err := model.GetPayPalOrderForUser(userID, "", tradeNo)
	if err != nil {
		paymentError(c, common.NewMessage("Order not found"))
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"message": "success",
		"data": gin.H{
			"status":     local.Status,
			"credited":   local.Credited,
			"trade_no":   local.TradeNo,
			"amount_usd": service.FormatUSDCents(local.QuotedAmountCents),
			"currency":   local.Currency,
		},
	})
}

// captureAndSettlePayPalOrder is the single shared capture + authoritative verification + settlement engine
// used by browser return, CHECKOUT.ORDER.APPROVED / PAYMENT.CAPTURE.COMPLETED webhooks, and admin reconcile.
// isBrowserBuyer MUST be true ONLY for direct buyer browser return calls (never webhooks or admin reconcile).
func captureAndSettlePayPalOrder(ctx context.Context, cfg setting.PayPalConfigSnapshot, local *model.PayPalOrder, callerIP string, allowInitiateCapture bool, isBrowserBuyer bool) (string, error) {
	if local == nil {
		return "", model.ErrPayPalOrderNotFound
	}
	if local.Credited {
		return model.PayPalOrderStatusCredited, nil
	}
	if local.Environment != cfg.Environment {
		return local.Status, model.ErrPayPalEnvMismatch
	}
	if local.PayPalOrderId == nil || *local.PayPalOrderId == "" {
		return local.Status, errors.New("paypal order_id is not bound yet")
	}

	// Lock ordering invariant: ALWAYS acquire per-user risk lock BEFORE per-order lock.
	// Serializes concurrent multi-tab captures for the same user without deadlock risk.
	lockPayPalUserRisk(local.UserId)
	defer unlockPayPalUserRisk(local.UserId)

	LockOrder(local.TradeNo)
	defer UnlockOrder(local.TradeNo)

	// Re-read fresh local state inside order lock
	fresh, err := model.GetPayPalOrderByTradeNo(local.TradeNo)
	if err != nil {
		return "", err
	}
	if fresh.Credited {
		return model.PayPalOrderStatusCredited, nil
	}
	if fresh.Status == model.PayPalOrderStatusBlocked {
		return model.PayPalOrderStatusBlocked, service.ErrPayPalRiskBlocked
	}
	if fresh.Status == model.PayPalOrderStatusFundedUncredited && isBrowserBuyer {
		return model.PayPalOrderStatusFundedUncredited, model.ErrPayPalFundedUncredited
	}
	prevStatus := fresh.Status

	remoteOrderID := *fresh.PayPalOrderId
	var remoteOrder *service.PayPalOrderResponse

	// Check current authoritative order state first before initiating capture
	remoteOrder, err = payPalClient.GetOrder(ctx, cfg, remoteOrderID)
	if err != nil {
		return fresh.Status, err
	}

	// Verify bound order metadata before any capture attempt
	if remoteOrder.ID != remoteOrderID || len(remoteOrder.PurchaseUnits) != 1 {
		_ = model.MarkPayPalOrderFailed(fresh.TradeNo, model.PayPalOrderStatusReview, "", "order structure mismatch before capture")
		return model.PayPalOrderStatusReview, service.ErrPayPalReviewRequired
	}
	pu := remoteOrder.PurchaseUnits[0]
	if pu.ReferenceID != fresh.TradeNo || pu.CustomID != fresh.TradeNo || pu.InvoiceID != fresh.TradeNo {
		_ = model.MarkPayPalOrderFailed(fresh.TradeNo, model.PayPalOrderStatusReview, "", "purchase unit trade_no mismatch before capture")
		return model.PayPalOrderStatusReview, service.ErrPayPalVerificationFailed
	}
	if fresh.MerchantId != "" && (pu.Payee == nil || strings.TrimSpace(pu.Payee.MerchantID) != fresh.MerchantId) {
		_ = model.MarkPayPalOrderFailed(fresh.TradeNo, model.PayPalOrderStatusReview, "", "payee merchant_id mismatch before capture")
		return model.PayPalOrderStatusReview, service.ErrPayPalVerificationFailed
	}
	if strings.ToUpper(strings.TrimSpace(pu.Amount.CurrencyCode)) != strings.ToUpper(fresh.Currency) {
		_ = model.MarkPayPalOrderFailed(fresh.TradeNo, model.PayPalOrderStatusReview, "", "order currency mismatch before capture")
		return model.PayPalOrderStatusReview, service.ErrPayPalVerificationFailed
	}
	if orderCents, pErr := service.ParseStrictUSDCents(pu.Amount.Value); pErr != nil || orderCents != fresh.QuotedAmountCents {
		_ = model.MarkPayPalOrderFailed(fresh.TradeNo, model.PayPalOrderStatusReview, "", "order amount mismatch before capture")
		return model.PayPalOrderStatusReview, service.ErrPayPalVerificationFailed
	}

	hasCaptures := pu.Payments != nil && len(pu.Payments.Captures) > 0
	if !hasCaptures {
		if !allowInitiateCapture {
			return fresh.Status, service.ErrPayPalOrderNotApproved
		}
		if strings.ToUpper(remoteOrder.Status) != "APPROVED" {
			return fresh.Status, fmt.Errorf("%w: status=%s", service.ErrPayPalOrderNotApproved, remoteOrder.Status)
		}
		// Layer 4 Pre-Capture Atomic DB Reservation: inspects authoritative PayPal payer/card metadata
		// inside a DB transaction (with PG advisory locks on user_id + payer_id) and transitions status -> 'capturing'
		// strictly BEFORE CaptureOrder is ever called. Rejecting here captures $0.00 -> zero chargebacks or dispute fees.
		profile := service.ExtractPayPalPayerProfile(remoteOrder)
		buyerIP := ""
		if isBrowserBuyer {
			buyerIP = strings.TrimSpace(callerIP)
		}
		blockedReason, alreadyTerm, termStatus, riskErr := model.ReservePayPalPreCapture(model.PayPalPreCaptureParams{
			TradeNo:           fresh.TradeNo,
			Environment:       cfg.Environment,
			PayerID:           profile.PayerID,
			PayerEmail:        profile.PayerEmail,
			PayerCountry:      profile.CountryCode,
			PayerStatus:       profile.AccountStatus,
			FundingSource:     profile.FundingSource,
			BuyerIP:           buyerIP,
			BlockedCountries:  cfg.RiskBlockedCountries,
			IsDisposablePayer: isDisposableEmail(profile.PayerEmail),
			Config:            cfg,
		})
		if riskErr != nil {
			logger.LogError(ctx, common.LogText("PayPal pre-capture reservation error user_id=%d trade_no=%s err=%q", fresh.UserId, fresh.TradeNo, riskErr.Error()))
			return fresh.Status, riskErr
		}
		if alreadyTerm {
			if termStatus == model.PayPalOrderStatusCredited {
				return model.PayPalOrderStatusCredited, nil
			}
			if termStatus == model.PayPalOrderStatusBlocked {
				return model.PayPalOrderStatusBlocked, fmt.Errorf("%w: %s", service.ErrPayPalRiskBlocked, blockedReason)
			}
			return termStatus, model.ErrPayPalFundedUncredited
		}
		if blockedReason != "" {
			logger.LogWarn(ctx, common.LogText("PayPal order BLOCKED before capture user_id=%d trade_no=%s payer_id=%s country=%s status=%s source=%s reason=%s",
				fresh.UserId, fresh.TradeNo, profile.PayerID, profile.CountryCode, profile.AccountStatus, profile.FundingSource, blockedReason))
			return model.PayPalOrderStatusBlocked, fmt.Errorf("%w: %s", service.ErrPayPalRiskBlocked, blockedReason)
		}

		capturedOrder, capErr := payPalClient.CaptureOrder(ctx, cfg, remoteOrderID, fresh.TradeNo)
		if capErr != nil {
			if errors.Is(capErr, service.ErrPayPalAlreadyCaptured) {
				capturedOrder, err = payPalClient.GetOrder(ctx, cfg, remoteOrderID)
				if err != nil {
					return fresh.Status, err
				}
			} else {
				var apiErr *service.PayPalAPIError
				if errors.As(capErr, &apiErr) && apiErr.IsClient {
					_ = model.MarkPayPalOrderFailed(fresh.TradeNo, model.PayPalOrderStatusFailed, "DECLINED", apiErr.Error())
				}
				return fresh.Status, capErr
			}
		}
		remoteOrder = capturedOrder
	}

	verified, vErr := payPalClient.VerifyAuthoritativeCapture(ctx, cfg, remoteOrder, fresh)
	if vErr != nil {
		switch {
		case errors.Is(vErr, service.ErrPayPalCapturePending):
			if verified != nil {
				_ = model.MarkPayPalOrderProcessing(fresh.TradeNo, verified.OrderID, verified.CaptureID, verified.CaptureStatus, verified.PayerEmail)
			}
			return model.PayPalOrderStatusProcessing, vErr
		case errors.Is(vErr, service.ErrPayPalCaptureDeclined):
			_ = model.MarkPayPalOrderFailed(fresh.TradeNo, model.PayPalOrderStatusFailed, "DECLINED", vErr.Error())
			return model.PayPalOrderStatusFailed, vErr
		case errors.Is(vErr, service.ErrPayPalReviewRequired):
			_ = model.MarkPayPalOrderFailed(fresh.TradeNo, model.PayPalOrderStatusReview, "", vErr.Error())
			return model.PayPalOrderStatusReview, vErr
		default:
			return fresh.Status, vErr
		}
	}

	alreadyDone, creditedQuota, sErr := model.SettlePayPalOrderWithProfile(
		fresh.TradeNo,
		cfg.Environment,
		verified.MerchantID,
		verified.OrderID,
		verified.CaptureID,
		verified.PayerID,
		verified.PayerEmail,
		verified.PayerCountry,
		verified.PayerStatus,
		callerIP,
		verified.GrossCents,
	)
	if sErr != nil {
		if errors.Is(sErr, model.ErrPayPalFundedUncredited) {
			if prevStatus != model.PayPalOrderStatusFundedUncredited {
				if ev, eErr := model.BuildPayPalOrderEvidence(fresh.TradeNo, "FUNDED_UNCREDITED", sErr.Error()); eErr == nil && ev != nil {
					sendPayPalRiskAlertAsync(ctx, cfg, ev)
				}
			}
			return model.PayPalOrderStatusFundedUncredited, sErr
		}
		return fresh.Status, sErr
	}
	if !alreadyDone {
		logger.LogInfo(ctx, common.LogText("PayPal top-up settled trade_no=%s order_id=%s capture_id=%s cents=%d quota=%d client_ip=%s",
			fresh.TradeNo, verified.OrderID, verified.CaptureID, verified.GrossCents, creditedQuota, callerIP))
	}
	return model.PayPalOrderStatusCredited, nil
}

// ReconcilePayPalTopUp is invoked by AdminCompleteTopUp for PayPal rows instead of blind ManualCompleteTopUp.
func ReconcilePayPalTopUp(ctx context.Context, tradeNo string, callerIP string) error {
	if !isPayPalWebhookConfigured() {
		return common.NewMessage("PayPal credentials are not configured")
	}
	local, err := model.GetPayPalOrderByTradeNo(tradeNo)
	if err != nil {
		return common.NewMessage("PayPal order record not found for this trade")
	}
	if local.Credited {
		return nil
	}
	cfg := setting.GetPayPalConfigSnapshot()
	if local.Environment != cfg.Environment {
		return common.NewMessage("Order environment does not match active PayPal environment")
	}
	status, err := captureAndSettlePayPalOrder(ctx, cfg, local, callerIP, true, false)
	if err != nil {
		return common.NewMessage("PayPal verification did not confirm a completed capture (status: {{status}})", map[string]any{"status": status})
	}
	if status != model.PayPalOrderStatusCredited {
		return common.NewMessage("PayPal order is not yet settled (status: {{status}})", map[string]any{"status": status})
	}
	return nil
}

// PayPalWebhook verifies PayPal's signature fail-closed and processes checkout, capture, refund, reversal, and dispute events.
func PayPalWebhook(c *gin.Context) {
	ctx := c.Request.Context()
	// P1-3: Webhook reconciliation stays active whenever credentials + webhook_id exist, even if new sales are paused.
	if !isPayPalWebhookOperational() {
		logger.LogWarn(ctx, common.LogText("PayPal webhook rejected reason=not_configured client_ip=%s", c.ClientIP()))
		c.AbortWithStatus(http.StatusForbidden)
		return
	}

	// P0-5: Mandatory positive ingress body limit independent of global anonymousRequestBodyLimit toggle.
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, payPalWebhookMaxBodyBytes)
	rawBody, err := io.ReadAll(c.Request.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			c.AbortWithStatus(http.StatusRequestEntityTooLarge)
			return
		}
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	if len(rawBody) == 0 || !json.Valid(rawBody) {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}

	headers := service.PayPalWebhookHeaders{
		TransmissionID:   c.GetHeader("PAYPAL-TRANSMISSION-ID"),
		TransmissionTime: c.GetHeader("PAYPAL-TRANSMISSION-TIME"),
		TransmissionSig:  c.GetHeader("PAYPAL-TRANSMISSION-SIG"),
		CertURL:          c.GetHeader("PAYPAL-CERT-URL"),
		AuthAlgo:         c.GetHeader("PAYPAL-AUTH-ALGO"),
	}

	cfg := setting.GetPayPalConfigSnapshot()
	if err := payPalClient.VerifyWebhookSignature(ctx, cfg, headers, rawBody); err != nil {
		if errors.Is(err, service.ErrPayPalWebhookUnavailable) {
			logger.LogError(ctx, common.LogText("PayPal webhook verifier unavailable client_ip=%s error=%q", c.ClientIP(), err.Error()))
			c.AbortWithStatus(http.StatusServiceUnavailable)
			return
		}
		logger.LogWarn(ctx, common.LogText("PayPal webhook signature verification failed client_ip=%s error=%q", c.ClientIP(), err.Error()))
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}

	var event service.PayPalWebhookEventPayload
	if err := json.Unmarshal(rawBody, &event); err != nil || strings.TrimSpace(event.ID) == "" || strings.TrimSpace(event.EventType) == "" {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}

	resID, orderID := extractPayPalWebhookIDs(event.EventType, event.Resource)
	duplicate, err := model.ClaimPayPalWebhookEvent(event.ID, event.EventType, cfg.Environment, resID, orderID)
	if err != nil {
		logger.LogError(ctx, common.LogText("PayPal webhook failed to persist dedup row event_id=%s error=%q", event.ID, err.Error()))
		c.AbortWithStatus(http.StatusServiceUnavailable)
		return
	}
	if duplicate {
		logger.LogInfo(ctx, common.LogText("PayPal duplicate webhook event ignored event_id=%s event_type=%s", event.ID, event.EventType))
		c.Status(http.StatusOK)
		return
	}

	retryable, summary, procErr := processVerifiedPayPalWebhook(ctx, cfg, event, c.ClientIP())
	if procErr != nil {
		logger.LogError(ctx, common.LogText("PayPal webhook processing error event_id=%s event_type=%s retryable=%v error=%q", event.ID, event.EventType, retryable, procErr.Error()))
		if retryable {
			model.ReleasePayPalWebhookEvent(event.ID)
			c.AbortWithStatus(http.StatusServiceUnavailable)
			return
		}
		model.FinalizePayPalWebhookEvent(event.ID, "failed", procErr.Error())
		c.Status(http.StatusOK)
		return
	}

	model.FinalizePayPalWebhookEvent(event.ID, "processed", summary)
	c.Status(http.StatusOK)
}

func extractPayPalWebhookIDs(eventType string, raw json.RawMessage) (resourceID, orderID string) {
	var generic struct {
		ID                string `json:"id"`
		DisputeID         string `json:"dispute_id"`
		SupplementaryData *struct {
			RelatedIDs *struct {
				OrderID string `json:"order_id"`
			} `json:"related_ids"`
		} `json:"supplementary_data"`
	}
	_ = json.Unmarshal(raw, &generic)
	resourceID = generic.ID
	if resourceID == "" {
		resourceID = generic.DisputeID
	}
	if generic.SupplementaryData != nil && generic.SupplementaryData.RelatedIDs != nil {
		orderID = generic.SupplementaryData.RelatedIDs.OrderID
	}
	if strings.HasPrefix(eventType, "CHECKOUT.ORDER.") && orderID == "" {
		orderID = generic.ID
	}
	return resourceID, orderID
}

func resolveLocalOrderFromWebhook(ctx context.Context, cfg setting.PayPalConfigSnapshot, orderID, customID, captureID string) (*model.PayPalOrder, error) {
	if orderID != "" {
		if ord, err := model.GetPayPalOrderByRemoteId(cfg.Environment, orderID); err == nil {
			return ord, nil
		} else if !errors.Is(err, model.ErrPayPalOrderNotFound) {
			return nil, err
		}
	}
	if customID != "" {
		if ord, err := model.GetPayPalOrderByTradeNo(customID); err == nil && ord.Environment == cfg.Environment {
			return ord, nil
		} else if err != nil && !errors.Is(err, model.ErrPayPalOrderNotFound) {
			return nil, err
		}
	}
	if captureID != "" {
		if ord, err := model.GetPayPalOrderByCaptureId(cfg.Environment, captureID); err == nil {
			return ord, nil
		} else if !errors.Is(err, model.ErrPayPalOrderNotFound) {
			return nil, err
		}
	}
	// Fallback for early webhook arriving before remote bind completed OR capture webhook omitting custom_id:
	// query PayPal authoritative order to obtain custom_id/reference_id and match local intent.
	if orderID != "" {
		remote, err := payPalClient.GetOrder(ctx, cfg, orderID)
		if err != nil {
			return nil, err
		}
		if len(remote.PurchaseUnits) == 1 && remote.PurchaseUnits[0].CustomID != "" {
			if ord, err := model.GetPayPalOrderByTradeNo(remote.PurchaseUnits[0].CustomID); err == nil && ord.Environment == cfg.Environment {
				// Opportunistically bind order ID if it was still in creating state
				if ord.PayPalOrderId == nil || *ord.PayPalOrderId == "" {
					if bound, bErr := model.BindPayPalRemoteOrder(ord.TradeNo, cfg.Environment, remote.ID, ord.ApproveUrl); bErr == nil {
						return bound, nil
					}
				}
				return ord, nil
			} else if err != nil && !errors.Is(err, model.ErrPayPalOrderNotFound) {
				return nil, err
			}
		}
	}
	return nil, model.ErrPayPalOrderNotFound
}

func processVerifiedPayPalWebhook(ctx context.Context, cfg setting.PayPalConfigSnapshot, event service.PayPalWebhookEventPayload, callerIP string) (retryable bool, summary string, err error) {
	switch event.EventType {
	case "CHECKOUT.ORDER.APPROVED":
		var res struct {
			ID            string `json:"id"`
			PurchaseUnits []struct {
				CustomID string `json:"custom_id"`
			} `json:"purchase_units"`
		}
		if err := json.Unmarshal(event.Resource, &res); err != nil {
			return false, "", err
		}
		customID := ""
		if len(res.PurchaseUnits) == 1 {
			customID = res.PurchaseUnits[0].CustomID
		}
		local, err := resolveLocalOrderFromWebhook(ctx, cfg, res.ID, customID, "")
		if err != nil {
			if errors.Is(err, model.ErrPayPalOrderNotFound) {
				return false, "unrecognized order ignored", nil
			}
			return true, "", err
		}
		// Closed-browser approval backstop: capture and settle using the exact same authoritative flow
		status, capErr := captureAndSettlePayPalOrder(ctx, cfg, local, callerIP, true, false)
		if capErr != nil {
			if errors.Is(capErr, service.ErrPayPalCapturePending) || errors.Is(capErr, service.ErrPayPalCaptureDeclined) || errors.Is(capErr, service.ErrPayPalReviewRequired) || errors.Is(capErr, model.ErrPayPalFundedUncredited) || errors.Is(capErr, service.ErrPayPalRiskBlocked) {
				return false, "order status=" + status, nil
			}
			return true, "", capErr
		}
		return false, "captured and settled status=" + status, nil

	case "PAYMENT.CAPTURE.COMPLETED":
		var capRes service.PayPalCapture
		if err := json.Unmarshal(event.Resource, &capRes); err != nil {
			return false, "", err
		}
		orderID := ""
		if capRes.SupplementaryData != nil && capRes.SupplementaryData.RelatedIDs != nil {
			orderID = capRes.SupplementaryData.RelatedIDs.OrderID
		}
		if orderID == "" && capRes.ID != "" {
			// Authoritative lookup via capture endpoint to obtain parent order_id
			fetchedCap, fErr := payPalClient.GetCapture(ctx, cfg, capRes.ID)
			if fErr != nil {
				return true, "", fErr
			}
			if fetchedCap.SupplementaryData != nil && fetchedCap.SupplementaryData.RelatedIDs != nil {
				orderID = fetchedCap.SupplementaryData.RelatedIDs.OrderID
			}
			if capRes.CustomID == "" {
				capRes.CustomID = fetchedCap.CustomID
			}
		}
		local, err := resolveLocalOrderFromWebhook(ctx, cfg, orderID, capRes.CustomID, capRes.ID)
		if err != nil {
			if errors.Is(err, model.ErrPayPalOrderNotFound) {
				return false, "unrecognized capture ignored", nil
			}
			return true, "", err
		}
		// Never trust webhook payload alone: verify authoritative order & capture against PayPal API
		status, sErr := captureAndSettlePayPalOrder(ctx, cfg, local, callerIP, false, false)
		if sErr != nil {
			if errors.Is(sErr, service.ErrPayPalRiskBlocked) {
				_ = model.MarkPayPalOrderFailed(local.TradeNo, model.PayPalOrderStatusReview, "COMPLETED", "capture completed on previously blocked order")
				if ev, eErr := model.BuildPayPalOrderEvidence(local.TradeNo, "BLOCKED_ORDER_CAPTURED", "PayPal reported PAYMENT.CAPTURE.COMPLETED for an order previously marked blocked; manual review/refund required"); eErr == nil && ev != nil {
					sendPayPalRiskAlertAsync(ctx, cfg, ev)
				}
				return false, "blocked order captured -> flagged for review", nil
			}
			if errors.Is(sErr, service.ErrPayPalReviewRequired) || errors.Is(sErr, model.ErrPayPalFundedUncredited) {
				return false, "settlement exception status=" + status, nil
			}
			return true, "", sErr
		}
		return false, "capture completed status=" + status, nil

	case "PAYMENT.CAPTURE.PENDING":
		var capRes service.PayPalCapture
		if err := json.Unmarshal(event.Resource, &capRes); err != nil {
			return false, "", err
		}
		orderID := ""
		if capRes.SupplementaryData != nil && capRes.SupplementaryData.RelatedIDs != nil {
			orderID = capRes.SupplementaryData.RelatedIDs.OrderID
		}
		local, err := resolveLocalOrderFromWebhook(ctx, cfg, orderID, capRes.CustomID, capRes.ID)
		if err != nil {
			if errors.Is(err, model.ErrPayPalOrderNotFound) {
				return false, "unrecognized pending capture ignored", nil
			}
			return true, "", err
		}
		if err := model.MarkPayPalOrderProcessing(local.TradeNo, orderID, capRes.ID, "PENDING", ""); err != nil {
			return true, "", err
		}
		return false, "marked processing (zero credit)", nil

	case "PAYMENT.CAPTURE.DECLINED", "PAYMENT.CAPTURE.DENIED", "CHECKOUT.PAYMENT-APPROVAL.REVERSED":
		var res struct {
			ID                string `json:"id"`
			CustomID          string `json:"custom_id"`
			SupplementaryData *struct {
				RelatedIDs *struct {
					OrderID string `json:"order_id"`
				} `json:"related_ids"`
			} `json:"supplementary_data"`
		}
		_ = json.Unmarshal(event.Resource, &res)
		orderID := ""
		if res.SupplementaryData != nil && res.SupplementaryData.RelatedIDs != nil {
			orderID = res.SupplementaryData.RelatedIDs.OrderID
		}
		if event.EventType == "CHECKOUT.PAYMENT-APPROVAL.REVERSED" && orderID == "" {
			orderID = res.ID
		}
		local, err := resolveLocalOrderFromWebhook(ctx, cfg, orderID, res.CustomID, res.ID)
		if err != nil {
			if errors.Is(err, model.ErrPayPalOrderNotFound) {
				return false, "unrecognized decline/reversal ignored", nil
			}
			return true, "", err
		}
		// Never overwrites a verified credit (enforced inside MarkPayPalOrderFailed)
		if err := model.MarkPayPalOrderFailed(local.TradeNo, model.PayPalOrderStatusFailed, "DECLINED", event.EventType); err != nil {
			return true, "", err
		}
		return false, "non-credited order marked failed", nil

	case "PAYMENT.CAPTURE.REFUNDED", "PAYMENT.CAPTURE.REVERSED":
		var refundRes struct {
			ID     string               `json:"id"`
			Amount service.PayPalAmount `json:"amount"`
			Links  []service.PayPalLink `json:"links"`
		}
		if err := json.Unmarshal(event.Resource, &refundRes); err != nil {
			return false, "", err
		}
		kind := "refund"
		captureID := ""
		if event.EventType == "PAYMENT.CAPTURE.REVERSED" {
			kind = "reversal"
			captureID = refundRes.ID
		} else {
			// Extract parent capture ID from HATEOAS link rel="up" (/v2/payments/captures/{capture_id})
			for _, l := range refundRes.Links {
				if l.Rel == "up" && strings.Contains(l.Href, "/captures/") {
					parts := strings.Split(strings.TrimRight(l.Href, "/"), "/captures/")
					if len(parts) == 2 {
						captureID = strings.Split(parts[1], "?")[0]
					}
				}
			}
		}
		if captureID == "" {
			return false, "refund event missing parent capture_id", nil
		}
		grossCents := int64(0)
		if strings.TrimSpace(refundRes.Amount.Value) != "" {
			parsedCents, pErr := service.ParseStrictUSDCents(refundRes.Amount.Value)
			if pErr != nil {
				return false, "", pErr
			}
			grossCents = parsedCents
		}
		externalID := refundRes.ID
		if externalID == "" {
			externalID = event.ID
		}
		dup, err := model.ApplyPayPalRefundOrReversal(
			cfg.Environment,
			cfg.MerchantId,
			captureID,
			externalID,
			kind,
			refundRes.Amount.CurrencyCode,
			fmt.Sprintf("webhook %s event=%s", event.EventType, event.ID),
			grossCents,
		)
		if err != nil {
			if errors.Is(err, model.ErrPayPalOrderNotFound) {
				return false, "refund for unknown capture ignored", nil
			}
			return true, "", err
		}
		if dup {
			return false, "duplicate refund adjustment ignored", nil
		}
		// Layer 5 Kill Switch on involuntary reversal / bank chargeback (NOT voluntary merchant refunds)
		if kind == "reversal" {
			ev, kErr := model.EnforcePayPalDisputeKillSwitch(
				cfg.Environment, cfg.MerchantId, []string{captureID}, nil, externalID,
				event.EventType, "payment_capture_reversed", cfg.RiskAutoBanOnDispute,
			)
			if kErr != nil {
				if errors.Is(kErr, model.ErrPayPalOrderNotFound) {
					sendPayPalRiskAlertAsync(ctx, cfg, buildUnmatchedDisputeEvidence(event.EventType, externalID, "REVERSED", "payment_capture_reversed", []string{captureID}, nil, cfg.Currency))
				} else {
					logger.LogError(ctx, common.LogText("PayPal reversal kill-switch error capture_id=%s err=%q", captureID, kErr.Error()))
					return true, "", kErr
				}
			} else if ev != nil {
				sendPayPalRiskAlertAsync(ctx, cfg, ev)
			}
		}
		return false, fmt.Sprintf("%s applied cents=%d", kind, grossCents), nil

	case "CUSTOMER.DISPUTE.CREATED", "CUSTOMER.DISPUTE.UPDATED", "CUSTOMER.DISPUTE.RESOLVED":
		var dispRes struct {
			DisputeID            string `json:"dispute_id"`
			Status               string `json:"status"`
			Reason               string `json:"reason"`
			DisputedTransactions []struct {
				SellerTransactionID string `json:"seller_transaction_id"`
				InvoiceNumber       string `json:"invoice_number"`
				Custom              string `json:"custom"`
			} `json:"disputed_transactions"`
		}
		if err := json.Unmarshal(event.Resource, &dispRes); err != nil {
			return false, "", err
		}
		var captureIDs []string
		var tradeNos []string
		for _, dt := range dispRes.DisputedTransactions {
			if v := strings.TrimSpace(dt.SellerTransactionID); v != "" {
				captureIDs = append(captureIDs, v)
			}
			if v := strings.TrimSpace(dt.InvoiceNumber); v != "" {
				tradeNos = append(tradeNos, v)
			}
			if v := strings.TrimSpace(dt.Custom); v != "" {
				tradeNos = append(tradeNos, v)
			}
		}
		primaryCaptureID := ""
		if len(captureIDs) > 0 {
			primaryCaptureID = captureIDs[0]
		}
		dup, err := model.RecordPayPalDisputeEvent(
			cfg.Environment,
			cfg.MerchantId,
			primaryCaptureID,
			dispRes.DisputeID,
			event.EventType,
			dispRes.Status,
			fmt.Sprintf("reason=%s event=%s", dispRes.Reason, event.ID),
		)
		if err != nil {
			return true, "", err
		}
		// Layer 5 Kill Switch: immediately auto-freeze account, revoke sessions/PATs/API tokens, blacklist payer/email/IP,
		// and email evidence pack on dispute creation (with fallback ops alert even if no local order matched).
		if event.EventType == "CUSTOMER.DISPUTE.CREATED" && !dup {
			ev, kErr := model.EnforcePayPalDisputeKillSwitch(
				cfg.Environment, cfg.MerchantId, captureIDs, tradeNos, dispRes.DisputeID,
				event.EventType, dispRes.Reason, cfg.RiskAutoBanOnDispute,
			)
			if kErr != nil {
				if errors.Is(kErr, model.ErrPayPalOrderNotFound) {
					sendPayPalRiskAlertAsync(ctx, cfg, buildUnmatchedDisputeEvidence(event.EventType, dispRes.DisputeID, dispRes.Status, dispRes.Reason, captureIDs, tradeNos, cfg.Currency))
				} else {
					logger.LogError(ctx, common.LogText("PayPal dispute kill-switch error capture_ids=%v dispute_id=%s err=%q", captureIDs, dispRes.DisputeID, kErr.Error()))
					return true, "", kErr
				}
			} else if ev != nil {
				sendPayPalRiskAlertAsync(ctx, cfg, ev)
			}
		}
		logger.LogWarn(ctx, common.LogText("PayPal dispute event recorded event_type=%s dispute_id=%s capture_id=%s status=%s reason=%s",
			event.EventType, dispRes.DisputeID, primaryCaptureID, dispRes.Status, dispRes.Reason))
		return false, "dispute recorded status=" + dispRes.Status, nil

	default:
		return false, "event type ignored", nil
	}
}

// SavePayPal atomically validates and persists the entire PayPal configuration profile via UpdateOptionsBulk.
// Blank ClientSecret preserves the existing stored secret unless ClearSecret=true is explicitly passed.
func SavePayPal(c *gin.Context) {
	ctx := c.Request.Context()
	var req SavePayPalConfigRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		paymentError(c, common.NewMessage("Invalid parameters"))
		return
	}

	current := setting.GetPayPalConfigSnapshot()
	clientID := strings.TrimSpace(req.ClientId)
	clientSecret := strings.TrimSpace(req.ClientSecret)
	if req.ClearSecret {
		clientSecret = ""
	} else if clientSecret == "" {
		clientSecret = current.ClientSecret
	}
	webhookID := strings.TrimSpace(req.WebhookId)
	merchantID := strings.TrimSpace(req.MerchantId)
	currency := strings.ToUpper(strings.TrimSpace(req.Currency))
	if currency == "" {
		currency = setting.PayPalDefaultCurrency
	}
	brandName := strings.TrimSpace(req.BrandName)
	returnURL := strings.TrimSpace(req.ReturnUrl)

	// Coherent whole-profile server validation BEFORE touching DB
	if currency != "USD" {
		paymentError(c, common.NewMessage("PayPal currency must be USD"))
		return
	}
	if math.IsNaN(req.UnitPrice) || math.IsInf(req.UnitPrice, 0) || req.UnitPrice <= 0 || req.UnitPrice > 1000 {
		paymentError(c, common.NewMessage("PayPal unit price must be a positive number"))
		return
	}
	minFloor := 1
	if !req.Sandbox {
		minFloor = setting.PayPalLiveMinTopUpFloor
	}
	if req.MinTopUp < minFloor || req.MinTopUp > setting.PayPalMaxTopUpUSD {
		paymentError(c, common.NewMessage("PayPal minimum top-up must be between {{min}} and {{max}} USD", map[string]any{"min": minFloor, "max": setting.PayPalMaxTopUpUSD}))
		return
	}
	if len(brandName) > 127 {
		paymentError(c, common.NewMessage("PayPal brand name cannot exceed 127 characters"))
		return
	}
	if returnURL != "" {
		if err := setting.ValidatePayPalReturnURL(returnURL); err != nil {
			paymentError(c, common.NewMessage("PayPal return URL must be an absolute https:// URL"))
			return
		}
	}
	if req.Enabled {
		if clientID == "" || clientSecret == "" || webhookID == "" {
			paymentError(c, common.NewMessage("Client ID, Client Secret, and Webhook ID are required before enabling PayPal"))
			return
		}
		if !req.Sandbox && merchantID == "" {
			paymentError(c, common.NewMessage("Live PayPal requires your PayPal Merchant ID to be pinned"))
			return
		}
	}

	updates := map[string]string{
		"PayPalSandbox":      strconv.FormatBool(req.Sandbox),
		"PayPalClientId":     clientID,
		"PayPalClientSecret": clientSecret,
		"PayPalWebhookId":    webhookID,
		"PayPalMerchantId":   merchantID,
		"PayPalCurrency":     currency,
		"PayPalUnitPrice":    strconv.FormatFloat(req.UnitPrice, 'f', -1, 64),
		"PayPalMinTopUp":     strconv.Itoa(req.MinTopUp),
		"PayPalBrandName":    brandName,
		"PayPalReturnUrl":    returnURL,
		"PayPalEnabled":      strconv.FormatBool(req.Enabled),
	}

	if err := model.UpdateOptionsBulk(updates); err != nil {
		logger.LogError(ctx, common.LogText("PayPal config atomic save failed actor_id=%d error=%q", c.GetInt("id"), err.Error()))
		paymentError(c, common.NewMessage("Failed to save PayPal configuration"))
		return
	}

	logger.LogInfo(ctx, common.LogText("PayPal configuration updated actor_id=%d enabled=%v sandbox=%v merchant_id=%s min_topup=%d unit_price=%.4f secret_configured=%v",
		c.GetInt("id"), req.Enabled, req.Sandbox, merchantID, req.MinTopUp, req.UnitPrice, clientSecret != ""))

	c.JSON(http.StatusOK, gin.H{
		"message": "success",
		"data": gin.H{
			"enabled":           req.Enabled,
			"sandbox":           req.Sandbox,
			"secret_configured": clientSecret != "",
		},
	})
}

// Unused import guard for time package if needed later
var _ = time.Second

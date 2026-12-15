/*
Copyright (C) 2023-2026 QuantumNous
Modified 2026-12-14: Added additive PayPal order, webhook event, and adjustment models with atomic settlement and refund recovery.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.
*/
package model

import (
	"errors"
	"fmt"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/logger"
	"github.com/shopspring/decimal"
	"gorm.io/gorm"
)

const (
	PayPalOrderStatusCreating         = "creating"
	PayPalOrderStatusPending          = "pending"
	PayPalOrderStatusCapturing        = "capturing"
	PayPalOrderStatusProcessing       = "processing"
	PayPalOrderStatusCredited         = "credited"
	PayPalOrderStatusFundedUncredited = "funded_uncredited"
	PayPalOrderStatusFailed           = "failed"
	PayPalOrderStatusBlocked          = "blocked"
	PayPalOrderStatusCanceled         = "canceled"
	PayPalOrderStatusReview           = "review"
)

var (
	ErrPayPalOrderNotFound      = errors.New("paypal order not found")
	ErrPayPalAttemptConflict    = errors.New("paypal purchase attempt conflict")
	ErrPayPalBindConflict       = errors.New("paypal order binding conflict")
	ErrPayPalCaptureConflict    = errors.New("paypal capture id conflict")
	ErrPayPalAmountMismatch     = errors.New("paypal captured amount mismatch")
	ErrPayPalEnvMismatch        = errors.New("paypal environment mismatch")
	ErrPayPalMerchantMismatch   = errors.New("paypal merchant mismatch")
	ErrPayPalFundedUncredited   = errors.New("paypal capture succeeded but wallet credit failed")
	ErrPayPalManualCreditDenied = errors.New("PayPal orders cannot be manually credited without PayPal verification")
)

// PayPalOrder is an additive side table paired 1:1 with TopUp (via TradeNo).
// It freezes quoted USD cents, promised quota, environment, merchant pin, and remote PayPal IDs.
type PayPalOrder struct {
	Id                int     `json:"id" gorm:"primaryKey"`
	TradeNo           string  `json:"trade_no" gorm:"type:varchar(64);uniqueIndex;not null"`
	UserId            int     `json:"user_id" gorm:"index;uniqueIndex:idx_pp_user_attempt;not null"`
	AttemptKey        *string `json:"attempt_key,omitempty" gorm:"type:varchar(96);uniqueIndex:idx_pp_user_attempt"`
	Environment       string  `json:"environment" gorm:"type:varchar(16);index;not null"`
	MerchantId        string  `json:"merchant_id" gorm:"type:varchar(64);not null;default:''"`
	Currency          string  `json:"currency" gorm:"type:varchar(8);not null;default:'USD'"`
	FaceAmountUSD     int64   `json:"face_amount_usd" gorm:"column:face_amount_usd;not null"`
	QuotedAmountCents int64   `json:"quoted_amount_cents" gorm:"column:quoted_amount_cents;not null"`
	PromisedQuota     int     `json:"promised_quota" gorm:"column:promised_quota;not null"`
	PayPalOrderId     *string `json:"paypal_order_id,omitempty" gorm:"column:paypal_order_id;type:varchar(64);uniqueIndex"`
	ApproveUrl        string  `json:"approve_url,omitempty" gorm:"column:approve_url;type:varchar(512);not null;default:''"`
	CaptureId         *string `json:"capture_id,omitempty" gorm:"column:capture_id;type:varchar(64);uniqueIndex"`
	CaptureStatus     string  `json:"capture_status" gorm:"type:varchar(32);not null;default:''"`
	RefundedCents     int64   `json:"refunded_cents" gorm:"not null;default:0"`
	RecoveredQuota    int     `json:"recovered_quota" gorm:"not null;default:0"`
	UnrecoveredQuota  int     `json:"unrecovered_quota" gorm:"not null;default:0"`
	DisputeId         string  `json:"dispute_id,omitempty" gorm:"type:varchar(64);not null;default:''"`
	DisputeStatus     string  `json:"dispute_status,omitempty" gorm:"type:varchar(32);not null;default:''"`
	PayerId           string  `json:"payer_id,omitempty" gorm:"type:varchar(64);index;not null;default:''"`
	PayerEmail        string  `json:"payer_email,omitempty" gorm:"type:varchar(128);not null;default:''"`
	PayerCountry      string  `json:"payer_country,omitempty" gorm:"type:varchar(8);not null;default:''"`
	PayerStatus       string  `json:"payer_status,omitempty" gorm:"type:varchar(32);not null;default:''"`
	ClientIp          string  `json:"client_ip,omitempty" gorm:"type:varchar(64);index;not null;default:''"`
	RiskReason        string  `json:"risk_reason,omitempty" gorm:"type:varchar(255);not null;default:''"`
	Credited          bool    `json:"credited" gorm:"index;not null;default:false"`
	Status            string  `json:"status" gorm:"type:varchar(32);index;not null;default:'creating'"`
	LastError         string  `json:"last_error,omitempty" gorm:"type:varchar(255);not null;default:''"`
	CreateTime        int64   `json:"create_time" gorm:"index;not null"`
	UpdateTime        int64   `json:"update_time" gorm:"not null"`
}

func (PayPalOrder) TableName() string {
	return "paypal_orders"
}

// PayPalWebhookEvent records verified webhook event IDs for strict deduplication.
type PayPalWebhookEvent struct {
	Id          int    `json:"id" gorm:"primaryKey"`
	EventId     string `json:"event_id" gorm:"type:varchar(96);uniqueIndex;not null"`
	EventType   string `json:"event_type" gorm:"type:varchar(96);not null"`
	Environment string `json:"environment" gorm:"type:varchar(16);not null"`
	ResourceId  string `json:"resource_id" gorm:"type:varchar(96);not null;default:''"`
	OrderId     string `json:"order_id" gorm:"type:varchar(64);not null;default:''"`
	Status      string `json:"status" gorm:"type:varchar(32);not null;default:'processing'"`
	Summary     string `json:"summary" gorm:"type:varchar(255);not null;default:''"`
	CreateTime  int64  `json:"create_time" gorm:"index;not null"`
	UpdateTime  int64  `json:"update_time" gorm:"not null"`
}

func (PayPalWebhookEvent) TableName() string {
	return "paypal_webhook_events"
}

// PayPalAdjustment tracks deduplicated refunds, reversals, and dispute lifecycle records.
type PayPalAdjustment struct {
	Id               int    `json:"id" gorm:"primaryKey"`
	AdjustmentKey    string `json:"adjustment_key" gorm:"type:varchar(160);uniqueIndex;not null"`
	TradeNo          string `json:"trade_no" gorm:"type:varchar(64);index;not null"`
	UserId           int    `json:"user_id" gorm:"index;not null"`
	Environment      string `json:"environment" gorm:"type:varchar(16);not null"`
	MerchantId       string `json:"merchant_id" gorm:"type:varchar(64);not null;default:''"`
	CaptureId        string `json:"capture_id" gorm:"type:varchar(64);index;not null;default:''"`
	Kind             string `json:"kind" gorm:"type:varchar(32);not null"`
	ExternalId       string `json:"external_id" gorm:"type:varchar(96);not null"`
	Currency         string `json:"currency" gorm:"type:varchar(8);not null;default:'USD'"`
	AmountCents      int64  `json:"amount_cents" gorm:"not null;default:0"`
	QuotaDelta       int    `json:"quota_delta" gorm:"not null;default:0"`
	UnrecoveredQuota int    `json:"unrecovered_quota" gorm:"not null;default:0"`
	Status           string `json:"status" gorm:"type:varchar(32);not null"`
	Note             string `json:"note" gorm:"type:varchar(255);not null;default:''"`
	CreateTime       int64  `json:"create_time" gorm:"index;not null"`
}

func (PayPalAdjustment) TableName() string {
	return "paypal_adjustments"
}

func isUniqueConstraintErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint") ||
		strings.Contains(msg, "duplicate key") ||
		strings.Contains(msg, "duplicate entry") ||
		strings.Contains(msg, "23505")
}

// CreatePayPalOrderIntent atomically inserts both TopUp and PayPalOrder before calling PayPal.
// If attempt_key already exists for this user with identical financial facts, returns the existing intent with reused=true.
// If attempt_key exists with different amount/env/merchant/currency, returns ErrPayPalAttemptConflict.
func CreatePayPalOrderIntent(intent *PayPalOrder, topUp *TopUp) (existing *PayPalOrder, reused bool, err error) {
	if intent == nil || topUp == nil || intent.TradeNo == "" || intent.UserId <= 0 {
		return nil, false, errors.New("invalid paypal order intent")
	}

	err = DB.Transaction(func(tx *gorm.DB) error {
		if intent.AttemptKey != nil && *intent.AttemptKey != "" {
			var found PayPalOrder
			qErr := lockForUpdate(tx).
				Where("user_id = ? AND attempt_key = ?", intent.UserId, *intent.AttemptKey).
				First(&found).Error
			if qErr == nil {
				if found.FaceAmountUSD != intent.FaceAmountUSD ||
					found.QuotedAmountCents != intent.QuotedAmountCents ||
					found.Currency != intent.Currency ||
					found.Environment != intent.Environment ||
					found.MerchantId != intent.MerchantId {
					return ErrPayPalAttemptConflict
				}
				existing = &found
				reused = true
				return nil
			}
			if !errors.Is(qErr, gorm.ErrRecordNotFound) {
				return qErr
			}
		}

		if err := tx.Create(topUp).Error; err != nil {
			return err
		}
		if err := tx.Create(intent).Error; err != nil {
			return err
		}
		existing = intent
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return existing, reused, nil
}

// BindPayPalRemoteOrder binds the PayPal order_id and approve_url onto an existing local PayPalOrder once.
func BindPayPalRemoteOrder(tradeNo, env, paypalOrderId, approveUrl string) (*PayPalOrder, error) {
	if tradeNo == "" || paypalOrderId == "" {
		return nil, errors.New("tradeNo and paypalOrderId are required")
	}

	var updated PayPalOrder
	err := DB.Transaction(func(tx *gorm.DB) error {
		if err := lockForUpdate(tx).Where("trade_no = ?", tradeNo).First(&updated).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrPayPalOrderNotFound
			}
			return err
		}
		if updated.Environment != env {
			return ErrPayPalEnvMismatch
		}
		if updated.PayPalOrderId != nil && *updated.PayPalOrderId != "" {
			if *updated.PayPalOrderId != paypalOrderId {
				updated.Status = PayPalOrderStatusReview
				updated.LastError = "conflicting paypal_order_id returned on retry"
				updated.UpdateTime = common.GetTimestamp()
				_ = tx.Save(&updated).Error
				return ErrPayPalBindConflict
			}
			// Idempotent re-bind with same PayPal order ID
			if updated.ApproveUrl == "" && approveUrl != "" {
				updated.ApproveUrl = approveUrl
				updated.UpdateTime = common.GetTimestamp()
				if err := tx.Save(&updated).Error; err != nil {
					return err
				}
			}
			return nil
		}

		oid := paypalOrderId
		updated.PayPalOrderId = &oid
		updated.ApproveUrl = approveUrl
		if updated.Status == PayPalOrderStatusCreating {
			updated.Status = PayPalOrderStatusPending
		}
		updated.LastError = ""
		updated.UpdateTime = common.GetTimestamp()
		return tx.Save(&updated).Error
	})
	if err != nil {
		return nil, err
	}
	return &updated, nil
}

// RecordPayPalCreateError marks a local intent with last_error without blindly failing ambiguous remote errors.
// Only confirmed non-accepted client errors (markFailed=true) transition status to failed.
func RecordPayPalCreateError(tradeNo, errMsg string, markFailed bool) {
	now := common.GetTimestamp()
	if len(errMsg) > 250 {
		errMsg = errMsg[:250]
	}
	_ = DB.Transaction(func(tx *gorm.DB) error {
		var order PayPalOrder
		if err := lockForUpdate(tx).Where("trade_no = ?", tradeNo).First(&order).Error; err != nil {
			return err
		}
		if order.Credited || (order.PayPalOrderId != nil && *order.PayPalOrderId != "") {
			return nil
		}
		order.LastError = errMsg
		order.UpdateTime = now
		if markFailed && order.Status == PayPalOrderStatusCreating {
			order.Status = PayPalOrderStatusFailed
			_ = tx.Model(&TopUp{}).
				Where("trade_no = ? AND payment_provider = ? AND status = ?", tradeNo, PaymentProviderPayPal, common.TopUpStatusPending).
				Update("status", common.TopUpStatusFailed).Error
		}
		return tx.Save(&order).Error
	})
}

// GetPayPalOrderForUser enforces strict local owner scoping before any buyer-triggered provider call.
func GetPayPalOrderForUser(userId int, paypalOrderId, tradeNo string) (*PayPalOrder, error) {
	if userId <= 0 {
		return nil, ErrPayPalOrderNotFound
	}
	q := DB.Where("user_id = ?", userId)
	switch {
	case paypalOrderId != "" && tradeNo != "":
		q = q.Where("paypal_order_id = ? AND trade_no = ?", paypalOrderId, tradeNo)
	case paypalOrderId != "":
		q = q.Where("paypal_order_id = ?", paypalOrderId)
	case tradeNo != "":
		q = q.Where("trade_no = ?", tradeNo)
	default:
		return nil, ErrPayPalOrderNotFound
	}

	var order PayPalOrder
	if err := q.First(&order).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrPayPalOrderNotFound
		}
		return nil, err
	}
	return &order, nil
}

func GetPayPalOrderByRemoteId(env, paypalOrderId string) (*PayPalOrder, error) {
	if paypalOrderId == "" {
		return nil, ErrPayPalOrderNotFound
	}
	var order PayPalOrder
	if err := DB.Where("environment = ? AND paypal_order_id = ?", env, paypalOrderId).First(&order).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrPayPalOrderNotFound
		}
		return nil, err
	}
	return &order, nil
}

func GetPayPalOrderByTradeNo(tradeNo string) (*PayPalOrder, error) {
	if tradeNo == "" {
		return nil, ErrPayPalOrderNotFound
	}
	var order PayPalOrder
	if err := DB.Where("trade_no = ?", tradeNo).First(&order).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrPayPalOrderNotFound
		}
		return nil, err
	}
	return &order, nil
}

func GetPayPalOrderByCaptureId(env, captureId string) (*PayPalOrder, error) {
	if captureId == "" {
		return nil, ErrPayPalOrderNotFound
	}
	var order PayPalOrder
	if err := DB.Where("environment = ? AND capture_id = ?", env, captureId).First(&order).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrPayPalOrderNotFound
		}
		return nil, err
	}
	return &order, nil
}

// SettlePayPalOrder atomically verifies local binding + exact cents + promised quota and grants wallet balance at most once.
func SettlePayPalOrder(tradeNo, env, merchantId, paypalOrderId, captureId, payerEmail, callerIp string, capturedCents int64) (alreadyDone bool, creditedQuota int, err error) {
	return SettlePayPalOrderWithProfile(tradeNo, env, merchantId, paypalOrderId, captureId, "", payerEmail, "", "", callerIp, capturedCents)
}

// SettlePayPalOrderWithProfile atomically settles the order and persists normalized payer risk metadata in the same transaction.
func SettlePayPalOrderWithProfile(tradeNo, env, merchantId, paypalOrderId, captureId, payerId, payerEmail, payerCountry, payerStatus, callerIp string, capturedCents int64) (alreadyDone bool, creditedQuota int, err error) {
	if tradeNo == "" || paypalOrderId == "" || captureId == "" {
		return false, 0, errors.New("missing settlement identifiers")
	}

	var (
		userId   int
		payMoney float64
		now      = common.GetTimestamp()
	)

	var fundedUncreditedErr error

	txErr := DB.Transaction(func(tx *gorm.DB) error {
		var order PayPalOrder
		if err := lockForUpdate(tx).Where("trade_no = ?", tradeNo).First(&order).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrPayPalOrderNotFound
			}
			return err
		}
		if order.Environment != env {
			return ErrPayPalEnvMismatch
		}
		if order.MerchantId != "" && merchantId != "" && order.MerchantId != merchantId {
			return ErrPayPalMerchantMismatch
		}
		if order.PayPalOrderId != nil && *order.PayPalOrderId != "" && *order.PayPalOrderId != paypalOrderId {
			return ErrPayPalBindConflict
		}
		if order.QuotedAmountCents != capturedCents {
			return ErrPayPalAmountMismatch
		}
		if order.PromisedQuota <= 0 {
			return ErrInvalidTopUpQuota
		}

		// Check if already credited
		if order.Credited {
			if order.CaptureId != nil && *order.CaptureId == captureId {
				alreadyDone = true
				creditedQuota = order.PromisedQuota
				userId = order.UserId
				return nil
			}
			return ErrPayPalCaptureConflict
		}

		var topUp TopUp
		if err := lockForUpdate(tx).Where("trade_no = ?", tradeNo).First(&topUp).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrTopUpNotFound
			}
			return err
		}
		if topUp.PaymentProvider != PaymentProviderPayPal {
			return ErrPaymentMethodMismatch
		}
		if topUp.Status == common.TopUpStatusSuccess {
			// Legacy/inconsistent state where TopUp succeeded without PayPalOrder.Credited
			return ErrPayPalCaptureConflict
		}

		// Ensure this capture_id has not been used on another order
		var otherCount int64
		if err := tx.Model(&PayPalOrder{}).
			Where("capture_id = ? AND trade_no <> ?", captureId, tradeNo).
			Count(&otherCount).Error; err != nil {
			return err
		}
		if otherCount > 0 {
			return ErrPayPalCaptureConflict
		}

		// Bind order ID if it arrived via early webhook before create bind finished
		if order.PayPalOrderId == nil || *order.PayPalOrderId == "" {
			oid := paypalOrderId
			order.PayPalOrderId = &oid
		}
		cid := captureId
		order.CaptureId = &cid
		order.CaptureStatus = "COMPLETED"
		if v := strings.ToUpper(strings.TrimSpace(payerId)); v != "" {
			order.PayerId = v
		}
		if v := strings.ToLower(strings.TrimSpace(payerEmail)); v != "" {
			order.PayerEmail = v
		}
		if v := strings.ToUpper(strings.TrimSpace(payerCountry)); v != "" {
			order.PayerCountry = v
		}
		if v := strings.ToUpper(strings.TrimSpace(payerStatus)); v != "" {
			order.PayerStatus = v
		}

		// Attempt atomic wallet credit using the frozen PromisedQuota
		if err := creditTopUpQuota(tx, order.UserId, order.PromisedQuota, nil); err != nil {
			fundedUncreditedErr = err
			return err
		}

		order.Credited = true
		order.Status = PayPalOrderStatusCredited
		order.LastError = ""
		order.UpdateTime = now
		if err := tx.Save(&order).Error; err != nil {
			return err
		}

		topUp.CompleteTime = now
		topUp.Status = common.TopUpStatusSuccess
		if err := tx.Save(&topUp).Error; err != nil {
			return err
		}

		userId = order.UserId
		creditedQuota = order.PromisedQuota
		payMoney = decimal.New(order.QuotedAmountCents, -2).InexactFloat64()
		return nil
	})

	if txErr != nil {
		// If money was verified captured at PayPal but wallet credit rejected (e.g., quota ceiling or missing user),
		// durably record funded_uncredited evidence so finance/reconciliation can see it immediately.
		if fundedUncreditedErr != nil {
			_ = DB.Transaction(func(tx *gorm.DB) error {
				var order PayPalOrder
				if err := lockForUpdate(tx).Where("trade_no = ?", tradeNo).First(&order).Error; err != nil {
					return err
				}
				if order.Credited {
					return nil
				}
				if order.PayPalOrderId == nil || *order.PayPalOrderId == "" {
					oid := paypalOrderId
					order.PayPalOrderId = &oid
				}
				cid := captureId
				order.CaptureId = &cid
				order.CaptureStatus = "COMPLETED"
				order.Status = PayPalOrderStatusFundedUncredited
				errStr := fmt.Sprintf("captured but uncredited: %s", fundedUncreditedErr.Error())
				if len(errStr) > 250 {
					errStr = errStr[:250]
				}
				order.LastError = errStr
				order.UpdateTime = common.GetTimestamp()
				return tx.Save(&order).Error
			})
			return false, 0, fmt.Errorf("%w: %v", ErrPayPalFundedUncredited, fundedUncreditedErr)
		}
		return false, 0, txErr
	}

	if alreadyDone {
		return true, creditedQuota, nil
	}

	// Post-commit Redis cache sync & audit log (failures here must NOT roll back or re-credit DB)
	syncCreditUserQuotaCache(userId, creditedQuota, common.LogText("paypal topup"))
	RecordTopupLog(
		userId,
		common.NewMessage(
			"{{provider}} top-up succeeded, amount added: {{quota}}, payment amount: {{amount}}",
			map[string]any{
				"provider": "PayPal",
				"quota":    logger.FormatQuota(creditedQuota),
				"amount":   fmt.Sprintf("$%.2f USD", payMoney),
			},
		),
		callerIp,
		PaymentMethodPayPal,
		PaymentProviderPayPal,
	)
	return false, creditedQuota, nil
}

// MarkPayPalOrderProcessing records a PENDING capture (e.g. eCheck) with zero wallet delta.
func MarkPayPalOrderProcessing(tradeNo, paypalOrderId, captureId, captureStatus, payerEmail string) error {
	now := common.GetTimestamp()
	return DB.Transaction(func(tx *gorm.DB) error {
		var order PayPalOrder
		if err := lockForUpdate(tx).Where("trade_no = ?", tradeNo).First(&order).Error; err != nil {
			return err
		}
		if order.Credited || order.Status == PayPalOrderStatusFundedUncredited {
			return nil
		}
		if (order.PayPalOrderId == nil || *order.PayPalOrderId == "") && paypalOrderId != "" {
			oid := paypalOrderId
			order.PayPalOrderId = &oid
		}
		if (order.CaptureId == nil || *order.CaptureId == "") && captureId != "" {
			cid := captureId
			order.CaptureId = &cid
		}
		order.CaptureStatus = captureStatus
		if payerEmail != "" {
			order.PayerEmail = payerEmail
		}
		order.Status = PayPalOrderStatusProcessing
		order.UpdateTime = now
		return tx.Save(&order).Error
	})
}

// MarkPayPalOrderFailed transitions a non-credited PayPal order to failed/review without ever overwriting a verified credit.
func MarkPayPalOrderFailed(tradeNo, targetStatus, captureStatus, reason string) error {
	now := common.GetTimestamp()
	if targetStatus == "" {
		targetStatus = PayPalOrderStatusFailed
	}
	if len(reason) > 250 {
		reason = reason[:250]
	}
	return DB.Transaction(func(tx *gorm.DB) error {
		var order PayPalOrder
		if err := lockForUpdate(tx).Where("trade_no = ?", tradeNo).First(&order).Error; err != nil {
			return err
		}
		if order.Credited || order.Status == PayPalOrderStatusFundedUncredited {
			return nil
		}
		order.Status = targetStatus
		if captureStatus != "" {
			order.CaptureStatus = captureStatus
		}
		order.LastError = reason
		order.UpdateTime = now
		if err := tx.Save(&order).Error; err != nil {
			return err
		}
		if targetStatus == PayPalOrderStatusFailed {
			return tx.Model(&TopUp{}).
				Where("trade_no = ? AND payment_provider = ? AND status = ?", tradeNo, PaymentProviderPayPal, common.TopUpStatusPending).
				Update("status", common.TopUpStatusFailed).Error
		}
		return nil
	})
}

// ClaimPayPalWebhookEvent atomically claims a verified PayPal webhook event_id for processing.
// Returns duplicate=true if the event_id was already recorded.
func ClaimPayPalWebhookEvent(eventId, eventType, env, resourceId, orderId string) (duplicate bool, err error) {
	if eventId == "" {
		return false, errors.New("webhook event_id is required")
	}
	now := common.GetTimestamp()
	rec := &PayPalWebhookEvent{
		EventId:     eventId,
		EventType:   eventType,
		Environment: env,
		ResourceId:  resourceId,
		OrderId:     orderId,
		Status:      "processing",
		CreateTime:  now,
		UpdateTime:  now,
	}
	if err := DB.Create(rec).Error; err != nil {
		if isUniqueConstraintErr(err) {
			return true, nil
		}
		return false, err
	}
	return false, nil
}

// FinalizePayPalWebhookEvent updates a claimed webhook event row's status and summary.
func FinalizePayPalWebhookEvent(eventId, status, summary string) {
	if len(summary) > 250 {
		summary = summary[:250]
	}
	_ = DB.Model(&PayPalWebhookEvent{}).
		Where("event_id = ?", eventId).
		Updates(map[string]any{
			"status":      status,
			"summary":     summary,
			"update_time": common.GetTimestamp(),
		}).Error
}

// ReleasePayPalWebhookEvent deletes a claimed webhook event on transient processing error so PayPal retries can succeed.
func ReleasePayPalWebhookEvent(eventId string) {
	_ = DB.Where("event_id = ?", eventId).Delete(&PayPalWebhookEvent{}).Error
}

// ApplyPayPalRefundOrReversal deduplicates by adjustment_key, caps cumulative refunds at QuotedAmountCents,
// caps quota recovery at PromisedQuota, and safely deducts available user quota while recording any spent deficit.
func ApplyPayPalRefundOrReversal(env, merchantId, captureId, externalId, kind, currency, note string, refundGrossCents int64) (duplicate bool, err error) {
	if captureId == "" || externalId == "" {
		return false, errors.New("captureId and externalId are required")
	}
	if refundGrossCents < 0 {
		return false, errors.New("negative refund amount")
	}
	adjKey := fmt.Sprintf("%s:%s:%s:%s", env, merchantId, kind, externalId)
	now := common.GetTimestamp()

	var (
		userId         int
		deductedQuota  int
		deficitQuota   int
		tradeNo        string
		effectiveCents int64
	)

	txErr := DB.Transaction(func(tx *gorm.DB) error {
		var existing PayPalAdjustment
		if err := tx.Where("adjustment_key = ?", adjKey).First(&existing).Error; err == nil {
			duplicate = true
			return nil
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}

		var order PayPalOrder
		if err := lockForUpdate(tx).Where("environment = ? AND capture_id = ?", env, captureId).First(&order).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrPayPalOrderNotFound
			}
			return err
		}

		tradeNo = order.TradeNo
		userId = order.UserId

		// Cap cumulative refunded cents to original quoted gross cents
		remainingCents := order.QuotedAmountCents - order.RefundedCents
		if remainingCents < 0 {
			remainingCents = 0
		}
		effectiveCents = refundGrossCents
		if effectiveCents == 0 && kind == "reversal" {
			effectiveCents = remainingCents
		}
		if effectiveCents > remainingCents {
			effectiveCents = remainingCents
		}

		newRefundedCents := order.RefundedCents + effectiveCents
		// Compute cumulative target recovery proportionally via exact integer arithmetic (rounded up conservatively, capped at PromisedQuota)
		targetTotalRecover := 0
		if order.Credited && order.QuotedAmountCents > 0 && newRefundedCents > 0 {
			if newRefundedCents >= order.QuotedAmountCents {
				targetTotalRecover = order.PromisedQuota
			} else {
				dTarget := decimal.NewFromInt(int64(order.PromisedQuota)).
					Mul(decimal.NewFromInt(newRefundedCents)).
					Div(decimal.NewFromInt(order.QuotedAmountCents)).
					Ceil()
				targetTotalRecover = int(dTarget.IntPart())
				if targetTotalRecover > order.PromisedQuota {
					targetTotalRecover = order.PromisedQuota
				}
			}
		}

		incrementalRecover := targetTotalRecover - (order.RecoveredQuota + order.UnrecoveredQuota)
		if incrementalRecover < 0 {
			incrementalRecover = 0
		}

		if incrementalRecover > 0 {
			var user User
			if err := lockForUpdate(tx).Select("id", "quota").Where("id = ?", order.UserId).First(&user).Error; err != nil {
				return err
			}
			if user.Quota >= incrementalRecover {
				deductedQuota = incrementalRecover
			} else if user.Quota > 0 {
				deductedQuota = user.Quota
				deficitQuota = incrementalRecover - user.Quota
			} else {
				deficitQuota = incrementalRecover
			}
			if deductedQuota > 0 {
				if err := tx.Model(&User{}).Where("id = ?", order.UserId).
					Update("quota", gorm.Expr("quota - ?", deductedQuota)).Error; err != nil {
					return err
				}
			}
		}

		order.RefundedCents = newRefundedCents
		order.RecoveredQuota += deductedQuota
		order.UnrecoveredQuota += deficitQuota
		if newRefundedCents >= order.QuotedAmountCents {
			if kind == "reversal" {
				order.CaptureStatus = "REVERSED"
			} else {
				order.CaptureStatus = "REFUNDED"
			}
		} else if newRefundedCents > 0 {
			order.CaptureStatus = "PARTIALLY_REFUNDED"
		}
		order.UpdateTime = now
		if err := tx.Save(&order).Error; err != nil {
			return err
		}

		if len(note) > 250 {
			note = note[:250]
		}
		adj := &PayPalAdjustment{
			AdjustmentKey:    adjKey,
			TradeNo:          order.TradeNo,
			UserId:           order.UserId,
			Environment:      env,
			MerchantId:       order.MerchantId,
			CaptureId:        captureId,
			Kind:             kind,
			ExternalId:       externalId,
			Currency:         strings.ToUpper(currency),
			AmountCents:      effectiveCents,
			QuotaDelta:       -deductedQuota,
			UnrecoveredQuota: deficitQuota,
			Status:           "applied",
			Note:             note,
			CreateTime:       now,
		}
		if err := tx.Create(adj).Error; err != nil {
			if isUniqueConstraintErr(err) {
				duplicate = true
				return nil
			}
			return err
		}
		return nil
	})
	if txErr != nil {
		return false, txErr
	}
	if duplicate {
		return true, nil
	}

	if deductedQuota > 0 {
		if err := cacheDecrUserQuota(userId, int64(deductedQuota)); err != nil {
			common.SysLog(common.LogText("failed to sync paypal %s debit to user quota cache: %s", kind, err.Error()))
		}
	}
	RecordLog(
		userId,
		LogTypeSystem,
		common.NewMessage(
			"PayPal {{kind}} recorded for trade {{trade_no}} ({{amount}}): recovered {{recovered}}, unrecovered deficit {{deficit}}",
			map[string]any{
				"kind":      kind,
				"trade_no":  tradeNo,
				"amount":    fmt.Sprintf("$%.2f USD", decimal.New(effectiveCents, -2).InexactFloat64()),
				"recovered": logger.FormatQuota(deductedQuota),
				"deficit":   logger.FormatQuota(deficitQuota),
			},
		),
	)
	common.SysLog(common.LogText(
		"PayPal %s applied trade_no=%s capture_id=%s external_id=%s cents=%d deducted_quota=%d unrecovered_quota=%d",
		kind, tradeNo, captureId, externalId, effectiveCents, deductedQuota, deficitQuota,
	))
	return false, nil
}

// RecordPayPalDisputeEvent persists dispute case visibility without double-deducting already-refunded money.
func RecordPayPalDisputeEvent(env, merchantId, captureId, disputeId, eventType, disputeStatus, note string) (duplicate bool, err error) {
	if disputeId == "" {
		return false, errors.New("disputeId is required")
	}
	adjKey := fmt.Sprintf("%s:%s:dispute:%s:%s", env, merchantId, disputeId, eventType)
	now := common.GetTimestamp()

	err = DB.Transaction(func(tx *gorm.DB) error {
		var existing PayPalAdjustment
		if err := tx.Where("adjustment_key = ?", adjKey).First(&existing).Error; err == nil {
			duplicate = true
			return nil
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}

		tradeNo := ""
		userId := 0
		if captureId != "" {
			var order PayPalOrder
			if err := lockForUpdate(tx).Where("environment = ? AND capture_id = ?", env, captureId).First(&order).Error; err == nil {
				tradeNo = order.TradeNo
				userId = order.UserId
				order.DisputeId = disputeId
				order.DisputeStatus = disputeStatus
				order.UpdateTime = now
				_ = tx.Save(&order).Error
			}
		}

		if len(note) > 250 {
			note = note[:250]
		}
		adj := &PayPalAdjustment{
			AdjustmentKey: adjKey,
			TradeNo:       tradeNo,
			UserId:        userId,
			Environment:   env,
			MerchantId:    merchantId,
			CaptureId:     captureId,
			Kind:          "dispute",
			ExternalId:    disputeId,
			Currency:      "USD",
			Status:        disputeStatus,
			Note:          note,
			CreateTime:    now,
		}
		if err := tx.Create(adj).Error; err != nil {
			if isUniqueConstraintErr(err) {
				duplicate = true
				return nil
			}
			return err
		}
		return nil
	})
	return duplicate, err
}

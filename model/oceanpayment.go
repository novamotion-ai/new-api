/*
Copyright (C) 2023-2026 QuantumNous
Added 2026-12-17: Native Oceanpayment Hosted Checkout order, webhook deduplication, atomic settlement, and adjustment models.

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
	"github.com/QuantumNous/new-api/setting"
	"github.com/shopspring/decimal"
	"gorm.io/gorm"
)

const (
	OceanpaymentOrderStatusCreating         = "creating"
	OceanpaymentOrderStatusPending          = "pending"
	OceanpaymentOrderStatusProcessing       = "processing"
	OceanpaymentOrderStatusCredited         = "credited"
	OceanpaymentOrderStatusFundedUncredited = "funded_uncredited"
	OceanpaymentOrderStatusFailed           = "failed"
	OceanpaymentOrderStatusBlocked          = "blocked"
	OceanpaymentOrderStatusReview           = "review"

	// Active unpaid / retryable Hosted Checkout reservation window (2 hours) preventing multi-tab & failed-retry bursts.
	OceanpaymentPendingReservationSeconds = 2 * 3600
)

var (
	ErrOceanpaymentOrderNotFound      = errors.New("oceanpayment order not found")
	ErrOceanpaymentAttemptConflict    = errors.New("oceanpayment purchase attempt conflict")
	ErrOceanpaymentBindConflict       = errors.New("oceanpayment payment_id binding conflict")
	ErrOceanpaymentPaymentIDConflict  = errors.New("oceanpayment payment_id already bound to another order")
	ErrOceanpaymentAmountMismatch     = errors.New("oceanpayment paid amount mismatch")
	ErrOceanpaymentCurrencyMismatch   = errors.New("oceanpayment currency mismatch")
	ErrOceanpaymentEnvMismatch        = errors.New("oceanpayment environment mismatch")
	ErrOceanpaymentAccountMismatch    = errors.New("oceanpayment account or terminal mismatch")
	ErrOceanpaymentFundedUncredited   = errors.New("oceanpayment payment succeeded but wallet credit failed")
	ErrOceanpaymentRiskHeld           = errors.New("oceanpayment payment held by automated security controls")
	ErrOceanpaymentPreAuthHold        = errors.New("oceanpayment payment is an uncaptured pre-authorization")
	ErrOceanpaymentInvalidPayload     = errors.New("oceanpayment webhook payload invalid")
	ErrOceanpaymentManualCreditDenied = errors.New("Oceanpayment orders cannot be manually credited without gateway verification")
)

// sanitizeCardMask prevents ever storing an unmasked raw PAN (>=12 consecutive digits) in DB.
func sanitizeCardMask(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	run := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			run++
			if run >= 12 {
				// Mask defensively to first 6 + *** + last 4
				digits := make([]byte, 0, len(s))
				for j := 0; j < len(s); j++ {
					if s[j] >= '0' && s[j] <= '9' {
						digits = append(digits, s[j])
					}
				}
				if len(digits) >= 10 {
					return string(digits[:6]) + "***" + string(digits[len(digits)-4:])
				}
				return "****"
			}
		} else {
			run = 0
		}
	}
	if len(s) > 32 {
		return s[:32]
	}
	return s
}

func countDistinctOtherUsersForOceanpaymentCardTx(db *gorm.DB, env, cardMask string, excludeUserId int) (int64, error) {
	norm := normalizeBlacklistValue(PayPalBlacklistKindCardMask, cardMask)
	if norm == "" {
		return 0, nil
	}
	var count int64
	err := db.Model(&OceanpaymentOrder{}).
		Where("environment = ? AND UPPER(card_number) = ? AND user_id <> ? AND status IN ?",
			env, norm, excludeUserId, []string{
				OceanpaymentOrderStatusProcessing,
				OceanpaymentOrderStatusCredited,
				OceanpaymentOrderStatusFundedUncredited,
			}).
		Distinct("user_id").
		Count(&count).Error
	return count, err
}

// OceanpaymentOrder is an additive side table paired 1:1 with TopUp (via TradeNo / order_number).
// It freezes quoted USD cents, promised quota, environment, account/terminal pin, and masked card/3DS audit metadata.
type OceanpaymentOrder struct {
	Id                int     `json:"id" gorm:"primaryKey"`
	TradeNo           string  `json:"trade_no" gorm:"type:varchar(50);uniqueIndex;not null"`
	UserId            int     `json:"user_id" gorm:"index;uniqueIndex:idx_op_user_attempt;not null"`
	AttemptKey        *string `json:"attempt_key,omitempty" gorm:"type:varchar(96);uniqueIndex:idx_op_user_attempt"`
	Environment       string  `json:"environment" gorm:"type:varchar(16);index;not null"`
	Account           string  `json:"account" gorm:"type:varchar(32);not null;default:''"`
	Terminal          string  `json:"terminal" gorm:"type:varchar(32);not null;default:''"`
	Currency          string  `json:"currency" gorm:"type:varchar(8);not null;default:'USD'"`
	FaceAmountUSD     int64   `json:"face_amount_usd" gorm:"column:face_amount_usd;not null"`
	QuotedAmountCents int64   `json:"quoted_amount_cents" gorm:"column:quoted_amount_cents;not null"`
	PromisedQuota     int     `json:"promised_quota" gorm:"column:promised_quota;not null"`
	PaymentId         *string `json:"payment_id,omitempty" gorm:"column:payment_id;type:varchar(64);uniqueIndex"`
	PayUrl            string  `json:"pay_url,omitempty" gorm:"column:pay_url;type:varchar(1024);not null;default:''"`
	PaymentStatus     string  `json:"payment_status" gorm:"type:varchar(16);not null;default:''"`
	PaymentAuthType   string  `json:"payment_auth_type" gorm:"type:varchar(16);not null;default:''"`
	PaymentDetails    string  `json:"payment_details,omitempty" gorm:"type:varchar(255);not null;default:''"`
	PaymentRisk       string  `json:"payment_risk,omitempty" gorm:"type:varchar(255);not null;default:''"`
	CardNumber        string  `json:"card_number,omitempty" gorm:"type:varchar(32);index;not null;default:''"`
	CardType          string  `json:"card_type,omitempty" gorm:"type:varchar(32);not null;default:''"`
	CardCountry       string  `json:"card_country,omitempty" gorm:"type:varchar(8);not null;default:''"`
	PaymentCountry    string  `json:"payment_country,omitempty" gorm:"type:varchar(8);not null;default:''"`
	BillingName       string  `json:"billing_name,omitempty" gorm:"type:varchar(128);not null;default:''"`
	BillingEmail      string  `json:"billing_email,omitempty" gorm:"type:varchar(128);not null;default:''"`
	BillingCountry    string  `json:"billing_country,omitempty" gorm:"type:varchar(8);not null;default:''"`
	ClientIp          string  `json:"client_ip,omitempty" gorm:"type:varchar(64);index;not null;default:''"`
	RefundedCents     int64   `json:"refunded_cents" gorm:"not null;default:0"`
	RecoveredQuota    int     `json:"recovered_quota" gorm:"not null;default:0"`
	UnrecoveredQuota  int     `json:"unrecovered_quota" gorm:"not null;default:0"`
	DisputeId         string  `json:"dispute_id,omitempty" gorm:"type:varchar(64);not null;default:''"`
	DisputeStatus     string  `json:"dispute_status,omitempty" gorm:"type:varchar(32);not null;default:''"`
	RiskReason        string  `json:"risk_reason,omitempty" gorm:"type:varchar(255);not null;default:''"`
	Credited          bool    `json:"credited" gorm:"index;not null;default:false"`
	Status            string  `json:"status" gorm:"type:varchar(32);index;not null;default:'creating'"`
	LastError         string  `json:"last_error,omitempty" gorm:"type:varchar(255);not null;default:''"`
	CreateTime        int64   `json:"create_time" gorm:"index;not null"`
	UpdateTime        int64   `json:"update_time" gorm:"not null"`
}

func (OceanpaymentOrder) TableName() string {
	return "oceanpayment_orders"
}

// OceanpaymentWebhookEvent records verified webhook event keys for strict idempotent deduplication.
type OceanpaymentWebhookEvent struct {
	Id          int    `json:"id" gorm:"primaryKey"`
	EventKey    string `json:"event_key" gorm:"type:varchar(160);uniqueIndex;not null"`
	NoticeType  string `json:"notice_type" gorm:"type:varchar(64);not null"`
	Environment string `json:"environment" gorm:"type:varchar(16);not null"`
	OrderNumber string `json:"order_number" gorm:"type:varchar(64);index;not null;default:''"`
	PaymentId   string `json:"payment_id" gorm:"type:varchar(64);not null;default:''"`
	Status      string `json:"status" gorm:"type:varchar(32);not null;default:'processing'"`
	Summary     string `json:"summary" gorm:"type:varchar(255);not null;default:''"`
	CreateTime  int64  `json:"create_time" gorm:"index;not null"`
	UpdateTime  int64  `json:"update_time" gorm:"not null"`
}

func (OceanpaymentWebhookEvent) TableName() string {
	return "oceanpayment_webhook_events"
}

// OceanpaymentAdjustment tracks deduplicated refunds, partial refunds, chargebacks, fraud, and retrieval notices.
type OceanpaymentAdjustment struct {
	Id               int    `json:"id" gorm:"primaryKey"`
	AdjustmentKey    string `json:"adjustment_key" gorm:"type:varchar(160);uniqueIndex;not null"`
	TradeNo          string `json:"trade_no" gorm:"type:varchar(50);index;not null"`
	UserId           int    `json:"user_id" gorm:"index;not null"`
	Environment      string `json:"environment" gorm:"type:varchar(16);not null"`
	Account          string `json:"account" gorm:"type:varchar(32);not null;default:''"`
	PaymentId        string `json:"payment_id" gorm:"type:varchar(64);index;not null;default:''"`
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

func (OceanpaymentAdjustment) TableName() string {
	return "oceanpayment_adjustments"
}

// OceanpaymentReserveParams holds risk inputs checked atomically before creating an Oceanpayment order intent.
type OceanpaymentReserveParams struct {
	Intent               *OceanpaymentOrder
	TopUp                *TopUp
	RiskConfig           setting.PayPalConfigSnapshot
	ClientIP             string
	BillingEmail         string
	BillingCountry       string
	IsDisposableEmailFn  func(string) bool
}

// OceanpaymentRiskReject describes a deterministic automated pre-order risk denial.
type OceanpaymentRiskReject struct {
	Code      string
	Message   string
	TierState *PayPalTrustTierSnapshot
}

// ReserveAndCreateOceanpaymentOrderIntent atomically enforces all shared tiered anti-fraud rules
// (acquiring the shared per-user PostgreSQL advisory lock 'pp_user:<uid>'), prevents multi-tab
// spend-cap bursts by counting active unpaid pending Oceanpayment checkouts, and inserts both
// TopUp and OceanpaymentOrder BEFORE calling Oceanpayment's sendTrade API.
func ReserveAndCreateOceanpaymentOrderIntent(p OceanpaymentReserveParams) (existing *OceanpaymentOrder, reused bool, reject *OceanpaymentRiskReject, err error) {
	if p.Intent == nil || p.TopUp == nil || p.Intent.TradeNo == "" || p.Intent.UserId <= 0 {
		return nil, false, nil, errors.New("invalid oceanpayment order intent")
	}

	err = DB.Transaction(func(tx *gorm.DB) error {
		// Serialize cross-channel (PayPal + Oceanpayment) order creation per user on Postgres.
		if tx.Dialector != nil && tx.Dialector.Name() == "postgres" {
			if aErr := tx.Exec("SELECT pg_advisory_xact_lock(hashtext(?))", fmt.Sprintf("pp_user:%d", p.Intent.UserId)).Error; aErr != nil {
				return aErr
			}
		}

		// Idempotent attempt_key reuse check (strictly allow reuse only for pending with pay_url or creating after risk check)
		var reuseCreating *OceanpaymentOrder
		if p.Intent.AttemptKey != nil && *p.Intent.AttemptKey != "" {
			var found OceanpaymentOrder
			qErr := lockForUpdate(tx).
				Where("user_id = ? AND attempt_key = ?", p.Intent.UserId, *p.Intent.AttemptKey).
				First(&found).Error
			if qErr == nil {
				if found.FaceAmountUSD != p.Intent.FaceAmountUSD ||
					found.QuotedAmountCents != p.Intent.QuotedAmountCents ||
					found.Currency != p.Intent.Currency ||
					found.Environment != p.Intent.Environment ||
					found.Account != p.Intent.Account ||
					found.Terminal != p.Intent.Terminal {
					return ErrOceanpaymentAttemptConflict
				}
				if found.Status != OceanpaymentOrderStatusCreating && found.Status != OceanpaymentOrderStatusPending {
					return ErrOceanpaymentAttemptConflict
				}
				if found.Status == OceanpaymentOrderStatusPending && found.PayUrl != "" {
					existing = &found
					reused = true
					return nil
				}
				// Unbound 'creating' row: must still pass all risk/OFAC gates below before reusing
				reuseCreating = &found
			} else if !errors.Is(qErr, gorm.ErrRecordNotFound) {
				return qErr
			}
		}

		// Evaluate shared cross-channel trust tier and anti-fraud gates inside the locked transaction
		tierState, tErr := computePayPalTrustTierTx(tx, p.Intent.UserId, p.Intent.Environment, p.ClientIP, p.RiskConfig)
		if tErr != nil {
			return tErr
		}
		if p.RiskConfig.RiskEnabled {
			if tierState.UserStatus != common.UserStatusEnabled {
				reject = &OceanpaymentRiskReject{
					Code:      "user_disabled",
					Message:   "This account is currently restricted from making credit card payments.",
					TierState: tierState,
				}
				return nil
			}
			if tierState.UserRole < common.RoleAdminUser {
				if tierState.PriorDisputes > 0 {
					reject = &OceanpaymentRiskReject{
						Code:      "prior_dispute_history",
						Message:   "Credit card payments are disabled on accounts with an open or historical payment dispute.",
						TierState: tierState,
					}
					return nil
				}
				if kind, _, bErr := checkPayPalBlacklistTx(tx, "", p.BillingEmail, tierState.UserEmail, p.ClientIP); bErr != nil {
					return bErr
				} else if kind != "" {
					reject = &OceanpaymentRiskReject{
						Code:      "blacklisted_" + kind,
						Message:   "This payment request was declined by automated security controls. Please contact support if you believe this is an error.",
						TierState: tierState,
					}
					return nil
				}
				if tierState.Tier == 0 && p.IsDisposableEmailFn != nil && (p.IsDisposableEmailFn(tierState.UserEmail) || p.IsDisposableEmailFn(p.BillingEmail)) {
					reject = &OceanpaymentRiskReject{
						Code:      "disposable_email_blocked",
						Message:   "Disposable or temporary email addresses are not permitted for credit card top-ups. Please use a permanent developer or business email.",
						TierState: tierState,
					}
					return nil
				}
			}
			if isCountryInCSV(p.BillingCountry, p.RiskConfig.RiskBlockedCountries) {
				reject = &OceanpaymentRiskReject{
					Code:      "sanctioned_country_" + strings.ToUpper(strings.TrimSpace(p.BillingCountry)),
					Message:   "Payments from this billing country/region are not supported due to compliance restrictions.",
					TierState: tierState,
				}
				return nil
			}

			amountUSD := p.Intent.FaceAmountUSD
			if amountUSD > tierState.SingleMaxUSD {
				reject = &OceanpaymentRiskReject{
					Code: "tier_single_limit_exceeded",
					Message: fmt.Sprintf(
						"For account security, your current single top-up limit is $%d USD (24h limit: $%d USD). Higher limits unlock automatically after 7 days of verified usage.",
						tierState.SingleMaxUSD, tierState.DailyMaxUSD,
					),
					TierState: tierState,
				}
				return nil
			}
			effective24h := tierState.Settled24hUSD + tierState.ActiveOceanpaymentPendingUSD
			// Exclude self when retrying an existing unbound 'creating' row
			if reuseCreating != nil && effective24h >= reuseCreating.FaceAmountUSD {
				effective24h -= reuseCreating.FaceAmountUSD
			}
			if effective24h+amountUSD > tierState.DailyMaxUSD {
				if tierState.ActiveOceanpaymentPendingUSD > 0 && tierState.Settled24hUSD+amountUSD <= tierState.DailyMaxUSD {
					reject = &OceanpaymentRiskReject{
						Code:      "pending_checkout_reservation",
						Message:   "You already have a recent unfinished credit card checkout in progress. Please complete it or wait before starting a new order.",
						TierState: tierState,
					}
				} else {
					reject = &OceanpaymentRiskReject{
						Code: "tier_daily_limit_exceeded",
						Message: fmt.Sprintf(
							"This top-up would exceed your 24-hour payment limit of $%d USD (remaining today: $%d USD). Higher limits unlock automatically after 7 days of verified usage.",
							tierState.DailyMaxUSD, tierState.DailyRemainingUSD,
						),
						TierState: tierState,
					}
				}
				return nil
			}
			effective7d := tierState.Settled7dUSD + tierState.ActiveOceanpaymentPendingUSD
			if reuseCreating != nil && effective7d >= reuseCreating.FaceAmountUSD {
				effective7d -= reuseCreating.FaceAmountUSD
			}
			if effective7d+amountUSD > tierState.WeeklyMaxUSD {
				if tierState.ActiveOceanpaymentPendingUSD > 0 && tierState.Settled7dUSD+amountUSD <= tierState.WeeklyMaxUSD {
					reject = &OceanpaymentRiskReject{
						Code:      "pending_checkout_reservation",
						Message:   "You already have a recent unfinished credit card checkout in progress. Please complete it or wait before starting a new order.",
						TierState: tierState,
					}
				} else {
					reject = &OceanpaymentRiskReject{
						Code: "tier_weekly_limit_exceeded",
						Message: fmt.Sprintf(
							"This top-up would exceed your 7-day payment limit of $%d USD (remaining this week: $%d USD).",
							tierState.WeeklyMaxUSD, tierState.WeeklyRemainingUSD,
						),
						TierState: tierState,
					}
				}
				return nil
			}

			if tierState.UserRole < common.RoleAdminUser {
				if p.RiskConfig.RiskMaxPendingPerHour > 0 && tierState.PendingLastHour >= int64(p.RiskConfig.RiskMaxPendingPerHour) {
					reject = &OceanpaymentRiskReject{
						Code:      "velocity_user_hourly_limit",
						Message:   "Too many unfinished checkout attempts in the last hour. Please complete an existing order or try again later.",
						TierState: tierState,
					}
					return nil
				}
				if p.RiskConfig.RiskMaxDeclined24h > 0 && tierState.DeclinedLast24h >= int64(p.RiskConfig.RiskMaxDeclined24h) {
					reject = &OceanpaymentRiskReject{
						Code:      "velocity_declined_cooldown",
						Message:   "Card checkout is temporarily paused for 24 hours due to multiple unsuccessful attempts.",
						TierState: tierState,
					}
					return nil
				}
				if p.RiskConfig.RiskMaxOrdersPerIP10m > 0 && tierState.IPOrdersLast10m >= int64(p.RiskConfig.RiskMaxOrdersPerIP10m) {
					reject = &OceanpaymentRiskReject{
						Code:      "velocity_ip_limit",
						Message:   "Too many payment attempts from this network. Please wait a few minutes and try again.",
						TierState: tierState,
					}
					return nil
				}
			}
		}

		if reuseCreating != nil {
			existing = reuseCreating
			reused = true
			return nil
		}

		if err := tx.Create(p.TopUp).Error; err != nil {
			return err
		}
		if err := tx.Create(p.Intent).Error; err != nil {
			return err
		}
		existing = p.Intent
		return nil
	})
	if err != nil {
		return nil, false, nil, err
	}
	return existing, reused, reject, nil
}

// BindOceanpaymentRemoteOrder binds the returned payment_id and pay_url onto an existing local OceanpaymentOrder once.
func BindOceanpaymentRemoteOrder(tradeNo, env, paymentID, payURL string) (*OceanpaymentOrder, error) {
	if tradeNo == "" || payURL == "" {
		return nil, errors.New("tradeNo and payURL are required")
	}
	paymentID = strings.TrimSpace(paymentID)
	payURL = strings.TrimSpace(payURL)

	var updated OceanpaymentOrder
	err := DB.Transaction(func(tx *gorm.DB) error {
		if err := lockForUpdate(tx).Where("trade_no = ?", tradeNo).First(&updated).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrOceanpaymentOrderNotFound
			}
			return err
		}
		if updated.Environment != env {
			return ErrOceanpaymentEnvMismatch
		}
		if updated.Credited ||
			updated.Status == OceanpaymentOrderStatusCredited ||
			updated.Status == OceanpaymentOrderStatusFundedUncredited ||
			updated.Status == OceanpaymentOrderStatusBlocked ||
			updated.Status == OceanpaymentOrderStatusFailed {
			return ErrOceanpaymentBindConflict
		}
		if paymentID != "" {
			if updated.PaymentId != nil && *updated.PaymentId != "" && *updated.PaymentId != paymentID {
				updated.Status = OceanpaymentOrderStatusReview
				updated.LastError = "conflicting payment_id returned on retry"
				updated.UpdateTime = common.GetTimestamp()
				_ = tx.Save(&updated).Error
				return ErrOceanpaymentBindConflict
			}
			pid := paymentID
			updated.PaymentId = &pid
		}
		updated.PayUrl = payURL
		if updated.Status == OceanpaymentOrderStatusCreating {
			updated.Status = OceanpaymentOrderStatusPending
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

// RecordOceanpaymentCreateError records a sendTrade failure without falsely failing ambiguous network errors.
func RecordOceanpaymentCreateError(tradeNo, errMsg string, markFailed bool) {
	now := common.GetTimestamp()
	if len(errMsg) > 250 {
		errMsg = errMsg[:250]
	}
	_ = DB.Transaction(func(tx *gorm.DB) error {
		var order OceanpaymentOrder
		if err := lockForUpdate(tx).Where("trade_no = ?", tradeNo).First(&order).Error; err != nil {
			return err
		}
		if order.Credited || (order.PaymentId != nil && *order.PaymentId != "") {
			return nil
		}
		order.LastError = errMsg
		order.UpdateTime = now
		if markFailed && order.Status == OceanpaymentOrderStatusCreating {
			order.Status = OceanpaymentOrderStatusFailed
			_ = tx.Model(&TopUp{}).
				Where("trade_no = ? AND payment_provider = ? AND status = ?", tradeNo, PaymentProviderOceanpayment, common.TopUpStatusPending).
				Update("status", common.TopUpStatusFailed).Error
		}
		return tx.Save(&order).Error
	})
}

func GetOceanpaymentOrderForUser(userId int, tradeNo string) (*OceanpaymentOrder, error) {
	if userId <= 0 || strings.TrimSpace(tradeNo) == "" {
		return nil, ErrOceanpaymentOrderNotFound
	}
	var order OceanpaymentOrder
	if err := DB.Where("user_id = ? AND trade_no = ?", userId, strings.TrimSpace(tradeNo)).First(&order).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrOceanpaymentOrderNotFound
		}
		return nil, err
	}
	return &order, nil
}

func GetOceanpaymentOrderByTradeNo(tradeNo string) (*OceanpaymentOrder, error) {
	if strings.TrimSpace(tradeNo) == "" {
		return nil, ErrOceanpaymentOrderNotFound
	}
	var order OceanpaymentOrder
	if err := DB.Where("trade_no = ?", strings.TrimSpace(tradeNo)).First(&order).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrOceanpaymentOrderNotFound
		}
		return nil, err
	}
	return &order, nil
}

// OceanpaymentSettleParams carries verified settlement facts from an Oceanpayment webhook or Order Query response.
type OceanpaymentSettleParams struct {
	TradeNo         string
	Environment     string
	Account         string
	Terminal        string
	Currency        string
	PaidCents       int64
	PaymentID       string
	PaymentAuthType string
	PaymentDetails  string
	PaymentRisk     string
	CardNumber      string // Masked card number ONLY (e.g. 411111***1111)
	CardType        string
	CardCountry     string
	PaymentCountry  string
	CallerIP        string
	RiskConfig      setting.PayPalConfigSnapshot
}

// SettleOceanpaymentOrder atomically validates binding + exact cents + currency + account/terminal + post-payment
// sanctions/blacklist safety, and credits wallet quota at most once.
// Per Oceanpayment spec, an order that earlier received a failure notification can subsequently succeed, so
// non-credited 'failed' rows are still eligible for settlement when signed payment_status=1 arrives.
func SettleOceanpaymentOrder(p OceanpaymentSettleParams) (alreadyDone bool, creditedQuota int, riskHeldReason string, err error) {
	tradeNo := strings.TrimSpace(p.TradeNo)
	paymentID := strings.TrimSpace(p.PaymentID)
	if tradeNo == "" || paymentID == "" {
		return false, 0, "", errors.New("missing settlement identifiers")
	}

	var (
		userId              int
		payMoney            float64
		payMethodLabel      = "Oceanpayment (Card)"
		now                 = common.GetTimestamp()
		fundedUncreditedErr error
	)

	txErr := DB.Transaction(func(tx *gorm.DB) error {
		// Pre-fetch user_id to acquire the shared per-user Postgres advisory lock BEFORE row locks
		var meta struct {
			UserId int
		}
		if qErr := tx.Model(&OceanpaymentOrder{}).Select("user_id").Where("trade_no = ?", tradeNo).First(&meta).Error; qErr != nil {
			if errors.Is(qErr, gorm.ErrRecordNotFound) {
				return ErrOceanpaymentOrderNotFound
			}
			return qErr
		}
		if tx.Dialector != nil && tx.Dialector.Name() == "postgres" {
			if aErr := tx.Exec("SELECT pg_advisory_xact_lock(hashtext(?))", fmt.Sprintf("pp_user:%d", meta.UserId)).Error; aErr != nil {
				return aErr
			}
		}

		var order OceanpaymentOrder
		if err := lockForUpdate(tx).Where("trade_no = ?", tradeNo).First(&order).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrOceanpaymentOrderNotFound
			}
			return err
		}
		if order.Environment != p.Environment {
			return ErrOceanpaymentEnvMismatch
		}
		// Fail closed on account/terminal mismatch (never allow empty p.Account/p.Terminal to bypass pin)
		if order.Account != "" && strings.TrimSpace(p.Account) != order.Account {
			return ErrOceanpaymentAccountMismatch
		}
		if order.Terminal != "" && strings.TrimSpace(p.Terminal) != order.Terminal {
			return ErrOceanpaymentAccountMismatch
		}
		if !strings.EqualFold(order.Currency, strings.TrimSpace(p.Currency)) {
			return ErrOceanpaymentCurrencyMismatch
		}
		if order.QuotedAmountCents != p.PaidCents {
			return ErrOceanpaymentAmountMismatch
		}
		if order.PromisedQuota <= 0 {
			return ErrInvalidTopUpQuota
		}

		// Sanitize incoming card / 3DS / risk metadata helper
		applyMeta := func() {
			if v := strings.TrimSpace(p.PaymentAuthType); v != "" && order.PaymentAuthType == "" {
				order.PaymentAuthType = v
			}
			if v := strings.TrimSpace(p.PaymentDetails); v != "" {
				if len(v) > 250 {
					v = v[:250]
				}
				order.PaymentDetails = v
			}
			if v := strings.TrimSpace(p.PaymentRisk); v != "" {
				if len(v) > 250 {
					v = v[:250]
				}
				order.PaymentRisk = v
			}
			if v := sanitizeCardMask(p.CardNumber); v != "" && order.CardNumber == "" {
				order.CardNumber = v
			}
			if v := strings.TrimSpace(p.CardType); v != "" && order.CardType == "" {
				if len(v) > 32 {
					v = v[:32]
				}
				order.CardType = v
			}
			if v := strings.ToUpper(strings.TrimSpace(p.CardCountry)); v != "" && order.CardCountry == "" {
				if len(v) > 8 {
					v = v[:8]
				}
				order.CardCountry = v
			}
			if v := strings.ToUpper(strings.TrimSpace(p.PaymentCountry)); v != "" && order.PaymentCountry == "" {
				if len(v) > 8 {
					v = v[:8]
				}
				order.PaymentCountry = v
			}
		}

		// Idempotent replay check (backfill any empty metadata if previously settled via query)
		if order.Credited {
			if order.PaymentId != nil && *order.PaymentId == paymentID {
				prevCard, prevCC, prevAuth := order.CardNumber, order.CardCountry, order.PaymentAuthType
				applyMeta()
				if order.CardNumber != prevCard || order.CardCountry != prevCC || order.PaymentAuthType != prevAuth {
					order.UpdateTime = now
					_ = tx.Save(&order).Error
				}
				alreadyDone = true
				creditedQuota = order.PromisedQuota
				userId = order.UserId
				return nil
			}
			return ErrOceanpaymentPaymentIDConflict
		}

		// Never bypass a previously risk-held / funded_uncredited row on replay
		if order.Status == OceanpaymentOrderStatusFundedUncredited {
			applyMeta()
			order.UpdateTime = now
			_ = tx.Save(&order).Error
			riskHeldReason = order.RiskReason
			if riskHeldReason == "" {
				riskHeldReason = "already_funded_uncredited"
			}
			return nil
		}

		var topUp TopUp
		if err := lockForUpdate(tx).Where("trade_no = ?", tradeNo).First(&topUp).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrTopUpNotFound
			}
			return err
		}
		if topUp.PaymentProvider != PaymentProviderOceanpayment {
			return ErrPaymentMethodMismatch
		}
		if topUp.Status == common.TopUpStatusSuccess {
			return ErrOceanpaymentPaymentIDConflict
		}

		// Ensure this payment_id has not been bound to any other order
		var otherCount int64
		if err := tx.Model(&OceanpaymentOrder{}).
			Where("payment_id = ? AND trade_no <> ?", paymentID, tradeNo).
			Count(&otherCount).Error; err != nil {
			return err
		}
		if otherCount > 0 {
			return ErrOceanpaymentPaymentIDConflict
		}

		// Persist verified card / 3DS / risk metadata
		pid := paymentID
		order.PaymentId = &pid
		order.PaymentStatus = "1"
		if v := strings.TrimSpace(p.PaymentAuthType); v != "" {
			order.PaymentAuthType = v
		}
		applyMeta()

		// P0-4: NEVER auto-credit uncaptured pre-authorizations (payment_authType 1=non-3D pre-auth, 3=3D pre-auth)
		authType := strings.TrimSpace(order.PaymentAuthType)
		if authType == "1" || authType == "3" {
			order.Status = OceanpaymentOrderStatusReview
			order.RiskReason = "uncaptured_preauth_type_" + authType
			order.LastError = "pre-authorization transaction not auto-credited; requires capture confirmation"
			order.UpdateTime = now
			if sErr := tx.Save(&order).Error; sErr != nil {
				return sErr
			}
			riskHeldReason = order.RiskReason
			return nil
		}

		// Post-payment hard safety gate (do NOT grant compute quota to banned user, sanctioned countries,
		// blacklisted email/ip/card_mask, card smurfing, or bypassed rolling tier caps)
		if p.RiskConfig.RiskEnabled {
			tierState, tErr := computePayPalTrustTierTx(tx, order.UserId, p.Environment, order.ClientIp, p.RiskConfig)
			if tErr != nil {
				return tErr
			}
			holdReason := ""
			if tierState.UserStatus != common.UserStatusEnabled {
				holdReason = "user_disabled_at_settlement"
			} else if isCountryInCSV(order.CardCountry, p.RiskConfig.RiskBlockedCountries) {
				holdReason = "sanctioned_card_country_" + order.CardCountry
			} else if isCountryInCSV(order.PaymentCountry, p.RiskConfig.RiskBlockedCountries) {
				holdReason = "sanctioned_payment_country_" + order.PaymentCountry
			} else if isCountryInCSV(order.BillingCountry, p.RiskConfig.RiskBlockedCountries) {
				holdReason = "sanctioned_billing_country_" + order.BillingCountry
			} else if tierState.UserRole < common.RoleAdminUser {
				// P0-3: Always check ALL blacklist kinds (email, billing_email, card_mask, client_ip) and hold on ANY match
				if kind, _, bErr := checkPayPalBlacklistWithCardTx(tx, "", order.BillingEmail, tierState.UserEmail, order.CardNumber, order.ClientIp); bErr != nil {
					return bErr
				} else if kind != "" {
					holdReason = "blacklisted_" + kind
				} else if order.CardNumber != "" && p.RiskConfig.RiskMaxAccountsPerPayer > 0 {
					// P1-7: Cross-account card smurfing cap
					otherUsers, cErr := countDistinctOtherUsersForOceanpaymentCardTx(tx, p.Environment, order.CardNumber, order.UserId)
					if cErr != nil {
						return cErr
					}
					if otherUsers >= int64(p.RiskConfig.RiskMaxAccountsPerPayer) {
						holdReason = fmt.Sprintf("card_multi_account_limit_%d", p.RiskConfig.RiskMaxAccountsPerPayer)
					}
				}
				// P0-5: Defense-in-depth rolling 24h & 7d tier cap verification at settlement
				if holdReason == "" {
					if tierState.Settled24hUSD+order.FaceAmountUSD > tierState.DailyMaxUSD {
						holdReason = fmt.Sprintf("tier%d_daily_limit_%d_at_settlement", tierState.Tier, tierState.DailyMaxUSD)
					} else if tierState.Settled7dUSD+order.FaceAmountUSD > tierState.WeeklyMaxUSD {
						holdReason = fmt.Sprintf("tier%d_weekly_limit_%d_at_settlement", tierState.Tier, tierState.WeeklyMaxUSD)
					}
				}
			}
			if holdReason != "" {
				riskHeldReason = holdReason
				order.Status = OceanpaymentOrderStatusFundedUncredited
				order.RiskReason = holdReason
				order.LastError = "payment settled at gateway but held by automated risk controls: " + holdReason
				order.UpdateTime = now
				return tx.Save(&order).Error
			}
		}

		if err := creditTopUpQuota(tx, order.UserId, order.PromisedQuota, nil); err != nil {
			// P1-5: Only permanent domain errors become funded_uncredited; transient DB/deadlock errors propagate for HTTP 500 retry.
			if errors.Is(err, ErrTopUpQuotaLimitExceeded) || errors.Is(err, ErrInvalidTopUpQuota) || errors.Is(err, gorm.ErrRecordNotFound) {
				fundedUncreditedErr = err
			}
			return err
		}

		order.Credited = true
		order.Status = OceanpaymentOrderStatusCredited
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
		switch topUp.PaymentMethod {
		case PaymentMethodOceanpaymentApplePay:
			payMethodLabel = "Oceanpayment (Apple Pay)"
		case PaymentMethodOceanpaymentGooglePay:
			payMethodLabel = "Oceanpayment (Google Pay)"
		default:
			payMethodLabel = "Oceanpayment (Card)"
		}
		return nil
	})

	if txErr != nil {
		if fundedUncreditedErr != nil {
			_ = DB.Transaction(func(tx *gorm.DB) error {
				var order OceanpaymentOrder
				if err := lockForUpdate(tx).Where("trade_no = ?", tradeNo).First(&order).Error; err != nil {
					return err
				}
				if order.Credited {
					return nil
				}
				pid := paymentID
				order.PaymentId = &pid
				order.PaymentStatus = "1"
				if v := strings.TrimSpace(p.PaymentAuthType); v != "" {
					order.PaymentAuthType = v
				}
				if v := sanitizeCardMask(p.CardNumber); v != "" {
					order.CardNumber = v
				}
				if v := strings.TrimSpace(p.CardType); v != "" {
					order.CardType = v
				}
				if v := strings.ToUpper(strings.TrimSpace(p.CardCountry)); v != "" {
					order.CardCountry = v
				}
				order.Status = OceanpaymentOrderStatusFundedUncredited
				errStr := fmt.Sprintf("paid but uncredited: %s", fundedUncreditedErr.Error())
				if len(errStr) > 250 {
					errStr = errStr[:250]
				}
				order.LastError = errStr
				order.UpdateTime = common.GetTimestamp()
				return tx.Save(&order).Error
			})
			return false, 0, "", fmt.Errorf("%w: %v", ErrOceanpaymentFundedUncredited, fundedUncreditedErr)
		}
		return false, 0, "", txErr
	}

	if riskHeldReason != "" {
		if strings.HasPrefix(riskHeldReason, "uncaptured_preauth_type_") {
			return false, 0, riskHeldReason, ErrOceanpaymentPreAuthHold
		}
		return false, 0, riskHeldReason, ErrOceanpaymentRiskHeld
	}
	if alreadyDone {
		return true, creditedQuota, "", nil
	}

	syncCreditUserQuotaCache(userId, creditedQuota, common.LogText("oceanpayment topup"))
	RecordTopupLog(
		userId,
		common.NewMessage(
			"{{provider}} top-up succeeded, amount added: {{quota}}, payment amount: {{amount}}",
			map[string]any{
				"provider": payMethodLabel,
				"quota":    logger.FormatQuota(creditedQuota),
				"amount":   fmt.Sprintf("$%.2f USD", payMoney),
			},
		),
		p.CallerIP,
		PaymentMethodOceanpayment,
		PaymentProviderOceanpayment,
	)
	return false, creditedQuota, "", nil
}

// MarkOceanpaymentOrderProcessing records a pending/pre-auth status (-1) without crediting wallet quota.
func MarkOceanpaymentOrderProcessing(env, account, terminal, tradeNo, paymentID, authType, details, risk, cardNum, cardType, cardCountry, paymentCountry string) error {
	now := common.GetTimestamp()
	if len(details) > 250 {
		details = details[:250]
	}
	if len(risk) > 250 {
		risk = risk[:250]
	}
	return DB.Transaction(func(tx *gorm.DB) error {
		var order OceanpaymentOrder
		if err := lockForUpdate(tx).Where("trade_no = ?", tradeNo).First(&order).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrOceanpaymentOrderNotFound
			}
			return err
		}
		if order.Environment != env {
			return ErrOceanpaymentEnvMismatch
		}
		if (order.Account != "" && strings.TrimSpace(account) != order.Account) ||
			(order.Terminal != "" && strings.TrimSpace(terminal) != order.Terminal) {
			return ErrOceanpaymentAccountMismatch
		}
		if order.Credited ||
			order.Status == OceanpaymentOrderStatusFundedUncredited ||
			order.Status == OceanpaymentOrderStatusBlocked ||
			order.Status == OceanpaymentOrderStatusReview {
			return nil
		}
		if pid := strings.TrimSpace(paymentID); pid != "" {
			var otherCount int64
			if err := tx.Model(&OceanpaymentOrder{}).Where("payment_id = ? AND trade_no <> ?", pid, tradeNo).Count(&otherCount).Error; err != nil {
				return err
			}
			if otherCount > 0 {
				return ErrOceanpaymentPaymentIDConflict
			}
			if order.PaymentId == nil || *order.PaymentId == "" {
				order.PaymentId = &pid
			}
		}
		order.PaymentStatus = "-1"
		if authType != "" {
			order.PaymentAuthType = strings.TrimSpace(authType)
		}
		if details != "" {
			order.PaymentDetails = details
		}
		if risk != "" {
			order.PaymentRisk = risk
		}
		if v := sanitizeCardMask(cardNum); v != "" {
			order.CardNumber = v
		}
		if cardType != "" {
			order.CardType = strings.TrimSpace(cardType)
		}
		if cardCountry != "" {
			order.CardCountry = strings.ToUpper(strings.TrimSpace(cardCountry))
		}
		if paymentCountry != "" {
			order.PaymentCountry = strings.ToUpper(strings.TrimSpace(paymentCountry))
		}
		order.Status = OceanpaymentOrderStatusProcessing
		order.UpdateTime = now
		if err := tx.Save(&order).Error; err != nil {
			return err
		}
		// Keep TopUp consistent if processing superseded an earlier failed notice
		return tx.Model(&TopUp{}).
			Where("trade_no = ? AND payment_provider = ? AND status = ?", tradeNo, PaymentProviderOceanpayment, common.TopUpStatusFailed).
			Update("status", common.TopUpStatusPending).Error
	})
}

// MarkOceanpaymentOrderFailed transitions a non-credited Oceanpayment order to failed without ever overwriting terminal states.
func MarkOceanpaymentOrderFailed(env, account, terminal, tradeNo, paymentID, authType, details, risk, cardNum, cardType, cardCountry, paymentCountry string) error {
	now := common.GetTimestamp()
	if len(details) > 250 {
		details = details[:250]
	}
	if len(risk) > 250 {
		risk = risk[:250]
	}
	return DB.Transaction(func(tx *gorm.DB) error {
		var order OceanpaymentOrder
		if err := lockForUpdate(tx).Where("trade_no = ?", tradeNo).First(&order).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrOceanpaymentOrderNotFound
			}
			return err
		}
		if order.Environment != env {
			return ErrOceanpaymentEnvMismatch
		}
		if (order.Account != "" && strings.TrimSpace(account) != order.Account) ||
			(order.Terminal != "" && strings.TrimSpace(terminal) != order.Terminal) {
			return ErrOceanpaymentAccountMismatch
		}
		if order.Credited ||
			order.Status == OceanpaymentOrderStatusFundedUncredited ||
			order.Status == OceanpaymentOrderStatusBlocked ||
			order.Status == OceanpaymentOrderStatusReview {
			return nil
		}
		if pid := strings.TrimSpace(paymentID); pid != "" {
			var otherCount int64
			if err := tx.Model(&OceanpaymentOrder{}).Where("payment_id = ? AND trade_no <> ?", pid, tradeNo).Count(&otherCount).Error; err != nil {
				return err
			}
			if otherCount > 0 {
				return ErrOceanpaymentPaymentIDConflict
			}
			if order.PaymentId == nil || *order.PaymentId == "" {
				order.PaymentId = &pid
			}
		}
		order.PaymentStatus = "0"
		if authType != "" {
			order.PaymentAuthType = strings.TrimSpace(authType)
		}
		if details != "" {
			order.PaymentDetails = details
			order.LastError = details
		}
		if risk != "" {
			order.PaymentRisk = risk
		}
		if v := sanitizeCardMask(cardNum); v != "" {
			order.CardNumber = v
		}
		if cardType != "" {
			order.CardType = strings.TrimSpace(cardType)
		}
		if cardCountry != "" {
			order.CardCountry = strings.ToUpper(strings.TrimSpace(cardCountry))
		}
		if paymentCountry != "" {
			order.PaymentCountry = strings.ToUpper(strings.TrimSpace(paymentCountry))
		}
		order.Status = OceanpaymentOrderStatusFailed
		order.UpdateTime = now
		if err := tx.Save(&order).Error; err != nil {
			return err
		}
		return tx.Model(&TopUp{}).
			Where("trade_no = ? AND payment_provider = ? AND status = ?", tradeNo, PaymentProviderOceanpayment, common.TopUpStatusPending).
			Update("status", common.TopUpStatusFailed).Error
	})
}

// ClaimOceanpaymentWebhookEvent atomically claims a verified Oceanpayment webhook event key for idempotency.
func ClaimOceanpaymentWebhookEvent(eventKey, noticeType, env, orderNumber, paymentID string) (duplicate bool, err error) {
	if strings.TrimSpace(eventKey) == "" {
		return false, errors.New("webhook event_key is required")
	}
	now := common.GetTimestamp()
	rec := &OceanpaymentWebhookEvent{
		EventKey:    eventKey,
		NoticeType:  noticeType,
		Environment: env,
		OrderNumber: orderNumber,
		PaymentId:   paymentID,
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

func FinalizeOceanpaymentWebhookEvent(eventKey, status, summary string) {
	if len(summary) > 250 {
		summary = summary[:250]
	}
	_ = DB.Model(&OceanpaymentWebhookEvent{}).
		Where("event_key = ?", eventKey).
		Updates(map[string]any{
			"status":      status,
			"summary":     summary,
			"update_time": common.GetTimestamp(),
		}).Error
}

func ReleaseOceanpaymentWebhookEvent(eventKey string) {
	_ = DB.Where("event_key = ?", eventKey).Delete(&OceanpaymentWebhookEvent{}).Error
}

// ApplyOceanpaymentAdjustment deduplicates post-payment business notices (refund, partialRefund, chargeBack, fraud,
// highRisk, retrieval, re-presentment, reversal-retrieval, ARN), validates currency, recovers unspent wallet quota
// when deductQuota=true, and updates dispute tracking fields on the OceanpaymentOrder row.
func ApplyOceanpaymentAdjustment(env, account, orderNumber, paymentID, pushID, kind, currency, note string, adjustCents int64, deductQuota, markDispute bool) (duplicate bool, err error) {
	return ApplyOceanpaymentAdjustmentWithStatus(env, account, orderNumber, paymentID, pushID, kind, currency, note, "applied", adjustCents, deductQuota, markDispute)
}

func ApplyOceanpaymentAdjustmentWithStatus(env, account, orderNumber, paymentID, pushID, kind, currency, note, adjStatus string, adjustCents int64, deductQuota, markDispute bool) (duplicate bool, err error) {
	if strings.TrimSpace(pushID) == "" {
		return false, errors.New("push_id is required")
	}
	if adjustCents < 0 {
		return false, errors.New("negative adjustment amount")
	}
	if strings.TrimSpace(adjStatus) == "" {
		adjStatus = "applied"
	}
	normKind := strings.ToLower(strings.TrimSpace(kind))
	adjKey := fmt.Sprintf("%s:%s:%s:%s", env, account, normKind, strings.TrimSpace(pushID))
	now := common.GetTimestamp()

	var (
		userId         int
		deductedQuota  int
		deficitQuota   int
		tradeNo        string
		effectiveCents int64
	)

	txErr := DB.Transaction(func(tx *gorm.DB) error {
		var existing OceanpaymentAdjustment
		if err := tx.Where("adjustment_key = ?", adjKey).First(&existing).Error; err == nil {
			duplicate = true
			return nil
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}

		var order OceanpaymentOrder
		var qErr error
		if strings.TrimSpace(orderNumber) != "" {
			qErr = lockForUpdate(tx).Where("environment = ? AND trade_no = ?", env, strings.TrimSpace(orderNumber)).First(&order).Error
		} else if strings.TrimSpace(paymentID) != "" {
			qErr = lockForUpdate(tx).Where("environment = ? AND payment_id = ?", env, strings.TrimSpace(paymentID)).First(&order).Error
		} else {
			qErr = gorm.ErrRecordNotFound
		}
		if errors.Is(qErr, gorm.ErrRecordNotFound) && strings.TrimSpace(paymentID) != "" && strings.TrimSpace(orderNumber) != "" {
			qErr = lockForUpdate(tx).Where("environment = ? AND payment_id = ?", env, strings.TrimSpace(paymentID)).First(&order).Error
		}
		if qErr != nil {
			if errors.Is(qErr, gorm.ErrRecordNotFound) {
				return ErrOceanpaymentOrderNotFound
			}
			return qErr
		}

		// P0-6: Validate currency matches original order when deducting quota
		if deductQuota && strings.TrimSpace(currency) != "" && !strings.EqualFold(strings.TrimSpace(currency), order.Currency) {
			return ErrOceanpaymentCurrencyMismatch
		}

		tradeNo = order.TradeNo
		userId = order.UserId

		if deductQuota {
			remainingCents := order.QuotedAmountCents - order.RefundedCents
			if remainingCents < 0 {
				remainingCents = 0
			}
			effectiveCents = adjustCents
			if effectiveCents == 0 && (normKind == "refund" || normKind == "chargeback" || normKind == "fraud") {
				effectiveCents = remainingCents
			}
			if effectiveCents > remainingCents {
				effectiveCents = remainingCents
			}
			newRefundedCents := order.RefundedCents + effectiveCents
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
		}

		if markDispute {
			if order.DisputeId == "" {
				order.DisputeId = strings.TrimSpace(pushID)
			}
			order.DisputeStatus = strings.ToUpper(normKind)
		}
		order.UpdateTime = now
		if err := tx.Save(&order).Error; err != nil {
			return err
		}

		if len(note) > 250 {
			note = note[:250]
		}
		resolvedPaymentID := strings.TrimSpace(paymentID)
		if resolvedPaymentID == "" && order.PaymentId != nil {
			resolvedPaymentID = *order.PaymentId
		}
		adj := &OceanpaymentAdjustment{
			AdjustmentKey:    adjKey,
			TradeNo:          order.TradeNo,
			UserId:           order.UserId,
			Environment:      env,
			Account:          order.Account,
			PaymentId:        resolvedPaymentID,
			Kind:             normKind,
			ExternalId:       strings.TrimSpace(pushID),
			Currency:         strings.ToUpper(strings.TrimSpace(currency)),
			AmountCents:      effectiveCents,
			QuotaDelta:       -deductedQuota,
			UnrecoveredQuota: deficitQuota,
			Status:           adjStatus,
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
			common.SysLog(common.LogText("failed to sync oceanpayment %s debit to user quota cache: %s", normKind, err.Error()))
		}
	}
	if deductQuota {
		RecordLog(
			userId,
			LogTypeSystem,
			common.NewMessage(
				"Oceanpayment {{kind}} recorded for trade {{trade_no}} ({{amount}}): recovered {{recovered}}, unrecovered deficit {{deficit}}",
				map[string]any{
					"kind":      normKind,
					"trade_no":  tradeNo,
					"amount":    fmt.Sprintf("$%.2f USD", decimal.New(effectiveCents, -2).InexactFloat64()),
					"recovered": logger.FormatQuota(deductedQuota),
					"deficit":   logger.FormatQuota(deficitQuota),
				},
			),
		)
	}
	return false, nil
}

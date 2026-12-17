/*
Copyright (C) 2023-2026 QuantumNous
Modified 2026-12-16: Hardened automated PayPal anti-fraud models (TTL blacklist, PG advisory + DB-atomic pre-capture reservation, cross-dialect tier queries, fenced auth-cache & session kill switch).

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.
*/
package model

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/setting"
	"gorm.io/gorm"
)

const (
	PayPalBlacklistKindPayerID    = "payer_id"
	PayPalBlacklistKindPayerEmail = "payer_email"
	PayPalBlacklistKindUserEmail  = "user_email"
	PayPalBlacklistKindIP         = "ip"
	PayPalBlacklistKindCardMask   = "card_mask"

	// Default TTL for auto-blacklisted IP entries (14 days) to avoid permanent collateral damage on dynamic ISP / NAT IPs.
	PayPalIPBlacklistTTLSeconds = 14 * 24 * 3600
)

var cgnatCIDR = func() *net.IPNet {
	_, cidr, _ := net.ParseCIDR("100.64.0.0/10")
	return cidr
}()

// PayPalRiskBlacklist stores automatically or manually blocked payer identities, emails, and IPs.
type PayPalRiskBlacklist struct {
	Id            int    `json:"id" gorm:"primaryKey"`
	Kind          string `json:"kind" gorm:"type:varchar(32);uniqueIndex:idx_pp_bl_kind_val;not null"`
	Value         string `json:"value" gorm:"type:varchar(191);uniqueIndex:idx_pp_bl_kind_val;not null"`
	Reason        string `json:"reason" gorm:"type:varchar(255);not null;default:''"`
	SourceTradeNo string `json:"source_trade_no" gorm:"type:varchar(64);not null;default:''"`
	UserId        int    `json:"user_id" gorm:"index;not null;default:0"`
	Active        bool   `json:"active" gorm:"index;not null;default:true"`
	ExpiresAt     int64  `json:"expires_at" gorm:"index;not null;default:0"` // 0 = never expires; Unix seconds for TTL (e.g. IP)
	CreateTime    int64  `json:"create_time" gorm:"index;not null"`
	UpdateTime    int64  `json:"update_time" gorm:"not null"`
}

func (PayPalRiskBlacklist) TableName() string {
	return "paypal_risk_blacklist"
}

// PayPalTrustTierSnapshot captures an account's automatically computed PayPal spend tier and rolling usage.
type PayPalTrustTierSnapshot struct {
	UserID             int    `json:"user_id"`
	UserEmail          string `json:"-"`
	UserGroup          string `json:"user_group"`
	UserRole           int    `json:"-"`
	UserStatus         int    `json:"-"`
	UserCreatedAt      int64  `json:"-"`
	Tier               int    `json:"tier"`
	SingleMaxUSD       int64  `json:"single_max_usd"`
	DailyMaxUSD        int64  `json:"daily_max_usd"`
	WeeklyMaxUSD       int64  `json:"weekly_max_usd"`
	Settled24hUSD      int64  `json:"settled_24h_usd"`
	Settled7dUSD       int64  `json:"settled_7d_usd"`
	DailyRemainingUSD  int64  `json:"daily_remaining_usd"`
	WeeklyRemainingUSD int64  `json:"weekly_remaining_usd"`
	PendingLastHour              int64 `json:"-"`
	DeclinedLast24h              int64 `json:"-"`
	PriorDisputes                int64 `json:"-"`
	IPOrdersLast10m              int64 `json:"-"`
	ActiveOceanpaymentPendingUSD int64 `json:"-"`
}

// PayPalPreCaptureParams carries authoritative PayPal order metadata for atomic DB pre-capture reservation.
type PayPalPreCaptureParams struct {
	TradeNo            string
	Environment        string
	PayerID            string
	PayerEmail         string
	PayerCountry       string
	PayerStatus        string
	FundingSource      string
	BuyerIP            string // non-empty ONLY on browser-initiated captures (never webhook/admin IP)
	BlockedCountries   string
	IsDisposablePayer  bool
	Config             setting.PayPalConfigSnapshot
}

// PayPalDisputeEvidence collects automated seller-defense evidence for dispute/reversal notifications
// across both PayPal and Oceanpayment channels.
type PayPalDisputeEvidence struct {
	Channel          string // defaults to "PayPal" when empty; "Oceanpayment" for card channel
	EventType        string
	TradeNo          string
	PayPalOrderID    string
	CaptureID        string
	DisputeID        string
	DisputeReason    string
	AmountCents      int64
	Currency         string
	UserID           int
	Username         string
	UserEmail        string
	UserCreatedAt    int64
	PayerID          string
	PayerEmail       string
	PayerCountry     string
	PayerStatus      string
	CardNumber       string // masked card number (e.g. 411111***1111)
	CardType         string
	CardCountry      string
	PaymentAuthType  string // Oceanpayment 3DS indicator (0/1/2/3)
	PaymentRisk      string
	ClientIP         string
	UserBanned       bool
	TokensDisabled   int64
	SessionsRevoked  int64
	PATsRevoked      int64
	BlacklistedCount int
	UsedQuota        int
	RemainQuota      int
	SuccessTaskCount int64
	ConsumeLogCount  int64
}

func normalizeBlacklistValue(kind, val string) string {
	v := strings.TrimSpace(val)
	if v == "" {
		return ""
	}
	switch kind {
	case PayPalBlacklistKindPayerEmail, PayPalBlacklistKindUserEmail, PayPalBlacklistKindIP:
		return strings.ToLower(v)
	case PayPalBlacklistKindPayerID, PayPalBlacklistKindCardMask:
		return strings.ToUpper(v)
	default:
		return strings.ToLower(v)
	}
}

func isPublicRoutableIP(raw string) bool {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return false
	}
	if cgnatCIDR != nil && cgnatCIDR.Contains(ip) {
		return false
	}
	return true
}

func isCountryInCSV(countryCode, blockedCSV string) bool {
	cc := strings.ToUpper(strings.TrimSpace(countryCode))
	if cc == "" || strings.TrimSpace(blockedCSV) == "" {
		return false
	}
	for _, part := range strings.Split(blockedCSV, ",") {
		if strings.ToUpper(strings.TrimSpace(part)) == cc {
			return true
		}
	}
	return false
}

// UpsertPayPalBlacklistEntry idempotently inserts or reactivates a risk blacklist entry with optional TTL.
func UpsertPayPalBlacklistEntry(tx *gorm.DB, kind, rawVal, reason, tradeNo string, userId int, ttlSeconds int64) (bool, error) {
	val := normalizeBlacklistValue(kind, rawVal)
	if val == "" || len(val) > 191 {
		return false, nil
	}
	if len(reason) > 250 {
		reason = reason[:250]
	}
	now := common.GetTimestamp()
	expiresAt := int64(0)
	if ttlSeconds > 0 {
		expiresAt = now + ttlSeconds
	}
	db := tx
	if db == nil {
		db = DB
	}
	var existing PayPalRiskBlacklist
	err := db.Where("kind = ? AND value = ?", kind, val).First(&existing).Error
	if err == nil {
		existing.Active = true
		existing.Reason = reason
		existing.ExpiresAt = expiresAt
		if tradeNo != "" {
			existing.SourceTradeNo = tradeNo
		}
		if userId > 0 {
			existing.UserId = userId
		}
		existing.UpdateTime = now
		if saveErr := db.Save(&existing).Error; saveErr != nil {
			return false, saveErr
		}
		return true, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return false, err
	}
	rec := &PayPalRiskBlacklist{
		Kind:          kind,
		Value:         val,
		Reason:        reason,
		SourceTradeNo: tradeNo,
		UserId:        userId,
		Active:        true,
		ExpiresAt:     expiresAt,
		CreateTime:    now,
		UpdateTime:    now,
	}
	if createErr := db.Create(rec).Error; createErr != nil {
		if isUniqueConstraintErr(createErr) {
			return true, nil
		}
		return false, createErr
	}
	return true, nil
}

func checkPayPalBlacklistTx(db *gorm.DB, payerID, payerEmail, userEmail string, ips ...string) (matchedKind, matchedReason string, err error) {
	now := common.GetTimestamp()
	emailKinds := []string{PayPalBlacklistKindUserEmail, PayPalBlacklistKindPayerEmail}

	checkOne := func(kinds []string, kindLabel, rawVal string) (bool, string, error) {
		val := normalizeBlacklistValue(kindLabel, rawVal)
		if val == "" {
			return false, "", nil
		}
		var rec PayPalRiskBlacklist
		qErr := db.Where("kind IN ? AND value = ? AND active = ? AND (expires_at = 0 OR expires_at > ?)", kinds, val, true, now).
			First(&rec).Error
		if qErr == nil {
			return true, rec.Reason, nil
		}
		if errors.Is(qErr, gorm.ErrRecordNotFound) {
			return false, "", nil
		}
		return false, "", qErr
	}

	if hit, reason, qErr := checkOne([]string{PayPalBlacklistKindPayerID}, PayPalBlacklistKindPayerID, payerID); qErr != nil || hit {
		return PayPalBlacklistKindPayerID, reason, qErr
	}
	// Cross-kind email matching: a blacklisted payer_email also blocks reuse as user_email and vice versa.
	if hit, reason, qErr := checkOne(emailKinds, PayPalBlacklistKindPayerEmail, payerEmail); qErr != nil || hit {
		return PayPalBlacklistKindPayerEmail, reason, qErr
	}
	if hit, reason, qErr := checkOne(emailKinds, PayPalBlacklistKindUserEmail, userEmail); qErr != nil || hit {
		return PayPalBlacklistKindUserEmail, reason, qErr
	}
	for _, rawIP := range ips {
		if hit, reason, qErr := checkOne([]string{PayPalBlacklistKindIP}, PayPalBlacklistKindIP, rawIP); qErr != nil || hit {
			return PayPalBlacklistKindIP, reason, qErr
		}
	}
	return "", "", nil
}

func checkPayPalBlacklistWithCardTx(db *gorm.DB, payerID, payerEmail, userEmail, cardMask string, ips ...string) (matchedKind, matchedReason string, err error) {
	if kind, reason, qErr := checkPayPalBlacklistTx(db, payerID, payerEmail, userEmail, ips...); qErr != nil || kind != "" {
		return kind, reason, qErr
	}
	normCard := normalizeBlacklistValue(PayPalBlacklistKindCardMask, cardMask)
	if normCard == "" {
		return "", "", nil
	}
	now := common.GetTimestamp()
	var rec PayPalRiskBlacklist
	qErr := db.Where("kind = ? AND value = ? AND active = ? AND (expires_at = 0 OR expires_at > ?)",
		PayPalBlacklistKindCardMask, normCard, true, now).First(&rec).Error
	if qErr == nil {
		return PayPalBlacklistKindCardMask, rec.Reason, nil
	}
	if errors.Is(qErr, gorm.ErrRecordNotFound) {
		return "", "", nil
	}
	return "", "", qErr
}

// CheckPayPalBlacklist checks payer_id, cross-kind emails, and IPs against active non-expired blacklist rows.
func CheckPayPalBlacklist(payerID, payerEmail, userEmail string, ips ...string) (matchedKind, matchedReason string, err error) {
	return checkPayPalBlacklistTx(DB, payerID, payerEmail, userEmail, ips...)
}

// ListPayPalRiskBlacklist returns active and recent blacklist entries for admin audit.
func ListPayPalRiskBlacklist(limit int) ([]PayPalRiskBlacklist, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	var rows []PayPalRiskBlacklist
	err := DB.Order("id DESC").Limit(limit).Find(&rows).Error
	return rows, err
}

// DeactivatePayPalRiskBlacklist deactivates a blacklist entry by ID (admin unban).
func DeactivatePayPalRiskBlacklist(id int) error {
	if id <= 0 {
		return errors.New("invalid blacklist id")
	}
	return DB.Model(&PayPalRiskBlacklist{}).Where("id = ?", id).Updates(map[string]any{
		"active":      false,
		"update_time": common.GetTimestamp(),
	}).Error
}

func computePayPalTrustTierTx(db *gorm.DB, userId int, env, clientIP string, cfg setting.PayPalConfigSnapshot) (*PayPalTrustTierSnapshot, error) {
	if userId <= 0 {
		return nil, errors.New("invalid user id")
	}
	var user User
	if err := db.Select("id", "username", "email", commonGroupCol, "role", "status", "created_at", "used_quota").
		Where("id = ?", userId).First(&user).Error; err != nil {
		return nil, err
	}

	now := common.GetTimestamp()
	cutoff10m := now - 10*60
	cutoff1h := now - 3600
	cutoff24h := now - 24*3600
	cutoff7d := now - 7*24*3600
	cutoff30d := now - 30*24*3600

	// Active/capturing/settled statuses counted toward rolling 24h & 7d spend caps (excludes abandoned unpaid pending orders)
	spendStatuses := []string{
		PayPalOrderStatusCapturing,
		PayPalOrderStatusCredited,
		PayPalOrderStatusProcessing,
		PayPalOrderStatusFundedUncredited,
	}

	var settled24h int64
	if err := db.Model(&PayPalOrder{}).
		Select("COALESCE(SUM(face_amount_usd), 0)").
		Where("user_id = ? AND environment = ? AND status IN ? AND create_time >= ?", userId, env, spendStatuses, cutoff24h).
		Scan(&settled24h).Error; err != nil {
		return nil, err
	}

	var settled7d int64
	if err := db.Model(&PayPalOrder{}).
		Select("COALESCE(SUM(face_amount_usd), 0)").
		Where("user_id = ? AND environment = ? AND status IN ? AND create_time >= ?", userId, env, spendStatuses, cutoff7d).
		Scan(&settled7d).Error; err != nil {
		return nil, err
	}

	var priorDisputes int64
	if err := db.Model(&PayPalOrder{}).
		Where("user_id = ? AND environment = ? AND (dispute_id <> '' OR capture_status = ?)", userId, env, "REVERSED").
		Count(&priorDisputes).Error; err != nil {
		return nil, err
	}

	var mature7dCount int64
	if err := db.Model(&PayPalOrder{}).
		Where("user_id = ? AND environment = ? AND credited = ? AND dispute_id = '' AND capture_status = ? AND create_time <= ?",
			userId, env, true, "COMPLETED", cutoff7d).
		Count(&mature7dCount).Error; err != nil {
		return nil, err
	}

	var mature30dSum int64
	if err := db.Model(&PayPalOrder{}).
		Select("COALESCE(SUM(face_amount_usd), 0)").
		Where("user_id = ? AND environment = ? AND credited = ? AND dispute_id = '' AND capture_status = ? AND create_time <= ?",
			userId, env, true, "COMPLETED", cutoff30d).
		Scan(&mature30dSum).Error; err != nil {
		return nil, err
	}

	// Count ONLY unpaid creating/pending attempts in the last hour so legitimate paid top-ups are never blocked.
	var pendingLastHour int64
	if err := db.Model(&PayPalOrder{}).
		Where("user_id = ? AND environment = ? AND status IN ? AND create_time >= ?",
			userId, env, []string{PayPalOrderStatusCreating, PayPalOrderStatusPending}, cutoff1h).
		Count(&pendingLastHour).Error; err != nil {
		return nil, err
	}

	// Count actual capture declines & hard fraud blocks (excluding soft tier/unverified amount rejections & config errors).
	var declinedLast24h int64
	if err := db.Model(&PayPalOrder{}).
		Where("user_id = ? AND environment = ? AND create_time >= ? AND (capture_status = ? OR (status = ? AND risk_reason NOT LIKE ? AND risk_reason NOT LIKE ?))",
			userId, env, cutoff24h, "DECLINED", PayPalOrderStatusBlocked, "tier%", "unverified%").
		Count(&declinedLast24h).Error; err != nil {
		return nil, err
	}

	var ipOrdersLast10m int64
	normIP := normalizeBlacklistValue(PayPalBlacklistKindIP, clientIP)
	if normIP != "" {
		if err := db.Model(&PayPalOrder{}).
			Where("client_ip = ? AND environment = ? AND create_time >= ?", normIP, env, cutoff10m).
			Count(&ipOrdersLast10m).Error; err != nil {
			return nil, err
		}
	}

	// Cross-channel aggregation: include Oceanpayment Credit Card orders in the same environment so
	// shared Tier 0/1/2 spend caps, clean maturity upgrades, prior-dispute blocks, and velocity limits
	// apply seamlessly across both PayPal and Oceanpayment.
	var activeOceanpaymentPendingUSD int64
	if db.Migrator().HasTable(&OceanpaymentOrder{}) {
		opSpendStatuses := []string{
			OceanpaymentOrderStatusProcessing,
			OceanpaymentOrderStatusCredited,
			OceanpaymentOrderStatusFundedUncredited,
		}
		var op24h, op7d, opPendingUSD, opDisputes, opMature7d, opMature30d, opPending1h, opDeclined24h, opIP10m int64
		if err := db.Model(&OceanpaymentOrder{}).
			Select("COALESCE(SUM(face_amount_usd), 0)").
			Where("user_id = ? AND environment = ? AND status IN ? AND create_time >= ?", userId, env, opSpendStatuses, cutoff24h).
			Scan(&op24h).Error; err != nil {
			return nil, err
		}
		if err := db.Model(&OceanpaymentOrder{}).
			Select("COALESCE(SUM(face_amount_usd), 0)").
			Where("user_id = ? AND environment = ? AND status IN ? AND create_time >= ?", userId, env, opSpendStatuses, cutoff7d).
			Scan(&op7d).Error; err != nil {
			return nil, err
		}
		cutoffPendingRes := now - OceanpaymentPendingReservationSeconds
		// Count creating, pending, AND recent failed checkouts (since Oceanpayment allows retry/failed->credited supersede)
		// toward active pending reservation so an attacker cannot fail CVV to clear cap and pay multiple open tabs.
		if err := db.Model(&OceanpaymentOrder{}).
			Select("COALESCE(SUM(face_amount_usd), 0)").
			Where("user_id = ? AND environment = ? AND status IN ? AND create_time >= ?",
				userId, env, []string{OceanpaymentOrderStatusCreating, OceanpaymentOrderStatusPending, OceanpaymentOrderStatusFailed}, cutoffPendingRes).
			Scan(&opPendingUSD).Error; err != nil {
			return nil, err
		}
		if err := db.Model(&OceanpaymentOrder{}).
			Where("user_id = ? AND environment = ? AND dispute_id <> ''", userId, env).
			Count(&opDisputes).Error; err != nil {
			return nil, err
		}
		if err := db.Model(&OceanpaymentOrder{}).
			Where("user_id = ? AND environment = ? AND credited = ? AND dispute_id = '' AND refunded_cents = 0 AND create_time <= ?",
				userId, env, true, cutoff7d).
			Count(&opMature7d).Error; err != nil {
			return nil, err
		}
		if err := db.Model(&OceanpaymentOrder{}).
			Select("COALESCE(SUM(face_amount_usd), 0)").
			Where("user_id = ? AND environment = ? AND credited = ? AND dispute_id = '' AND refunded_cents = 0 AND create_time <= ?",
				userId, env, true, cutoff30d).
			Scan(&opMature30d).Error; err != nil {
			return nil, err
		}
		if err := db.Model(&OceanpaymentOrder{}).
			Where("user_id = ? AND environment = ? AND status IN ? AND create_time >= ?",
				userId, env, []string{OceanpaymentOrderStatusCreating, OceanpaymentOrderStatusPending}, cutoff1h).
			Count(&opPending1h).Error; err != nil {
			return nil, err
		}
		if err := db.Model(&OceanpaymentOrder{}).
			Where("user_id = ? AND environment = ? AND create_time >= ? AND (payment_status = ? OR (status = ? AND risk_reason NOT LIKE ?))",
				userId, env, cutoff24h, "0", OceanpaymentOrderStatusBlocked, "tier%").
			Count(&opDeclined24h).Error; err != nil {
			return nil, err
		}
		if normIP != "" {
			if err := db.Model(&OceanpaymentOrder{}).
				Where("client_ip = ? AND environment = ? AND create_time >= ?", normIP, env, cutoff10m).
				Count(&opIP10m).Error; err != nil {
				return nil, err
			}
		}

		settled24h += op24h
		settled7d += op7d
		activeOceanpaymentPendingUSD = opPendingUSD
		priorDisputes += opDisputes
		mature7dCount += opMature7d
		mature30dSum += opMature30d
		pendingLastHour += opPending1h
		declinedLast24h += opDeclined24h
		ipOrdersLast10m += opIP10m
	}

	// Automatic tier promotion (zero manual approval required):
	//   Tier 2: scale group, admin/root, or >=30d clean history with >= $1000 settled
	//   Tier 1: >=7d clean settled PayPal order with zero disputes/reversals
	//   Tier 0: default for all new accounts
	tier := 0
	if priorDisputes == 0 {
		if strings.EqualFold(strings.TrimSpace(user.Group), "scale") ||
			user.Role >= common.RoleAdminUser ||
			mature30dSum >= 1000 {
			tier = 2
		} else if mature7dCount > 0 {
			tier = 1
		}
	}

	var singleMax, dailyMax, weeklyMax int64
	switch tier {
	case 2:
		singleMax = int64(cfg.RiskTier2SingleUSD)
		dailyMax = int64(cfg.RiskTier2DailyUSD)
		weeklyMax = int64(cfg.RiskTier2WeeklyUSD)
	case 1:
		singleMax = int64(cfg.RiskTier1SingleUSD)
		dailyMax = int64(cfg.RiskTier1DailyUSD)
		weeklyMax = int64(cfg.RiskTier1WeeklyUSD)
	default:
		singleMax = int64(cfg.RiskTier0SingleUSD)
		dailyMax = int64(cfg.RiskTier0DailyUSD)
		weeklyMax = int64(cfg.RiskTier0WeeklyUSD)
	}

	dailyRem := dailyMax - (settled24h + activeOceanpaymentPendingUSD)
	if dailyRem < 0 {
		dailyRem = 0
	}
	weeklyRem := weeklyMax - (settled7d + activeOceanpaymentPendingUSD)
	if weeklyRem < 0 {
		weeklyRem = 0
	}

	return &PayPalTrustTierSnapshot{
		UserID:             user.Id,
		UserEmail:          strings.ToLower(strings.TrimSpace(user.Email)),
		UserGroup:          user.Group,
		UserRole:           user.Role,
		UserStatus:         user.Status,
		UserCreatedAt:      user.CreatedAt,
		Tier:               tier,
		SingleMaxUSD:       singleMax,
		DailyMaxUSD:        dailyMax,
		WeeklyMaxUSD:       weeklyMax,
		Settled24hUSD:      settled24h,
		Settled7dUSD:       settled7d,
		DailyRemainingUSD:  dailyRem,
		WeeklyRemainingUSD: weeklyRem,
		PendingLastHour:              pendingLastHour,
		DeclinedLast24h:              declinedLast24h,
		PriorDisputes:                priorDisputes,
		IPOrdersLast10m:              ipOrdersLast10m,
		ActiveOceanpaymentPendingUSD: activeOceanpaymentPendingUSD,
	}, nil
}

// ComputePayPalTrustTier computes a user's automatic PayPal tier, spend caps, and recent velocity metrics.
func ComputePayPalTrustTier(userId int, env, clientIP string, cfg setting.PayPalConfigSnapshot) (*PayPalTrustTierSnapshot, error) {
	return computePayPalTrustTierTx(DB, userId, env, clientIP, cfg)
}

func countDistinctOtherUsersForPayPalPayerTx(db *gorm.DB, env, payerId string, excludeUserId int) (int64, error) {
	norm := normalizeBlacklistValue(PayPalBlacklistKindPayerID, payerId)
	if norm == "" {
		return 0, nil
	}
	var count int64
	err := db.Model(&PayPalOrder{}).
		Where("environment = ? AND payer_id = ? AND user_id <> ? AND status IN ?",
			env, norm, excludeUserId, []string{
				PayPalOrderStatusCapturing,
				PayPalOrderStatusCredited,
				PayPalOrderStatusProcessing,
				PayPalOrderStatusFundedUncredited,
			}).
		Distinct("user_id").
		Count(&count).Error
	return count, err
}

// ReservePayPalPreCapture atomically evaluates all pre-capture anti-fraud gates inside a single DB transaction
// (using PostgreSQL advisory locks on user_id + payer_id when on Postgres), persisting payer metadata and
// transitioning status -> 'capturing' BEFORE CaptureOrder is called so parallel tabs, multi-pod races,
// cross-account payer smurfing, and capture timeouts can never exceed spend/account caps.
func ReservePayPalPreCapture(p PayPalPreCaptureParams) (blockedReason string, alreadyTerminal bool, terminalStatus string, err error) {
	normPayerID := strings.ToUpper(strings.TrimSpace(p.PayerID))
	normPayerEmail := strings.ToLower(strings.TrimSpace(p.PayerEmail))
	normCountry := strings.ToUpper(strings.TrimSpace(p.PayerCountry))
	normStatus := strings.ToUpper(strings.TrimSpace(p.PayerStatus))
	now := common.GetTimestamp()

	err = DB.Transaction(func(tx *gorm.DB) error {
		// Pre-fetch lightweight user_id to lock deterministic PG advisory keys: ALWAYS user_id first, then payer_id.
		var meta struct {
			UserId int
		}
		if qErr := tx.Model(&PayPalOrder{}).Select("user_id").Where("trade_no = ?", p.TradeNo).First(&meta).Error; qErr != nil {
			if errors.Is(qErr, gorm.ErrRecordNotFound) {
				return ErrPayPalOrderNotFound
			}
			return qErr
		}
		if tx.Dialector != nil && tx.Dialector.Name() == "postgres" {
			if aErr := tx.Exec("SELECT pg_advisory_xact_lock(hashtext(?))", fmt.Sprintf("pp_user:%d", meta.UserId)).Error; aErr != nil {
				return aErr
			}
			if normPayerID != "" {
				if aErr := tx.Exec("SELECT pg_advisory_xact_lock(hashtext(?))", "pp_payer:"+normPayerID).Error; aErr != nil {
					return aErr
				}
			}
		}

		var order PayPalOrder
		if qErr := lockForUpdate(tx).Where("trade_no = ?", p.TradeNo).First(&order).Error; qErr != nil {
			if errors.Is(qErr, gorm.ErrRecordNotFound) {
				return ErrPayPalOrderNotFound
			}
			return qErr
		}
		if order.Credited {
			alreadyTerminal = true
			terminalStatus = PayPalOrderStatusCredited
			return nil
		}
		if order.Status == PayPalOrderStatusBlocked {
			alreadyTerminal = true
			terminalStatus = PayPalOrderStatusBlocked
			blockedReason = order.RiskReason
			return nil
		}
		if order.Status == PayPalOrderStatusFundedUncredited {
			alreadyTerminal = true
			terminalStatus = PayPalOrderStatusFundedUncredited
			return nil
		}
		if order.Status == PayPalOrderStatusCapturing {
			// Another worker already reserved and initiated capture; allow caller to proceed to Capture/GetOrder reconciliation
			return nil
		}

		// Persist normalized payer metadata immediately
		if normPayerID != "" {
			order.PayerId = normPayerID
		}
		if normPayerEmail != "" {
			order.PayerEmail = normPayerEmail
		}
		if normCountry != "" {
			order.PayerCountry = normCountry
		}
		if normStatus != "" {
			order.PayerStatus = normStatus
		}

		if p.Config.RiskEnabled {
			tierState, tErr := computePayPalTrustTierTx(tx, order.UserId, p.Environment, order.ClientIp, p.Config)
			if tErr != nil {
				return tErr
			}
			block := func(reason string) error {
				if len(reason) > 250 {
					reason = reason[:250]
				}
				blockedReason = reason
				order.Status = PayPalOrderStatusBlocked
				order.CaptureStatus = "BLOCKED"
				order.RiskReason = reason
				order.LastError = reason
				order.UpdateTime = now
				if sErr := tx.Save(&order).Error; sErr != nil {
					return sErr
				}
				return tx.Model(&TopUp{}).
					Where("trade_no = ? AND payment_provider = ? AND status = ?", order.TradeNo, PaymentProviderPayPal, common.TopUpStatusPending).
					Update("status", common.TopUpStatusFailed).Error
			}

			if tierState.UserStatus != common.UserStatusEnabled {
				return block("user_disabled_before_capture")
			}
			if tierState.PriorDisputes > 0 && tierState.UserRole < common.RoleAdminUser {
				return block("prior_dispute_history")
			}
			if tierState.UserRole < common.RoleAdminUser {
				ips := []string{order.ClientIp}
				if p.BuyerIP != "" && p.BuyerIP != order.ClientIp {
					ips = append(ips, p.BuyerIP)
				}
				if kind, _, bErr := checkPayPalBlacklistTx(tx, normPayerID, normPayerEmail, tierState.UserEmail, ips...); bErr != nil {
					return bErr
				} else if kind != "" {
					return block("blacklisted_" + kind)
				}
				if p.IsDisposablePayer && tierState.Tier == 0 {
					return block("disposable_payer_email")
				}
			}
			if isCountryInCSV(normCountry, p.BlockedCountries) {
				return block("sanctioned_country_" + normCountry)
			}
			// Fail-closed unverified / guest-card / omitted account_status ceiling
			if tierState.UserRole < common.RoleAdminUser &&
				normStatus != "VERIFIED" &&
				order.FaceAmountUSD > int64(p.Config.RiskMaxUnverifiedUSD) {
				label := normStatus
				if label == "" {
					label = "UNKNOWN"
				}
				return block(fmt.Sprintf("unverified_payer_%s_exceeds_%d_usd", strings.ToLower(label), p.Config.RiskMaxUnverifiedUSD))
			}
			// Anti-smurfing: block a single PayPal payer_id funding >= MaxAccountsPerPayer other distinct accounts
			if normPayerID != "" && p.Config.RiskMaxAccountsPerPayer > 0 && tierState.UserRole < common.RoleAdminUser {
				otherUsers, cErr := countDistinctOtherUsersForPayPalPayerTx(tx, p.Environment, normPayerID, order.UserId)
				if cErr != nil {
					return cErr
				}
				if otherUsers >= int64(p.Config.RiskMaxAccountsPerPayer) {
					return block(fmt.Sprintf("payer_multi_account_limit_%d", p.Config.RiskMaxAccountsPerPayer))
				}
			}
			// Re-verify Tier single/24h/7d caps including in-flight 'capturing' reservations AND active Oceanpayment pending reservations
			if order.FaceAmountUSD > tierState.SingleMaxUSD {
				return block(fmt.Sprintf("tier%d_single_limit_%d", tierState.Tier, tierState.SingleMaxUSD))
			}
			if tierState.Settled24hUSD+tierState.ActiveOceanpaymentPendingUSD+order.FaceAmountUSD > tierState.DailyMaxUSD {
				return block(fmt.Sprintf("tier%d_daily_limit_%d", tierState.Tier, tierState.DailyMaxUSD))
			}
			if tierState.Settled7dUSD+tierState.ActiveOceanpaymentPendingUSD+order.FaceAmountUSD > tierState.WeeklyMaxUSD {
				return block(fmt.Sprintf("tier%d_weekly_limit_%d", tierState.Tier, tierState.WeeklyMaxUSD))
			}
		}

		// Passed all automated risk gates: reserve 'capturing' state atomically BEFORE calling PayPal CaptureOrder
		order.Status = PayPalOrderStatusCapturing
		order.UpdateTime = now
		return tx.Save(&order).Error
	})
	return blockedReason, alreadyTerminal, terminalStatus, err
}

// EnforcePayPalDisputeKillSwitch automatically freezes a disputed/reversed account with fenced auth-cache invalidation,
// revokes browser sessions, PATs, and API tokens, blacklists payer/email/public-non-CGNAT-IP (IP with 14d TTL),
// and collects seller-defense evidence (querying LOG_DB when configured).
func EnforcePayPalDisputeKillSwitch(env, merchantId string, captureIDs, tradeNos []string, disputeId, eventType, reason string, autoBan bool) (*PayPalDisputeEvidence, error) {
	var order PayPalOrder
	found := false

	for _, cid := range captureIDs {
		cid = strings.TrimSpace(cid)
		if cid == "" {
			continue
		}
		err := DB.Where("environment = ? AND capture_id = ?", env, cid).First(&order).Error
		if err == nil {
			found = true
			break
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, err
		}
	}
	if !found {
		for _, tn := range tradeNos {
			tn = strings.TrimSpace(tn)
			if tn == "" {
				continue
			}
			err := DB.Where("environment = ? AND trade_no = ?", env, tn).First(&order).Error
			if err == nil {
				found = true
				break
			}
			if !errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, err
			}
		}
	}
	if !found {
		return nil, ErrPayPalOrderNotFound
	}

	var user User
	if err := DB.Where("id = ?", order.UserId).First(&user).Error; err != nil {
		return nil, err
	}

	matchedCaptureID := ""
	if order.CaptureId != nil {
		matchedCaptureID = *order.CaptureId
	} else if len(captureIDs) > 0 {
		matchedCaptureID = captureIDs[0]
	}

	ev := &PayPalDisputeEvidence{
		EventType:     eventType,
		TradeNo:       order.TradeNo,
		CaptureID:     matchedCaptureID,
		DisputeID:     disputeId,
		DisputeReason: reason,
		AmountCents:   order.QuotedAmountCents,
		Currency:      order.Currency,
		UserID:        user.Id,
		Username:      user.Username,
		UserEmail:     user.Email,
		UserCreatedAt: user.CreatedAt,
		PayerID:       order.PayerId,
		PayerEmail:    order.PayerEmail,
		PayerCountry:  order.PayerCountry,
		PayerStatus:   order.PayerStatus,
		ClientIP:      order.ClientIp,
		UsedQuota:     user.UsedQuota,
		RemainQuota:   user.Quota,
	}
	if order.PayPalOrderId != nil {
		ev.PayPalOrderID = *order.PayPalOrderId
	}

	_ = DB.Model(&Task{}).Where("user_id = ? AND status = ?", user.Id, TaskStatusSuccess).Count(&ev.SuccessTaskCount).Error
	logDB := LOG_DB
	if logDB == nil {
		logDB = DB
	}
	_ = logDB.Model(&Log{}).Where("user_id = ? AND type = ?", user.Id, LogTypeConsume).Count(&ev.ConsumeLogCount).Error

	if !autoBan {
		return ev, nil
	}

	// Never auto-ban or auto-blacklist admin/root accounts (safety rail against admin lockout)
	if user.Role >= common.RoleAdminUser {
		return ev, nil
	}

	blReason := fmt.Sprintf("auto-blacklist on %s (%s)", eventType, reason)
	err := DB.Transaction(func(tx *gorm.DB) error {
		// Use New API's canonical auth_version bump + PAT deletion inside the transaction
		if _, vErr := IncrementUserAuthVersionWithTx(tx, user.Id); vErr != nil {
			return vErr
		}
		if patCount, pErr := DeleteUserAccessTokensWithTx(tx, user.Id); pErr == nil {
			ev.PATsRevoked = patCount
		}

		if uErr := tx.Model(&User{}).Where("id = ?", user.Id).Update("status", common.UserStatusDisabled).Error; uErr != nil {
			return uErr
		}
		ev.UserBanned = true

		tokRes := tx.Model(&Token{}).
			Where("user_id = ? AND status = ?", user.Id, common.TokenStatusEnabled).
			Update("status", common.TokenStatusDisabled)
		if tokRes.Error != nil {
			return tokRes.Error
		}
		ev.TokensDisabled = tokRes.RowsAffected

		// Permanent blacklist for payer_id, payer_email, user_email; 14-day TTL for public non-CGNAT client_ip
		if added, bErr := UpsertPayPalBlacklistEntry(tx, PayPalBlacklistKindPayerID, order.PayerId, blReason, order.TradeNo, user.Id, 0); bErr != nil {
			return bErr
		} else if added {
			ev.BlacklistedCount++
		}
		if added, bErr := UpsertPayPalBlacklistEntry(tx, PayPalBlacklistKindPayerEmail, order.PayerEmail, blReason, order.TradeNo, user.Id, 0); bErr != nil {
			return bErr
		} else if added {
			ev.BlacklistedCount++
		}
		if added, bErr := UpsertPayPalBlacklistEntry(tx, PayPalBlacklistKindUserEmail, user.Email, blReason, order.TradeNo, user.Id, 0); bErr != nil {
			return bErr
		} else if added {
			ev.BlacklistedCount++
		}
		if isPublicRoutableIP(order.ClientIp) {
			if added, bErr := UpsertPayPalBlacklistEntry(tx, PayPalBlacklistKindIP, order.ClientIp, blReason, order.TradeNo, user.Id, PayPalIPBlacklistTTLSeconds); bErr != nil {
				return bErr
			} else if added {
				ev.BlacklistedCount++
			}
		}
		return nil
	})
	if err != nil {
		return ev, err
	}

	// Publish fenced auth-cache update, revoke all browser sessions, and evict all API tokens from Redis immediately
	if ev.UserBanned {
		if pErr := PublishUserAuthCache(user.Id); pErr != nil {
			logger.LogWarn(nil, common.LogText("PayPal kill switch PublishUserAuthCache failed user_id=%d err=%v", user.Id, pErr))
		}
		if revCount, sErr := RevokeAllUserSessions(user.Id, "paypal_dispute_kill_switch"); sErr != nil {
			logger.LogWarn(nil, common.LogText("PayPal kill switch RevokeAllUserSessions failed user_id=%d err=%v", user.Id, sErr))
		} else {
			ev.SessionsRevoked = revCount
		}
		if tErr := InvalidateUserTokensCache(user.Id); tErr != nil {
			logger.LogWarn(nil, common.LogText("PayPal kill switch InvalidateUserTokensCache failed user_id=%d err=%v", user.Id, tErr))
		}
	}
	return ev, nil
}

// BuildPayPalOrderEvidence collects audit fields for a non-dispute finance exception alert (e.g. funded_uncredited / blocked_captured).
func BuildPayPalOrderEvidence(tradeNo, eventType, reason string) (*PayPalDisputeEvidence, error) {
	var order PayPalOrder
	if err := DB.Where("trade_no = ?", tradeNo).First(&order).Error; err != nil {
		return nil, err
	}
	var user User
	_ = DB.Where("id = ?", order.UserId).First(&user).Error
	ev := &PayPalDisputeEvidence{
		EventType:     eventType,
		TradeNo:       order.TradeNo,
		DisputeReason: reason,
		AmountCents:   order.QuotedAmountCents,
		Currency:      order.Currency,
		UserID:        order.UserId,
		Username:      user.Username,
		UserEmail:     user.Email,
		UserCreatedAt: user.CreatedAt,
		PayerID:       order.PayerId,
		PayerEmail:    order.PayerEmail,
		PayerCountry:  order.PayerCountry,
		PayerStatus:   order.PayerStatus,
		ClientIP:      order.ClientIp,
		UsedQuota:     user.UsedQuota,
		RemainQuota:   user.Quota,
	}
	if order.PayPalOrderId != nil {
		ev.PayPalOrderID = *order.PayPalOrderId
	}
	if order.CaptureId != nil {
		ev.CaptureID = *order.CaptureId
	}
	return ev, nil
}

// EnforceOceanpaymentDisputeKillSwitch automatically freezes an Oceanpayment account on chargeback/fraud/high-risk,
// revokes browser sessions, PATs, and API tokens, permanently blacklists user email, billing email, and masked card number
// (plus 14d TTL for public non-CGNAT IP), and collects seller-defense evidence including 3DS payment_authType.
func EnforceOceanpaymentDisputeKillSwitch(env, orderNumber, paymentID, pushID, eventType, reason string, autoBan bool) (*PayPalDisputeEvidence, error) {
	var order OceanpaymentOrder
	found := false

	if tn := strings.TrimSpace(orderNumber); tn != "" {
		err := DB.Where("environment = ? AND trade_no = ?", env, tn).First(&order).Error
		if err == nil {
			found = true
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, err
		}
	}
	if !found {
		if pid := strings.TrimSpace(paymentID); pid != "" {
			err := DB.Where("environment = ? AND payment_id = ?", env, pid).First(&order).Error
			if err == nil {
				found = true
			} else if !errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, err
			}
		}
	}
	if !found {
		return nil, ErrOceanpaymentOrderNotFound
	}

	var user User
	if err := DB.Where("id = ?", order.UserId).First(&user).Error; err != nil {
		return nil, err
	}

	resolvedPaymentID := strings.TrimSpace(paymentID)
	if resolvedPaymentID == "" && order.PaymentId != nil {
		resolvedPaymentID = *order.PaymentId
	}

	ev := &PayPalDisputeEvidence{
		Channel:         "Oceanpayment",
		EventType:       eventType,
		TradeNo:         order.TradeNo,
		PayPalOrderID:   order.TradeNo,
		CaptureID:       resolvedPaymentID,
		DisputeID:       strings.TrimSpace(pushID),
		DisputeReason:   reason,
		AmountCents:     order.QuotedAmountCents,
		Currency:        order.Currency,
		UserID:          user.Id,
		Username:        user.Username,
		UserEmail:       user.Email,
		UserCreatedAt:   user.CreatedAt,
		PayerID:         order.CardNumber,
		PayerEmail:      order.BillingEmail,
		PayerCountry:    order.CardCountry,
		PayerStatus:     "3DS/AuthType=" + order.PaymentAuthType,
		CardNumber:      order.CardNumber,
		CardType:        order.CardType,
		CardCountry:     order.CardCountry,
		PaymentAuthType: order.PaymentAuthType,
		PaymentRisk:     order.PaymentRisk,
		ClientIP:        order.ClientIp,
		UsedQuota:       user.UsedQuota,
		RemainQuota:     user.Quota,
	}

	_ = DB.Model(&Task{}).Where("user_id = ? AND status = ?", user.Id, TaskStatusSuccess).Count(&ev.SuccessTaskCount).Error
	logDB := LOG_DB
	if logDB == nil {
		logDB = DB
	}
	_ = logDB.Model(&Log{}).Where("user_id = ? AND type = ?", user.Id, LogTypeConsume).Count(&ev.ConsumeLogCount).Error

	if !autoBan {
		return ev, nil
	}
	if user.Role >= common.RoleAdminUser {
		return ev, nil
	}

	blReason := fmt.Sprintf("auto-blacklist on oceanpayment %s (%s)", eventType, reason)
	err := DB.Transaction(func(tx *gorm.DB) error {
		if _, vErr := IncrementUserAuthVersionWithTx(tx, user.Id); vErr != nil {
			return vErr
		}
		if patCount, pErr := DeleteUserAccessTokensWithTx(tx, user.Id); pErr == nil {
			ev.PATsRevoked = patCount
		}
		if uErr := tx.Model(&User{}).Where("id = ?", user.Id).Update("status", common.UserStatusDisabled).Error; uErr != nil {
			return uErr
		}
		ev.UserBanned = true

		tokRes := tx.Model(&Token{}).
			Where("user_id = ? AND status = ?", user.Id, common.TokenStatusEnabled).
			Update("status", common.TokenStatusDisabled)
		if tokRes.Error != nil {
			return tokRes.Error
		}
		ev.TokensDisabled = tokRes.RowsAffected

		if added, bErr := UpsertPayPalBlacklistEntry(tx, PayPalBlacklistKindUserEmail, user.Email, blReason, order.TradeNo, user.Id, 0); bErr != nil {
			return bErr
		} else if added {
			ev.BlacklistedCount++
		}
		if added, bErr := UpsertPayPalBlacklistEntry(tx, PayPalBlacklistKindPayerEmail, order.BillingEmail, blReason, order.TradeNo, user.Id, 0); bErr != nil {
			return bErr
		} else if added {
			ev.BlacklistedCount++
		}
		if added, bErr := UpsertPayPalBlacklistEntry(tx, PayPalBlacklistKindCardMask, order.CardNumber, blReason, order.TradeNo, user.Id, 0); bErr != nil {
			return bErr
		} else if added {
			ev.BlacklistedCount++
		}
		if isPublicRoutableIP(order.ClientIp) {
			if added, bErr := UpsertPayPalBlacklistEntry(tx, PayPalBlacklistKindIP, order.ClientIp, blReason, order.TradeNo, user.Id, PayPalIPBlacklistTTLSeconds); bErr != nil {
				return bErr
			} else if added {
				ev.BlacklistedCount++
			}
		}
		return nil
	})
	if err != nil {
		return ev, err
	}

	if ev.UserBanned {
		if pErr := PublishUserAuthCache(user.Id); pErr != nil {
			logger.LogWarn(nil, common.LogText("Oceanpayment kill switch PublishUserAuthCache failed user_id=%d err=%v", user.Id, pErr))
		}
		if revCount, sErr := RevokeAllUserSessions(user.Id, "oceanpayment_dispute_kill_switch"); sErr != nil {
			logger.LogWarn(nil, common.LogText("Oceanpayment kill switch RevokeAllUserSessions failed user_id=%d err=%v", user.Id, sErr))
		} else {
			ev.SessionsRevoked = revCount
		}
		if tErr := InvalidateUserTokensCache(user.Id); tErr != nil {
			logger.LogWarn(nil, common.LogText("Oceanpayment kill switch InvalidateUserTokensCache failed user_id=%d err=%v", user.Id, tErr))
		}
	}
	return ev, nil
}

// BuildOceanpaymentOrderEvidence collects audit fields for a non-dispute finance/risk exception alert.
func BuildOceanpaymentOrderEvidence(tradeNo, eventType, reason string) (*PayPalDisputeEvidence, error) {
	var order OceanpaymentOrder
	if err := DB.Where("trade_no = ?", tradeNo).First(&order).Error; err != nil {
		return nil, err
	}
	var user User
	_ = DB.Where("id = ?", order.UserId).First(&user).Error
	pid := ""
	if order.PaymentId != nil {
		pid = *order.PaymentId
	}
	ev := &PayPalDisputeEvidence{
		Channel:         "Oceanpayment",
		EventType:       eventType,
		TradeNo:         order.TradeNo,
		PayPalOrderID:   order.TradeNo,
		CaptureID:       pid,
		DisputeReason:   reason,
		AmountCents:     order.QuotedAmountCents,
		Currency:        order.Currency,
		UserID:          order.UserId,
		Username:        user.Username,
		UserEmail:       user.Email,
		UserCreatedAt:   user.CreatedAt,
		PayerID:         order.CardNumber,
		PayerEmail:      order.BillingEmail,
		PayerCountry:    order.CardCountry,
		PayerStatus:     "3DS/AuthType=" + order.PaymentAuthType,
		CardNumber:      order.CardNumber,
		CardType:        order.CardType,
		CardCountry:     order.CardCountry,
		PaymentAuthType: order.PaymentAuthType,
		PaymentRisk:     order.PaymentRisk,
		ClientIP:        order.ClientIp,
		UsedQuota:       user.UsedQuota,
		RemainQuota:     user.Quota,
	}
	_ = DB.Model(&Task{}).Where("user_id = ? AND status = ?", order.UserId, TaskStatusSuccess).Count(&ev.SuccessTaskCount).Error
	logDB := LOG_DB
	if logDB == nil {
		logDB = DB
	}
	_ = logDB.Model(&Log{}).Where("user_id = ? AND type = ?", order.UserId, LogTypeConsume).Count(&ev.ConsumeLogCount).Error
	return ev, nil
}

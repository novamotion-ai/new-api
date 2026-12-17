/*
Copyright (C) 2023-2026 QuantumNous
Modified 2026-12-16: Hardened automated PayPal anti-fraud engine (ref-counted user locks, tiered spend limits, subdomain disposable-email check, pre-capture atomic reservation, dispute kill-switch alerting, and admin blacklist endpoints).

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.
*/
package controller

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting"
	"github.com/gin-gonic/gin"
)

// Ref-counted per-user mutex map serializing order creation & captures per account without unbounded memory growth.
// Lock ordering invariant: ALWAYS acquire lockPayPalUserRisk(userID) BEFORE LockOrder(tradeNo).
type payPalUserLockEntry struct {
	mu   sync.Mutex
	refs int
}

var (
	payPalUserRiskLocksMu sync.Mutex
	payPalUserRiskLocks   = map[int]*payPalUserLockEntry{}
)

func lockPayPalUserRisk(userID int) {
	payPalUserRiskLocksMu.Lock()
	entry, ok := payPalUserRiskLocks[userID]
	if !ok {
		entry = &payPalUserLockEntry{}
		payPalUserRiskLocks[userID] = entry
	}
	entry.refs++
	payPalUserRiskLocksMu.Unlock()
	entry.mu.Lock()
}

func unlockPayPalUserRisk(userID int) {
	payPalUserRiskLocksMu.Lock()
	entry, ok := payPalUserRiskLocks[userID]
	if ok {
		entry.refs--
		if entry.refs <= 0 {
			delete(payPalUserRiskLocks, userID)
		}
	}
	payPalUserRiskLocksMu.Unlock()
	if ok {
		entry.mu.Unlock()
	}
}

// Email delivery hook (defaults to common.SendEmail; swappable in unit tests).
var (
	payPalRiskEmailMu     sync.RWMutex
	payPalRiskEmailSender = common.SendEmail
)

// SetPayPalRiskEmailSenderForTest overrides risk alert email sending in tests.
func SetPayPalRiskEmailSenderForTest(fn func(subject, receiver, content string) error) {
	payPalRiskEmailMu.Lock()
	defer payPalRiskEmailMu.Unlock()
	if fn == nil {
		payPalRiskEmailSender = common.SendEmail
		return
	}
	payPalRiskEmailSender = fn
}

func getPayPalRiskEmailSender() func(subject, receiver, content string) error {
	payPalRiskEmailMu.RLock()
	defer payPalRiskEmailMu.RUnlock()
	return payPalRiskEmailSender
}

// Common disposable / burner email domains (exact and subdomain matched) blocked automatically for Tier-0 PayPal top-ups.
var disposableEmailDomains = map[string]struct{}{
	"10minutemail.com":       {},
	"10minutemail.net":       {},
	"burnermail.io":          {},
	"dispostable.com":        {},
	"emailondeck.com":        {},
	"fakemail.net":           {},
	"getairmail.com":         {},
	"getnada.com":            {},
	"guerrillamail.biz":      {},
	"guerrillamail.com":      {},
	"guerrillamail.de":       {},
	"guerrillamail.info":     {},
	"guerrillamail.net":      {},
	"guerrillamail.org":      {},
	"guerrillamailblock.com": {},
	"inboxkitten.com":        {},
	"maildrop.cc":            {},
	"mailinator.com":         {},
	"mailnesia.com":          {},
	"mintemail.com":          {},
	"mohmal.com":             {},
	"mytemp.email":           {},
	"sharklasers.com":        {},
	"spam4.me":               {},
	"temp-mail.io":           {},
	"temp-mail.org":          {},
	"tempail.com":            {},
	"tempmail.com":           {},
	"tempmail.net":           {},
	"tempmailo.com":          {},
	"tempr.email":            {},
	"throwawaymail.com":      {},
	"trashmail.com":          {},
	"trashmail.de":           {},
	"trashmail.me":           {},
	"trashmail.net":          {},
	"yopmail.com":            {},
	"yopmail.fr":             {},
	"yopmail.net":            {},
}

func isDisposableEmail(email string) bool {
	email = strings.ToLower(strings.TrimSpace(email))
	at := strings.LastIndex(email, "@")
	if at <= 0 || at >= len(email)-1 {
		return false
	}
	domain := strings.TrimSuffix(email[at+1:], ".")
	for domain != "" {
		if _, ok := disposableEmailDomains[domain]; ok {
			return true
		}
		dot := strings.IndexByte(domain, '.')
		if dot == -1 {
			break
		}
		domain = domain[dot+1:]
	}
	return false
}

type payPalRiskDecision struct {
	Allowed   bool
	Code      string
	Message   string
	TierState *model.PayPalTrustTierSnapshot
}

// evaluatePayPalPreOrderRisk enforces automatic blacklist, disposable email, prior-dispute ban,
// tiered single/24h/7d spend caps, and anti-card-testing velocity limits BEFORE creating a PayPal order.
func evaluatePayPalPreOrderRisk(userID int, amountUSD int64, clientIP string, cfg setting.PayPalConfigSnapshot, enforceVelocity bool) (*payPalRiskDecision, error) {
	return evaluatePreOrderRiskWithChannel(userID, amountUSD, clientIP, cfg, enforceVelocity, "PayPal")
}

func evaluatePreOrderRiskWithChannel(userID int, amountUSD int64, clientIP string, cfg setting.PayPalConfigSnapshot, enforceVelocity bool, channelLabel string) (*payPalRiskDecision, error) {
	if strings.TrimSpace(channelLabel) == "" {
		channelLabel = "PayPal"
	}
	tierState, err := model.ComputePayPalTrustTier(userID, cfg.Environment, clientIP, cfg)
	if err != nil {
		return nil, err
	}
	if !cfg.RiskEnabled {
		return &payPalRiskDecision{Allowed: true, TierState: tierState}, nil
	}

	if tierState.UserStatus != common.UserStatusEnabled {
		return &payPalRiskDecision{
			Allowed:   false,
			Code:      "user_disabled",
			Message:   fmt.Sprintf("This account is currently restricted from making %s payments.", channelLabel),
			TierState: tierState,
		}, nil
	}

	if tierState.UserRole < common.RoleAdminUser {
		if tierState.PriorDisputes > 0 {
			return &payPalRiskDecision{
				Allowed:   false,
				Code:      "prior_dispute_history",
				Message:   fmt.Sprintf("%s payments are disabled on accounts with an open or historical payment dispute.", channelLabel),
				TierState: tierState,
			}, nil
		}

		if kind, _, bErr := model.CheckPayPalBlacklist("", "", tierState.UserEmail, clientIP); bErr != nil {
			return nil, bErr
		} else if kind != "" {
			return &payPalRiskDecision{
				Allowed:   false,
				Code:      "blacklisted_" + kind,
				Message:   "This payment request was declined by automated security controls. Please contact support if you believe this is an error.",
				TierState: tierState,
			}, nil
		}

		if tierState.Tier == 0 && isDisposableEmail(tierState.UserEmail) {
			return &payPalRiskDecision{
				Allowed:   false,
				Code:      "disposable_email_blocked",
				Message:   fmt.Sprintf("Disposable or temporary email addresses are not permitted for %s top-ups. Please use a permanent developer or business email.", channelLabel),
				TierState: tierState,
			}, nil
		}
	}

	if amountUSD > tierState.SingleMaxUSD {
		return &payPalRiskDecision{
			Allowed: false,
			Code:    "tier_single_limit_exceeded",
			Message: fmt.Sprintf(
				"For account security, your current %s single top-up limit is $%d USD (24h limit: $%d USD). Higher limits unlock automatically after 7 days of verified usage.",
				channelLabel, tierState.SingleMaxUSD, tierState.DailyMaxUSD,
			),
			TierState: tierState,
		}, nil
	}

	effective24h := tierState.Settled24hUSD + tierState.ActiveOceanpaymentPendingUSD
	if effective24h+amountUSD > tierState.DailyMaxUSD {
		return &payPalRiskDecision{
			Allowed: false,
			Code:    "tier_daily_limit_exceeded",
			Message: fmt.Sprintf(
				"This top-up would exceed your 24-hour %s limit of $%d USD (remaining today: $%d USD). Higher limits unlock automatically after 7 days of verified usage.",
				channelLabel, tierState.DailyMaxUSD, tierState.DailyRemainingUSD,
			),
			TierState: tierState,
		}, nil
	}

	effective7d := tierState.Settled7dUSD + tierState.ActiveOceanpaymentPendingUSD
	if effective7d+amountUSD > tierState.WeeklyMaxUSD {
		return &payPalRiskDecision{
			Allowed: false,
			Code:    "tier_weekly_limit_exceeded",
			Message: fmt.Sprintf(
				"This top-up would exceed your 7-day %s limit of $%d USD (remaining this week: $%d USD).",
				channelLabel, tierState.WeeklyMaxUSD, tierState.WeeklyRemainingUSD,
			),
			TierState: tierState,
		}, nil
	}

	if enforceVelocity && tierState.UserRole < common.RoleAdminUser {
		if cfg.RiskMaxPendingPerHour > 0 && tierState.PendingLastHour >= int64(cfg.RiskMaxPendingPerHour) {
			return &payPalRiskDecision{
				Allowed:   false,
				Code:      "velocity_user_hourly_limit",
				Message:   fmt.Sprintf("Too many unfinished %s checkout attempts in the last hour. Please complete an existing order or try again later.", channelLabel),
				TierState: tierState,
			}, nil
		}
		if cfg.RiskMaxDeclined24h > 0 && tierState.DeclinedLast24h >= int64(cfg.RiskMaxDeclined24h) {
			return &payPalRiskDecision{
				Allowed:   false,
				Code:      "velocity_declined_cooldown",
				Message:   fmt.Sprintf("%s checkout is temporarily paused for 24 hours due to multiple unsuccessful attempts.", channelLabel),
				TierState: tierState,
			}, nil
		}
		if cfg.RiskMaxOrdersPerIP10m > 0 && tierState.IPOrdersLast10m >= int64(cfg.RiskMaxOrdersPerIP10m) {
			return &payPalRiskDecision{
				Allowed:   false,
				Code:      "velocity_ip_limit",
				Message:   "Too many payment attempts from this network. Please wait a few minutes and try again.",
				TierState: tierState,
			}, nil
		}
	}

	return &payPalRiskDecision{Allowed: true, TierState: tierState}, nil
}

// buildUnmatchedDisputeEvidence constructs an operator alert payload when a signed PayPal dispute/reversal webhook
// references an order/capture that did not match a local row (ensuring ops is never blind to disputes).
func buildUnmatchedDisputeEvidence(eventType, disputeID, status, reason string, captureIDs, tradeNos []string, currency string) *model.PayPalDisputeEvidence {
	return &model.PayPalDisputeEvidence{
		EventType:     eventType + " (UNMATCHED_LOCAL_ORDER)",
		TradeNo:       strings.Join(tradeNos, ","),
		CaptureID:     strings.Join(captureIDs, ","),
		DisputeID:     disputeID,
		DisputeReason: fmt.Sprintf("status=%s reason=%s (no local order matched — inspect PayPal Resolution Center)", status, reason),
		Currency:      currency,
	}
}

// buildPayPalRiskAlertEmail constructs a concise HTML notification containing automated action summary
// and ready-to-paste PayPal seller dispute evidence.
func buildPayPalRiskAlertEmail(ev *model.PayPalDisputeEvidence) (subject, htmlBody string) {
	sysName := strings.TrimSpace(common.SystemName)
	if sysName == "" {
		sysName = "API Gateway"
	}
	amountStr := service.FormatUSDCents(ev.AmountCents)
	usedUSD := float64(ev.UsedQuota) / common.QuotaPerUnit
	remainUSD := float64(ev.RemainQuota) / common.QuotaPerUnit
	regTime := "N/A"
	if ev.UserCreatedAt > 0 {
		regTime = time.Unix(ev.UserCreatedAt, 0).UTC().Format(time.RFC3339)
	}

	autoStatus := "No auto-ban applied"
	if ev.UserBanned {
		autoStatus = fmt.Sprintf(
			"AUTO-FROZEN: user disabled, %d API token(s) revoked, %d session(s) revoked, %d PAT(s) revoked, %d identifier(s) blacklisted",
			ev.TokensDisabled, ev.SessionsRevoked, ev.PATsRevoked, ev.BlacklistedCount,
		)
	} else if ev.BlacklistedCount > 0 {
		autoStatus = fmt.Sprintf("%d identifier(s) blacklisted", ev.BlacklistedCount)
	}

	channel := strings.TrimSpace(ev.Channel)
	if channel == "" {
		channel = "PayPal"
	}
	subject = fmt.Sprintf("[%s %s Risk Alert] %s | $%s %s | User #%d", sysName, channel, ev.EventType, amountStr, ev.Currency, ev.UserID)

	esc := html.EscapeString
	payerLabel := "PayPal Payer"
	payerDetail := fmt.Sprintf("Payer ID: <code>%s</code> · Email: <code>%s</code> · Country: <code>%s</code> · Status: <code>%s</code>",
		esc(ev.PayerID), esc(ev.PayerEmail), esc(ev.PayerCountry), esc(ev.PayerStatus))
	centerHint := "PayPal Resolution Center"
	if strings.EqualFold(channel, "Oceanpayment") {
		payerLabel = "Card / Billing Details"
		payerDetail = fmt.Sprintf("Card: <code>%s</code> (%s) · Card Country: <code>%s</code> · Billing Email: <code>%s</code> · 3DS/AuthType: <code>%s</code> · Risk: <code>%s</code>",
			esc(ev.CardNumber), esc(ev.CardType), esc(ev.CardCountry), esc(ev.PayerEmail), esc(ev.PaymentAuthType), esc(ev.PaymentRisk))
		centerHint = "Oceanpayment Merchant Portal"
	}
	htmlBody = fmt.Sprintf(`<!doctype html>
<html><body style="font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;background:#0b1020;color:#e5e7eb;padding:24px;">
<div style="max-width:680px;margin:0 auto;background:#111827;border:1px solid #1f2937;border-radius:12px;padding:24px;">
  <h2 style="margin:0 0 8px;color:#f87171;">%s Automated Risk Alert: %s</h2>
  <p style="margin:0 0 16px;color:#9ca3af;font-size:14px;">Generated at %s (UTC). Routine blocks do not trigger emails; this alert fires only on disputes, reversals, chargebacks, or settlement exceptions.</p>

  <div style="background:#1f2937;border-left:4px solid #34d399;padding:12px 14px;border-radius:6px;margin-bottom:18px;">
    <strong style="color:#34d399;">Automated Stop-Loss Status:</strong><br/>
    <span style="font-size:14px;">%s</span>
  </div>

  <h3 style="margin:0 0 8px;font-size:15px;color:#93c5fd;">Seller Evidence Pack (Copy to %s)</h3>
  <table style="width:100%%;border-collapse:collapse;font-size:13px;">
    <tr><td style="padding:6px 8px;border-bottom:1px solid #1f2937;color:#9ca3af;">Event / Reason</td><td style="padding:6px 8px;border-bottom:1px solid #1f2937;"><code>%s</code> — %s</td></tr>
    <tr><td style="padding:6px 8px;border-bottom:1px solid #1f2937;color:#9ca3af;">Amount</td><td style="padding:6px 8px;border-bottom:1px solid #1f2937;"><strong>$%s %s</strong></td></tr>
    <tr><td style="padding:6px 8px;border-bottom:1px solid #1f2937;color:#9ca3af;">Trade / Order / Payment ID</td><td style="padding:6px 8px;border-bottom:1px solid #1f2937;"><code>%s</code> / <code>%s</code> / <code>%s</code></td></tr>
    <tr><td style="padding:6px 8px;border-bottom:1px solid #1f2937;color:#9ca3af;">Dispute / Push ID</td><td style="padding:6px 8px;border-bottom:1px solid #1f2937;"><code>%s</code></td></tr>
    <tr><td style="padding:6px 8px;border-bottom:1px solid #1f2937;color:#9ca3af;">Account</td><td style="padding:6px 8px;border-bottom:1px solid #1f2937;">User #%d (<code>%s</code>, <code>%s</code>), Registered: %s</td></tr>
    <tr><td style="padding:6px 8px;border-bottom:1px solid #1f2937;color:#9ca3af;">%s</td><td style="padding:6px 8px;border-bottom:1px solid #1f2937;">%s</td></tr>
    <tr><td style="padding:6px 8px;border-bottom:1px solid #1f2937;color:#9ca3af;">Checkout Client IP</td><td style="padding:6px 8px;border-bottom:1px solid #1f2937;"><code>%s</code></td></tr>
    <tr><td style="padding:6px 8px;border-bottom:1px solid #1f2937;color:#9ca3af;">Digital Service Delivery Proof</td><td style="padding:6px 8px;border-bottom:1px solid #1f2937;">Completed API Tasks: <strong>%d</strong> · Billing Logs: <strong>%d</strong> · Consumed: <strong>$%.4f</strong> · Remaining: $%.4f</td></tr>
  </table>
  <p style="margin:16px 0 0;color:#9ca3af;font-size:12px;">If you choose to contest this dispute/chargeback, submit the delivery proof above (digital API compute consumed by authenticated account &amp; IP) in %s within the response window.</p>
</div></body></html>`,
		esc(channel), esc(ev.EventType),
		time.Now().UTC().Format(time.RFC3339),
		esc(autoStatus),
		esc(centerHint),
		esc(ev.EventType), esc(ev.DisputeReason),
		esc(amountStr), esc(ev.Currency),
		esc(ev.TradeNo), esc(ev.PayPalOrderID), esc(ev.CaptureID),
		esc(ev.DisputeID),
		ev.UserID, esc(ev.Username), esc(ev.UserEmail), esc(regTime),
		esc(payerLabel), payerDetail,
		esc(ev.ClientIP),
		ev.SuccessTaskCount, ev.ConsumeLogCount, usedUSD, remainUSD,
		esc(centerHint),
	)
	return subject, htmlBody
}

// sendPayPalRiskAlertAsync delivers a high-signal risk alert email asynchronously without blocking webhooks.
func sendPayPalRiskAlertAsync(ctx context.Context, cfg setting.PayPalConfigSnapshot, ev *model.PayPalDisputeEvidence) {
	receiver := strings.TrimSpace(cfg.RiskAlertEmail)
	if receiver == "" || ev == nil {
		return
	}
	subject, body := buildPayPalRiskAlertEmail(ev)
	sender := getPayPalRiskEmailSender()
	go func() {
		if err := sender(subject, receiver, body); err != nil {
			logger.LogError(context.Background(), common.LogText("PayPal risk alert email failed to=%s event=%s err=%q", receiver, ev.EventType, err.Error()))
			return
		}
		logger.LogInfo(context.Background(), common.LogText("PayPal risk alert email sent to=%s event=%s trade_no=%s", receiver, ev.EventType, ev.TradeNo))
	}()
}

// TestPayPalRiskAlert sends a single verification email to PayPalRiskAlertEmail (RootAuth only).
func TestPayPalRiskAlert(c *gin.Context) {
	cfg := setting.GetPayPalConfigSnapshot()
	receiver := strings.TrimSpace(cfg.RiskAlertEmail)
	if receiver == "" {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "PayPalRiskAlertEmail is not configured"})
		return
	}
	ev := &model.PayPalDisputeEvidence{
		EventType:        "RISK_ALERT_SELF_TEST",
		TradeNo:          "pp_self_test",
		PayPalOrderID:    "TEST_ORDER_ID",
		CaptureID:        "TEST_CAPTURE_ID",
		DisputeID:        "NONE_SELF_TEST",
		DisputeReason:    "Automated anti-fraud alert channel verification (no real dispute occurred)",
		AmountCents:      10000,
		Currency:         cfg.Currency,
		UserID:           c.GetInt("id"),
		Username:         "admin-self-test",
		UserEmail:        "self-test@example.com",
		UserCreatedAt:    time.Now().Unix(),
		PayerID:          "TESTPAYER001",
		PayerEmail:       "buyer@example.com",
		PayerCountry:     "US",
		PayerStatus:      "VERIFIED",
		ClientIP:         c.ClientIP(),
		UserBanned:       false,
		TokensDisabled:   0,
		BlacklistedCount: 0,
		SuccessTaskCount: 0,
		ConsumeLogCount:  0,
	}
	subject, body := buildPayPalRiskAlertEmail(ev)
	if err := getPayPalRiskEmailSender()(subject, receiver, body); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "message": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "message": "Test risk alert sent", "receiver": receiver})
}

// ListPayPalRiskBlacklist returns recent PayPal risk blacklist records (RootAuth only).
func ListPayPalRiskBlacklist(c *gin.Context) {
	rows, err := model.ListPayPalRiskBlacklist(100)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "message": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "data": rows})
}

// DeactivatePayPalRiskBlacklist unbans a PayPal risk blacklist record by ID (RootAuth only).
func DeactivatePayPalRiskBlacklist(c *gin.Context) {
	id, err := strconv.Atoi(strings.TrimSpace(c.Param("id")))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "invalid blacklist id"})
		return
	}
	if err := model.DeactivatePayPalRiskBlacklist(id); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "message": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "message": "blacklist entry deactivated"})
}

/*
Copyright (C) 2023-2026 QuantumNous
Modified 2026-12-16: Adversarial unit & integration tests for automated PayPal anti-fraud controls.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.
*/
package controller

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/setting"
	"github.com/gin-gonic/gin"
)

func doAuthedJSONWithIP(t *testing.T, handler gin.HandlerFunc, userID int, remoteIP, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(method, path, &buf)
	c.Request.Header.Set("Content-Type", "application/json")
	c.Request.RemoteAddr = remoteIP + ":54321"
	c.Set("id", userID)
	handler(c)
	return w
}

func setMockOrderPayer(st *mockPayPalState, orderID, payerID, payerEmail, country, accountStatus string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	ord := st.orders[orderID]
	ord["payer"] = map[string]any{
		"payer_id":      payerID,
		"email_address": payerEmail,
		"address":       map[string]any{"country_code": country},
	}
	ord["payment_source"] = map[string]any{
		"paypal": map[string]any{
			"account_id":     payerID,
			"email_address":  payerEmail,
			"account_status": accountStatus,
			"address":        map[string]any{"country_code": country},
		},
	}
}

func TestPayPalRiskTier0CapsAndParallelMultiTabBypassBlockedBeforeCapture(t *testing.T) {
	_, st, u1, _ := setupPayPalTestEnv(t)

	// 1. New account (Tier 0) requesting $101 or $150 -> rejected BEFORE calling PayPal API
	wQuote := doAuthedJSONWithIP(t, RequestPayPalAmount, u1.Id, "203.0.113.10", http.MethodPost, "/api/user/paypal/amount", map[string]any{"amount": 150})
	var qResp map[string]any
	_ = json.Unmarshal(wQuote.Body.Bytes(), &qResp)
	if qResp["message"] == "success" {
		t.Fatalf("expected Tier 0 $150 quote to be blocked, got %v", qResp)
	}

	wPay := doAuthedJSONWithIP(t, RequestPayPalPay, u1.Id, "203.0.113.10", http.MethodPost, "/api/user/paypal/pay", map[string]any{"amount": 101})
	var pResp map[string]any
	_ = json.Unmarshal(wPay.Body.Bytes(), &pResp)
	if pResp["message"] == "success" {
		t.Fatalf("expected Tier 0 $101 order to be blocked, got %v", pResp)
	}
	if st.createCalls != 0 {
		t.Fatalf("expected 0 PayPal CreateOrder calls for over-limit order, got %d", st.createCalls)
	}

	// 2. Parallel multi-tab bypass attempt: open 2x $60 orders simultaneously while settled24h == 0
	w1 := doAuthedJSONWithIP(t, RequestPayPalPay, u1.Id, "203.0.113.10", http.MethodPost, "/api/user/paypal/pay", map[string]any{"amount": 60, "attempt_key": "tab-1"})
	w2 := doAuthedJSONWithIP(t, RequestPayPalPay, u1.Id, "203.0.113.10", http.MethodPost, "/api/user/paypal/pay", map[string]any{"amount": 60, "attempt_key": "tab-2"})
	var r1, r2 map[string]any
	_ = json.Unmarshal(w1.Body.Bytes(), &r1)
	_ = json.Unmarshal(w2.Body.Bytes(), &r2)
	if r1["message"] != "success" || r2["message"] != "success" {
		t.Fatalf("expected both $60 intents to be created, got r1=%v r2=%v", r1, r2)
	}
	d1 := r1["data"].(map[string]any)
	d2 := r2["data"].(map[string]any)
	oid1, tn1 := d1["order_id"].(string), d1["trade_no"].(string)
	oid2, tn2 := d2["order_id"].(string), d2["trade_no"].(string)

	setMockOrderPayer(st, oid1, "PAYER_ALICE_01", "alice.pp@example.com", "US", "VERIFIED")
	setMockOrderPayer(st, oid2, "PAYER_ALICE_01", "alice.pp@example.com", "US", "VERIFIED")

	// Tab 1 captures cleanly ($60 <= $100 daily cap)
	wCap1 := doAuthedJSONWithIP(t, CapturePayPalPay, u1.Id, "203.0.113.10", http.MethodPost, "/api/user/paypal/capture", map[string]any{"order_id": oid1, "trade_no": tn1})
	var c1 map[string]any
	_ = json.Unmarshal(wCap1.Body.Bytes(), &c1)
	if c1["message"] != "success" {
		t.Fatalf("expected tab-1 $60 capture to succeed, got %v", c1)
	}

	// Tab 2 MUST be blocked strictly BEFORE CaptureOrder ($60 + $60 = $120 > $100 Tier 0 24h cap!)
	wCap2 := doAuthedJSONWithIP(t, CapturePayPalPay, u1.Id, "203.0.113.10", http.MethodPost, "/api/user/paypal/capture", map[string]any{"order_id": oid2, "trade_no": tn2})
	var c2 map[string]any
	_ = json.Unmarshal(wCap2.Body.Bytes(), &c2)
	if c2["message"] == "success" {
		t.Fatalf("expected tab-2 $60 capture to be blocked by 24h Tier 0 cap, got %v", c2)
	}
	if st.captureCalls != 1 {
		t.Fatalf("CRITICAL: expected exactly 1 PayPal CaptureOrder call (tab-2 blocked pre-capture), got %d", st.captureCalls)
	}
	ord2, err := model.GetPayPalOrderByTradeNo(tn2)
	if err != nil || ord2.Status != model.PayPalOrderStatusBlocked || ord2.Credited {
		t.Fatalf("expected tab-2 order status=blocked credited=false, got %+v err=%v", ord2, err)
	}

	// 3. Remaining $40 within 24h succeeds ($60 + $40 == $100 exact)
	w3 := doAuthedJSONWithIP(t, RequestPayPalPay, u1.Id, "203.0.113.10", http.MethodPost, "/api/user/paypal/pay", map[string]any{"amount": 40, "attempt_key": "tab-3"})
	var r3 map[string]any
	_ = json.Unmarshal(w3.Body.Bytes(), &r3)
	if r3["message"] != "success" {
		t.Fatalf("expected remaining $40 order to succeed, got %v", r3)
	}
}

func TestPayPalRiskAutomaticTierPromotionAndDisposableEmailBlock(t *testing.T) {
	_, _, u1, u2 := setupPayPalTestEnv(t)

	// Disposable email user (including subdomain) blocked at Tier 0
	uDisp := &model.User{Username: "burner", Email: "fraud@sub.mailinator.com", AffCode: "BURN01", Group: "default", Status: common.UserStatusEnabled}
	if err := model.DB.Create(uDisp).Error; err != nil {
		t.Fatalf("create burner user: %v", err)
	}
	wDisp := doAuthedJSONWithIP(t, RequestPayPalPay, uDisp.Id, "198.51.100.7", http.MethodPost, "/api/user/paypal/pay", map[string]any{"amount": 25})
	var rDisp map[string]any
	_ = json.Unmarshal(wDisp.Body.Bytes(), &rDisp)
	if rDisp["message"] == "success" {
		t.Fatalf("expected disposable email user to be blocked, got %v", rDisp)
	}

	// Automatic Tier 1 promotion after 1 clean settled order > 7 days old -> $500 allowed, $501 blocked
	oldTime := common.GetTimestamp() - 8*24*3600
	oid := "OLD_ORD_7D"
	cid := "OLD_CAP_7D"
	if err := model.DB.Create(&model.PayPalOrder{
		TradeNo: "pp_mature_7d", UserId: u1.Id, Environment: setting.PayPalEnvLive, MerchantId: "EXAMPLEMERCH1",
		Currency: "USD", FaceAmountUSD: 50, QuotedAmountCents: 5000, PromisedQuota: 50 * 500000,
		PayPalOrderId: &oid, CaptureId: &cid, CaptureStatus: "COMPLETED", Credited: true,
		Status: model.PayPalOrderStatusCredited, CreateTime: oldTime, UpdateTime: oldTime,
	}).Error; err != nil {
		t.Fatalf("seed mature order: %v", err)
	}
	w500 := doAuthedJSONWithIP(t, RequestPayPalAmount, u1.Id, "198.51.100.8", http.MethodPost, "/api/user/paypal/amount", map[string]any{"amount": 500})
	var r500 map[string]any
	_ = json.Unmarshal(w500.Body.Bytes(), &r500)
	if r500["message"] != "success" || int(r500["risk_tier"].(float64)) != 1 {
		t.Fatalf("expected automatic Tier 1 promotion allowing $500, got %v", r500)
	}
	w501 := doAuthedJSONWithIP(t, RequestPayPalAmount, u1.Id, "198.51.100.8", http.MethodPost, "/api/user/paypal/amount", map[string]any{"amount": 501})
	var r501 map[string]any
	_ = json.Unmarshal(w501.Body.Bytes(), &r501)
	if r501["message"] == "success" {
		t.Fatalf("expected Tier 1 $501 to be blocked, got %v", r501)
	}

	// Scale group user automatically gets Tier 2 ($3000 allowed)
	model.DB.Model(&model.User{}).Where("id = ?", u2.Id).Update("group", "scale")
	wScale := doAuthedJSONWithIP(t, RequestPayPalAmount, u2.Id, "198.51.100.9", http.MethodPost, "/api/user/paypal/amount", map[string]any{"amount": 3000})
	var rScale map[string]any
	_ = json.Unmarshal(wScale.Body.Bytes(), &rScale)
	if rScale["message"] != "success" || int(rScale["risk_tier"].(float64)) != 2 {
		t.Fatalf("expected scale user automatic Tier 2 allowing $3000, got %v", rScale)
	}
}

func TestPayPalRiskPreCapturePayerGatesSanctionsUnverifiedAndSmurfing(t *testing.T) {
	_, st, u1, u2 := setupPayPalTestEnv(t)
	u3 := &model.User{Username: "charlie", Email: "charlie@example.com", AffCode: "CHAR03", Group: "default", Status: common.UserStatusEnabled}
	if err := model.DB.Create(u3).Error; err != nil {
		t.Fatalf("create u3: %v", err)
	}

	// 1. Sanctioned payer country (RU) -> blocked strictly BEFORE Capture (0 captures!)
	wSan := doAuthedJSONWithIP(t, RequestPayPalPay, u1.Id, "203.0.113.21", http.MethodPost, "/api/user/paypal/pay", map[string]any{"amount": 25})
	var rSan map[string]any
	_ = json.Unmarshal(wSan.Body.Bytes(), &rSan)
	dSan := rSan["data"].(map[string]any)
	setMockOrderPayer(st, dSan["order_id"].(string), "PAYER_SANCTION", "sanctioned@example.com", "RU", "VERIFIED")
	wCapSan := doAuthedJSONWithIP(t, CapturePayPalPay, u1.Id, "203.0.113.21", http.MethodPost, "/api/user/paypal/capture", map[string]any{"order_id": dSan["order_id"], "trade_no": dSan["trade_no"]})
	var cSan map[string]any
	_ = json.Unmarshal(wCapSan.Body.Bytes(), &cSan)
	if cSan["message"] == "success" || st.captureCalls != 0 {
		t.Fatalf("expected sanctioned country blocked pre-capture with 0 captures, got resp=%v captures=%d", cSan, st.captureCalls)
	}

	// 2. UNVERIFIED PayPal payer over $50 ($75) -> blocked strictly BEFORE Capture!
	wUnv := doAuthedJSONWithIP(t, RequestPayPalPay, u1.Id, "203.0.113.21", http.MethodPost, "/api/user/paypal/pay", map[string]any{"amount": 75})
	var rUnv map[string]any
	_ = json.Unmarshal(wUnv.Body.Bytes(), &rUnv)
	dUnv := rUnv["data"].(map[string]any)
	setMockOrderPayer(st, dUnv["order_id"].(string), "PAYER_UNVERIFIED", "unv@example.com", "US", "UNVERIFIED")
	wCapUnv := doAuthedJSONWithIP(t, CapturePayPalPay, u1.Id, "203.0.113.21", http.MethodPost, "/api/user/paypal/capture", map[string]any{"order_id": dUnv["order_id"], "trade_no": dUnv["trade_no"]})
	var cUnv map[string]any
	_ = json.Unmarshal(wCapUnv.Body.Bytes(), &cUnv)
	if cUnv["message"] == "success" || st.captureCalls != 0 {
		t.Fatalf("expected UNVERIFIED $75 blocked pre-capture with 0 captures, got resp=%v captures=%d", cUnv, st.captureCalls)
	}

	// 2b. Fail-closed: Guest card checkout ($75) & omitted account_status ("") MUST also be blocked pre-capture!
	wCard := doAuthedJSONWithIP(t, RequestPayPalPay, u2.Id, "203.0.113.22", http.MethodPost, "/api/user/paypal/pay", map[string]any{"amount": 75})
	var rCard map[string]any
	_ = json.Unmarshal(wCard.Body.Bytes(), &rCard)
	dCard := rCard["data"].(map[string]any)
	st.mu.Lock()
	st.orders[dCard["order_id"].(string)]["payer"] = map[string]any{"email_address": "guest@example.com"}
	st.orders[dCard["order_id"].(string)]["payment_source"] = map[string]any{
		"card": map[string]any{"billing_address": map[string]any{"country_code": "US"}},
	}
	st.mu.Unlock()
	wCapCard := doAuthedJSONWithIP(t, CapturePayPalPay, u2.Id, "203.0.113.22", http.MethodPost, "/api/user/paypal/capture", map[string]any{"order_id": dCard["order_id"], "trade_no": dCard["trade_no"]})
	var cCard map[string]any
	_ = json.Unmarshal(wCapCard.Body.Bytes(), &cCard)
	if cCard["message"] == "success" || st.captureCalls != 0 {
		t.Fatalf("expected guest card $75 blocked fail-closed pre-capture with 0 captures, got resp=%v captures=%d", cCard, st.captureCalls)
	}

	// 3. Anti-smurfing: same PAYER_SMURF funds u1 ($25) and u2 ($25), then u3 MUST be blocked pre-capture!
	for idx, usr := range []*model.User{u1, u2} {
		w := doAuthedJSONWithIP(t, RequestPayPalPay, usr.Id, "203.0.113.30", http.MethodPost, "/api/user/paypal/pay", map[string]any{"amount": 25})
		var rr map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &rr)
		dd := rr["data"].(map[string]any)
		setMockOrderPayer(st, dd["order_id"].(string), "PAYER_SMURF_99", "smurf@example.com", "US", "VERIFIED")
		wc := doAuthedJSONWithIP(t, CapturePayPalPay, usr.Id, "203.0.113.30", http.MethodPost, "/api/user/paypal/capture", map[string]any{"order_id": dd["order_id"], "trade_no": dd["trade_no"]})
		var cc map[string]any
		_ = json.Unmarshal(wc.Body.Bytes(), &cc)
		if cc["message"] != "success" {
			t.Fatalf("expected smurf user %d capture to succeed, got %v", idx+1, cc)
		}
	}
	if st.captureCalls != 2 {
		t.Fatalf("expected 2 captures so far, got %d", st.captureCalls)
	}
	w3 := doAuthedJSONWithIP(t, RequestPayPalPay, u3.Id, "203.0.113.31", http.MethodPost, "/api/user/paypal/pay", map[string]any{"amount": 25})
	var r3 map[string]any
	_ = json.Unmarshal(w3.Body.Bytes(), &r3)
	d3 := r3["data"].(map[string]any)
	setMockOrderPayer(st, d3["order_id"].(string), "PAYER_SMURF_99", "smurf@example.com", "US", "VERIFIED")
	wc3 := doAuthedJSONWithIP(t, CapturePayPalPay, u3.Id, "203.0.113.31", http.MethodPost, "/api/user/paypal/capture", map[string]any{"order_id": d3["order_id"], "trade_no": d3["trade_no"]})
	var c3 map[string]any
	_ = json.Unmarshal(wc3.Body.Bytes(), &c3)
	if c3["message"] == "success" || st.captureCalls != 2 {
		t.Fatalf("expected 3rd account with same payer_id blocked pre-capture (captureCalls still 2), got resp=%v captures=%d", c3, st.captureCalls)
	}
}

func TestPayPalRiskVelocityCooldownAndIPRateLimit(t *testing.T) {
	_, _, u1, u2 := setupPayPalTestEnv(t)

	// Per-user hourly limit = 3: first 3 succeed, 4th blocked
	for i := 1; i <= 3; i++ {
		w := doAuthedJSONWithIP(t, RequestPayPalPay, u1.Id, "198.51.100.50", http.MethodPost, "/api/user/paypal/pay", map[string]any{"amount": 25})
		var r map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &r)
		if r["message"] != "success" {
			t.Fatalf("expected attempt %d to succeed, got %v", i, r)
		}
	}
	w4 := doAuthedJSONWithIP(t, RequestPayPalPay, u1.Id, "198.51.100.50", http.MethodPost, "/api/user/paypal/pay", map[string]any{"amount": 25})
	var r4 map[string]any
	_ = json.Unmarshal(w4.Body.Bytes(), &r4)
	if r4["message"] == "success" {
		t.Fatalf("expected 4th hourly order from u1 to be blocked, got %v", r4)
	}

	// Per-IP 10-minute limit = 4: u2 from same IP gets 1 more (total 4 on IP), then 5th from IP blocked!
	wIP4 := doAuthedJSONWithIP(t, RequestPayPalPay, u2.Id, "198.51.100.50", http.MethodPost, "/api/user/paypal/pay", map[string]any{"amount": 25})
	var rIP4 map[string]any
	_ = json.Unmarshal(wIP4.Body.Bytes(), &rIP4)
	if rIP4["message"] != "success" {
		t.Fatalf("expected 4th IP order to succeed, got %v", rIP4)
	}
	wIP5 := doAuthedJSONWithIP(t, RequestPayPalPay, u2.Id, "198.51.100.50", http.MethodPost, "/api/user/paypal/pay", map[string]any{"amount": 25})
	var rIP5 map[string]any
	_ = json.Unmarshal(wIP5.Body.Bytes(), &rIP5)
	if rIP5["message"] == "success" {
		t.Fatalf("expected 5th IP order in 10m to be blocked, got %v", rIP5)
	}
}

func TestPayPalDisputeKillSwitchAutoBanBlacklistAndEvidenceEmail(t *testing.T) {
	_, st, u1, u2 := setupPayPalTestEnv(t)
	setting.ApplyPayPalOption("PayPalRiskAlertEmail", "ops-alerts@example.com")

	var emailMu sync.Mutex
	var sentEmails []struct {
		Subject, Receiver, Body string
	}
	emailCh := make(chan struct{}, 5)
	SetPayPalRiskEmailSenderForTest(func(subject, receiver, content string) error {
		emailMu.Lock()
		sentEmails = append(sentEmails, struct{ Subject, Receiver, Body string }{subject, receiver, content})
		emailMu.Unlock()
		emailCh <- struct{}{}
		return nil
	})
	t.Cleanup(func() { SetPayPalRiskEmailSenderForTest(nil) })

	// Create active API token & completed video task for u1
	tok := &model.Token{UserId: u1.Id, Key: "abc123456789012345678901234567890123456789012345", Name: "prod-key", Status: common.TokenStatusEnabled}
	if err := model.DB.Create(tok).Error; err != nil {
		t.Fatalf("create token: %v", err)
	}
	if err := model.DB.Create(&model.Task{UserId: u1.Id, TaskID: "task_proof_1", Platform: "video", Status: model.TaskStatusSuccess, Quota: 50000}).Error; err != nil {
		t.Fatalf("create task: %v", err)
	}

	// Complete a $50 PayPal order for u1 from a public IP
	wCreate := doAuthedJSONWithIP(t, RequestPayPalPay, u1.Id, "198.51.100.77", http.MethodPost, "/api/user/paypal/pay", map[string]any{"amount": 50})
	var rc map[string]any
	_ = json.Unmarshal(wCreate.Body.Bytes(), &rc)
	dd := rc["data"].(map[string]any)
	oid, tn := dd["order_id"].(string), dd["trade_no"].(string)
	setMockOrderPayer(st, oid, "PAYER_BAD_777", "stolen.buyer@example.com", "US", "VERIFIED")

	wCap := doAuthedJSONWithIP(t, CapturePayPalPay, u1.Id, "198.51.100.77", http.MethodPost, "/api/user/paypal/capture", map[string]any{"order_id": oid, "trade_no": tn})
	var cc map[string]any
	_ = json.Unmarshal(wCap.Body.Bytes(), &cc)
	if cc["message"] != "success" {
		t.Fatalf("expected initial capture to succeed, got %v", cc)
	}
	ord, _ := model.GetPayPalOrderByTradeNo(tn)
	capID := *ord.CaptureId

	// Deliver signed CUSTOMER.DISPUTE.CREATED webhook
	whPayload, _ := json.Marshal(map[string]any{
		"id":         "WH-DISP-001",
		"event_type": "CUSTOMER.DISPUTE.CREATED",
		"resource": map[string]any{
			"dispute_id": "PP-D-999888",
			"status":     "OPEN",
			"reason":     "UNAUTHORIZED",
			"disputed_transactions": []map[string]any{
				{"seller_transaction_id": capID},
			},
		},
	})
	wWh := httptest.NewRecorder()
	cWh, _ := gin.CreateTestContext(wWh)
	cWh.Request = httptest.NewRequest(http.MethodPost, "/api/paypal/webhook", bytes.NewReader(whPayload))
	cWh.Request.Header.Set("PAYPAL-TRANSMISSION-ID", "tx-1")
	cWh.Request.Header.Set("PAYPAL-TRANSMISSION-TIME", time.Now().UTC().Format(time.RFC3339))
	cWh.Request.Header.Set("PAYPAL-TRANSMISSION-SIG", "sig-ok")
	cWh.Request.Header.Set("PAYPAL-CERT-URL", "https://api.paypal.com/cert.pem")
	cWh.Request.Header.Set("PAYPAL-AUTH-ALGO", "SHA256withRSA")
	PayPalWebhook(cWh)
	if wWh.Code != http.StatusOK {
		t.Fatalf("expected webhook 200, got %d", wWh.Code)
	}

	// Wait for async alert email
	select {
	case <-emailCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for dispute risk alert email")
	}

	// Verify user banned, auth_version incremented, API token disabled
	var reloadedUser model.User
	_ = model.DB.First(&reloadedUser, u1.Id).Error
	if reloadedUser.Status != common.UserStatusDisabled || reloadedUser.AuthVersion <= u1.AuthVersion {
		t.Fatalf("expected u1 auto-banned with bumped auth_version, got status=%d auth_version=%d", reloadedUser.Status, reloadedUser.AuthVersion)
	}
	var reloadedTok model.Token
	_ = model.DB.First(&reloadedTok, tok.Id).Error
	if reloadedTok.Status != common.TokenStatusDisabled {
		t.Fatalf("expected u1 API token auto-disabled, got status=%d", reloadedTok.Status)
	}

	// Verify evidence email content
	emailMu.Lock()
	if len(sentEmails) != 1 {
		t.Fatalf("expected exactly 1 alert email, got %d", len(sentEmails))
	}
	em := sentEmails[0]
	emailMu.Unlock()
	if em.Receiver != "ops-alerts@example.com" || !strings.Contains(em.Body, "PP-D-999888") || !strings.Contains(em.Body, "PAYER_BAD_777") || !strings.Contains(em.Body, "198.51.100.77") || !strings.Contains(em.Body, "AUTO-FROZEN") {
		t.Fatalf("alert email missing expected evidence fields: subject=%q body=%s", em.Subject, em.Body)
	}

	// Verify blacklisted PAYER_BAD_777 is now automatically blocked BEFORE capture on u2!
	wNew := doAuthedJSONWithIP(t, RequestPayPalPay, u2.Id, "203.0.113.88", http.MethodPost, "/api/user/paypal/pay", map[string]any{"amount": 25})
	var rNew map[string]any
	_ = json.Unmarshal(wNew.Body.Bytes(), &rNew)
	dNew := rNew["data"].(map[string]any)
	setMockOrderPayer(st, dNew["order_id"].(string), "PAYER_BAD_777", "newalias@example.com", "US", "VERIFIED")
	prevCaps := st.captureCalls
	wCapNew := doAuthedJSONWithIP(t, CapturePayPalPay, u2.Id, "203.0.113.88", http.MethodPost, "/api/user/paypal/capture", map[string]any{"order_id": dNew["order_id"], "trade_no": dNew["trade_no"]})
	var cNew map[string]any
	_ = json.Unmarshal(wCapNew.Body.Bytes(), &cNew)
	if cNew["message"] == "success" || st.captureCalls != prevCaps {
		t.Fatalf("expected blacklisted payer_id to be blocked pre-capture on u2, got resp=%v captures=%d (prev %d)", cNew, st.captureCalls, prevCaps)
	}

	// Verify blacklisted public IP 198.51.100.77 has 14d TTL and is blocked at order creation on u2!
	var ipRec model.PayPalRiskBlacklist
	if err := model.DB.Where("kind = ? AND value = ?", model.PayPalBlacklistKindIP, "198.51.100.77").First(&ipRec).Error; err != nil || ipRec.ExpiresAt <= common.GetTimestamp() {
		t.Fatalf("expected blacklisted IP with future TTL expires_at, got %+v err=%v", ipRec, err)
	}
	wBadIP := doAuthedJSONWithIP(t, RequestPayPalPay, u2.Id, "198.51.100.77", http.MethodPost, "/api/user/paypal/pay", map[string]any{"amount": 25})
	var rBadIP map[string]any
	_ = json.Unmarshal(wBadIP.Body.Bytes(), &rBadIP)
	if rBadIP["message"] == "success" {
		t.Fatalf("expected blacklisted IP 198.51.100.77 to be blocked at order creation, got %v", rBadIP)
	}

	// Verify cross-kind email blacklist: stolen.buyer@example.com (blacklisted as payer_email) also blocks a new account registered with that email!
	uStolenEmail := &model.User{Username: "reuse", Email: "stolen.buyer@example.com", AffCode: "REUSE1", Group: "default", Status: common.UserStatusEnabled}
	if err := model.DB.Create(uStolenEmail).Error; err != nil {
		t.Fatalf("create uStolenEmail: %v", err)
	}
	wReuse := doAuthedJSONWithIP(t, RequestPayPalPay, uStolenEmail.Id, "203.0.113.99", http.MethodPost, "/api/user/paypal/pay", map[string]any{"amount": 25})
	var rReuse map[string]any
	_ = json.Unmarshal(wReuse.Body.Bytes(), &rReuse)
	if rReuse["message"] == "success" {
		t.Fatalf("expected blacklisted payer_email reused as user_email to be blocked, got %v", rReuse)
	}

	// Verify unmatched dispute webhook STILL sends fallback ops alert email!
	whUnmatched, _ := json.Marshal(map[string]any{
		"id":         "WH-DISP-UNMATCHED",
		"event_type": "CUSTOMER.DISPUTE.CREATED",
		"resource": map[string]any{
			"dispute_id":            "PP-D-ORPHAN-1",
			"status":                "OPEN",
			"reason":                "MERCHANDISE_OR_SERVICE_NOT_RECEIVED",
			"disputed_transactions": []map[string]any{},
		},
	})
	wWh2 := httptest.NewRecorder()
	cWh2, _ := gin.CreateTestContext(wWh2)
	cWh2.Request = httptest.NewRequest(http.MethodPost, "/api/paypal/webhook", bytes.NewReader(whUnmatched))
	cWh2.Request.Header.Set("PAYPAL-TRANSMISSION-ID", "tx-2")
	cWh2.Request.Header.Set("PAYPAL-TRANSMISSION-TIME", time.Now().UTC().Format(time.RFC3339))
	cWh2.Request.Header.Set("PAYPAL-TRANSMISSION-SIG", "sig-ok")
	cWh2.Request.Header.Set("PAYPAL-CERT-URL", "https://api.paypal.com/cert.pem")
	cWh2.Request.Header.Set("PAYPAL-AUTH-ALGO", "SHA256withRSA")
	PayPalWebhook(cWh2)
	if wWh2.Code != http.StatusOK {
		t.Fatalf("expected unmatched dispute webhook 200, got %d", wWh2.Code)
	}
	select {
	case <-emailCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for unmatched dispute fallback ops alert email")
	}
}

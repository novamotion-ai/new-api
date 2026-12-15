/*
Copyright (C) 2023-2026 QuantumNous
Modified 2026-12-14: Comprehensive adversarial unit & integration tests for native PayPal Orders v2 gateway.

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
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting"
	"github.com/QuantumNous/new-api/setting/operation_setting"
	"github.com/QuantumNous/new-api/setting/system_setting"
	"github.com/gin-gonic/gin"
)

type mockPayPalState struct {
	mu                 sync.Mutex
	oauthCalls         int
	createCalls        int
	getOrderCalls      int
	captureCalls       int
	verifyCalls        int
	forceFirst401Once  bool
	didForce401        bool
	verifyStatus       string
	verifyHTTPStatus   int
	captureStatus      string
	captureCurrency    string
	captureAmountValue string
	captureFinal       *bool
	extraCapture       bool
	alreadyCapturedErr bool
	merchantID         string
	orders             map[string]map[string]any
	captures           map[string]map[string]any
	lastCreateReqID    string
	lastCaptureReqID   string
}

func newMockPayPalServer(t *testing.T) (*httptest.Server, *mockPayPalState) {
	t.Helper()
	tr := true
	st := &mockPayPalState{
		verifyStatus:     "SUCCESS",
		verifyHTTPStatus: http.StatusOK,
		captureStatus:    "COMPLETED",
		captureCurrency:  "USD",
		captureFinal:     &tr,
		merchantID:       "EXAMPLEMERCH1",
		orders:           map[string]map[string]any{},
		captures:         map[string]map[string]any{},
	}

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		defer st.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/oauth2/token":
			st.oauthCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tok_" + string(rune('a'+st.oauthCalls)),
				"expires_in":   3600,
			})
			return

		case r.Method == http.MethodPost && r.URL.Path == "/v1/notifications/verify-webhook-signature":
			st.verifyCalls++
			if st.verifyHTTPStatus != http.StatusOK {
				w.WriteHeader(st.verifyHTTPStatus)
				_, _ = w.Write([]byte(`{"name":"INTERNAL_SERVICE_ERROR"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"verification_status": st.verifyStatus,
			})
			return

		case r.Method == http.MethodPost && r.URL.Path == "/v2/checkout/orders":
			if st.forceFirst401Once && !st.didForce401 {
				st.didForce401 = true
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"name":"AUTHENTICATION_FAILURE"}`))
				return
			}
			st.createCalls++
			st.lastCreateReqID = r.Header.Get("PayPal-Request-Id")
			var req struct {
				PurchaseUnits []struct {
					ReferenceID string `json:"reference_id"`
					CustomID    string `json:"custom_id"`
					InvoiceID   string `json:"invoice_id"`
					Amount      struct {
						CurrencyCode string `json:"currency_code"`
						Value        string `json:"value"`
					} `json:"amount"`
				} `json:"purchase_units"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			pu := req.PurchaseUnits[0]
			orderID := "PPORD_" + pu.CustomID
			ord := map[string]any{
				"id":     orderID,
				"status": "APPROVED",
				"intent": "CAPTURE",
				"purchase_units": []any{
					map[string]any{
						"reference_id": pu.ReferenceID,
						"custom_id":    pu.CustomID,
						"invoice_id":   pu.InvoiceID,
						"amount": map[string]any{
							"currency_code": pu.Amount.CurrencyCode,
							"value":         pu.Amount.Value,
						},
						"payee": map[string]any{
							"merchant_id": st.merchantID,
						},
					},
				},
				"payer": map[string]any{
					"payer_id":      "MOCKPAYER_" + orderID,
					"email_address": "buyer@example.com",
					"address":       map[string]any{"country_code": "US"},
				},
				"payment_source": map[string]any{
					"paypal": map[string]any{
						"account_id":     "MOCKPAYER_" + orderID,
						"email_address":  "buyer@example.com",
						"account_status": "VERIFIED",
						"address":        map[string]any{"country_code": "US"},
					},
				},
				"links": []any{
					map[string]any{
						"rel":  "payer-action",
						"href": srv.URL + "/checkoutnow?token=" + orderID,
					},
				},
			}
			st.orders[orderID] = ord
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(ord)
			return

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v2/checkout/orders/"):
			st.getOrderCalls++
			oid := strings.TrimPrefix(r.URL.Path, "/v2/checkout/orders/")
			ord, ok := st.orders[oid]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"name":"RESOURCE_NOT_FOUND"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(ord)
			return

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/capture"):
			st.captureCalls++
			st.lastCaptureReqID = r.Header.Get("PayPal-Request-Id")
			oid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v2/checkout/orders/"), "/capture")
			ord, ok := st.orders[oid]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if st.alreadyCapturedErr {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write([]byte(`{"name":"UNPROCESSABLE_ENTITY","details":[{"issue":"ORDER_ALREADY_CAPTURED"}]}`))
				return
			}
			pus := ord["purchase_units"].([]any)
			pu := pus[0].(map[string]any)
			amtMap := pu["amount"].(map[string]any)
			val := amtMap["value"].(string)
			if st.captureAmountValue != "" {
				val = st.captureAmountValue
			}
			cur := st.captureCurrency
			if cur == "" {
				cur = amtMap["currency_code"].(string)
			}
			capID := "CAP_" + oid
			capObj := map[string]any{
				"id":     capID,
				"status": st.captureStatus,
				"amount": map[string]any{
					"currency_code": cur,
					"value":         val,
				},
				"custom_id":  pu["custom_id"],
				"invoice_id": pu["invoice_id"],
				"supplementary_data": map[string]any{
					"related_ids": map[string]any{
						"order_id": oid,
					},
				},
			}
			if st.captureFinal != nil {
				capObj["final_capture"] = *st.captureFinal
			}
			caps := []any{capObj}
			if st.extraCapture {
				caps = append(caps, map[string]any{
					"id":     capID + "_2",
					"status": "COMPLETED",
					"amount": map[string]any{"currency_code": cur, "value": val},
				})
			}
			pu["payments"] = map[string]any{"captures": caps}
			ord["status"] = "COMPLETED"
			st.captures[capID] = capObj
			_ = json.NewEncoder(w).Encode(ord)
			return

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v2/payments/captures/"):
			cid := strings.TrimPrefix(r.URL.Path, "/v2/payments/captures/")
			capObj, ok := st.captures[cid]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(capObj)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	return srv, st
}

func setupPayPalTestEnv(t *testing.T) (*httptest.Server, *mockPayPalState, *model.User, *model.User) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	prevDB, prevLogDB := model.DB, model.LOG_DB
	prevType, prevLogType := common.MainDatabaseType(), common.LogDatabaseType()
	prevMaster, prevCache, prevRedis, prevSQLite := common.IsMasterNode, common.MemoryCacheEnabled, common.RedisEnabled, common.SQLitePath
	t.Setenv("SQL_DSN", "")
	t.Setenv("LOG_SQL_DSN", "")
	common.IsMasterNode, common.MemoryCacheEnabled, common.RedisEnabled = false, false, false
	common.SQLitePath = filepath.Join(t.TempDir(), "paypal.db")
	if err := model.InitDB(); err != nil {
		t.Fatalf("init db: %v", err)
	}
	db := model.DB
	model.LOG_DB = db
	common.SetLogDatabaseType(common.MainDatabaseType())
	if err := db.AutoMigrate(&model.User{}, &model.UserSession{}, &model.UserAccessToken{}, &model.Token{}, &model.Task{}, &model.Option{}, &model.TopUp{}, &model.Log{}, &model.PayPalOrder{}, &model.PayPalWebhookEvent{}, &model.PayPalAdjustment{}, &model.PayPalRiskBlacklist{}); err != nil {
		t.Fatalf("automigrate: %v", err)
	}
	common.QuotaPerUnit = 500000
	system_setting.ServerAddress = "https://console.example.com"

	// Reset payment compliance + options cleanly
	ps := operation_setting.GetPaymentSetting()
	ps.ComplianceConfirmed = true
	ps.ComplianceTermsVersion = operation_setting.CurrentComplianceTermsVersion
	ps.AmountDiscount = map[int]float64{}
	operation_setting.GetGeneralSetting().QuotaDisplayType = operation_setting.QuotaDisplayTypeUSD
	_ = common.UpdateTopupGroupRatioByJSONString("{}")

	setting.ApplyPayPalOption("PayPalSandbox", "false")
	setting.ApplyPayPalOption("PayPalClientId", "live_client_id")
	setting.ApplyPayPalOption("PayPalClientSecret", "live_client_secret")
	setting.ApplyPayPalOption("PayPalWebhookId", "WH_LIVE_123")
	setting.ApplyPayPalOption("PayPalMerchantId", "EXAMPLEMERCH1")
	setting.ApplyPayPalOption("PayPalCurrency", "USD")
	setting.ApplyPayPalOption("PayPalUnitPrice", "1")
	setting.ApplyPayPalOption("PayPalMinTopUp", "25")
	setting.ApplyPayPalOption("PayPalBrandName", "Example Gateway")
	setting.ApplyPayPalOption("PayPalReturnUrl", "")
	setting.ApplyPayPalOption("PayPalRiskEnabled", "true")
	setting.ApplyPayPalOption("PayPalRiskTier0SingleUSD", "100")
	setting.ApplyPayPalOption("PayPalRiskTier0DailyUSD", "100")
	setting.ApplyPayPalOption("PayPalRiskTier0WeeklyUSD", "200")
	setting.ApplyPayPalOption("PayPalRiskTier1SingleUSD", "500")
	setting.ApplyPayPalOption("PayPalRiskTier1DailyUSD", "1000")
	setting.ApplyPayPalOption("PayPalRiskTier1WeeklyUSD", "3000")
	setting.ApplyPayPalOption("PayPalRiskTier2SingleUSD", "3000")
	setting.ApplyPayPalOption("PayPalRiskTier2DailyUSD", "10000")
	setting.ApplyPayPalOption("PayPalRiskTier2WeeklyUSD", "25000")
	setting.ApplyPayPalOption("PayPalRiskMaxAccountsPerPayer", "2")
	setting.ApplyPayPalOption("PayPalRiskMaxUnverifiedUSD", "50")
	setting.ApplyPayPalOption("PayPalRiskMaxPendingPerHour", "3")
	setting.ApplyPayPalOption("PayPalRiskMaxDeclined24h", "3")
	setting.ApplyPayPalOption("PayPalRiskMaxOrdersPerIP10m", "4")
	setting.ApplyPayPalOption("PayPalRiskAutoBanOnDispute", "true")
	setting.ApplyPayPalOption("PayPalRiskAlertEmail", "")
	setting.ApplyPayPalOption("PayPalRiskBlockedCountries", "CU,IR,KP,SY,RU,BY")
	setting.ApplyPayPalOption("PayPalEnabled", "true")

	srv, st := newMockPayPalServer(t)
	cli := service.NewPayPalClient(srv.Client())
	cli.SetTestEndpoints(srv.URL, srv.URL)
	SetPayPalClientForTest(cli)
	t.Cleanup(func() {
		SetPayPalClientForTest(nil)
		srv.Close()
		sqlDB, _ := db.DB()
		if sqlDB != nil {
			_ = sqlDB.Close()
		}
		model.DB, model.LOG_DB = prevDB, prevLogDB
		common.SetDatabaseTypes(prevType, prevLogType)
		common.IsMasterNode, common.MemoryCacheEnabled, common.RedisEnabled, common.SQLitePath = prevMaster, prevCache, prevRedis, prevSQLite
	})

	u1 := &model.User{Username: "alice", DisplayName: "Alice", Email: "alice@example.com", AffCode: "ALICE1", Group: "default", Status: common.UserStatusEnabled, Quota: 0}
	u2 := &model.User{Username: "bob", DisplayName: "Bob", Email: "bob@example.com", AffCode: "BOB002", Group: "default", Status: common.UserStatusEnabled, Quota: 0}
	if err := db.Create(u1).Error; err != nil {
		t.Fatalf("create u1: %v", err)
	}
	if err := db.Create(u2).Error; err != nil {
		t.Fatalf("create u2: %v", err)
	}
	return srv, st, u1, u2
}

func doAuthedJSON(t *testing.T, handler gin.HandlerFunc, userID int, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(method, path, &buf)
	c.Request.Header.Set("Content-Type", "application/json")
	c.Set("id", userID)
	handler(c)
	return w
}

func TestPayPalBoundsRoundingAndDisplayModeIndependence(t *testing.T) {
	_, _, u1, _ := setupPayPalTestEnv(t)
	cfg := setting.GetPayPalConfigSnapshot()

	// Reject < 25, > 10000, 0, negative
	for _, bad := range []int64{-5, 0, 24, 10001} {
		if _, err := computePayPalQuote(bad, "default", cfg); err == nil {
			t.Fatalf("expected error for amount=%d", bad)
		}
	}
	// Accept 25 and 10000
	q25, err := computePayPalQuote(25, "default", cfg)
	if err != nil || q25.GrossCents != 2500 || q25.PromisedQuota != 25*500000 {
		t.Fatalf("unexpected $25 quote: %+v err=%v", q25, err)
	}
	qMax, err := computePayPalQuote(10000, "default", cfg)
	if err != nil || qMax.GrossCents != 1000000 {
		t.Fatalf("unexpected $10000 quote: %+v err=%v", qMax, err)
	}

	// Half-up cent rounding: 51 * 0.75 * 0.70 = 26.775 -> exactly 2678 cents ("26.78")
	_ = common.UpdateTopupGroupRatioByJSONString(`{"vip":0.75}`)
	operation_setting.GetPaymentSetting().AmountDiscount = map[int]float64{51: 0.70, 25: 0.90}
	qRound, err := computePayPalQuote(51, "vip", cfg)
	if err != nil || qRound.GrossCents != 2678 || qRound.AmountStr != "26.78" || qRound.PromisedQuota != 51*500000 {
		t.Fatalf("expected 26.78 (2678 cents), got %+v err=%v", qRound, err)
	}
	// Post-discount below $25 floor ($25 * 0.90 = $22.50) MUST be rejected
	if _, err := computePayPalQuote(25, "default", cfg); err == nil {
		t.Fatalf("expected post-discount $22.50 order to be rejected")
	}

	// Identical economics across USD, CNY, and TOKENS display modes
	operation_setting.GetPaymentSetting().AmountDiscount = map[int]float64{}
	for _, mode := range []string{operation_setting.QuotaDisplayTypeUSD, operation_setting.QuotaDisplayTypeCNY, operation_setting.QuotaDisplayTypeTokens} {
		operation_setting.GetGeneralSetting().QuotaDisplayType = mode
		w := doAuthedJSON(t, RequestPayPalAmount, u1.Id, http.MethodPost, "/api/user/paypal/amount", map[string]any{"amount": 50})
		var resp map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		if resp["message"] != "success" || resp["data"] != "50.00" || int64(resp["gross_cents"].(float64)) != 5000 {
			t.Fatalf("display mode %s altered PayPal quote: %+v", mode, resp)
		}
	}
}

func TestPayPalCreateIdempotencyOwnershipManualBypassAndFrozenQuota(t *testing.T) {
	_, st, u1, u2 := setupPayPalTestEnv(t)
	st.forceFirst401Once = true // also proves 401 token refresh retry with same PayPal-Request-Id!

	// 1. Create order with attempt_key
	w1 := doAuthedJSON(t, RequestPayPalPay, u1.Id, http.MethodPost, "/api/user/paypal/pay", map[string]any{
		"amount":      50,
		"attempt_key": "attempt-abc-1",
	})
	var r1 struct {
		Message string `json:"message"`
		Data    struct {
			OrderID    string `json:"order_id"`
			ApproveURL string `json:"approve_url"`
			TradeNo    string `json:"trade_no"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w1.Body.Bytes(), &r1)
	if r1.Message != "success" || r1.Data.OrderID == "" || r1.Data.TradeNo == "" {
		t.Fatalf("create failed: %s", w1.Body.String())
	}
	if st.oauthCalls != 2 || st.createCalls != 1 {
		t.Fatalf("expected 1x 401 refresh retry (oauth=2, create=1), got oauth=%d create=%d", st.oauthCalls, st.createCalls)
	}

	// 2. Identical retry with same attempt_key reuses bound order without second PayPal call
	w2 := doAuthedJSON(t, RequestPayPalPay, u1.Id, http.MethodPost, "/api/user/paypal/pay", map[string]any{
		"amount":      50,
		"attempt_key": "attempt-abc-1",
	})
	var r2 map[string]any
	_ = json.Unmarshal(w2.Body.Bytes(), &r2)
	if st.createCalls != 1 || r2["data"].(map[string]any)["trade_no"] != r1.Data.TradeNo {
		t.Fatalf("expected idempotent reuse, createCalls=%d resp=%v", st.createCalls, r2)
	}

	// 3. Changed amount on same attempt_key -> 409 Conflict
	wConflict := doAuthedJSON(t, RequestPayPalPay, u1.Id, http.MethodPost, "/api/user/paypal/pay", map[string]any{
		"amount":      100,
		"attempt_key": "attempt-abc-1",
	})
	if wConflict.Code != http.StatusConflict {
		t.Fatalf("expected 409 on conflicting attempt_key, got %d %s", wConflict.Code, wConflict.Body.String())
	}

	// 4. P0-1: ManualCompleteTopUp MUST refuse pending PayPal order
	if err := model.ManualCompleteTopUp(r1.Data.TradeNo, "127.0.0.1"); err == nil {
		t.Fatalf("ManualCompleteTopUp should refuse PayPal orders")
	}

	// 5. P0-3: Foreign user capture attempt MUST make ZERO PayPal calls!
	prevGet := st.getOrderCalls
	prevCap := st.captureCalls
	wForeign := doAuthedJSON(t, CapturePayPalPay, u2.Id, http.MethodPost, "/api/user/paypal/capture", map[string]any{
		"order_id": r1.Data.OrderID,
	})
	if st.getOrderCalls != prevGet || st.captureCalls != prevCap {
		t.Fatalf("foreign user capture triggered remote PayPal calls!")
	}
	if !strings.Contains(wForeign.Body.String(), "Order not found") {
		t.Fatalf("expected generic Order not found, got %s", wForeign.Body.String())
	}

	// 6. P0-4: Mutate QuotaPerUnit AFTER create; capture must still grant frozen 50*500,000!
	common.QuotaPerUnit = 999999
	wCap := doAuthedJSON(t, CapturePayPalPay, u1.Id, http.MethodPost, "/api/user/paypal/capture", map[string]any{
		"order_id": r1.Data.OrderID,
	})
	if !strings.Contains(wCap.Body.String(), `"status":"credited"`) {
		t.Fatalf("expected credited status, got %s", wCap.Body.String())
	}
	var refreshed model.User
	_ = model.DB.First(&refreshed, u1.Id).Error
	if refreshed.Quota != 50*500000 {
		t.Fatalf("expected frozen quota %d, got %d", 50*500000, refreshed.Quota)
	}

	// 7. Repeat capture is idempotent with zero second credit
	_ = doAuthedJSON(t, CapturePayPalPay, u1.Id, http.MethodPost, "/api/user/paypal/capture", map[string]any{
		"order_id": r1.Data.OrderID,
	})
	_ = model.DB.First(&refreshed, u1.Id).Error
	if refreshed.Quota != 50*500000 {
		t.Fatalf("duplicate capture double-credited! quota=%d", refreshed.Quota)
	}
}

func TestPayPalCaptureSecurityRejectionsAndPendingECheck(t *testing.T) {
	_, st, u1, _ := setupPayPalTestEnv(t)

	// Test 1: 1-cent mismatch rejected with zero credit
	w1 := doAuthedJSON(t, RequestPayPalPay, u1.Id, http.MethodPost, "/api/user/paypal/pay", map[string]any{"amount": 25})
	var r1 struct {
		Data struct {
			OrderID string `json:"order_id"`
			TradeNo string `json:"trade_no"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w1.Body.Bytes(), &r1)
	if r1.Data.OrderID == "" {
		t.Fatalf("create order 1 missing order_id: %s", w1.Body.String())
	}
	st.captureAmountValue = "24.99"
	_ = doAuthedJSON(t, CapturePayPalPay, u1.Id, http.MethodPost, "/api/user/paypal/capture", map[string]any{"order_id": r1.Data.OrderID})
	var u model.User
	_ = model.DB.First(&u, u1.Id).Error
	if u.Quota != 0 {
		t.Fatalf("1-cent mismatch credited quota=%d", u.Quota)
	}

	// Test 2: PENDING eCheck capture grants zero credit and marks order processing
	st.captureAmountValue = ""
	st.captureStatus = "PENDING"
	w2 := doAuthedJSON(t, RequestPayPalPay, u1.Id, http.MethodPost, "/api/user/paypal/pay", map[string]any{"amount": 30})
	var r2 struct {
		Data struct {
			OrderID string `json:"order_id"`
			TradeNo string `json:"trade_no"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w2.Body.Bytes(), &r2)
	if r2.Data.OrderID == "" {
		t.Fatalf("create order 2 missing order_id: %s", w2.Body.String())
	}
	wCapPending := doAuthedJSON(t, CapturePayPalPay, u1.Id, http.MethodPost, "/api/user/paypal/capture", map[string]any{"order_id": r2.Data.OrderID})
	if !strings.Contains(wCapPending.Body.String(), `"status":"processing"`) {
		t.Fatalf("expected processing status for eCheck pending, got %s", wCapPending.Body.String())
	}
	_ = model.DB.First(&u, u1.Id).Error
	if u.Quota != 0 {
		t.Fatalf("pending eCheck should grant 0 quota, got %d", u.Quota)
	}
}

func TestPayPalWebhookVerificationClosedBrowserAndRefundRecovery(t *testing.T) {
	_, st, u1, _ := setupPayPalTestEnv(t)

	// Create order ($100) while sales enabled, then PAUSE sales (PayPalEnabled=false) to prove P1-3!
	wCreate := doAuthedJSON(t, RequestPayPalPay, u1.Id, http.MethodPost, "/api/user/paypal/pay", map[string]any{"amount": 100})
	var rc struct {
		Data struct {
			OrderID string `json:"order_id"`
			TradeNo string `json:"trade_no"`
		} `json:"data"`
	}
	_ = json.Unmarshal(wCreate.Body.Bytes(), &rc)

	setting.ApplyPayPalOption("PayPalEnabled", "false")

	postWebhook := func(event any, headers map[string]string) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(event)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/paypal/webhook", bytes.NewReader(raw))
		for k, v := range headers {
			c.Request.Header.Set(k, v)
		}
		PayPalWebhook(c)
		return w
	}
	validHeaders := map[string]string{
		"PAYPAL-TRANSMISSION-ID":   "tx-1",
		"PAYPAL-TRANSMISSION-TIME": "2026-12-14T08:00:00Z",
		"PAYPAL-TRANSMISSION-SIG":  "sig-valid",
		"PAYPAL-CERT-URL":          "https://api.paypal.com/cert.pem",
		"PAYPAL-AUTH-ALGO":         "SHA256withRSA",
	}

	// Missing header -> 400
	badHdr := map[string]string{"PAYPAL-TRANSMISSION-ID": "tx-1"}
	if w := postWebhook(map[string]any{"id": "WH-BAD", "event_type": "CHECKOUT.ORDER.APPROVED"}, badHdr); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing headers, got %d", w.Code)
	}

	// Verifier outage -> 503 retryable
	st.verifyHTTPStatus = http.StatusInternalServerError
	if w := postWebhook(map[string]any{"id": "WH-503", "event_type": "CHECKOUT.ORDER.APPROVED"}, validHeaders); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on verifier outage, got %d", w.Code)
	}
	st.verifyHTTPStatus = http.StatusOK

	// Verifier FAILURE -> 400
	st.verifyStatus = "FAILURE"
	if w := postWebhook(map[string]any{"id": "WH-FAIL", "event_type": "CHECKOUT.ORDER.APPROVED"}, validHeaders); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on verification FAILURE, got %d", w.Code)
	}
	st.verifyStatus = "SUCCESS"

	// Valid CHECKOUT.ORDER.APPROVED webhook while sales paused -> captures & credits ONCE even though browser never returned!
	wApproved := postWebhook(map[string]any{
		"id":         "WH-APPROVED-1",
		"event_type": "CHECKOUT.ORDER.APPROVED",
		"resource":   map[string]any{"id": rc.Data.OrderID},
	}, validHeaders)
	if wApproved.Code != http.StatusOK {
		t.Fatalf("expected 200 on approved webhook, got %d", wApproved.Code)
	}
	var u model.User
	_ = model.DB.First(&u, u1.Id).Error
	if u.Quota != 100*500000 {
		t.Fatalf("expected 100 USD quota (%d), got %d", 100*500000, u.Quota)
	}

	// Follow-up PAYMENT.CAPTURE.COMPLETED omitting custom_id + concurrent delivery -> STILL credited only once!
	capID := "CAP_" + rc.Data.OrderID
	var wg sync.WaitGroup
	var okCount atomic.Int32
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ev := map[string]any{
				"id":         "WH-CAP-COMP-" + string(rune('0'+idx)),
				"event_type": "PAYMENT.CAPTURE.COMPLETED",
				"resource": map[string]any{
					"id":     capID,
					"status": "COMPLETED",
					"amount": map[string]any{"currency_code": "USD", "value": "100.00"},
					"supplementary_data": map[string]any{
						"related_ids": map[string]any{"order_id": rc.Data.OrderID},
					},
				},
			}
			if postWebhook(ev, validHeaders).Code == http.StatusOK {
				okCount.Add(1)
			}
		}(i)
	}
	wg.Wait()
	_ = model.DB.First(&u, u1.Id).Error
	if u.Quota != 100*500000 {
		t.Fatalf("concurrent capture webhooks double-credited! quota=%d", u.Quota)
	}

	// Stale decline after credit MUST NOT overwrite credited status
	_ = postWebhook(map[string]any{
		"id":         "WH-STALE-DECLINE",
		"event_type": "PAYMENT.CAPTURE.DECLINED",
		"resource":   map[string]any{"id": capID},
	}, validHeaders)
	ordAfter, _ := model.GetPayPalOrderByTradeNo(rc.Data.TradeNo)
	if !ordAfter.Credited || ordAfter.Status != model.PayPalOrderStatusCredited {
		t.Fatalf("stale decline mutated credited order: %+v", ordAfter)
	}

	// Partial refund $30 + repeat delivery + remaining $70 refund (after user spent $20!)
	_ = model.DB.Model(&model.User{}).Where("id = ?", u1.Id).Update("quota", 80*500000).Error
	refundEv1 := map[string]any{
		"id":         "WH-REF-1",
		"event_type": "PAYMENT.CAPTURE.REFUNDED",
		"resource": map[string]any{
			"id":     "REF_30",
			"amount": map[string]any{"currency_code": "USD", "value": "30.00"},
			"links":  []any{map[string]any{"rel": "up", "href": "https://api-m.paypal.com/v2/payments/captures/" + capID}},
		},
	}
	_ = postWebhook(refundEv1, validHeaders)
	// Duplicate with different webhook event_id but same refund id -> deduplicated by AdjustmentKey!
	refundEv1Dup := map[string]any{
		"id":         "WH-REF-1-DUP",
		"event_type": "PAYMENT.CAPTURE.REFUNDED",
		"resource":   refundEv1["resource"],
	}
	_ = postWebhook(refundEv1Dup, validHeaders)
	refundEv2 := map[string]any{
		"id":         "WH-REF-2",
		"event_type": "PAYMENT.CAPTURE.REFUNDED",
		"resource": map[string]any{
			"id":     "REF_70",
			"amount": map[string]any{"currency_code": "USD", "value": "70.00"},
			"links":  []any{map[string]any{"rel": "up", "href": "https://api-m.paypal.com/v2/payments/captures/" + capID}},
		},
	}
	_ = postWebhook(refundEv2, validHeaders)

	_ = model.DB.First(&u, u1.Id).Error
	ordFinal, _ := model.GetPayPalOrderByTradeNo(rc.Data.TradeNo)
	if u.Quota != 0 {
		t.Fatalf("expected user quota clamped cleanly to 0 after full refund with spent funds, got %d", u.Quota)
	}
	if ordFinal.RefundedCents != 10000 || ordFinal.RecoveredQuota != 80*500000 || ordFinal.UnrecoveredQuota != 20*500000 {
		t.Fatalf("unexpected refund ledger: refunded_cents=%d recovered=%d unrecovered=%d",
			ordFinal.RefundedCents, ordFinal.RecoveredQuota, ordFinal.UnrecoveredQuota)
	}
}

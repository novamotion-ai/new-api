/*
Copyright (C) 2023-2026 QuantumNous
Added 2026-12-17: End-to-end & adversarial tests for Oceanpayment Hosted Checkout, dual-signature XML webhooks,
cross-channel shared tiered anti-fraud, chargeback Kill Switch, card blacklisting, and secret redaction.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.
*/
package controller

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting"
	"github.com/QuantumNous/new-api/setting/system_setting"
	"github.com/gin-gonic/gin"
)

const testOceanpaymentSecret = "sandbox_test_secure_code_0123456789abcdef0123456789abcdef012345"

type mockOceanpaymentState struct {
	mu             sync.Mutex
	sendTradeCalls int
	queryCalls     int
	lastForm       url.Values
	queryResults   map[string]*service.OceanpaymentOrderQueryInfo
}

func newMockOceanpaymentServer(t *testing.T) (*httptest.Server, *mockOceanpaymentState) {
	t.Helper()
	st := &mockOceanpaymentState{
		queryResults: map[string]*service.OceanpaymentOrderQueryInfo{},
	}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		defer st.mu.Unlock()
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/xml; charset=UTF-8")

		switch r.URL.Path {
		case "/gateway/service/sendTrade":
			st.sendTradeCalls++
			st.lastForm = r.PostForm
			// Verify incoming request signature strictly
			expectedSign := service.SignOceanpaymentSendTrade(
				r.PostFormValue("account"),
				r.PostFormValue("terminal"),
				r.PostFormValue("backUrl"),
				r.PostFormValue("order_number"),
				r.PostFormValue("order_currency"),
				r.PostFormValue("order_amount"),
				r.PostFormValue("billing_firstName"),
				r.PostFormValue("billing_lastName"),
				r.PostFormValue("billing_email"),
				testOceanpaymentSecret,
			)
			if !strings.EqualFold(expectedSign, r.PostFormValue("signValue")) {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte("bad request signature"))
				return
			}
			pid := fmt.Sprintf("OPPAY%06d", st.sendTradeCalls)
			resp := service.OceanpaymentSendTradeXML{
				Account:       r.PostFormValue("account"),
				Terminal:      r.PostFormValue("terminal"),
				OrderNumber:   r.PostFormValue("order_number"),
				OrderCurrency: r.PostFormValue("order_currency"),
				OrderAmount:   r.PostFormValue("order_amount"),
				OrderNotes:    r.PostFormValue("order_notes"),
				PaymentID:     pid,
				PayURL:        srv.URL + "/gateway/service/redirect?pay_id=" + pid,
				PayResults:    "1",
				PayDetails:    "0000:Success",
			}
			resp.SignValue = strings.ToUpper(service.SignOceanpaymentSendTradeResponse(&resp, testOceanpaymentSecret))
			out, _ := xml.Marshal(struct {
				XMLName xml.Name `xml:"respon"`
				service.OceanpaymentSendTradeXML
			}{OceanpaymentSendTradeXML: resp})
			_, _ = w.Write([]byte(xml.Header + string(out)))
			return

		case "/service/check/normal":
			st.queryCalls++
			orderNo := r.PostFormValue("order_number")
			expectedSign := service.SignOceanpaymentOrderQuery(
				r.PostFormValue("account"),
				r.PostFormValue("terminal"),
				orderNo,
				testOceanpaymentSecret,
			)
			if !strings.EqualFold(expectedSign, r.PostFormValue("signValue")) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			info, ok := st.queryResults[orderNo]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			copied := *info
			copied.SignValue = strings.ToUpper(service.SignOceanpaymentOrderQueryResponse(&copied, testOceanpaymentSecret))
			out, _ := xml.Marshal(struct {
				XMLName     xml.Name                           `xml:"response"`
				PaymentInfo service.OceanpaymentOrderQueryInfo `xml:"paymentInfo"`
			}{PaymentInfo: copied})
			_, _ = w.Write([]byte(xml.Header + string(out)))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	return srv, st
}

func setupOceanpaymentTestEnv(t *testing.T) (*httptest.Server, *mockOceanpaymentState, *model.User, *model.User) {
	t.Helper()
	_, _, u1, u2 := setupPayPalTestEnv(t)

	if err := model.DB.AutoMigrate(&model.OceanpaymentOrder{}, &model.OceanpaymentWebhookEvent{}, &model.OceanpaymentAdjustment{}); err != nil {
		t.Fatalf("automigrate oceanpayment: %v", err)
	}

	srv, st := newMockOceanpaymentServer(t)
	t.Cleanup(srv.Close)

	SetOceanpaymentClientForTest(&service.OceanpaymentClient{
		HTTPClient:       srv.Client(),
		TestTradeBaseURL: srv.URL,
		TestQueryBaseURL: srv.URL,
	})
	t.Cleanup(func() { SetOceanpaymentClientForTest(nil) })

	prevServerAddr := system_setting.ServerAddress
	system_setting.ServerAddress = "https://console.example.com"
	t.Cleanup(func() { system_setting.ServerAddress = prevServerAddr })

	// Configure Oceanpayment in sandbox mode (matching PayPal's sandbox env in setupPayPalTestEnv)
	setting.ApplyOceanpaymentOption("OceanpaymentSandbox", "true")
	setting.ApplyOceanpaymentOption("OceanpaymentAccount", "995149")
	setting.ApplyOceanpaymentOption("OceanpaymentTerminal", "99514901")
	setting.ApplyOceanpaymentOption("OceanpaymentSecureCodeSecret", testOceanpaymentSecret)
	setting.ApplyOceanpaymentOption("OceanpaymentCurrency", "USD")
	setting.ApplyOceanpaymentOption("OceanpaymentUnitPrice", "1")
	setting.ApplyOceanpaymentOption("OceanpaymentMinTopUp", "25")
	setting.ApplyOceanpaymentOption("OceanpaymentProductName", "API Compute Credits")
	setting.ApplyOceanpaymentOption("OceanpaymentReturnUrl", "")
	setting.ApplyOceanpaymentOption("OceanpaymentNoticeUrl", "")
	setting.ApplyOceanpaymentOption("OceanpaymentEnforceWebhookIP", "false")
	setting.ApplyOceanpaymentOption("OceanpaymentEnabled", "true")
	t.Cleanup(func() {
		setting.ApplyOceanpaymentOption("OceanpaymentEnabled", "false")
		setting.ApplyOceanpaymentOption("OceanpaymentSecureCodeSecret", "")
	})

	return srv, st, u1, u2
}

func buildSignedOceanpaymentTxXML(orderNo, paymentID, amount, status, authType, cardNum, cardCountry string) string {
	cb := &service.OceanpaymentTransactionNotification{
		NoticeType:      "transaction",
		ResponseType:    "1",
		Account:         "995149",
		Terminal:        "99514901",
		Methods:         "Credit Card",
		OrderNumber:     orderNo,
		CardCountry:     cardCountry,
		OrderCurrency:   "USD",
		OrderAmount:     amount,
		OrderNotes:      "uid:1",
		CardNumber:      cardNum,
		CardType:        "Visa",
		PaymentCountry:  cardCountry,
		PaymentID:       paymentID,
		PaymentAuthType: authType,
		PaymentStatus:   status,
		PaymentDetails:  "80000:Transaction Approved",
		PaymentRisk:     "",
	}
	cb.SignValue = strings.ToUpper(service.SignOceanpaymentTransactionCallback(cb, testOceanpaymentSecret))
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<response>
  <notice_type>transaction</notice_type>
  <response_type>1</response_type>
  <account>%s</account>
  <terminal>%s</terminal>
  <signValue>%s</signValue>
  <methods>Credit Card</methods>
  <order_number>%s</order_number>
  <card_country>%s</card_country>
  <order_currency>USD</order_currency>
  <order_amount>%s</order_amount>
  <order_notes>uid:1</order_notes>
  <card_number>%s</card_number>
  <card_type>Visa</card_type>
  <payment_country>%s</payment_country>
  <payment_id>%s</payment_id>
  <payment_authType>%s</payment_authType>
  <payment_status>%s</payment_status>
  <payment_details>80000:Transaction Approved</payment_details>
  <payment_risk></payment_risk>
</response>`,
		cb.Account, cb.Terminal, cb.SignValue, cb.OrderNumber, cb.CardCountry,
		cb.OrderAmount, cb.CardNumber, cb.PaymentCountry, cb.PaymentID, cb.PaymentAuthType, cb.PaymentStatus,
	)
}

func buildSignedOceanpaymentBizXML(noticeType, orderNo, paymentID, amount, pushID, pushStatus, pushDetails string) string {
	cb := &service.OceanpaymentBusinessNotification{
		Account:       "995149",
		Terminal:      "99514901",
		OrderNumber:   orderNo,
		OrderCurrency: "USD",
		OrderAmount:   amount,
		PaymentID:     paymentID,
		RefundNumber:  "",
		NoticeType:    noticeType,
		PushID:        pushID,
		PushStatus:    pushStatus,
		PushDetails:   pushDetails,
	}
	cb.SignValue = strings.ToUpper(service.SignOceanpaymentBusinessNotice(cb, testOceanpaymentSecret))
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<response>
  <account>%s</account>
  <terminal>%s</terminal>
  <signValue>%s</signValue>
  <order_number>%s</order_number>
  <order_currency>USD</order_currency>
  <order_amount>%s</order_amount>
  <payment_id>%s</payment_id>
  <refund_number></refund_number>
  <notice_type>%s</notice_type>
  <push_id>%s</push_id>
  <push_status>%s</push_status>
  <push_details>%s</push_details>
  <payment_cpdTime>2026-12-17 10:00:00</payment_cpdTime>
</response>`,
		cb.Account, cb.Terminal, cb.SignValue, cb.OrderNumber, cb.OrderAmount,
		cb.PaymentID, cb.NoticeType, cb.PushID, cb.PushStatus, cb.PushDetails,
	)
}

func postOceanpaymentWebhook(t *testing.T, xmlBody string, remoteIP string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/oceanpayment/webhook", strings.NewReader(xmlBody))
	c.Request.Header.Set("Content-Type", "application/xml")
	if remoteIP != "" {
		c.Request.RemoteAddr = remoteIP + ":44300"
	}
	OceanpaymentWebhook(c)
	return w
}

func validOceanpaymentPayPayload(amount int64, attemptKey string) map[string]any {
	return map[string]any{
		"amount":             amount,
		"attempt_key":        attemptKey,
		"expected_cents":     amount * 100,
		"billing_first_name": "John",
		"billing_last_name":  "Doe",
		"billing_email":      "john.doe@company.com",
		"billing_country":    "US",
		"billing_state":      "CA",
	}
}

func TestOceanpaymentHostedCheckoutWebhookReturnAndIdempotency(t *testing.T) {
	_, st, u1, _ := setupOceanpaymentTestEnv(t)

	// 1. Quote succeeds with Tier 0 risk limits
	wQuote := doAuthedJSONWithIP(t, RequestOceanpaymentAmount, u1.Id, "203.0.113.20", http.MethodPost, "/api/user/oceanpayment/amount", map[string]any{"amount": 50})
	var qResp map[string]any
	_ = json.Unmarshal(wQuote.Body.Bytes(), &qResp)
	if qResp["message"] != "success" || qResp["data"] != "50.00" {
		t.Fatalf("unexpected quote response: %v", qResp)
	}
	if int(qResp["single_max_usd"].(float64)) != 100 {
		t.Fatalf("expected shared Tier 0 single_max_usd=100, got %v", qResp["single_max_usd"])
	}

	// 2. Create checkout -> calls sendTrade once, returns pay_url
	wPay := doAuthedJSONWithIP(t, RequestOceanpaymentPay, u1.Id, "203.0.113.20", http.MethodPost, "/api/user/oceanpayment/pay", validOceanpaymentPayPayload(50, "op-att-1"))
	var pResp map[string]any
	_ = json.Unmarshal(wPay.Body.Bytes(), &pResp)
	if pResp["message"] != "success" {
		t.Fatalf("expected pay success, got %v", pResp)
	}
	data := pResp["data"].(map[string]any)
	tradeNo := data["trade_no"].(string)
	paymentID := data["payment_id"].(string)
	if !strings.HasPrefix(tradeNo, "op_") || paymentID == "" || !strings.Contains(data["pay_url"].(string), "/gateway/service/redirect") {
		t.Fatalf("unexpected pay data: %v", data)
	}
	if st.sendTradeCalls != 1 {
		t.Fatalf("expected 1 sendTrade call, got %d", st.sendTradeCalls)
	}

	// 3. Idempotent attempt_key reuse -> returns same pay_url WITHOUT calling sendTrade again
	wPayRetry := doAuthedJSONWithIP(t, RequestOceanpaymentPay, u1.Id, "203.0.113.20", http.MethodPost, "/api/user/oceanpayment/pay", validOceanpaymentPayPayload(50, "op-att-1"))
	var pRespRetry map[string]any
	_ = json.Unmarshal(wPayRetry.Body.Bytes(), &pRespRetry)
	if pRespRetry["message"] != "success" || st.sendTradeCalls != 1 {
		t.Fatalf("expected idempotent retry with 0 new sendTrade calls, got calls=%d resp=%v", st.sendTradeCalls, pRespRetry)
	}

	// 4. Signed webhook with payment_status=0 (initial failed attempt) -> marks failed, 0 quota
	wFail := postOceanpaymentWebhook(t, buildSignedOceanpaymentTxXML(tradeNo, paymentID, "50.0", "0", "2", "411111***1111", "US"), "52.77.42.94")
	if wFail.Code != http.StatusOK || wFail.Body.String() != "receive-ok" {
		t.Fatalf("expected exact 'receive-ok', got code=%d body=%q", wFail.Code, wFail.Body.String())
	}
	var refreshed model.User
	_ = model.DB.First(&refreshed, u1.Id).Error
	if refreshed.Quota != u1.Quota {
		t.Fatalf("failed webhook must not credit quota")
	}

	// 5. Subsequent signed webhook with payment_status=1 (superseding failed attempt per Oceanpayment spec!) -> credits exactly $50
	wOk := postOceanpaymentWebhook(t, buildSignedOceanpaymentTxXML(tradeNo, paymentID, "50.0", "1", "2", "411111***1111", "US"), "52.77.42.94")
	if wOk.Code != http.StatusOK || wOk.Body.String() != "receive-ok" {
		t.Fatalf("expected exact 'receive-ok', got code=%d body=%q", wOk.Code, wOk.Body.String())
	}
	expectedQuota := u1.Quota + int(50*common.QuotaPerUnit)
	_ = model.DB.First(&refreshed, u1.Id).Error
	if refreshed.Quota != expectedQuota {
		t.Fatalf("expected user quota=%d after $50 settlement, got %d", expectedQuota, refreshed.Quota)
	}

	// 6. Duplicate webhook replay -> exact 'receive-ok', zero double-credit
	wDup := postOceanpaymentWebhook(t, buildSignedOceanpaymentTxXML(tradeNo, paymentID, "50.0", "1", "2", "411111***1111", "US"), "52.77.42.94")
	if wDup.Code != http.StatusOK || wDup.Body.String() != "receive-ok" {
		t.Fatalf("expected exact 'receive-ok' on duplicate, got %q", wDup.Body.String())
	}
	_ = model.DB.First(&refreshed, u1.Id).Error
	if refreshed.Quota != expectedQuota {
		t.Fatalf("duplicate webhook double-credited user! quota=%d", refreshed.Quota)
	}

	// 7. Synchronous POST backUrl return -> 303 See Other redirect to /wallet?oceanpayment_return=1&status=credited
	form := url.Values{}
	form.Set("account", "995149")
	form.Set("terminal", "99514901")
	form.Set("order_number", tradeNo)
	form.Set("order_currency", "USD")
	form.Set("order_amount", "50.00")
	form.Set("order_notes", "uid:1")
	form.Set("card_number", "411111***1111")
	form.Set("payment_id", paymentID)
	form.Set("payment_authType", "2")
	form.Set("payment_status", "1")
	form.Set("payment_details", "80000:Transaction Approved")
	form.Set("payment_risk", "")
	retSign := service.SignOceanpaymentTransactionCallback(&service.OceanpaymentTransactionNotification{
		Account: "995149", Terminal: "99514901", OrderNumber: tradeNo, OrderCurrency: "USD", OrderAmount: "50.00",
		OrderNotes: "uid:1", CardNumber: "411111***1111", PaymentID: paymentID, PaymentAuthType: "2",
		PaymentStatus: "1", PaymentDetails: "80000:Transaction Approved", PaymentRisk: "",
	}, testOceanpaymentSecret)
	form.Set("signValue", retSign)

	wRet := httptest.NewRecorder()
	eng := gin.New()
	eng.POST("/api/oceanpayment/return", OceanpaymentReturn)
	reqRet := httptest.NewRequest(http.MethodPost, "/api/oceanpayment/return", strings.NewReader(form.Encode()))
	reqRet.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	eng.ServeHTTP(wRet, reqRet)
	if wRet.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 See Other from return handler, got %d", wRet.Code)
	}
	loc := wRet.Header().Get("Location")
	if !strings.Contains(loc, "oceanpayment_return=1") || !strings.Contains(loc, "status=credited") || !strings.Contains(loc, "trade_no="+tradeNo) {
		t.Fatalf("unexpected return redirect location: %s", loc)
	}
}

func TestOceanpaymentTamperedWebhookAndCrossChannelRiskEnforcement(t *testing.T) {
	_, st, u1, u2 := setupOceanpaymentTestEnv(t)

	// 1. Tier 0 single limit ($150 > $100) rejected BEFORE sendTrade
	wOver := doAuthedJSONWithIP(t, RequestOceanpaymentPay, u1.Id, "203.0.113.30", http.MethodPost, "/api/user/oceanpayment/pay", validOceanpaymentPayPayload(150, "over-1"))
	var rOver map[string]any
	_ = json.Unmarshal(wOver.Body.Bytes(), &rOver)
	if rOver["message"] == "success" || st.sendTradeCalls != 0 {
		t.Fatalf("expected Tier 0 $150 blocked before sendTrade, calls=%d resp=%v", st.sendTradeCalls, rOver)
	}

	// 2. Sanctioned billing country (RU) blocked before sendTrade
	ruPayload := validOceanpaymentPayPayload(50, "ru-1")
	ruPayload["billing_country"] = "RU"
	wRU := doAuthedJSONWithIP(t, RequestOceanpaymentPay, u1.Id, "203.0.113.30", http.MethodPost, "/api/user/oceanpayment/pay", ruPayload)
	var rRU map[string]any
	_ = json.Unmarshal(wRU.Body.Bytes(), &rRU)
	if rRU["message"] == "success" || st.sendTradeCalls != 0 {
		t.Fatalf("expected RU billing country blocked, resp=%v", rRU)
	}

	// 3. Disposable billing email blocked for Tier 0
	dispPayload := validOceanpaymentPayPayload(50, "disp-1")
	dispPayload["billing_email"] = "fraud@sub.mailinator.com"
	wDisp := doAuthedJSONWithIP(t, RequestOceanpaymentPay, u1.Id, "203.0.113.30", http.MethodPost, "/api/user/oceanpayment/pay", dispPayload)
	var rDisp map[string]any
	_ = json.Unmarshal(wDisp.Body.Bytes(), &rDisp)
	if rDisp["message"] == "success" || st.sendTradeCalls != 0 {
		t.Fatalf("expected disposable email blocked, resp=%v", rDisp)
	}

	// 4. Multi-tab pending reservation prevents opening 2x $60 checkouts simultaneously (> $100 24h cap)
	wTab1 := doAuthedJSONWithIP(t, RequestOceanpaymentPay, u1.Id, "203.0.113.30", http.MethodPost, "/api/user/oceanpayment/pay", validOceanpaymentPayPayload(60, "tab-1"))
	wTab2 := doAuthedJSONWithIP(t, RequestOceanpaymentPay, u1.Id, "203.0.113.30", http.MethodPost, "/api/user/oceanpayment/pay", validOceanpaymentPayPayload(60, "tab-2"))
	var rt1, rt2 map[string]any
	_ = json.Unmarshal(wTab1.Body.Bytes(), &rt1)
	_ = json.Unmarshal(wTab2.Body.Bytes(), &rt2)
	if rt1["message"] != "success" {
		t.Fatalf("expected tab 1 $60 checkout to succeed, got %v", rt1)
	}
	if rt2["message"] == "success" {
		t.Fatalf("expected tab 2 $60 checkout to be blocked by active pending reservation, got %v", rt2)
	}

	tradeNo1 := rt1["data"].(map[string]any)["trade_no"].(string)
	paymentID1 := rt1["data"].(map[string]any)["payment_id"].(string)

	// 5. Tampered amount webhook (59.99 vs 60.00) must NOT credit quota
	badAmtXML := buildSignedOceanpaymentTxXML(tradeNo1, paymentID1, "59.99", "1", "2", "411111***1111", "US")
	wBadAmt := postOceanpaymentWebhook(t, badAmtXML, "52.77.42.94")
	if wBadAmt.Body.String() != "receive-ok" {
		t.Fatalf("expected receive-ok ack on non-retryable mismatch, got %q", wBadAmt.Body.String())
	}
	var u1After model.User
	_ = model.DB.First(&u1After, u1.Id).Error
	if u1After.Quota != u1.Quota {
		t.Fatalf("amount mismatch must NOT credit quota")
	}

	// 6. Cross-channel shared 24h cap: settle $60 on PayPal for u2, then u2 tries $50 on Oceanpayment (60+50 > 100) -> BLOCKED; $40 -> ALLOWED!
	now := common.GetTimestamp()
	ppOrderID := "PP_ORD_CROSS"
	ppCapID := "PP_CAP_CROSS"
	if err := model.DB.Create(&model.PayPalOrder{
		TradeNo: "pp_cross_60", UserId: u2.Id, Environment: setting.OceanpaymentEnvSandbox,
		Currency: "USD", FaceAmountUSD: 60, QuotedAmountCents: 6000, PromisedQuota: int(60 * common.QuotaPerUnit),
		PayPalOrderId: &ppOrderID, CaptureId: &ppCapID, CaptureStatus: "COMPLETED",
		Credited: true, Status: model.PayPalOrderStatusCredited, CreateTime: now, UpdateTime: now,
	}).Error; err != nil {
		t.Fatalf("seed paypal order: %v", err)
	}

	wCross50 := doAuthedJSONWithIP(t, RequestOceanpaymentPay, u2.Id, "203.0.113.31", http.MethodPost, "/api/user/oceanpayment/pay", validOceanpaymentPayPayload(50, "cross-50"))
	var rCross50 map[string]any
	_ = json.Unmarshal(wCross50.Body.Bytes(), &rCross50)
	if rCross50["message"] == "success" {
		t.Fatalf("expected cross-channel $60 PayPal + $50 Card > $100 to be blocked, got %v", rCross50)
	}

	wCross40 := doAuthedJSONWithIP(t, RequestOceanpaymentPay, u2.Id, "203.0.113.31", http.MethodPost, "/api/user/oceanpayment/pay", validOceanpaymentPayPayload(40, "cross-40"))
	var rCross40 map[string]any
	_ = json.Unmarshal(wCross40.Body.Bytes(), &rCross40)
	if rCross40["message"] != "success" {
		t.Fatalf("expected cross-channel $60 PayPal + $40 Card == $100 to succeed, got %v", rCross40)
	}
}

func TestOceanpaymentChargebackKillSwitchCardBlacklistAndSanctionedCardHold(t *testing.T) {
	_, _, u1, u2 := setupOceanpaymentTestEnv(t)

	// Capture alert emails deterministically
	var emailMu sync.Mutex
	var alertSubjects, alertBodies []string
	alertDone := make(chan struct{}, 10)
	SetPayPalRiskEmailSenderForTest(func(subject, receiver, content string) error {
		emailMu.Lock()
		alertSubjects = append(alertSubjects, subject)
		alertBodies = append(alertBodies, content)
		emailMu.Unlock()
		alertDone <- struct{}{}
		return nil
	})
	t.Cleanup(func() { SetPayPalRiskEmailSenderForTest(nil) })
	setting.ApplyPayPalOption("PayPalRiskAlertEmail", "ops@example.com")
	setting.ApplyPayPalOption("PayPalRiskAutoBanOnDispute", "true")

	// Give u1 an active API token to verify kill-switch revocation
	tok := &model.Token{UserId: u1.Id, Key: "op_kill_test_tok_1", Name: "prod", Status: common.TokenStatusEnabled}
	if err := model.DB.Create(tok).Error; err != nil {
		t.Fatalf("create token: %v", err)
	}

	// 1. Settle $50 card order on card 411111***1111 for u1
	wPay := doAuthedJSONWithIP(t, RequestOceanpaymentPay, u1.Id, "203.0.113.50", http.MethodPost, "/api/user/oceanpayment/pay", validOceanpaymentPayPayload(50, "cb-1"))
	var pResp map[string]any
	_ = json.Unmarshal(wPay.Body.Bytes(), &pResp)
	d := pResp["data"].(map[string]any)
	tradeNo := d["trade_no"].(string)
	paymentID := d["payment_id"].(string)

	wSettle := postOceanpaymentWebhook(t, buildSignedOceanpaymentTxXML(tradeNo, paymentID, "50.00", "1", "2", "411111***1111", "US"), "52.77.42.94")
	if wSettle.Body.String() != "receive-ok" {
		t.Fatalf("expected receive-ok on settle, got %q", wSettle.Body.String())
	}

	// 2. Fire signed business-order chargeBack webhook -> triggers Layer 5 Kill Switch!
	cbXML := buildSignedOceanpaymentBizXML("chargeBack", tradeNo, paymentID, "50.00", "PUSH_CB_001", "1", "10.4 Other Fraud - Card Absent")
	wCB := postOceanpaymentWebhook(t, cbXML, "52.77.42.94")
	if wCB.Code != http.StatusOK || wCB.Body.String() != "receive-ok" {
		t.Fatalf("expected receive-ok on chargeback, got code=%d body=%q", wCB.Code, wCB.Body.String())
	}

	select {
	case <-alertDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for Oceanpayment chargeback alert email")
	}

	var u1Check model.User
	_ = model.DB.First(&u1Check, u1.Id).Error
	if u1Check.Status != common.UserStatusDisabled {
		t.Fatalf("expected u1 auto-banned on chargeBack, got status=%d", u1Check.Status)
	}
	if u1Check.Quota != u1.Quota {
		t.Fatalf("expected unspent $50 quota recovered back to %d, got %d", u1.Quota, u1Check.Quota)
	}
	var tokCheck model.Token
	_ = model.DB.First(&tokCheck, tok.Id).Error
	if tokCheck.Status != common.TokenStatusDisabled {
		t.Fatalf("expected u1 API token disabled on chargeBack")
	}

	emailMu.Lock()
	if len(alertSubjects) == 0 || !strings.Contains(alertSubjects[0], "Oceanpayment Risk Alert") || !strings.Contains(alertBodies[0], "411111***1111") {
		t.Fatalf("unexpected alert email: subj=%v", alertSubjects)
	}
	emailMu.Unlock()

	// 3. New account u2 tries paying with the SAME blacklisted card mask 411111***1111 -> held as funded_uncredited with 0 quota granted!
	wPay2 := doAuthedJSONWithIP(t, RequestOceanpaymentPay, u2.Id, "198.51.100.77", http.MethodPost, "/api/user/oceanpayment/pay", map[string]any{
		"amount":             30,
		"attempt_key":        "u2-bl-card",
		"billing_first_name": "Jane",
		"billing_last_name":  "Smith",
		"billing_email":      "jane.smith@other.com",
		"billing_country":    "US",
		"billing_state":      "NY",
	})
	var pResp2 map[string]any
	_ = json.Unmarshal(wPay2.Body.Bytes(), &pResp2)
	if pResp2["message"] != "success" {
		t.Fatalf("expected u2 order create to succeed before card is seen, got %v", pResp2)
	}
	d2 := pResp2["data"].(map[string]any)
	wSettle2 := postOceanpaymentWebhook(t, buildSignedOceanpaymentTxXML(d2["trade_no"].(string), d2["payment_id"].(string), "30.00", "1", "2", "411111***1111", "US"), "52.77.42.94")
	if wSettle2.Body.String() != "receive-ok" {
		t.Fatalf("expected receive-ok, got %q", wSettle2.Body.String())
	}
	var u2Check model.User
	_ = model.DB.First(&u2Check, u2.Id).Error
	if u2Check.Quota != u2.Quota {
		t.Fatalf("blacklisted card mask must NOT credit quota to u2!")
	}
	ord2, _ := model.GetOceanpaymentOrderByTradeNo(d2["trade_no"].(string))
	if ord2.Status != model.OceanpaymentOrderStatusFundedUncredited || ord2.RiskReason != "blacklisted_card_mask" {
		t.Fatalf("expected funded_uncredited / blacklisted_card_mask, got status=%s reason=%s", ord2.Status, ord2.RiskReason)
	}

	// 4. Sanctioned card_country (RU) on an order whose billing_country was US -> held as funded_uncredited with 0 quota!
	wPay3 := doAuthedJSONWithIP(t, RequestOceanpaymentPay, u2.Id, "198.51.100.78", http.MethodPost, "/api/user/oceanpayment/pay", map[string]any{
		"amount":             25,
		"attempt_key":        "u2-ru-card",
		"billing_first_name": "Jane",
		"billing_last_name":  "Smith",
		"billing_email":      "jane.smith@other.com",
		"billing_country":    "US",
		"billing_state":      "NY",
	})
	var pResp3 map[string]any
	_ = json.Unmarshal(wPay3.Body.Bytes(), &pResp3)
	d3 := pResp3["data"].(map[string]any)
	_ = postOceanpaymentWebhook(t, buildSignedOceanpaymentTxXML(d3["trade_no"].(string), d3["payment_id"].(string), "25.00", "1", "0", "555555***4444", "RU"), "52.77.42.94")
	_ = model.DB.First(&u2Check, u2.Id).Error
	if u2Check.Quota != u2.Quota {
		t.Fatalf("RU-issued card must NOT credit quota to u2!")
	}
	ord3, _ := model.GetOceanpaymentOrderByTradeNo(d3["trade_no"].(string))
	if ord3.Status != model.OceanpaymentOrderStatusFundedUncredited || ord3.RiskReason != "sanctioned_card_country_RU" {
		t.Fatalf("expected funded_uncredited / sanctioned_card_country_RU, got status=%s reason=%s", ord3.Status, ord3.RiskReason)
	}
}

func TestOceanpaymentAdminReconcileAndSecretRedaction(t *testing.T) {
	_, st, u1, _ := setupOceanpaymentTestEnv(t)

	// 1. Create pending $40 order
	wPay := doAuthedJSONWithIP(t, RequestOceanpaymentPay, u1.Id, "203.0.113.80", http.MethodPost, "/api/user/oceanpayment/pay", validOceanpaymentPayPayload(40, "rec-1"))
	var pResp map[string]any
	_ = json.Unmarshal(wPay.Body.Bytes(), &pResp)
	d := pResp["data"].(map[string]any)
	tradeNo := d["trade_no"].(string)
	paymentID := d["payment_id"].(string)

	// 2. Seed authoritative QueryOrder response with payment_results=1 and call AdminCompleteTopUp
	st.mu.Lock()
	st.queryResults[tradeNo] = &service.OceanpaymentOrderQueryInfo{
		Account:         "995149",
		Terminal:        "99514901",
		OrderNumber:     tradeNo,
		OrderCurrency:   "USD",
		OrderAmount:     "40.00",
		OrderSourceURL:  "https://console.example.com",
		PaymentID:       paymentID,
		PaymentResults:  "1",
		PaymentDetails:  "80000:Transaction Approved",
		PaymentDateTime: "2026-12-17 10:00:00",
		AuthStatus:      "0",
	}
	st.mu.Unlock()

	wAdm := doAuthedJSONWithIP(t, AdminCompleteTopUp, 1, "127.0.0.1", http.MethodPost, "/api/user/topup/complete", map[string]any{"trade_no": tradeNo})
	if wAdm.Code != http.StatusOK || !strings.Contains(wAdm.Body.String(), `"success":true`) {
		t.Fatalf("expected authoritative AdminCompleteTopUp to succeed, got code=%d body=%s", wAdm.Code, wAdm.Body.String())
	}
	if st.queryCalls != 1 {
		t.Fatalf("expected 1 Oceanpayment QueryOrder call, got %d", st.queryCalls)
	}
	var refreshed model.User
	_ = model.DB.First(&refreshed, u1.Id).Error
	if refreshed.Quota != u1.Quota+int(40*common.QuotaPerUnit) {
		t.Fatalf("expected $40 credited after reconciliation, got %d", refreshed.Quota)
	}

	// 3. SaveOceanpayment preserves secret when blank, and GET /api/option/ redacts OceanpaymentSecureCodeSecret
	if common.OptionMap == nil {
		common.OptionMap = map[string]string{}
	}
	body, _ := json.Marshal(SaveOceanpaymentConfigRequest{
		Enabled:     true,
		Sandbox:     true,
		Account:     "995149",
		Terminal:    "99514901",
		SecureCode:  "", // blank preserves existing
		Currency:    "USD",
		UnitPrice:   1.0,
		MinTopUp:    25,
		ProductName: "API Compute Credits",
	})
	wSave := httptest.NewRecorder()
	cSave, _ := gin.CreateTestContext(wSave)
	cSave.Request = httptest.NewRequest(http.MethodPost, "/api/option/oceanpayment/save", bytes.NewReader(body))
	cSave.Request.Header.Set("Content-Type", "application/json")
	cSave.Set("id", 1)
	SaveOceanpayment(cSave)
	if wSave.Code != http.StatusOK || !strings.Contains(wSave.Body.String(), `"secret_configured":true`) {
		t.Fatalf("expected SaveOceanpayment to preserve secret, got code=%d body=%s", wSave.Code, wSave.Body.String())
	}

	// 4. Test P0-1 / P0-4 / P0-6 / P0-7 / P1-4 hardening invariants
	// P0-7: Direct ManualCompleteTopUp on an Oceanpayment row must be rejected inside model layer
	wPay4 := doAuthedJSONWithIP(t, RequestOceanpaymentPay, u1.Id, "203.0.113.81", http.MethodPost, "/api/user/oceanpayment/pay", validOceanpaymentPayPayload(25, "rec-manual"))
	var pResp4 map[string]any
	_ = json.Unmarshal(wPay4.Body.Bytes(), &pResp4)
	d4 := pResp4["data"].(map[string]any)
	tn4 := d4["trade_no"].(string)
	pid4 := d4["payment_id"].(string)
	if err := model.ManualCompleteTopUp(tn4, "127.0.0.1"); err != model.ErrOceanpaymentManualCreditDenied {
		t.Fatalf("expected ErrOceanpaymentManualCreditDenied, got %v", err)
	}

	// P0-1: Browser-relayed backUrl Return must NEVER settle/credit quota even with valid signValue
	retForm := url.Values{}
	retForm.Set("account", "995149")
	retForm.Set("terminal", "99514901")
	retForm.Set("order_number", tn4)
	retForm.Set("order_currency", "USD")
	retForm.Set("order_amount", "25.00")
	retForm.Set("order_notes", "uid:1")
	retForm.Set("card_number", "411111***9999")
	retForm.Set("card_country", "US") // spoofed in browser!
	retForm.Set("payment_id", pid4)
	retForm.Set("payment_authType", "2")
	retForm.Set("payment_status", "1")
	retForm.Set("payment_details", "80000:Approved")
	retForm.Set("payment_risk", "")
	retForm.Set("signValue", service.SignOceanpaymentTransactionCallback(&service.OceanpaymentTransactionNotification{
		Account: "995149", Terminal: "99514901", OrderNumber: tn4, OrderCurrency: "USD", OrderAmount: "25.00",
		OrderNotes: "uid:1", CardNumber: "411111***9999", PaymentID: pid4, PaymentAuthType: "2",
		PaymentStatus: "1", PaymentDetails: "80000:Approved", PaymentRisk: "",
	}, testOceanpaymentSecret))
	wSpoof := httptest.NewRecorder()
	eng := gin.New()
	eng.POST("/api/oceanpayment/return", OceanpaymentReturn)
	reqSpoof := httptest.NewRequest(http.MethodPost, "/api/oceanpayment/return", strings.NewReader(retForm.Encode()))
	reqSpoof.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	eng.ServeHTTP(wSpoof, reqSpoof)
	if wSpoof.Code != http.StatusSeeOther || !strings.Contains(wSpoof.Header().Get("Location"), "status=processing") {
		t.Fatalf("expected UX-only 303 status=processing on unsettled return, got code=%d loc=%s", wSpoof.Code, wSpoof.Header().Get("Location"))
	}
	ord4Check, _ := model.GetOceanpaymentOrderByTradeNo(tn4)
	if ord4Check.Credited {
		t.Fatalf("P0-1 VIOLATION: OceanpaymentReturn must NEVER credit quota from browser POST!")
	}

	// P0-4: Uncaptured pre-authorization (payment_authType=3) must NOT auto-credit quota
	wPreAuth := postOceanpaymentWebhook(t, buildSignedOceanpaymentTxXML(tn4, pid4, "25.00", "1", "3", "411111***9999", "US"), "52.77.42.94")
	if wPreAuth.Code != http.StatusOK || wPreAuth.Body.String() != "receive-ok" {
		t.Fatalf("expected receive-ok on verified preauth webhook, got code=%d body=%q", wPreAuth.Code, wPreAuth.Body.String())
	}
	ord4Check, _ = model.GetOceanpaymentOrderByTradeNo(tn4)
	if ord4Check.Credited || ord4Check.Status != model.OceanpaymentOrderStatusReview {
		t.Fatalf("P0-4 VIOLATION: pre-auth must be held in review without crediting, got credited=%v status=%s", ord4Check.Credited, ord4Check.Status)
	}

	// P1-4: Invalid signature on webhook returns 401 (not 200 receive-ok), malformed XML returns 400
	wBadSig := postOceanpaymentWebhook(t, strings.Replace(buildSignedOceanpaymentTxXML(tn4, pid4, "25.00", "1", "2", "411111***9999", "US"), "<signValue>", "<signValue>00", 1), "52.77.42.94")
	if wBadSig.Code != http.StatusUnauthorized {
		t.Fatalf("P1-4: expected 401 on invalid webhook signature, got %d", wBadSig.Code)
	}
	wBadXML := postOceanpaymentWebhook(t, "<!DOCTYPE foo><response/>", "52.77.42.94")
	if wBadXML.Code != http.StatusBadRequest {
		t.Fatalf("P1-4: expected 400 on DTD/malformed XML, got %d", wBadXML.Code)
	}

	// P0-6: partialRefund webhook without <refund_amount> must NOT deduct 100% of original order_amount
	var quotaBeforePartial model.User
	_ = model.DB.First(&quotaBeforePartial, u1.Id).Error
	wPR := postOceanpaymentWebhook(t, buildSignedOceanpaymentBizXML("partialRefund", tradeNo, paymentID, "40.00", "PR_001", "1", "Partial refund"), "52.77.42.94")
	if wPR.Code != http.StatusOK || wPR.Body.String() != "receive-ok" {
		t.Fatalf("expected receive-ok on partialRefund, got code=%d body=%q", wPR.Code, wPR.Body.String())
	}
	var quotaAfterPartial model.User
	_ = model.DB.First(&quotaAfterPartial, u1.Id).Error
	if quotaAfterPartial.Quota != quotaBeforePartial.Quota {
		t.Fatalf("P0-6 VIOLATION: partialRefund without refund_amount over-deducted quota! before=%d after=%d", quotaBeforePartial.Quota, quotaAfterPartial.Quota)
	}

	wOpt := httptest.NewRecorder()
	cOpt, _ := gin.CreateTestContext(wOpt)
	cOpt.Request = httptest.NewRequest(http.MethodGet, "/api/option/", nil)
	GetOptions(cOpt)
	if strings.Contains(wOpt.Body.String(), testOceanpaymentSecret) || strings.Contains(wOpt.Body.String(), "OceanpaymentSecureCodeSecret") {
		t.Fatalf("SECURITY FAILURE: OceanpaymentSecureCodeSecret leaked in GET /api/option/!")
	}
}

func TestOceanpaymentMultiTerminalApplePayAndGooglePay(t *testing.T) {
	_, _, u, _ := setupOceanpaymentTestEnv(t)
	t.Cleanup(func() {
		setting.ApplyOceanpaymentOptionsBulk(map[string]string{
			"OceanpaymentApplePayEnabled":           "false",
			"OceanpaymentApplePayTerminal":          "",
			"OceanpaymentApplePaySecureCodeSecret":  "",
			"OceanpaymentGooglePayEnabled":          "false",
			"OceanpaymentGooglePayTerminal":         "",
			"OceanpaymentGooglePaySecureCodeSecret": "",
		})
	})

	appleSecret := "apple_pay_test_secret_1234567890abcdef1234567890abcdef12345678"
	googleSecret := "google_pay_test_secret_abcdef1234567890abcdef1234567890abcdef12"

	// Duplicate terminal IDs across Card / Apple Pay / Google Pay must be rejected
	if err := setting.ValidateOceanpaymentOptionSet(map[string]string{
		"OceanpaymentApplePayEnabled":          "true",
		"OceanpaymentApplePayTerminal":         "99514901", // clashes with Credit Card terminal
		"OceanpaymentApplePaySecureCodeSecret": appleSecret,
	}); err == nil {
		t.Fatalf("expected duplicate terminal validation error")
	}

	setting.ApplyOceanpaymentOptionsBulk(map[string]string{
		"OceanpaymentApplePayEnabled":           "true",
		"OceanpaymentApplePayTerminal":          "99514903",
		"OceanpaymentApplePaySecureCodeSecret":  appleSecret,
		"OceanpaymentGooglePayEnabled":          "true",
		"OceanpaymentGooglePayTerminal":         "99514904",
		"OceanpaymentGooglePaySecureCodeSecret": googleSecret,
	})
	common.OptionMap["OceanpaymentApplePaySecureCodeSecret"] = appleSecret
	common.OptionMap["OceanpaymentGooglePaySecureCodeSecret"] = googleSecret

	var seenMethods []string
	var seenTerminals []string
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		term := r.FormValue("terminal")
		method := r.FormValue("methods")
		seenMethods = append(seenMethods, method)
		seenTerminals = append(seenTerminals, term)

		sec := testOceanpaymentSecret
		switch term {
		case "99514903":
			sec = appleSecret
		case "99514904":
			sec = googleSecret
		}

		orderNo := r.FormValue("order_number")
		curr := r.FormValue("order_currency")
		amt := r.FormValue("order_amount")
		notes := r.FormValue("order_notes")
		pid := "OP_" + term + "_" + orderNo
		payURL := "https://secure.oceanpayment.com/gateway/service/redirect?pay_id=" + pid
		respObj := &service.OceanpaymentSendTradeXML{
			Account:       "995149",
			Terminal:      term,
			OrderNumber:   orderNo,
			OrderCurrency: curr,
			OrderAmount:   amt,
			OrderNotes:    notes,
			PaymentID:     pid,
			PayURL:        payURL,
			PayResults:    "1",
			PayDetails:    "0000:Success",
		}
		respObj.SignValue = service.SignOceanpaymentSendTradeResponse(respObj, sec)
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(fmt.Sprintf(`<respon>
<account>%s</account><terminal>%s</terminal><signValue>%s</signValue>
<order_number>%s</order_number><order_currency>%s</order_currency><order_amount>%s</order_amount>
<order_notes>%s</order_notes><payment_id>%s</payment_id><pay_url>%s</pay_url>
<pay_results>1</pay_results><pay_details>0000:Success</pay_details>
</respon>`, respObj.Account, respObj.Terminal, respObj.SignValue, respObj.OrderNumber, respObj.OrderCurrency, respObj.OrderAmount, respObj.OrderNotes, respObj.PaymentID, respObj.PayURL)))
	}))
	defer mockServer.Close()

	SetOceanpaymentClientForTest(&service.OceanpaymentClient{
		HTTPClient:       mockServer.Client(),
		TestTradeBaseURL: mockServer.URL,
	})
	defer SetOceanpaymentClientForTest(nil)

	// 1. Create Apple Pay checkout
	bodyApple, _ := json.Marshal(OceanpaymentCreateRequest{
		Amount:           25,
		PaymentMethod:    model.PaymentMethodOceanpaymentApplePay,
		AttemptKey:       "multi-apple-1",
		BillingFirstName: "Ada",
		BillingLastName:  "Lovelace",
		BillingEmail:     "multi@example.com",
		BillingCountry:   "US",
		BillingState:     "CA",
	})
	wApple := httptest.NewRecorder()
	cApple, _ := gin.CreateTestContext(wApple)
	cApple.Set("id", u.Id)
	cApple.Request = httptest.NewRequest(http.MethodPost, "/api/user/oceanpayment/pay", bytes.NewReader(bodyApple))
	cApple.Request.Header.Set("Content-Type", "application/json")
	RequestOceanpaymentPay(cApple)
	if wApple.Code != http.StatusOK {
		t.Fatalf("Apple Pay create failed: %d %s", wApple.Code, wApple.Body.String())
	}
	var appleResp struct {
		Message string `json:"message"`
		Data    struct {
			TradeNo   string `json:"trade_no"`
			PaymentID string `json:"payment_id"`
		} `json:"data"`
	}
	_ = json.Unmarshal(wApple.Body.Bytes(), &appleResp)
	if appleResp.Message != "success" || appleResp.Data.TradeNo == "" {
		t.Fatalf("unexpected Apple Pay create response: %s", wApple.Body.String())
	}

	// 2. Create Google Pay checkout
	bodyGoogle, _ := json.Marshal(OceanpaymentCreateRequest{
		Amount:           25,
		PaymentMethod:    model.PaymentMethodOceanpaymentGooglePay,
		AttemptKey:       "multi-google-1",
		BillingFirstName: "Ada",
		BillingLastName:  "Lovelace",
		BillingEmail:     "multi@example.com",
		BillingCountry:   "US",
		BillingState:     "CA",
	})
	wGoogle := httptest.NewRecorder()
	cGoogle, _ := gin.CreateTestContext(wGoogle)
	cGoogle.Set("id", u.Id)
	cGoogle.Request = httptest.NewRequest(http.MethodPost, "/api/user/oceanpayment/pay", bytes.NewReader(bodyGoogle))
	cGoogle.Request.Header.Set("Content-Type", "application/json")
	RequestOceanpaymentPay(cGoogle)
	if wGoogle.Code != http.StatusOK {
		t.Fatalf("Google Pay create failed: %d %s", wGoogle.Code, wGoogle.Body.String())
	}
	var googleResp struct {
		Message string `json:"message"`
		Data    struct {
			TradeNo   string `json:"trade_no"`
			PaymentID string `json:"payment_id"`
		} `json:"data"`
	}
	_ = json.Unmarshal(wGoogle.Body.Bytes(), &googleResp)
	if googleResp.Message != "success" || googleResp.Data.TradeNo == "" {
		t.Fatalf("unexpected Google Pay create response: %s", wGoogle.Body.String())
	}

	if len(seenMethods) != 2 || seenMethods[0] != "ApplePay" || seenMethods[1] != "GooglePay" {
		t.Fatalf("expected methods [ApplePay, GooglePay], got %v", seenMethods)
	}
	if len(seenTerminals) != 2 || seenTerminals[0] != "99514903" || seenTerminals[1] != "99514904" {
		t.Fatalf("expected terminals [99514903, 99514904], got %v", seenTerminals)
	}

	// 3. Cross-terminal webhook isolation: signing Apple Pay order with Credit Card secret MUST return 401
	badAppleNotice := &service.OceanpaymentTransactionNotification{
		Account: "995149", Terminal: "99514903", OrderNumber: appleResp.Data.TradeNo,
		OrderCurrency: "USD", OrderAmount: "25.00", OrderNotes: fmt.Sprintf("uid:%d", u.Id),
		CardNumber: "411111***1111", PaymentID: appleResp.Data.PaymentID, PaymentAuthType: "0",
		PaymentStatus: "1", PaymentDetails: "80000:Approved",
	}
	badSig := service.SignOceanpaymentTransactionCallback(badAppleNotice, testOceanpaymentSecret) // WRONG secret!
	badXML := fmt.Sprintf(`<response><notice_type>transaction</notice_type><account>995149</account><terminal>99514903</terminal><signValue>%s</signValue><methods>ApplePay</methods><order_number>%s</order_number><order_currency>USD</order_currency><order_amount>25.00</order_amount><order_notes>uid:%d</order_notes><card_number>411111***1111</card_number><card_type>Visa</card_type><card_country>US</card_country><payment_country>US</payment_country><payment_id>%s</payment_id><payment_authType>0</payment_authType><payment_status>1</payment_status><payment_details>80000:Approved</payment_details><payment_risk></payment_risk></response>`,
		badSig, appleResp.Data.TradeNo, u.Id, appleResp.Data.PaymentID)
	wCross := postOceanpaymentWebhook(t, badXML, "52.77.42.94")
	if wCross.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when Apple Pay webhook signed with Credit Card secret, got %d", wCross.Code)
	}

	// 4. Correctly signed Apple Pay webhook settles cleanly
	goodAppleSig := service.SignOceanpaymentTransactionCallback(badAppleNotice, appleSecret)
	goodAppleXML := strings.Replace(badXML, badSig, goodAppleSig, 1)
	wGoodApple := postOceanpaymentWebhook(t, goodAppleXML, "52.77.42.94")
	if wGoodApple.Code != http.StatusOK || wGoodApple.Body.String() != "receive-ok" {
		t.Fatalf("expected receive-ok on Apple Pay webhook, got %d %q", wGoodApple.Code, wGoodApple.Body.String())
	}

	// 5. Correctly signed Google Pay webhook settles cleanly
	goodGoogleNotice := &service.OceanpaymentTransactionNotification{
		Account: "995149", Terminal: "99514904", OrderNumber: googleResp.Data.TradeNo,
		OrderCurrency: "USD", OrderAmount: "25.00", OrderNotes: fmt.Sprintf("uid:%d", u.Id),
		CardNumber: "555555***4444", PaymentID: googleResp.Data.PaymentID, PaymentAuthType: "0",
		PaymentStatus: "1", PaymentDetails: "80000:Approved",
	}
	goodGoogleSig := service.SignOceanpaymentTransactionCallback(goodGoogleNotice, googleSecret)
	goodGoogleXML := fmt.Sprintf(`<response><notice_type>transaction</notice_type><account>995149</account><terminal>99514904</terminal><signValue>%s</signValue><methods>GooglePay</methods><order_number>%s</order_number><order_currency>USD</order_currency><order_amount>25.00</order_amount><order_notes>uid:%d</order_notes><card_number>555555***4444</card_number><card_type>MasterCard</card_type><card_country>US</card_country><payment_country>US</payment_country><payment_id>%s</payment_id><payment_authType>0</payment_authType><payment_status>1</payment_status><payment_details>80000:Approved</payment_details><payment_risk></payment_risk></response>`,
		goodGoogleSig, googleResp.Data.TradeNo, u.Id, googleResp.Data.PaymentID)
	wGoodGoogle := postOceanpaymentWebhook(t, goodGoogleXML, "52.77.42.94")
	if wGoodGoogle.Code != http.StatusOK || wGoodGoogle.Body.String() != "receive-ok" {
		t.Fatalf("expected receive-ok on Google Pay webhook, got %d %q", wGoodGoogle.Code, wGoodGoogle.Body.String())
	}

	var refreshed model.User
	_ = model.DB.First(&refreshed, u.Id).Error
	expectedQuota := int(50 * common.QuotaPerUnit)
	if refreshed.Quota != expectedQuota {
		t.Fatalf("expected combined Apple Pay + Google Pay quota=%d, got %d", expectedQuota, refreshed.Quota)
	}

	// 6. Verify ALL THREE Oceanpayment *Secret keys are stripped from GET /api/option/
	wOpt := httptest.NewRecorder()
	cOpt, _ := gin.CreateTestContext(wOpt)
	cOpt.Request = httptest.NewRequest(http.MethodGet, "/api/option/", nil)
	GetOptions(cOpt)
	optBody := wOpt.Body.String()
	for _, needle := range []string{
		testOceanpaymentSecret, appleSecret, googleSecret,
		"OceanpaymentSecureCodeSecret", "OceanpaymentApplePaySecureCodeSecret", "OceanpaymentGooglePaySecureCodeSecret",
	} {
		if strings.Contains(optBody, needle) {
			t.Fatalf("SECURITY FAILURE: secret %q leaked in GET /api/option/!", needle)
		}
	}
}

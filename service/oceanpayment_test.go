/*
Copyright (C) 2023-2026 QuantumNous
Added 2026-12-17: Unit tests for Oceanpayment SHA-256 signatures, sanitization, XML parsing, XXE rejection, and URL/IP pinning.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.
*/
package service

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestOceanpaymentSanitizeField(t *testing.T) {
	got := SanitizeOceanpaymentField(`  O'Brien <Admin> "Dev"  `)
	want := "O Brien  Admin   Dev"
	if got != want {
		t.Fatalf("SanitizeOceanpaymentField mismatch: got=%q want=%q", got, want)
	}
	if SanitizeOceanpaymentField(got) != want {
		t.Fatalf("SanitizeOceanpaymentField must be idempotent")
	}
	if empty := SanitizeOceanpaymentField(`'''<>""`); empty != "" {
		t.Fatalf("SanitizeOceanpaymentField must collapse quote-only input to empty, got %q", empty)
	}
}

func TestOceanpaymentParseAmountCents(t *testing.T) {
	valid := map[string]int64{
		"25.00": 2500,
		"25":    2500,
		"0.1":   10,
		"0.01":  1,
		"100.5": 10050,
	}
	for raw, want := range valid {
		got, err := ParseOceanpaymentAmountCents(raw)
		if err != nil || got != want {
			t.Fatalf("ParseOceanpaymentAmountCents(%q) = (%d, %v), want (%d, nil)", raw, got, err, want)
		}
	}

	invalid := []string{"", "0", "0.00", "-25.00", "25.001", "1e2", "25.00 USD", "abc"}
	for _, raw := range invalid {
		if got, err := ParseOceanpaymentAmountCents(raw); err == nil {
			t.Fatalf("expected error for %q, got %d", raw, got)
		}
	}
}

func TestOceanpaymentSignaturesAndVerification(t *testing.T) {
	secret := "test_secure_code_64_chars_0123456789abcdefghijklmnopqrstuvwxyz"

	// 1. SendTrade request sign
	reqSign := SignOceanpaymentSendTrade(
		"995149", "99514901", "https://console.example.com/api/oceanpayment/return",
		"op_123456", "USD", "50.00", "John", "Doe", "john@example.com", secret,
	)
	expectedReqSum := sha256.Sum256([]byte("99514999514901https://console.example.com/api/oceanpayment/returnop_123456USD50.00JohnDoejohn@example.com" + secret))
	if reqSign != hex.EncodeToString(expectedReqSum[:]) {
		t.Fatalf("sendTrade request signature mismatch: got %s", reqSign)
	}

	// 2. SendTrade response sign verification (case-insensitive hex)
	respXML := &OceanpaymentSendTradeXML{
		Account:       "995149",
		Terminal:      "99514901",
		OrderNumber:   "op_123456",
		OrderCurrency: "USD",
		OrderAmount:   "50.00",
		OrderNotes:    "uid:1",
		PaymentID:     "2601010001",
		PayURL:        "https://test-secure.oceanpayment.com:443/gateway/service/redirect?pay_id=abc",
		PayResults:    "1",
		PayDetails:    "0000:Success",
	}
	respXML.SignValue = strings.ToUpper(SignOceanpaymentSendTradeResponse(respXML, secret))
	if !VerifyOceanpaymentSendTradeResponse(respXML, secret) {
		t.Fatalf("expected valid sendTrade XML signature")
	}
	respXML.OrderAmount = "49.99"
	if VerifyOceanpaymentSendTradeResponse(respXML, secret) {
		t.Fatalf("expected tampered sendTrade XML signature to fail")
	}

	// 3. Transaction webhook XML parse + sign
	txNotice := &OceanpaymentTransactionNotification{
		NoticeType:      "transaction",
		Account:         "995149",
		Terminal:        "99514901",
		OrderNumber:     "op_123456",
		OrderCurrency:   "USD",
		OrderAmount:     "50.0",
		OrderNotes:      "uid:1",
		CardNumber:      "411111***1111",
		PaymentID:       "2601010001",
		PaymentAuthType: "2",
		PaymentStatus:   "1",
		PaymentDetails:  "80000:Transaction Approved",
		PaymentRisk:     "",
	}
	txSign := strings.ToUpper(SignOceanpaymentTransactionCallback(txNotice, secret))
	txXML := `<?xml version="1.0" encoding="UTF-8"?><response><notice_type>transaction</notice_type><account>995149</account><terminal>99514901</terminal><signValue>` + txSign + `</signValue><order_number>op_123456</order_number><order_currency>USD</order_currency><order_amount>50.0</order_amount><order_notes>uid:1</order_notes><card_number>411111***1111</card_number><payment_id>2601010001</payment_id><payment_authType>2</payment_authType><payment_status>1</payment_status><payment_details>80000:Transaction Approved</payment_details><payment_risk></payment_risk></response>`
	nt, parsedTx, parsedBiz, err := ParseOceanpaymentWebhookXML([]byte(txXML))
	if err != nil || nt != "transaction" || parsedTx == nil || parsedBiz != nil {
		t.Fatalf("unexpected tx webhook parse: nt=%q tx=%v biz=%v err=%v", nt, parsedTx, parsedBiz, err)
	}
	if !VerifyOceanpaymentTransactionCallback(parsedTx, secret) {
		t.Fatalf("expected tx webhook signature to verify")
	}

	// 4. Business-order anomaly webhook XML parse + dual sign
	bizNotice := &OceanpaymentBusinessNotification{
		Account:      "995149",
		Terminal:     "99514901",
		OrderNumber:  "op_123456",
		PaymentID:    "2601010001",
		RefundNumber: "",
		PushID:       "CB998877",
		PushStatus:   "1",
		PushDetails:  "Fraudulent transaction",
		NoticeType:   "chargeBack",
	}
	bizSign := strings.ToUpper(SignOceanpaymentBusinessNotice(bizNotice, secret))
	bizXML := `<?xml version="1.0" encoding="UTF-8"?><response><notice_type>chargeBack</notice_type><account>995149</account><terminal>99514901</terminal><signValue>` + bizSign + `</signValue><order_number>op_123456</order_number><order_currency>USD</order_currency><order_amount>50.00</order_amount><payment_id>2601010001</payment_id><refund_number></refund_number><push_id>CB998877</push_id><push_status>1</push_status><push_details>Fraudulent transaction</push_details></response>`
	nt2, parsedTx2, parsedBiz2, err2 := ParseOceanpaymentWebhookXML([]byte(bizXML))
	if err2 != nil || nt2 != "chargeBack" || parsedTx2 != nil || parsedBiz2 == nil {
		t.Fatalf("unexpected biz webhook parse: nt=%q tx=%v biz=%v err=%v", nt2, parsedTx2, parsedBiz2, err2)
	}
	if !VerifyOceanpaymentBusinessNotice(parsedBiz2, secret) {
		t.Fatalf("expected biz webhook signature to verify")
	}

	// 5. DTD / ENTITY XXE payload must be rejected
	xxeXML := `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><response><notice_type>transaction</notice_type></response>`
	if _, _, _, err := ParseOceanpaymentWebhookXML([]byte(xxeXML)); err == nil {
		t.Fatalf("expected DTD/ENTITY XML payload to be rejected")
	}
}

func TestOceanpaymentTrustedPayURLAndEgressIP(t *testing.T) {
	if !IsTrustedOceanpaymentPayURL("https://secure.oceanpayment.com/gateway/service/redirect?pay_id=abc", false) {
		t.Fatalf("expected live URL to be trusted")
	}
	if IsTrustedOceanpaymentPayURL("https://test-secure.oceanpayment.com/gateway/service/redirect?pay_id=abc", false) {
		t.Fatalf("sandbox URL must not be accepted in live mode")
	}
	if !IsTrustedOceanpaymentPayURL("https://test-secure.oceanpayment.com:443/gateway/service/redirect?pay_id=abc", true) {
		t.Fatalf("expected sandbox URL on port 443 to be trusted in sandbox mode")
	}
	if IsTrustedOceanpaymentPayURL("https://secure.oceanpayment.com:8443/gateway/service/redirect?pay_id=abc", false) {
		t.Fatalf("unexpected port must be rejected")
	}
	if IsTrustedOceanpaymentPayURL("https://user:pass@secure.oceanpayment.com/gateway/service/redirect", false) {
		t.Fatalf("userinfo must be rejected")
	}
	if !IsOceanpaymentEgressIP("52.77.42.94") {
		t.Fatalf("expected published Oceanpayment egress IP to match")
	}
	if IsOceanpaymentEgressIP("198.51.100.1") {
		t.Fatalf("unexpected IP must not match Oceanpayment allowlist")
	}
}

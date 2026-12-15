# Fork Modification Notice (AGPLv3 §5(a) & §13)

This repository is a modified version of [QuantumNous/new-api](https://github.com/QuantumNous/new-api) based on upstream tag **`v1.0.0-rc.52`** (`04dfcbb7128982d78b63a2ecb15f6d20c7305f44`).

## Summary of Modifications (2026-12-14)
- Added a generic, native **PayPal Orders v2** payment gateway (hosted same-tab redirect checkout, server-verified capture, signed PayPal webhook ingestion, atomic quota settlement, and automated refund/reversal/dispute reconciliation):
  - Backend: `setting/payment_paypal.go`, `model/paypal.go`, `service/paypal.go`, `controller/topup_paypal.go`, `controller/topup_paypal_test.go`, plus additive wiring in `model/main.go`, `model/option.go`, `model/topup.go`, `controller/topup.go`, `controller/misc.go`, `controller/payment_webhook_availability.go`, `router/api-router.go`, and `middleware/access_token_routes.go`.
  - Frontend: `web/src/assets/brand-icons/icon-paypal.tsx`, `web/src/features/wallet/hooks/use-paypal-payment.ts`, `web/src/features/system-settings/integrations/paypal-api.ts`, `web/src/features/system-settings/integrations/paypal-settings-section.tsx`, plus additive wiring in Wallet and System Settings payment views.

## License & Upstream Attribution
- Original `LICENSE` (GNU Affero General Public License v3.0), `NOTICE`, and upstream UI contributor attribution (`Frontend design and development by New API contributors.`) are preserved unmodified.
- All modifications in this fork are licensed under the **GNU Affero General Public License v3.0 (AGPLv3)**.

## Summary of Modifications (2026-12-16)
- Added an automated, runtime-configurable **PayPal Orders v2 Anti-Fraud & Risk Control Engine** (`PayPalRisk*` options — zero hardcoded secrets or personal addresses):
  - Tiered automatic spend limits (Tier 0 / Tier 1 / Tier 2 with 24h & 7d rolling caps) and anti-card-testing velocity controls.
  - Pre-capture atomic DB reservation (`status = "capturing"` with PostgreSQL advisory locks on `user_id` and `payer_id`), fail-closed `UNVERIFIED` / guest-card cap, sanctioned country code filtering, subdomain disposable-email blocking, and anti-smurfing multi-account `payer_id` ceiling strictly **before** calling `CaptureOrder`.
  - Automated `CUSTOMER.DISPUTE.CREATED` & `PAYMENT.CAPTURE.REVERSED` webhook kill switch: fenced auth-version invalidation, user ban, browser session / PAT / API token revocation, TTL IP & permanent payer/email blacklisting (with admin list/unban endpoints), and asynchronous HTML seller-evidence email alerting via `PayPalRiskAlertEmail`.
  - Files: `model/paypal_risk.go`, `controller/paypal_risk.go`, `controller/paypal_risk_test.go`, plus additive wiring in `setting/payment_paypal.go`, `service/paypal.go`, `model/paypal.go`, `model/main.go`, `model/option.go`, `controller/topup_paypal.go`, `controller/topup_paypal_test.go`, `router/api-router.go`, `router/access_token_scope_test.go`, `middleware/access_token_routes.go`, and `web/src/features/system-settings/integrations/paypal-settings-section.tsx`.

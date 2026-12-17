# Fork Modification Notice (AGPLv3 §5(a) & §13)

This repository is a modified version of [QuantumNous/new-api](https://github.com/QuantumNous/new-api) based on upstream tag **`v1.0.0-rc.52`** (`04dfcbb7128982d78b63a2ecb15f6d20c7305f44`).

## Summary of Modifications (2026-12-14)
- Added a generic, native **PayPal Orders v2** payment gateway (hosted same-tab redirect checkout, server-verified capture, signed PayPal webhook ingestion, atomic quota settlement, and automated refund/reversal/dispute reconciliation):
  - Backend: `setting/payment_paypal.go`, `model/paypal.go`, `service/paypal.go`, `controller/topup_paypal.go`, `controller/topup_paypal_test.go`, plus additive wiring in `model/main.go`, `model/option.go`, `model/topup.go`, `controller/topup.go`, `controller/misc.go`, `controller/payment_webhook_availability.go`, `router/api-router.go`, and `middleware/access_token_routes.go`.
  - Frontend: `web/src/assets/brand-icons/icon-paypal.tsx`, `web/src/features/wallet/hooks/use-paypal-payment.ts`, `web/src/features/system-settings/integrations/paypal-api.ts`, `web/src/features/system-settings/integrations/paypal-settings-section.tsx`, plus additive wiring in Wallet and System Settings payment views.

## Summary of Modifications (2026-12-16)
- Added an automated, runtime-configurable **PayPal Anti-Fraud & Risk Engine** (`model/paypal_risk.go`, `controller/paypal_risk.go`, `controller/paypal_risk_test.go`, and additive extensions to `setting/payment_paypal.go`, `controller/topup_paypal.go`, `router/api-router.go`, and `middleware/access_token_routes.go`): tiered spend limits, pre-capture atomic reservations, disposable-email and OFAC country blocks, anti-smurfing payer caps, dispute/reversal Kill Switch with evidence email alerts, and admin blacklist endpoints.

## Summary of Modifications (2026-12-17)
- Added a generic, native multi-terminal **Oceanpayment Hosted Checkout (Credit Card, Apple Pay, and Google Pay)** gateway sharing the unified cross-channel tiered anti-fraud and Kill Switch engine:
  - Backend: `setting/payment_oceanpayment.go`, `service/oceanpayment.go`, `service/oceanpayment_test.go`, `model/oceanpayment.go`, `controller/topup_oceanpayment.go`, `controller/topup_oceanpayment_test.go`, plus additive wiring in `model/main.go`, `model/option.go`, `model/topup.go`, `model/paypal_risk.go`, `controller/paypal_risk.go`, `controller/topup.go`, `controller/misc.go`, `controller/payment_webhook_availability.go`, `router/api-router.go`, and `middleware/access_token_routes.go`.
  - Frontend: `web/src/assets/brand-icons/icon-apple-pay.tsx`, `web/src/assets/brand-icons/icon-google-pay.tsx`, `web/src/features/wallet/hooks/use-oceanpayment-payment.ts`, `web/src/features/system-settings/integrations/oceanpayment-api.ts`, `web/src/features/system-settings/integrations/oceanpayment-settings-section.tsx`, plus additive wiring in Wallet confirm dialog, return polling, and System Settings payment tabs.

## License & Upstream Attribution
- Original `LICENSE` (GNU Affero General Public License v3.0), `NOTICE`, and upstream UI contributor attribution (`Frontend design and development by New API contributors.`) are preserved unmodified.
- All modifications in this fork are licensed under the **GNU Affero General Public License v3.0 (AGPLv3)**.

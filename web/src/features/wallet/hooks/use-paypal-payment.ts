/*
Copyright (C) 2023-2026 QuantumNous
Modified 2026-12-14: Added native PayPal Orders v2 same-tab checkout & return capture hook.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.
*/
import i18next from 'i18next'
import { useState, useCallback, useRef } from 'react'
import { toast } from 'sonner'

import { handleServerError } from '@/lib/handle-server-error'

import {
  requestPayPalPayment,
  capturePayPalPayment,
  isApiSuccess,
} from '../api'
import { getPaymentErrorTranslation } from '../lib'

const ALLOWED_PAYPAL_CHECKOUT_HOSTS = new Set([
  'www.paypal.com',
  'www.sandbox.paypal.com',
])

/**
 * Strictly enforce PayPal hosted checkout origin before redirecting.
 */
export function isTrustedPayPalApproveUrl(value: string): boolean {
  const trimmed = value.trim()
  if (!trimmed) {
    return false
  }
  try {
    const parsed = new URL(trimmed)
    return (
      parsed.protocol === 'https:' &&
      ALLOWED_PAYPAL_CHECKOUT_HOSTS.has(parsed.hostname.toLowerCase()) &&
      !parsed.username &&
      !parsed.password
    )
  } catch {
    return false
  }
}

function generateAttemptKey(): string {
  if (
    typeof crypto !== 'undefined' &&
    typeof crypto.randomUUID === 'function'
  ) {
    return `pp_${crypto.randomUUID()}`
  }
  return `pp_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 12)}`
}

function getErrorMessage(message: string | undefined, data: unknown): string {
  if (typeof data === 'string' && data.trim()) {
    return data
  }
  return (
    (message && message !== 'success' && message !== 'error'
      ? message
      : undefined) || i18next.t('Payment request failed')
  )
}

export interface PayPalCaptureResult {
  ok: boolean
  status?: string
  tradeNo?: string
  amountUSD?: string
}

/**
 * Native PayPal Orders v2 checkout hook.
 *
 * Uses same-tab redirect (`window.location.href`) to PayPal's hosted checkout
 * URL (never popups, never injected third-party checkout scripts) and binds
 * every confirm attempt with an idempotent client attempt_key + expected_cents.
 */
export function usePayPalPayment() {
  const [processing, setProcessing] = useState(false)
  const [capturing, setCapturing] = useState(false)
  const attemptRef = useRef<{ amount: number; key: string } | null>(null)

  const processPayPalPayment = useCallback(
    async (topupAmount: number, expectedAmount?: number) => {
      const normalizedAmount = Math.floor(topupAmount)
      if (!Number.isFinite(normalizedAmount) || normalizedAmount <= 0) {
        toast.error(i18next.t('Invalid topup amount'))
        return false
      }

      if (
        !attemptRef.current ||
        attemptRef.current.amount !== normalizedAmount
      ) {
        attemptRef.current = {
          amount: normalizedAmount,
          key: generateAttemptKey(),
        }
      }
      const attemptKey = attemptRef.current.key
      const expectedCents =
        typeof expectedAmount === 'number' &&
        Number.isFinite(expectedAmount) &&
        expectedAmount > 0
          ? Math.round(expectedAmount * 100)
          : undefined

      setProcessing(true)
      try {
        const response = await requestPayPalPayment({
          amount: normalizedAmount,
          attempt_key: attemptKey,
          expected_cents: expectedCents,
        })

        if (
          isApiSuccess(response) &&
          response.data &&
          typeof response.data === 'object'
        ) {
          const approveUrl = response.data.approve_url
          if (typeof approveUrl === 'string' && approveUrl.trim()) {
            if (!isTrustedPayPalApproveUrl(approveUrl)) {
              toast.error(i18next.t('Invalid payment redirect URL'))
              attemptRef.current = null
              return false
            }
            attemptRef.current = null
            toast.success(i18next.t('Redirecting to PayPal...'))
            window.location.href = approveUrl
            return true
          }
        }

        // Reset attempt key on server rejection so user can retry cleanly
        attemptRef.current = null
        handleServerError(response, undefined, {
          title:
            getPaymentErrorTranslation(response) ??
            getErrorMessage(response.message, response.data),
        })
        return false
      } catch (error) {
        handleServerError(error, i18next.t('Payment request failed'))
        return false
      } finally {
        setProcessing(false)
      }
    },
    []
  )

  const capturePayPalOrder = useCallback(
    async (
      orderId?: string,
      tradeNo?: string
    ): Promise<PayPalCaptureResult> => {
      const cleanOrderId = orderId?.trim() || ''
      const cleanTradeNo = tradeNo?.trim() || ''
      if (!cleanOrderId && !cleanTradeNo) {
        return { ok: false }
      }

      setCapturing(true)
      try {
        const response = await capturePayPalPayment({
          order_id: cleanOrderId || undefined,
          trade_no: cleanTradeNo || undefined,
        })

        if (
          isApiSuccess(response) &&
          response.data &&
          typeof response.data === 'object'
        ) {
          const status = response.data.status || ''
          const amountUSD = response.data.amount_usd || ''
          if (status === 'credited') {
            toast.success(
              amountUSD
                ? i18next.t(
                    'PayPal payment confirmed ($ {{amount}} USD). Your balance has been updated.',
                    { amount: amountUSD }
                  ).replace('$ ', '$')
                : i18next.t(
                    'PayPal payment confirmed. Your balance has been updated.'
                  )
            )
            return {
              ok: true,
              status,
              tradeNo: response.data.trade_no,
              amountUSD,
            }
          }

          if (status === 'processing') {
            toast.info(
              i18next.t(
                'PayPal payment is pending clearance. Your balance will be credited automatically once PayPal completes settlement.'
              )
            )
            return {
              ok: true,
              status,
              tradeNo: response.data.trade_no,
              amountUSD,
            }
          }
        }

        handleServerError(response, undefined, {
          title:
            getPaymentErrorTranslation(response) ??
            getErrorMessage(response.message, response.data),
        })
        return { ok: false }
      } catch (error) {
        handleServerError(
          error,
          i18next.t('Failed to confirm PayPal payment')
        )
        return { ok: false }
      } finally {
        setCapturing(false)
      }
    },
    []
  )

  return {
    processing,
    capturing,
    processPayPalPayment,
    capturePayPalOrder,
  }
}

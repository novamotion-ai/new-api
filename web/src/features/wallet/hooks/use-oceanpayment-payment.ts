/*
Copyright (C) 2023-2026 QuantumNous
Added 2026-12-17: Native Oceanpayment Hosted Checkout (Credit Card) same-tab redirect & return polling hook.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.
*/
import i18next from 'i18next'
import { useState, useCallback, useRef } from 'react'
import { toast } from 'sonner'

import { handleServerError } from '@/lib/handle-server-error'

import {
  requestOceanpaymentPayment,
  getOceanpaymentOrderStatus,
  isApiSuccess,
} from '../api'
import { getPaymentErrorTranslation } from '../lib'
import type { OceanpaymentBillingInfo } from '../types'

const ALLOWED_OCEANPAYMENT_HOSTS = new Set([
  'secure.oceanpayment.com',
  'test-secure.oceanpayment.com',
])

/**
 * Strictly enforce Oceanpayment hosted checkout origin before redirecting.
 */
export function isTrustedOceanpaymentPayUrl(value: string): boolean {
  const trimmed = value.trim()
  if (!trimmed) {
    return false
  }
  try {
    const parsed = new URL(trimmed)
    const portOk = parsed.port === '' || parsed.port === '443'
    return (
      parsed.protocol === 'https:' &&
      portOk &&
      ALLOWED_OCEANPAYMENT_HOSTS.has(parsed.hostname.toLowerCase()) &&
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
    return `op_${crypto.randomUUID()}`
  }
  return `op_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 12)}`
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

export interface OceanpaymentReturnCheckResult {
  ok: boolean
  status?: string
  tradeNo?: string
  amountUSD?: string
}

export function useOceanpaymentPayment() {
  const [processing, setProcessing] = useState(false)
  const [checking, setChecking] = useState(false)
  const attemptRef = useRef<{
    amount: number
    paymentMethod: string
    key: string
  } | null>(null)

  const processOceanpaymentPayment = useCallback(
    async (
      topupAmount: number,
      billing: OceanpaymentBillingInfo,
      expectedAmount?: number,
      paymentMethod: string = 'oceanpayment'
    ) => {
      const normalizedAmount = Math.floor(topupAmount)
      if (!Number.isFinite(normalizedAmount) || normalizedAmount <= 0) {
        toast.error(i18next.t('Invalid topup amount'))
        return false
      }

      const firstName = billing.firstName.trim()
      const lastName = billing.lastName.trim()
      const email = billing.email.trim()
      const country = billing.country.trim().toUpperCase()
      const state = billing.state.trim()

      if (!firstName || !lastName || !email || country.length !== 2 || !state) {
        toast.error(
          i18next.t(
            'Please complete billing name, email, 2-letter country code, and state/region.'
          )
        )
        return false
      }

      const normalizedMethod = paymentMethod.trim() || 'oceanpayment'
      if (
        !attemptRef.current ||
        attemptRef.current.amount !== normalizedAmount ||
        attemptRef.current.paymentMethod !== normalizedMethod
      ) {
        attemptRef.current = {
          amount: normalizedAmount,
          paymentMethod: normalizedMethod,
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
        const response = await requestOceanpaymentPayment({
          amount: normalizedAmount,
          payment_method: normalizedMethod,
          attempt_key: attemptKey,
          expected_cents: expectedCents,
          billing_first_name: firstName,
          billing_last_name: lastName,
          billing_email: email,
          billing_country: country,
          billing_state: state,
        })

        if (
          isApiSuccess(response) &&
          response.data &&
          typeof response.data === 'object'
        ) {
          const payUrl = response.data.pay_url
          if (typeof payUrl === 'string' && payUrl.trim()) {
            if (!isTrustedOceanpaymentPayUrl(payUrl)) {
              toast.error(i18next.t('Invalid payment redirect URL'))
              attemptRef.current = null
              return false
            }
            attemptRef.current = null
            toast.success(i18next.t('Redirecting to secure card checkout...'))
            window.location.href = payUrl
            return true
          }
        }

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

  const checkOceanpaymentReturn = useCallback(
    async (
      tradeNo?: string,
      hintStatus?: string
    ): Promise<OceanpaymentReturnCheckResult> => {
      const cleanTradeNo = tradeNo?.trim() || ''
      if (!cleanTradeNo) {
        return { ok: false }
      }

      setChecking(true)
      try {
        // Short read-only polling loop (up to 5 attempts x 2s) so the user sees instant confirmation
        // once Oceanpayment's authoritative S2S noticeUrl webhook settles the order.
        const maxAttempts = hintStatus === 'failed' ? 1 : 5
        let lastStatus = hintStatus || ''
        let lastTradeNo = cleanTradeNo
        let lastAmountUSD = ''

        for (let attempt = 0; attempt < maxAttempts; attempt++) {
          const response = await getOceanpaymentOrderStatus(cleanTradeNo)
          if (
            isApiSuccess(response) &&
            response.data &&
            typeof response.data === 'object'
          ) {
            lastStatus = response.data.status || hintStatus || ''
            lastTradeNo = response.data.trade_no || cleanTradeNo
            lastAmountUSD = response.data.amount_usd || ''

            if (lastStatus === 'credited') {
              toast.success(
                lastAmountUSD
                  ? i18next
                      .t(
                        'Card payment confirmed ($ {{amount}} USD). Your balance has been updated.',
                        { amount: lastAmountUSD }
                      )
                      .replace('$ ', '$')
                  : i18next.t(
                      'Card payment confirmed. Your balance has been updated.'
                    )
              )
              return {
                ok: true,
                status: lastStatus,
                tradeNo: lastTradeNo,
                amountUSD: lastAmountUSD,
              }
            }
            if (lastStatus === 'failed' || lastStatus === 'blocked') {
              toast.error(
                i18next.t(
                  'Card payment was declined or could not be completed. No funds were credited.'
                )
              )
              return { ok: false, status: lastStatus, tradeNo: lastTradeNo }
            }
            if (lastStatus === 'review' || lastStatus === 'funded_uncredited') {
              toast.info(
                i18next.t(
                  'Payment received and queued for review. Please contact support if your balance does not update shortly.'
                )
              )
              return { ok: false, status: lastStatus, tradeNo: lastTradeNo }
            }
          }
          if (attempt < maxAttempts - 1) {
            await new Promise((resolve) => setTimeout(resolve, 2000))
          }
        }

        if (lastStatus === 'processing' || lastStatus === 'pending') {
          toast.info(
            i18next.t(
              'Your card payment is being confirmed. Your balance will update automatically once settlement completes.'
            )
          )
          return {
            ok: true,
            status: lastStatus,
            tradeNo: lastTradeNo,
            amountUSD: lastAmountUSD,
          }
        }

        if (hintStatus === 'failed') {
          toast.error(i18next.t('Card payment was not completed.'))
        }
        return { ok: false, status: lastStatus }
      } catch (error) {
        handleServerError(error, i18next.t('Failed to verify payment status'))
        return { ok: false }
      } finally {
        setChecking(false)
      }
    },
    []
  )

  return {
    processing,
    checking,
    processOceanpaymentPayment,
    checkOceanpaymentReturn,
  }
}

/*
Copyright (C) 2023-2026 QuantumNous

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

For commercial licensing, please contact support@quantumnous.com
*/
import { describe, expect, test } from 'vitest'

import { PAYMENT_TYPES } from '../constants'
import {
  dispatchSelectedPayment,
  isOceanpaymentPayment,
  isPayPalPayment,
  isStripePayment,
  isWaffoPayment,
  isWaffoPancakePayment,
} from './payment'
import { isTrustedOceanpaymentPayUrl } from '../hooks/use-oceanpayment-payment'
import { isTrustedPayPalApproveUrl } from '../hooks/use-paypal-payment'

describe('payment type classification', () => {
  test('keeps Waffo, Waffo Pancake, Stripe, and PayPal on their dedicated flows', () => {
    expect(isWaffoPayment(PAYMENT_TYPES.WAFFO)).toBe(true)
    expect(isWaffoPayment(PAYMENT_TYPES.WAFFO_PANCAKE)).toBe(false)
    expect(isWaffoPancakePayment(PAYMENT_TYPES.WAFFO_PANCAKE)).toBe(true)
    expect(isWaffoPancakePayment(PAYMENT_TYPES.WAFFO)).toBe(false)
    expect(isStripePayment(PAYMENT_TYPES.STRIPE)).toBe(true)
    expect(isPayPalPayment(PAYMENT_TYPES.PAYPAL)).toBe(true)
    expect(
      isPayPalPayment('custom', { provider: 'paypal' })
    ).toBe(true)
    expect(isPayPalPayment(PAYMENT_TYPES.STRIPE)).toBe(false)
    expect(isOceanpaymentPayment(PAYMENT_TYPES.OCEANPAYMENT)).toBe(true)
    expect(
      isOceanpaymentPayment('custom', { provider: 'oceanpayment' })
    ).toBe(true)
    expect(isOceanpaymentPayment(PAYMENT_TYPES.PAYPAL)).toBe(false)
  })

  test('validates Oceanpayment hosted checkout redirect URL origins strictly', () => {
    expect(
      isTrustedOceanpaymentPayUrl(
        'https://secure.oceanpayment.com/gateway/service/redirect?pay_id=abc'
      )
    ).toBe(true)
    expect(
      isTrustedOceanpaymentPayUrl(
        'https://test-secure.oceanpayment.com:443/gateway/service/redirect?pay_id=abc'
      )
    ).toBe(true)
    expect(
      isTrustedOceanpaymentPayUrl(
        'http://test-secure.oceanpayment.com/gateway/service/redirect?pay_id=abc'
      )
    ).toBe(false)
    expect(
      isTrustedOceanpaymentPayUrl(
        'https://secure.oceanpayment.com:8443/gateway/service/redirect?pay_id=abc'
      )
    ).toBe(false)
    expect(
      isTrustedOceanpaymentPayUrl(
        'https://evil.oceanpayment.com.attacker.test/pay'
      )
    ).toBe(false)
    expect(
      isTrustedOceanpaymentPayUrl(
        'https://user:pass@secure.oceanpayment.com/gateway/service/redirect'
      )
    ).toBe(false)
  })

  test('validates PayPal hosted checkout approve URL origins strictly', () => {
    expect(
      isTrustedPayPalApproveUrl('https://www.paypal.com/checkoutnow?token=ABC')
    ).toBe(true)
    expect(
      isTrustedPayPalApproveUrl(
        'https://www.sandbox.paypal.com/checkoutnow?token=ABC'
      )
    ).toBe(true)
    expect(
      isTrustedPayPalApproveUrl('http://www.paypal.com/checkoutnow?token=ABC')
    ).toBe(false)
    expect(
      isTrustedPayPalApproveUrl('https://evil.paypal.com.attacker.test/pay')
    ).toBe(false)
    expect(isTrustedPayPalApproveUrl('javascript:alert(1)')).toBe(false)
  })
})

describe('payment dispatch', () => {
  test('keeps the selected Waffo method index through confirmation', async () => {
    const calls: string[] = []
    const success = await dispatchSelectedPayment(
      { name: 'Waffo Card', type: PAYMENT_TYPES.WAFFO },
      120,
      3,
      {
        regular: async () => {
          calls.push('regular')
          return false
        },
        waffo: async (amount, index) => {
          calls.push(`waffo:${amount}:${index}`)
          return true
        },
        waffoPancake: async () => {
          calls.push('pancake')
          return false
        },
      }
    )

    expect(success).toBe(true)
    expect(calls).toEqual(['waffo:120:3'])
  })

  test('does not create a Waffo order without a selected method index', async () => {
    let called = false
    const success = await dispatchSelectedPayment(
      { name: 'Waffo Card', type: PAYMENT_TYPES.WAFFO },
      120,
      null,
      {
        regular: async () => false,
        waffo: async () => {
          called = true
          return true
        },
        waffoPancake: async () => false,
      }
    )

    expect(success).toBe(false)
    expect(called).toBe(false)
  })

  test('dispatches PayPal methods exclusively to the PayPal processor', async () => {
    const calls: string[] = []
    const success = await dispatchSelectedPayment(
      { name: 'PayPal', type: PAYMENT_TYPES.PAYPAL, provider: 'paypal' },
      50,
      null,
      {
        regular: async () => {
          calls.push('regular')
          return false
        },
        waffo: async () => {
          calls.push('waffo')
          return false
        },
        waffoPancake: async () => {
          calls.push('pancake')
          return false
        },
        paypal: async (amount) => {
          calls.push(`paypal:${amount}`)
          return true
        },
      }
    )

    expect(success).toBe(true)
    expect(calls).toEqual(['paypal:50'])
  })

  test('dispatches Oceanpayment methods exclusively to the Oceanpayment processor', async () => {
    const calls: string[] = []
    const success = await dispatchSelectedPayment(
      {
        name: 'Credit Card',
        type: PAYMENT_TYPES.OCEANPAYMENT,
        provider: 'oceanpayment',
      },
      75,
      null,
      {
        regular: async () => {
          calls.push('regular')
          return false
        },
        waffo: async () => {
          calls.push('waffo')
          return false
        },
        waffoPancake: async () => {
          calls.push('pancake')
          return false
        },
        oceanpayment: async (amount) => {
          calls.push(`oceanpayment:${amount}`)
          return true
        },
      }
    )

    expect(success).toBe(true)
    expect(calls).toEqual(['oceanpayment:75'])
  })

  test('dispatches Oceanpayment Apple Pay and Google Pay methods to the Oceanpayment processor', async () => {
    const calls: string[] = []
    for (const method of [
      {
        name: 'Apple Pay',
        type: PAYMENT_TYPES.OCEANPAYMENT_APPLEPAY,
        provider: 'oceanpayment',
      },
      {
        name: 'Google Pay',
        type: PAYMENT_TYPES.OCEANPAYMENT_GOOGLEPAY,
        provider: 'oceanpayment',
      },
    ]) {
      const ok = await dispatchSelectedPayment(method, 30, null, {
        regular: async () => false,
        waffo: async () => false,
        waffoPancake: async () => false,
        oceanpayment: async (amount) => {
          calls.push(`${method.type}:${amount}`)
          return true
        },
      })
      expect(ok).toBe(true)
    }
    expect(calls).toEqual([
      'oceanpayment_applepay:30',
      'oceanpayment_googlepay:30',
    ])
  })
})

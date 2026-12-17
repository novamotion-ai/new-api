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
import { Loader2 } from 'lucide-react'
import { useTranslation } from 'react-i18next'

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { formatLocalCurrencyAmount } from '@/lib/currency'

import { DEFAULT_DISCOUNT_RATE } from '../../constants'
import {
  formatCurrency,
  formatPayPalUSD,
  getPaymentIcon,
  isOceanpaymentPayment,
  isPayPalPayment,
} from '../../lib'
import type { OceanpaymentBillingInfo, PaymentMethod } from '../../types'

const COMMON_BILLING_COUNTRIES = [
  { code: 'US', label: 'US — United States' },
  { code: 'GB', label: 'GB — United Kingdom' },
  { code: 'CA', label: 'CA — Canada' },
  { code: 'AU', label: 'AU — Australia' },
  { code: 'SG', label: 'SG — Singapore' },
  { code: 'HK', label: 'HK — Hong Kong' },
  { code: 'JP', label: 'JP — Japan' },
  { code: 'KR', label: 'KR — South Korea' },
  { code: 'DE', label: 'DE — Germany' },
  { code: 'FR', label: 'FR — France' },
  { code: 'NL', label: 'NL — Netherlands' },
  { code: 'CH', label: 'CH — Switzerland' },
  { code: 'SE', label: 'SE — Sweden' },
  { code: 'ES', label: 'ES — Spain' },
  { code: 'IT', label: 'IT — Italy' },
  { code: 'AE', label: 'AE — United Arab Emirates' },
  { code: 'IN', label: 'IN — India' },
  { code: 'BR', label: 'BR — Brazil' },
  { code: 'MX', label: 'MX — Mexico' },
  { code: 'TW', label: 'TW — Taiwan' },
  { code: 'NZ', label: 'NZ — New Zealand' },
  { code: 'IE', label: 'IE — Ireland' },
] as const

interface PaymentConfirmDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  onConfirm: () => void
  topupAmount: number
  paymentAmount: number
  paymentMethod: PaymentMethod | undefined
  calculating: boolean
  processing: boolean
  discountRate?: number
  usdExchangeRate?: number
  paypalCurrency?: string
  oceanpaymentCurrency?: string
  oceanpaymentBilling?: OceanpaymentBillingInfo
  onOceanpaymentBillingChange?: (next: OceanpaymentBillingInfo) => void
}

export function PaymentConfirmDialog({
  open,
  onOpenChange,
  onConfirm,
  topupAmount,
  paymentAmount,
  paymentMethod,
  calculating,
  processing,
  discountRate = DEFAULT_DISCOUNT_RATE,
  usdExchangeRate = 1,
  paypalCurrency = 'USD',
  oceanpaymentCurrency = 'USD',
  oceanpaymentBilling,
  onOceanpaymentBillingChange,
}: PaymentConfirmDialogProps) {
  const { t } = useTranslation()
  const isPayPal = isPayPalPayment(paymentMethod?.type, paymentMethod)
  const isOceanpayment = isOceanpaymentPayment(
    paymentMethod?.type,
    paymentMethod
  )
  const formatDisplayPayment = (value: number) => {
    if (isPayPal) return formatPayPalUSD(value, paypalCurrency)
    if (isOceanpayment) return formatPayPalUSD(value, oceanpaymentCurrency)
    return formatCurrency(value)
  }
  const hasDiscount = discountRate > 0 && discountRate < 1 && paymentAmount > 0
  const originalAmount = hasDiscount ? paymentAmount / discountRate : 0
  const discountAmount = hasDiscount ? originalAmount - paymentAmount : 0

  const billing = oceanpaymentBilling ?? {
    firstName: '',
    lastName: '',
    email: '',
    country: 'US',
    state: '',
  }
  const oceanpaymentBillingValid =
    !isOceanpayment ||
    (billing.firstName.trim().length > 0 &&
      billing.lastName.trim().length > 0 &&
      billing.email.trim().includes('@') &&
      /^[A-Za-z]{2}$/.test(billing.country.trim()) &&
      billing.state.trim().length > 0)

  const updateBilling = (patch: Partial<OceanpaymentBillingInfo>) => {
    onOceanpaymentBillingChange?.({ ...billing, ...patch })
  }

  return (
    <AlertDialog open={open} onOpenChange={onOpenChange}>
      <AlertDialogContent className='max-sm:w-[calc(100vw-1.5rem)] sm:max-w-md'>
        <AlertDialogHeader>
          <AlertDialogTitle className='text-xl font-semibold'>
            {t('Confirm Payment')}
          </AlertDialogTitle>
          <AlertDialogDescription>
            {t('Review your payment details')}
          </AlertDialogDescription>
        </AlertDialogHeader>

        <div className='space-y-3 py-3 sm:space-y-4 sm:py-4'>
          <div className='flex items-center justify-between'>
            <span className='text-muted-foreground text-sm'>
              {t('Topup Amount')}
            </span>
            <span className='text-lg font-semibold'>
              {formatLocalCurrencyAmount(topupAmount * usdExchangeRate, {
                digitsLarge: 2,
                digitsSmall: 2,
                abbreviate: false,
              })}
            </span>
          </div>

          <div className='flex items-center justify-between'>
            <span className='text-muted-foreground text-sm'>
              {t('You Pay')}
            </span>
            {calculating ? (
              <Skeleton className='h-6 w-24' />
            ) : (
              <div className='flex items-baseline gap-2'>
                <span className='text-2xl font-semibold'>
                  {formatDisplayPayment(paymentAmount)}
                </span>
                {hasDiscount && (
                  <span className='text-muted-foreground text-sm line-through'>
                    {formatDisplayPayment(originalAmount)}
                  </span>
                )}
              </div>
            )}
          </div>

          {hasDiscount && !calculating && (
            <div className='bg-muted/50 rounded-lg p-3'>
              <div className='flex items-center justify-between text-sm'>
                <span className='text-muted-foreground'>{t('You save')}</span>
                <span className='font-semibold text-green-600'>
                  {formatDisplayPayment(discountAmount)}
                </span>
              </div>
            </div>
          )}

          <div className='border-t pt-4'>
            <div className='flex items-center justify-between'>
              <span className='text-muted-foreground text-sm'>
                {t('Payment Method')}
              </span>
              <div className='flex items-center gap-2'>
                {getPaymentIcon(
                  paymentMethod?.type,
                  'h-4 w-4',
                  paymentMethod?.icon,
                  paymentMethod?.name
                )}
                <span className='font-medium'>{paymentMethod?.name}</span>
              </div>
            </div>
          </div>

          {isOceanpayment && (
            <div className='space-y-3 border-t pt-4'>
              <p className='text-muted-foreground text-xs'>
                {paymentMethod?.type === 'oceanpayment_applepay'
                  ? t(
                      'Billing details required before redirecting to Apple Pay (Safari on an Apple device required):'
                    )
                  : paymentMethod?.type === 'oceanpayment_googlepay'
                    ? t(
                        'Billing details required before redirecting to Google Pay checkout:'
                      )
                    : t(
                        'Billing details required by the card processor before redirecting to the hosted 3DS checkout page:'
                      )}
              </p>
              <div className='grid grid-cols-2 gap-2'>
                <div className='grid gap-1'>
                  <Label htmlFor='op-first-name' className='text-xs'>
                    {t('First Name')}
                  </Label>
                  <Input
                    id='op-first-name'
                    placeholder='John'
                    value={billing.firstName}
                    disabled={processing}
                    onChange={(e) =>
                      updateBilling({ firstName: e.target.value })
                    }
                  />
                </div>
                <div className='grid gap-1'>
                  <Label htmlFor='op-last-name' className='text-xs'>
                    {t('Last Name')}
                  </Label>
                  <Input
                    id='op-last-name'
                    placeholder='Doe'
                    value={billing.lastName}
                    disabled={processing}
                    onChange={(e) =>
                      updateBilling({ lastName: e.target.value })
                    }
                  />
                </div>
              </div>
              <div className='grid gap-1'>
                <Label htmlFor='op-email' className='text-xs'>
                  {t('Billing Email')}
                </Label>
                <Input
                  id='op-email'
                  type='email'
                  placeholder='name@company.com'
                  value={billing.email}
                  disabled={processing}
                  onChange={(e) => updateBilling({ email: e.target.value })}
                />
              </div>
              <div className='grid grid-cols-2 gap-2'>
                <div className='grid gap-1'>
                  <Label htmlFor='op-country' className='text-xs'>
                    {t('Country (ISO-2)')}
                  </Label>
                  <Input
                    id='op-country'
                    list='op-country-codes'
                    maxLength={2}
                    placeholder='US'
                    value={billing.country}
                    disabled={processing}
                    onChange={(e) =>
                      updateBilling({
                        country: e.target.value.toUpperCase().slice(0, 2),
                      })
                    }
                  />
                  <datalist id='op-country-codes'>
                    {COMMON_BILLING_COUNTRIES.map((c) => (
                      <option key={c.code} value={c.code}>
                        {c.label}
                      </option>
                    ))}
                  </datalist>
                </div>
                <div className='grid gap-1'>
                  <Label htmlFor='op-state' className='text-xs'>
                    {t('State / Province')}
                  </Label>
                  <Input
                    id='op-state'
                    placeholder='CA'
                    value={billing.state}
                    disabled={processing}
                    onChange={(e) => updateBilling({ state: e.target.value })}
                  />
                </div>
              </div>
            </div>
          )}
        </div>

        <AlertDialogFooter className='grid grid-cols-2 gap-2 sm:flex'>
          <AlertDialogCancel disabled={processing}>
            {t('Cancel')}
          </AlertDialogCancel>
          <AlertDialogAction
            onClick={(e) => {
              if (isOceanpayment) {
                e.preventDefault()
              }
              onConfirm()
            }}
            disabled={
              processing ||
              calculating ||
              paymentAmount <= 0 ||
              !oceanpaymentBillingValid
            }
          >
            {processing && <Loader2 className='mr-2 h-4 w-4 animate-spin' />}
            {t('Confirm Payment')}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}

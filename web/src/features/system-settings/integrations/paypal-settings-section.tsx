/*
Copyright (C) 2023-2026 QuantumNous
Modified 2026-12-14: Added PayPal Orders v2 admin configuration section.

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
import { Copy } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

import { SettingsSwitchField } from '../components/settings-form-layout'

export interface PayPalSettingsValues {
  PayPalEnabled: boolean
  PayPalSandbox: boolean
  PayPalClientId: string
  PayPalClientSecret: string
  PayPalWebhookId: string
  PayPalMerchantId: string
  PayPalCurrency: string
  PayPalUnitPrice: number
  PayPalMinTopUp: number
  PayPalBrandName: string
  PayPalReturnUrl: string
}

export const DEFAULT_PAYPAL_SETTINGS: PayPalSettingsValues = {
  PayPalEnabled: false,
  PayPalSandbox: false,
  PayPalClientId: '',
  PayPalClientSecret: '',
  PayPalWebhookId: '',
  PayPalMerchantId: '',
  PayPalCurrency: 'USD',
  PayPalUnitPrice: 1,
  PayPalMinTopUp: 25,
  PayPalBrandName: '',
  PayPalReturnUrl: '',
}

const PAYPAL_WEBHOOK_EVENTS = [
  'CHECKOUT.ORDER.APPROVED',
  'PAYMENT.CAPTURE.COMPLETED',
  'PAYMENT.CAPTURE.PENDING',
  'PAYMENT.CAPTURE.DECLINED',
  'PAYMENT.CAPTURE.REFUNDED',
  'PAYMENT.CAPTURE.REVERSED',
  'CUSTOMER.DISPUTE.CREATED',
  'CUSTOMER.DISPUTE.RESOLVED',
] as const

interface Props {
  values: PayPalSettingsValues
  onValueChange: <K extends keyof PayPalSettingsValues>(
    key: K,
    value: PayPalSettingsValues[K]
  ) => void
}

export function PayPalSettingsSection({ values, onValueChange }: Props) {
  const { t } = useTranslation()
  const origin =
    typeof window !== 'undefined' && window.location?.origin
      ? window.location.origin
      : '<ServerAddress>'
  const webhookUrl = `${origin}/api/paypal/webhook`

  const handleCopyWebhookUrl = async () => {
    try {
      await navigator.clipboard.writeText(webhookUrl)
      toast.success(t('Copied to clipboard'))
    } catch {
      toast.error(t('Failed to copy'))
    }
  }

  return (
    <div className='space-y-4 pt-4'>
      <div>
        <h3 className='text-lg font-medium'>{t('PayPal Gateway')}</h3>
        <p className='text-muted-foreground text-sm'>
          {t(
            'Native PayPal Orders v2 hosted checkout with server-verified capture, signed webhooks, and automated refund reconciliation.'
          )}
        </p>
      </div>

      <div className='rounded-md bg-blue-50 p-4 text-sm text-blue-900 dark:bg-blue-950 dark:text-blue-100'>
        <p className='mb-2 font-medium'>{t('Webhook Configuration:')}</p>
        <ul className='list-inside list-disc space-y-1.5'>
          <li className='flex flex-wrap items-center gap-2'>
            <span>{t('Webhook URL:')}</span>
            <code className='rounded bg-blue-100 px-1.5 py-0.5 text-xs dark:bg-blue-900'>
              {webhookUrl}
            </code>
            <Button
              type='button'
              variant='ghost'
              size='sm'
              className='h-6 px-2 text-xs'
              onClick={handleCopyWebhookUrl}
            >
              <Copy className='mr-1 h-3 w-3' />
              {t('Copy')}
            </Button>
          </li>
          <li>
            {t('Required events:')}{' '}
            <span className='inline-flex flex-wrap gap-1'>
              {PAYPAL_WEBHOOK_EVENTS.map((ev) => (
                <code
                  key={ev}
                  className='rounded bg-blue-100 px-1 py-0.5 text-[11px] dark:bg-blue-900'
                >
                  {ev}
                </code>
              ))}
            </span>
          </li>
          <li>
            {t('Configure at:')}{' '}
            <a
              href='https://developer.paypal.com/dashboard/applications/live'
              target='_blank'
              rel='noreferrer'
              className='underline hover:no-underline'
            >
              {t('PayPal Developer Dashboard')}
            </a>
          </li>
        </ul>
      </div>

      <div className='grid gap-4 sm:grid-cols-2'>
        <SettingsSwitchField
          checked={values.PayPalEnabled}
          onCheckedChange={(checked) => onValueChange('PayPalEnabled', checked)}
          label={t('Enable PayPal')}
          description={t(
            'Expose PayPal top-up in the user wallet. Existing webhooks remain active even when disabled.'
          )}
          className='py-0'
        />
        <SettingsSwitchField
          checked={values.PayPalSandbox}
          onCheckedChange={(checked) => onValueChange('PayPalSandbox', checked)}
          label={t('Sandbox mode')}
          description={t(
            'Route API calls to api-m.sandbox.paypal.com for staging tests.'
          )}
          className='py-0'
        />
      </div>

      <div className='grid gap-4 md:grid-cols-2'>
        <div className='grid gap-1.5'>
          <Label htmlFor='paypal-client-id'>{t('Client ID')}</Label>
          <Input
            id='paypal-client-id'
            placeholder='AYSq3RDGsmBLJE-otTkBtM-jBRd1TCQwFf9RGfwddNXWz0uFU9ztymylOhRS'
            autoComplete='off'
            value={values.PayPalClientId}
            onChange={(event) =>
              onValueChange('PayPalClientId', event.target.value)
            }
          />
        </div>

        <div className='grid gap-1.5'>
          <Label htmlFor='paypal-client-secret'>{t('Client Secret')}</Label>
          <Input
            id='paypal-client-secret'
            type='password'
            placeholder={t('Leave blank to keep existing secret')}
            autoComplete='new-password'
            value={values.PayPalClientSecret}
            onChange={(event) =>
              onValueChange('PayPalClientSecret', event.target.value)
            }
          />
          <p className='text-muted-foreground text-xs'>
            {t(
              'Stored write-only on the server. Leave blank unless rotating your PayPal app secret.'
            )}
          </p>
        </div>
      </div>

      <div className='grid gap-4 md:grid-cols-2'>
        <div className='grid gap-1.5'>
          <Label htmlFor='paypal-webhook-id'>{t('Webhook ID')}</Label>
          <Input
            id='paypal-webhook-id'
            placeholder='WH-2WR32451HC0233532-67976317FL4543714'
            autoComplete='off'
            value={values.PayPalWebhookId}
            onChange={(event) =>
              onValueChange('PayPalWebhookId', event.target.value)
            }
          />
        </div>

        <div className='grid gap-1.5'>
          <Label htmlFor='paypal-merchant-id'>{t('Merchant ID')}</Label>
          <Input
            id='paypal-merchant-id'
            placeholder='EXAMPLEMERCH1'
            autoComplete='off'
            value={values.PayPalMerchantId}
            onChange={(event) =>
              onValueChange('PayPalMerchantId', event.target.value)
            }
          />
          <p className='text-muted-foreground text-xs'>
            {t(
              'Required in Live mode. Pins every capture to your own PayPal merchant account.'
            )}
          </p>
        </div>
      </div>

      <div className='grid gap-4 md:grid-cols-3'>
        <div className='grid gap-1.5'>
          <Label htmlFor='paypal-currency'>{t('Settlement Currency')}</Label>
          <Input
            id='paypal-currency'
            value={values.PayPalCurrency || 'USD'}
            disabled
          />
          <p className='text-muted-foreground text-xs'>
            {t('Fixed to USD to match wallet balance settlement.')}
          </p>
        </div>

        <div className='grid gap-1.5'>
          <Label htmlFor='paypal-unit-price'>{t('Unit Price (USD / $1)')}</Label>
          <Input
            id='paypal-unit-price'
            type='number'
            step='0.01'
            min={0.01}
            value={values.PayPalUnitPrice}
            onChange={(event) => {
              const parsed = Number.parseFloat(event.target.value)
              onValueChange(
                'PayPalUnitPrice',
                Number.isFinite(parsed) ? parsed : 1
              )
            }}
          />
          <p className='text-muted-foreground text-xs'>
            {t('USD charged per $1 of wallet credit (default 1.00).')}
          </p>
        </div>

        <div className='grid gap-1.5'>
          <Label htmlFor='paypal-min-topup'>{t('Minimum Top-Up (USD)')}</Label>
          <Input
            id='paypal-min-topup'
            type='number'
            step='1'
            min={values.PayPalSandbox ? 1 : 25}
            max={10000}
            value={values.PayPalMinTopUp}
            onChange={(event) => {
              const parsed = Number.parseInt(event.target.value, 10)
              onValueChange(
                'PayPalMinTopUp',
                Number.isFinite(parsed) ? parsed : 25
              )
            }}
          />
          <p className='text-muted-foreground text-xs'>
            {t('Live floor is $25 USD to protect cross-border fee margins.')}
          </p>
        </div>
      </div>

      <div className='grid gap-4 md:grid-cols-2'>
        <div className='grid gap-1.5'>
          <Label htmlFor='paypal-brand-name'>{t('Checkout Brand Name')}</Label>
          <Input
            id='paypal-brand-name'
            placeholder='My API Gateway'
            maxLength={127}
            value={values.PayPalBrandName}
            onChange={(event) =>
              onValueChange('PayPalBrandName', event.target.value)
            }
          />
        </div>

        <div className='grid gap-1.5'>
          <Label htmlFor='paypal-return-url'>
            {t('Return Base URL (Optional)')}
          </Label>
          <Input
            id='paypal-return-url'
            placeholder='https://console.example.com/wallet'
            value={values.PayPalReturnUrl}
            onChange={(event) =>
              onValueChange('PayPalReturnUrl', event.target.value)
            }
          />
          <p className='text-muted-foreground text-xs'>
            {t(
              'Leave blank to derive <ServerAddress>/wallet automatically.'
            )}
          </p>
        </div>
      </div>
    </div>
  )
}

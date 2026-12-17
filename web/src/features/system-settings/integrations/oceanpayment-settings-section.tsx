/*
Copyright (C) 2023-2026 QuantumNous
Added 2026-12-17: Oceanpayment Credit Card Hosted Checkout admin configuration section.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.
*/
import { Copy } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

import { SettingsSwitchField } from '../components/settings-form-layout'

export interface OceanpaymentSettingsValues {
  OceanpaymentEnabled: boolean
  OceanpaymentSandbox: boolean
  OceanpaymentAccount: string
  OceanpaymentTerminal: string
  OceanpaymentSecureCodeSecret: string
  OceanpaymentApplePayEnabled: boolean
  OceanpaymentApplePayTerminal: string
  OceanpaymentApplePaySecureCodeSecret: string
  OceanpaymentGooglePayEnabled: boolean
  OceanpaymentGooglePayTerminal: string
  OceanpaymentGooglePaySecureCodeSecret: string
  OceanpaymentCurrency: string
  OceanpaymentUnitPrice: number
  OceanpaymentMinTopUp: number
  OceanpaymentProductName: string
  OceanpaymentReturnUrl: string
  OceanpaymentNoticeUrl: string
  OceanpaymentEnforceWebhookIP: boolean
}

export const DEFAULT_OCEANPAYMENT_SETTINGS: OceanpaymentSettingsValues = {
  OceanpaymentEnabled: false,
  OceanpaymentSandbox: false,
  OceanpaymentAccount: '',
  OceanpaymentTerminal: '',
  OceanpaymentSecureCodeSecret: '',
  OceanpaymentApplePayEnabled: false,
  OceanpaymentApplePayTerminal: '',
  OceanpaymentApplePaySecureCodeSecret: '',
  OceanpaymentGooglePayEnabled: false,
  OceanpaymentGooglePayTerminal: '',
  OceanpaymentGooglePaySecureCodeSecret: '',
  OceanpaymentCurrency: 'USD',
  OceanpaymentUnitPrice: 1,
  OceanpaymentMinTopUp: 25,
  OceanpaymentProductName: 'API Compute Credits',
  OceanpaymentReturnUrl: '',
  OceanpaymentNoticeUrl: '',
  OceanpaymentEnforceWebhookIP: false,
}

interface Props {
  values: OceanpaymentSettingsValues
  onValueChange: <K extends keyof OceanpaymentSettingsValues>(
    key: K,
    value: OceanpaymentSettingsValues[K]
  ) => void
}

export function OceanpaymentSettingsSection({ values, onValueChange }: Props) {
  const { t } = useTranslation()
  const origin =
    typeof window !== 'undefined' && window.location?.origin
      ? window.location.origin
      : '<ServerAddress>'
  const webhookUrl =
    values.OceanpaymentNoticeUrl?.trim() || `${origin}/api/oceanpayment/webhook`
  const returnUrl = `${origin}/api/oceanpayment/return`

  const handleCopy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text)
      toast.success(t('Copied to clipboard'))
    } catch {
      toast.error(t('Failed to copy'))
    }
  }

  return (
    <div className='space-y-4 pt-4'>
      <div>
        <h3 className='text-lg font-medium'>
          {t('Oceanpayment Credit Card Gateway')}
        </h3>
        <p className='text-muted-foreground text-sm'>
          {t(
            'Hosted Checkout (merchant-controlled redirect via sendTrade) supporting Visa, Mastercard, Amex, JCB, Discover, Diners, and UnionPay with 3DS, SHA-256 signed XML webhooks, and shared tiered anti-fraud protection.'
          )}
        </p>
      </div>

      <div className='rounded-md bg-sky-50 p-4 text-sm text-sky-900 dark:bg-sky-950 dark:text-sky-100'>
        <p className='mb-2 font-medium'>
          {t('Webhook & Return Endpoints (Auto-Submitted per Order):')}
        </p>
        <ul className='list-inside list-disc space-y-1.5'>
          <li className='flex flex-wrap items-center gap-2'>
            <span>{t('Async Notice URL (noticeUrl):')}</span>
            <code className='rounded bg-sky-100 px-1.5 py-0.5 text-xs dark:bg-sky-900'>
              {webhookUrl}
            </code>
            <Button
              type='button'
              variant='ghost'
              size='sm'
              className='h-6 px-2 text-xs'
              onClick={() => handleCopy(webhookUrl)}
            >
              <Copy className='mr-1 h-3 w-3' />
              {t('Copy')}
            </Button>
          </li>
          <li className='flex flex-wrap items-center gap-2'>
            <span>{t('Sync Return URL (backUrl):')}</span>
            <code className='rounded bg-sky-100 px-1.5 py-0.5 text-xs dark:bg-sky-900'>
              {returnUrl}
            </code>
            <Button
              type='button'
              variant='ghost'
              size='sm'
              className='h-6 px-2 text-xs'
              onClick={() => handleCopy(returnUrl)}
            >
              <Copy className='mr-1 h-3 w-3' />
              {t('Copy')}
            </Button>
          </li>
          <li>
            {t(
              'Tip: Ensure noticeUrl bypasses CDN caching/WAF challenges so Oceanpayment XML POST notifications receive exact plain-text receive-ok.'
            )}
          </li>
          <li>
            {t(
              'Shared Anti-Fraud: Automatically inherits tiered spend caps (default Tier 0: $100/24h, $200/7d), global blacklist, OFAC country blocks, and automatic Kill Switch on chargeBack / fraud / highRisk webhooks.'
            )}
          </li>
        </ul>
      </div>

      <div className='grid gap-4 sm:grid-cols-3'>
        <SettingsSwitchField
          checked={values.OceanpaymentEnabled}
          onCheckedChange={(checked) =>
            onValueChange('OceanpaymentEnabled', checked)
          }
          label={t('Enable Credit Card')}
          description={t(
            'Expose Oceanpayment Credit Card in the user wallet. Existing webhooks remain active even when disabled.'
          )}
          className='py-0'
        />
        <SettingsSwitchField
          checked={values.OceanpaymentSandbox}
          onCheckedChange={(checked) =>
            onValueChange('OceanpaymentSandbox', checked)
          }
          label={t('Sandbox mode')}
          description={t(
            'Route sendTrade & order queries to test-secure / test-query.oceanpayment.com.'
          )}
          className='py-0'
        />
        <SettingsSwitchField
          checked={values.OceanpaymentEnforceWebhookIP}
          onCheckedChange={(checked) =>
            onValueChange('OceanpaymentEnforceWebhookIP', checked)
          }
          label={t('Enforce Egress IP Allowlist')}
          description={t(
            'Restrict /api/oceanpayment/webhook to Oceanpayment official 13 egress IPs (enable only when client IP is preserved).'
          )}
          className='py-0'
        />
      </div>

      <div className='grid gap-4 md:grid-cols-3'>
        <div className='grid gap-1.5'>
          <Label htmlFor='op-account'>{t('Account ID')}</Label>
          <Input
            id='op-account'
            placeholder='995149'
            autoComplete='off'
            value={values.OceanpaymentAccount}
            onChange={(event) =>
              onValueChange('OceanpaymentAccount', event.target.value)
            }
          />
        </div>

        <div className='grid gap-1.5'>
          <Label htmlFor='op-terminal'>{t('Terminal ID')}</Label>
          <Input
            id='op-terminal'
            placeholder='99514901'
            autoComplete='off'
            value={values.OceanpaymentTerminal}
            onChange={(event) =>
              onValueChange('OceanpaymentTerminal', event.target.value)
            }
          />
        </div>

        <div className='grid gap-1.5'>
          <Label htmlFor='op-secure-code'>{t('Secure Code')}</Label>
          <Input
            id='op-secure-code'
            type='password'
            placeholder={t('Leave blank to keep existing secureCode')}
            autoComplete='new-password'
            value={values.OceanpaymentSecureCodeSecret}
            onChange={(event) =>
              onValueChange('OceanpaymentSecureCodeSecret', event.target.value)
            }
          />
          <p className='text-muted-foreground text-xs'>
            {t(
              'Stored write-only on the server (SHA-256 signing key). Leave blank unless rotating.'
            )}
          </p>
        </div>
      </div>

      <div className='space-y-4 rounded-lg border p-4'>
        <div className='space-y-1'>
          <h4 className='text-sm font-medium'>
            {t('Digital Wallets (Apple Pay & Google Pay)')}
          </h4>
          <p className='text-muted-foreground text-xs'>
            {t(
              'Each Oceanpayment digital wallet uses its own Terminal ID and Secure Code under the same Account ID, sharing the same Hosted Checkout webhook and tiered anti-fraud rules.'
            )}
          </p>
        </div>

        <div className='grid gap-4 md:grid-cols-3'>
          <SettingsSwitchField
            checked={values.OceanpaymentApplePayEnabled}
            onCheckedChange={(checked) =>
              onValueChange('OceanpaymentApplePayEnabled', checked)
            }
            label={t('Enable Apple Pay')}
            description={t('Show Apple Pay in user wallet (methods=ApplePay).')}
            className='py-0'
          />
          <div className='grid gap-1.5'>
            <Label htmlFor='op-applepay-terminal'>
              {t('Apple Pay Terminal ID')}
            </Label>
            <Input
              id='op-applepay-terminal'
              placeholder='99514903'
              autoComplete='off'
              value={values.OceanpaymentApplePayTerminal}
              onChange={(event) =>
                onValueChange('OceanpaymentApplePayTerminal', event.target.value)
              }
            />
          </div>
          <div className='grid gap-1.5'>
            <Label htmlFor='op-applepay-secret'>
              {t('Apple Pay Secure Code')}
            </Label>
            <Input
              id='op-applepay-secret'
              type='password'
              placeholder={t('Leave blank to keep existing secureCode')}
              autoComplete='new-password'
              value={values.OceanpaymentApplePaySecureCodeSecret}
              onChange={(event) =>
                onValueChange(
                  'OceanpaymentApplePaySecureCodeSecret',
                  event.target.value
                )
              }
            />
          </div>
        </div>

        <div className='grid gap-4 border-t pt-4 md:grid-cols-3'>
          <SettingsSwitchField
            checked={values.OceanpaymentGooglePayEnabled}
            onCheckedChange={(checked) =>
              onValueChange('OceanpaymentGooglePayEnabled', checked)
            }
            label={t('Enable Google Pay')}
            description={t(
              'Show Google Pay in user wallet (methods=GooglePay).'
            )}
            className='py-0'
          />
          <div className='grid gap-1.5'>
            <Label htmlFor='op-googlepay-terminal'>
              {t('Google Pay Terminal ID')}
            </Label>
            <Input
              id='op-googlepay-terminal'
              placeholder='99514904'
              autoComplete='off'
              value={values.OceanpaymentGooglePayTerminal}
              onChange={(event) =>
                onValueChange(
                  'OceanpaymentGooglePayTerminal',
                  event.target.value
                )
              }
            />
          </div>
          <div className='grid gap-1.5'>
            <Label htmlFor='op-googlepay-secret'>
              {t('Google Pay Secure Code')}
            </Label>
            <Input
              id='op-googlepay-secret'
              type='password'
              placeholder={t('Leave blank to keep existing secureCode')}
              autoComplete='new-password'
              value={values.OceanpaymentGooglePaySecureCodeSecret}
              onChange={(event) =>
                onValueChange(
                  'OceanpaymentGooglePaySecureCodeSecret',
                  event.target.value
                )
              }
            />
          </div>
        </div>
      </div>

      <div className='grid gap-4 md:grid-cols-3'>
        <div className='grid gap-1.5'>
          <Label htmlFor='op-currency'>{t('Settlement Currency')}</Label>
          <Input
            id='op-currency'
            value={values.OceanpaymentCurrency || 'USD'}
            disabled
          />
          <p className='text-muted-foreground text-xs'>
            {t('Fixed to USD to match wallet balance settlement.')}
          </p>
        </div>

        <div className='grid gap-1.5'>
          <Label htmlFor='op-unit-price'>{t('Unit Price (USD / $1)')}</Label>
          <Input
            id='op-unit-price'
            type='number'
            step='0.01'
            min={0.01}
            value={values.OceanpaymentUnitPrice}
            onChange={(event) => {
              const parsed = Number.parseFloat(event.target.value)
              onValueChange(
                'OceanpaymentUnitPrice',
                Number.isFinite(parsed) ? parsed : 1
              )
            }}
          />
        </div>

        <div className='grid gap-1.5'>
          <Label htmlFor='op-min-topup'>{t('Minimum Top-Up (USD)')}</Label>
          <Input
            id='op-min-topup'
            type='number'
            min={values.OceanpaymentSandbox ? 1 : 25}
            max={10000}
            value={values.OceanpaymentMinTopUp}
            onChange={(event) => {
              const parsed = Number.parseInt(event.target.value, 10)
              onValueChange(
                'OceanpaymentMinTopUp',
                Number.isFinite(parsed) ? parsed : 25
              )
            }}
          />
          <p className='text-muted-foreground text-xs'>
            {t('Live floor is $25 USD; Sandbox allows $1 USD for testing.')}
          </p>
        </div>
      </div>

      <div className='grid gap-4 md:grid-cols-3'>
        <div className='grid gap-1.5'>
          <Label htmlFor='op-product-name'>
            {t('Settlement Product Name')}
          </Label>
          <Input
            id='op-product-name'
            placeholder='API Compute Credits'
            value={values.OceanpaymentProductName}
            onChange={(event) =>
              onValueChange('OceanpaymentProductName', event.target.value)
            }
          />
        </div>

        <div className='grid gap-1.5'>
          <Label htmlFor='op-notice-url'>
            {t('Custom Notice URL (Optional, Non-CDN)')}
          </Label>
          <Input
            id='op-notice-url'
            placeholder='https://pay-hook.example.com/api/oceanpayment/webhook'
            value={values.OceanpaymentNoticeUrl}
            onChange={(event) =>
              onValueChange('OceanpaymentNoticeUrl', event.target.value)
            }
          />
        </div>

        <div className='grid gap-1.5'>
          <Label htmlFor='op-return-url'>
            {t('Wallet Return URL Override (Optional)')}
          </Label>
          <Input
            id='op-return-url'
            placeholder='https://console.example.com/wallet'
            value={values.OceanpaymentReturnUrl}
            onChange={(event) =>
              onValueChange('OceanpaymentReturnUrl', event.target.value)
            }
          />
        </div>
      </div>
    </div>
  )
}

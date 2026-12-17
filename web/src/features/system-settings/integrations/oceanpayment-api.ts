/*
Copyright (C) 2023-2026 QuantumNous
Added 2026-12-17: Admin API client for atomic Oceanpayment Hosted Checkout configuration save.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.
*/
import { api } from '@/lib/api'

export interface SaveOceanpaymentConfigParams {
  enabled: boolean
  sandbox: boolean
  account: string
  terminal: string
  secure_code: string
  clear_secret?: boolean
  apple_pay_enabled?: boolean
  apple_pay_terminal?: string
  apple_pay_secure_code?: string
  clear_apple_pay_secret?: boolean
  google_pay_enabled?: boolean
  google_pay_terminal?: string
  google_pay_secure_code?: string
  clear_google_pay_secret?: boolean
  currency: string
  unit_price: number
  min_topup: number
  product_name: string
  return_url: string
  notice_url: string
  enforce_webhook_ip: boolean
}

export interface SaveOceanpaymentConfigResponse {
  message?: string
  data?:
    | {
        enabled?: boolean
        apple_pay_enabled?: boolean
        google_pay_enabled?: boolean
        sandbox?: boolean
        secret_configured?: boolean
        apple_pay_secret_configured?: boolean
        google_pay_secret_configured?: boolean
      }
    | string
}

export async function saveOceanpaymentConfig(
  params: SaveOceanpaymentConfigParams
): Promise<SaveOceanpaymentConfigResponse> {
  const res = await api.post<SaveOceanpaymentConfigResponse>(
    '/api/option/oceanpayment/save',
    params,
    {
      skipBusinessError: true,
    } as Record<string, unknown>
  )
  return res.data
}

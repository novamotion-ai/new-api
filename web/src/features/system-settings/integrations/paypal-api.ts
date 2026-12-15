/*
Copyright (C) 2023-2026 QuantumNous
Modified 2026-12-14: Added admin API client for atomic PayPal configuration save.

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
import { api } from '@/lib/api'

export interface SavePayPalConfigParams {
  enabled: boolean
  sandbox: boolean
  client_id: string
  client_secret: string
  clear_secret?: boolean
  webhook_id: string
  merchant_id: string
  currency: string
  unit_price: number
  min_topup: number
  brand_name: string
  return_url: string
}

export interface SavePayPalConfigResponse {
  message?: string
  data?:
    | {
        enabled?: boolean
        sandbox?: boolean
        secret_configured?: boolean
      }
    | string
}

export async function savePayPalConfig(
  params: SavePayPalConfigParams
): Promise<SavePayPalConfigResponse> {
  const res = await api.post<SavePayPalConfigResponse>(
    '/api/option/paypal/save',
    params,
    {
      skipBusinessError: true,
    } as Record<string, unknown>
  )
  return res.data
}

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
import { createFileRoute } from '@tanstack/react-router'
import { z } from 'zod'

import { Wallet } from '@/features/wallet'

const optionalQueryScalar = z
  .union([z.string(), z.number(), z.boolean()])
  .optional()
  .transform((val) => (val === undefined ? undefined : String(val)))

const walletSearchSchema = z.object({
  show_history: z.boolean().optional(),
  paypal_return: optionalQueryScalar,
  paypal_cancel: optionalQueryScalar,
  oceanpayment_return: optionalQueryScalar,
  status: optionalQueryScalar,
  token: optionalQueryScalar,
  trade_no: optionalQueryScalar,
  PayerID: optionalQueryScalar,
})

export const Route = createFileRoute('/_authenticated/wallet/')({
  component: RouteComponent,
  validateSearch: walletSearchSchema,
})

function RouteComponent() {
  const {
    show_history,
    paypal_return,
    paypal_cancel,
    oceanpayment_return,
    status,
    token,
    trade_no,
  } = Route.useSearch()
  return (
    <Wallet
      initialShowHistory={show_history}
      paypalReturn={
        paypal_return === '1' || paypal_return === 'true'
          ? { orderId: token, tradeNo: trade_no }
          : undefined
      }
      paypalCanceled={paypal_cancel === '1' || paypal_cancel === 'true'}
      oceanpaymentReturn={
        oceanpayment_return === '1' || oceanpayment_return === 'true'
          ? { tradeNo: trade_no, status }
          : undefined
      }
    />
  )
}

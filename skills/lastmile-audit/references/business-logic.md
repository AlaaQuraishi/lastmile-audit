# Business logic, payments & abuse

**Scanner rules:** LM-BIZ-001…004

## Review
- Client-sent price, discount, tax, total, quantity, currency, plan, credits, balance, payment status and entitlement are **untrusted**. The server computes totals from trusted records using integer minor units or decimals, with bounds on quantity and amount.
- Payment state changes only from a **verified provider webhook** (signature checked over the raw body), matched to the order, amount, currency and user, and processed **idempotently** (store `event.id`; ignore duplicates and out-of-order events). Success redirects (`?success=true`) are not proof of payment.
- Orders and subscriptions follow an explicit state machine; clients cannot jump to `paid`, `active`, `shipped` or `refunded`.
- Coupons, referral rewards, free trials, quotas, vote/like counters and limited stock must be enforced **atomically** (transaction, unique constraint, conditional update). Look for read-then-write race conditions.
- Replay & idempotency: idempotency keys bound to user + operation + payload; retries must not double-charge or double-credit.
- In-app purchases: validate receipts server-side (App Store / Play Developer API / RevenueCat webhooks). Never trust a client "purchased" flag.
- Abuse: rate limits per identity on signup, OTP/SMS, password reset, coupon redemption, AI generation and any endpoint that costs money.

## Prove
Synthetic tests: tampered price or negative quantity is rejected or ignored; client `status: "paid"` is ignored; unsigned or duplicated webhook is rejected or ignored; two concurrent coupon redemptions → exactly one succeeds; expired or exhausted coupon is rejected; the normal purchase still works. Use provider sandbox/test mode only, never real payments.

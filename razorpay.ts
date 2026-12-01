import crypto from 'node:crypto';

export function isRazorpayConfigured(): boolean {
  return Boolean(
    process.env.RAZORPAY_KEY_ID &&
      process.env.RAZORPAY_KEY_SECRET &&
      process.env.RAZORPAY_KEY_ID.trim().length > 5 &&
      process.env.RAZORPAY_KEY_SECRET.trim().length > 5
  );
}

export function getRazorpayPublicKey(): string | null {
  return isRazorpayConfigured() ? process.env.RAZORPAY_KEY_ID!.trim() : null;
}

export async function createRazorpayTestOrder(amountInr: number, receipt: string) {
  if (!isRazorpayConfigured()) {
    return {
      provider: 'demo' as const,
      gatewayOrderId: `demo_ord_${crypto.randomBytes(6).toString('hex')}`,
      amountPaise: Math.round(amountInr * 100),
      currency: 'INR',
      keyId: null,
    };
  }

  const keyId = process.env.RAZORPAY_KEY_ID!.trim();
  const keySecret = process.env.RAZORPAY_KEY_SECRET!.trim();
  const auth = Buffer.from(`${keyId}:${keySecret}`).toString('base64');

  const response = await fetch('https://api.razorpay.com/v1/orders', {
    method: 'POST',
    headers: {
      Authorization: `Basic ${auth}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      amount: Math.round(amountInr * 100),
      currency: 'INR',
      receipt,
      payment_capture: 1,
    }),
  });

  if (!response.ok) {
    const errText = await response.text();
    throw new Error(`Razorpay order creation failed: ${errText}`);
  }

  const data = (await response.json()) as { id: string; amount: number; currency: string };
  return {
    provider: 'razorpay_test' as const,
    gatewayOrderId: data.id,
    amountPaise: data.amount,
    currency: data.currency,
    keyId,
  };
}

export function verifyRazorpaySignature(
  gatewayOrderId: string,
  gatewayPaymentId: string,
  gatewaySignature: string
): boolean {
  if (!isRazorpayConfigured()) return false;
  const secret = process.env.RAZORPAY_KEY_SECRET!.trim();
  const expected = crypto
    .createHmac('sha256', secret)
    .update(`${gatewayOrderId}|${gatewayPaymentId}`)
    .digest('hex');
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(gatewaySignature, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function verifyRazorpayWebhookSignature(rawBody: string, signatureHeader: string): boolean {
  const webhookSecret = process.env.RAZORPAY_WEBHOOK_SECRET?.trim();
  if (!webhookSecret || !signatureHeader) return false;
  const expected = crypto.createHmac('sha256', webhookSecret).update(rawBody).digest('hex');
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(signatureHeader, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

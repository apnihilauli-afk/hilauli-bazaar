import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

async function verifySignature(
  rawBody: string,
  signature: string,
  secret: string
): Promise<boolean> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuffer = await crypto.subtle.sign("HMAC", key, encoder.encode(rawBody));
  const expectedHex = Array.from(new Uint8Array(sigBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  if (expectedHex.length !== signature.length) return false;
  let mismatch = 0;
  for (let i = 0; i < expectedHex.length; i++) {
    mismatch |= expectedHex.charCodeAt(i) ^ signature.charCodeAt(i);
  }
  return mismatch === 0;
}

serve(async (req) => {
  if (req.method !== "POST") {
    return new Response("Method not allowed", { status: 405 });
  }

  try {
    const webhookSecret = Deno.env.get("RAZORPAY_WEBHOOK_SECRET");
    const supabaseUrl = Deno.env.get("SUPABASE_URL");
    const serviceRoleKey = Deno.env.get("SERVICE_ROLE_KEY");

    if (!webhookSecret || !supabaseUrl || !serviceRoleKey) {
      return new Response(
        JSON.stringify({ error: "Missing required secrets" }),
        { status: 500, headers: { "Content-Type": "application/json" } }
      );
    }

    const signature = req.headers.get("x-razorpay-signature") || "";
    const rawBody = await req.text();

    const isValid = await verifySignature(rawBody, signature, webhookSecret);
    if (!isValid) {
      return new Response(
        JSON.stringify({ error: "Invalid webhook signature" }),
        { status: 401, headers: { "Content-Type": "application/json" } }
      );
    }

    const event = JSON.parse(rawBody);
    const eventType: string = event?.event || "";

    const paymentLinkEntity = event?.payload?.payment_link?.entity;
    const orderEntity = event?.payload?.order?.entity;
    const paymentEntity = event?.payload?.payment?.entity;

    const orderId =
      paymentLinkEntity?.notes?.order_id ||
      paymentLinkEntity?.reference_id ||
      orderEntity?.notes?.order_id ||
      paymentEntity?.notes?.order_id ||
      null;

    const paymentLinkId = paymentLinkEntity?.id || null;
    const paymentId = paymentEntity?.id || null;

    if (eventType === "payment_link.paid" || eventType === "order.paid") {
      if (!orderId && !paymentLinkId) {
        return new Response(
          JSON.stringify({ ok: true, skipped: "Missing order_id and payment_link_id" }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }

      const supabase = createClient(supabaseUrl, serviceRoleKey);

      const updatePayload: Record<string, string> = {
        payment_status: "paid",
        status: "confirmed",
      };
      if (paymentId) updatePayload.razorpay_payment_id = paymentId;

      const query = supabase.from("orders").update(updatePayload);
      const filteredQuery = orderId
        ? query.eq("id", orderId)
        : query.eq("payment_link_id", paymentLinkId);

      const { error: dbError } = await filteredQuery;
      if (dbError) {
        return new Response(
          JSON.stringify({ error: "DB update failed", details: dbError.message }),
          { status: 500, headers: { "Content-Type": "application/json" } }
        );
      }
    }

    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  } catch (err) {
    return new Response(
      JSON.stringify({ error: String(err) }),
      { status: 500, headers: { "Content-Type": "application/json" } }
    );
  }
});

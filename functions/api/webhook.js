import {
  jsonResponse,
  readJsonBody,
  getGoogleAuth,
  verifyAndIssueTickets,
  fsBeginTransaction,
  fsGet,
  fsQueryEq,
  fsCommit,
  fsRollback,
  buildUpdateWrite
} from "../_lib/core.js";

export async function onRequestPost({ request, env }) {
  try {
    const body = await readJsonBody(request);
    const {
      order_nsu,
      transaction_nsu,
      invoice_slug,
      slug,
      event,
      status,
      receipt_url
    } = body;

    const eventType = event || status;
    const resolvedSlug = invoice_slug || slug;

    if (!order_nsu) {
      return jsonResponse({ error: "Missing order_nsu" }, 400);
    }

    const auth = await getGoogleAuth(env);

    // Estorno, cancelamento ou falha de pagamento -> libera reserva ou cancela QR Codes
    if (
      eventType === "refunded" ||
      eventType === "canceled" ||
      eventType === "payment_failed"
    ) {
      const tx = await fsBeginTransaction(auth);
      try {
        const order = await fsGet(auth, `orders/${order_nsu}`, tx);
        if (order) {
          const writes = [];
          if (order.status === "pending") {
            const eventDoc = await fsGet(auth, `events/${order.eventId}`, tx);
            if (eventDoc) {
              const tiers = [...(eventDoc.tiers || [])];
              const idx = tiers.findIndex((t) => t.id === order.tierId);
              if (idx !== -1) {
                tiers[idx] = {
                  ...tiers[idx],
                  reservedQty: Math.max(
                    0,
                    Number(tiers[idx].reservedQty || 0) - Number(order.quantity || 0)
                  )
                };
                writes.push(buildUpdateWrite(auth.projectId, `events/${order.eventId}`, { tiers }));
              }
            }
          }

          writes.push(
            buildUpdateWrite(auth.projectId, `orders/${order_nsu}`, {
              status: eventType,
              updatedAt: new Date()
            })
          );
          await fsCommit(auth, writes, tx);
        } else {
          await fsRollback(auth, tx);
        }
      } catch {
        await fsRollback(auth, tx);
      }

      const tickets = await fsQueryEq(auth, "tickets", "orderNsu", order_nsu, 30);
      if (tickets.length > 0) {
        const cancelWrites = tickets.map((t) =>
          buildUpdateWrite(auth.projectId, `tickets/${t._id}`, {
            status: "cancelled",
            cancelledReason: eventType,
            cancelledAt: new Date()
          })
        );
        await fsCommit(auth, cancelWrites);
      }

      return jsonResponse({ ok: true, action: "order_and_tickets_updated" }, 200);
    }

    // Segurança obrigatória: valida direto no /payment_check da InfinitePay
    if (transaction_nsu && resolvedSlug) {
      await verifyAndIssueTickets(auth, env, {
        orderNsu: order_nsu,
        slug: resolvedSlug,
        transactionNsu: transaction_nsu,
        receiptUrl: receipt_url
      });
    }

    return jsonResponse({ ok: true }, 200);
  } catch (err) {
    console.error("webhook error:", err);
    return jsonResponse({ error: err.message }, 400);
  }
}
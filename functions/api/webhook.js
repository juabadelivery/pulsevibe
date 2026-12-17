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
    const dataObj = body?.data && typeof body.data === "object" ? body.data : {};

    const order_nsu = body.order_nsu || dataObj.order_nsu;
    const transaction_nsu = body.transaction_nsu || dataObj.transaction_nsu;
    const resolvedSlug =
      body.invoice_slug || body.slug || dataObj.invoice_slug || dataObj.slug;
    const receipt_url = body.receipt_url || dataObj.receipt_url;

    const rawEventType =
      body.event ||
      body.event_type ||
      body.type ||
      body.status ||
      dataObj.event ||
      dataObj.status ||
      "";
    const eventType = String(rawEventType).trim().toLowerCase();

    if (!order_nsu) {
      return jsonResponse({ error: "Missing order_nsu" }, 400);
    }

    const auth = await getGoogleAuth(env);

    // Estorno, cancelamento ou falha de pagamento -> libera reserva/lote e cancela QR Codes
    if (
      eventType === "refunded" ||
      eventType === "canceled" ||
      eventType === "cancelled" ||
      eventType === "payment_failed"
    ) {
      const normalizedStatus = eventType === "cancelled" ? "canceled" : eventType;
      const tx = await fsBeginTransaction(auth);
      try {
        const order = await fsGet(auth, `orders/${order_nsu}`, tx);
        if (order) {
          const writes = [];
          const qty = Number(order.quantity || 0);

          // Se estava pendente, devolve reservedQty; se já estava pago e foi estornado, devolve soldQty
          if (order.status === "pending" || (order.status === "paid" && normalizedStatus === "refunded")) {
            const eventDoc = await fsGet(auth, `events/${order.eventId}`, tx);
            if (eventDoc) {
              const tiers = [...(eventDoc.tiers || [])];
              const idx = tiers.findIndex((t) => t.id === order.tierId);
              if (idx !== -1) {
                if (order.status === "pending") {
                  tiers[idx] = {
                    ...tiers[idx],
                    reservedQty: Math.max(0, Number(tiers[idx].reservedQty || 0) - qty)
                  };
                } else if (order.status === "paid" && normalizedStatus === "refunded") {
                  tiers[idx] = {
                    ...tiers[idx],
                    soldQty: Math.max(0, Number(tiers[idx].soldQty || 0) - qty)
                  };
                }
                writes.push(buildUpdateWrite(auth.projectId, `events/${order.eventId}`, { tiers }));
              }
            }
          }

          writes.push(
            buildUpdateWrite(auth.projectId, `orders/${order_nsu}`, {
              status: normalizedStatus,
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
            cancelledReason: normalizedStatus,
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

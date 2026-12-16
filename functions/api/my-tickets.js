import {
  handleOptions,
  jsonResponse,
  readJsonBody,
  getGoogleAuth,
  fsQueryEq
} from "../_lib/core.js";

export function onRequestOptions() {
  return handleOptions();
}

export async function onRequestPost({ request, env }) {
  try {
    const body = await readJsonBody(request);
    const email = String(body.email || "").trim().toLowerCase();
    const cpfDigits = String(body.cpf || "").replace(/\D/g, "");

    if (!email || !email.includes("@")) {
      return jsonResponse({ error: "Informe um e-mail válido." }, 400);
    }

    if (cpfDigits.length !== 11) {
      return jsonResponse({ error: "Informe o CPF completo (11 dígitos) usado na compra." }, 400);
    }

    const auth = await getGoogleAuth(env);

    // Busca pedidos vinculados ao e-mail do comprador
    const orders = await fsQueryEq(auth, "orders", "buyerEmail", email, 50);
    const matchingPaidOrders = orders.filter(
      (o) => o.status === "paid" && String(o.buyerCpf || "").replace(/\D/g, "") === cpfDigits
    );

    if (matchingPaidOrders.length === 0) {
      return jsonResponse({ tickets: [] }, 200);
    }

    const ticketMap = new Map();

    for (const order of matchingPaidOrders) {
      const nsu = order.orderNsu || order._id;
      if (!nsu) continue;
      const foundTickets = await fsQueryEq(auth, "tickets", "orderNsu", nsu, 30);
      for (const t of foundTickets) {
        const key = t.id || t._id;
        if (key && !ticketMap.has(key)) {
          ticketMap.set(key, {
            ...t,
            id: key,
            createdAt: t.createdAt ? new Date(t.createdAt).toLocaleString("pt-BR") : ""
          });
        }
      }
    }

    const tickets = Array.from(ticketMap.values()).sort((a, b) =>
      String(b.createdAt || "").localeCompare(String(a.createdAt || ""))
    );

    return jsonResponse({ tickets }, 200);
  } catch (err) {
    console.error("my-tickets error:", err);
    return jsonResponse(
      { error: err.message || "Não foi possível consultar seus ingressos agora." },
      500
    );
  }
}

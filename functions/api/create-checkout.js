import {
  INFINITEPAY_BASE,
  handleOptions,
  jsonResponse,
  readJsonBody,
  getGoogleAuth,
  getInfinitePayConfig,
  evaluateCoupon,
  releaseExpiredReservations,
  fsBeginTransaction,
  fsGet,
  fsCommit,
  fsRollback,
  fsUpdate,
  buildSetWrite,
  buildUpdateWrite
} from "../_lib/core.js";

/**
 * Responde às requisições de preflight CORS (OPTIONS).
 */
export function onRequestOptions() {
  return handleOptions();
}

/**
 * POST /api/create-checkout
 * 1. Libera reservas expiradas há mais de 15 min
 * 2. Reserva estoque do setor atomicamente no Firestore
 * 3. Valida o cupom promocional e calcula a Taxa de Serviço 100% no servidor
 * 4. Cria o link oficial de pagamento na InfinitePay (PIX 0% + Cartão até 12x)
 */
export async function onRequestPost({ request, env }) {
  try {
    const body = await readJsonBody(request);
    const { eventId, tierId, quantity, couponCode, buyer, returnUrl } = body;
    const qty = parseInt(quantity, 10);

    if (
      !eventId ||
      !tierId ||
      !qty ||
      qty < 1 ||
      qty > 6 ||
      !buyer?.email ||
      !buyer?.name ||
      !buyer?.cpf
    ) {
      return jsonResponse({ error: "Dados do pedido incompletos ou inválidos." }, 400);
    }

    const auth = await getGoogleAuth(env);
    const { apiKey, handle } = await getInfinitePayConfig(auth, env);

    if (!apiKey || !handle) {
      return jsonResponse(
        {
          error:
            "Configure sua InfiniteTag e API Key no Painel do Dono (aba Configurar InfinitePay)."
        },
        500
      );
    }

    // Libera reservas abandonadas há mais de 15 minutos antes de checar disponibilidade
    await releaseExpiredReservations(auth, eventId);

    const orderNsu = `PV${Date.now()}${Math.floor(100 + Math.random() * 900)}`;
    const expiresAt = new Date(Date.now() + 15 * 60 * 1000);
    let unitPriceCents = 0;
    let ticketsSubtotalCents = 0;
    let discountCents = 0;
    let appliedCouponCode = null;
    let feeCents = 0;
    let totalCents = 0;
    let eventData = null;
    let selectedTier = null;

    const cleanCouponInput = couponCode ? String(couponCode).trim() : "";

    // Transação atômica para reservar o estoque do lote (anti-overselling)
    const tx = await fsBeginTransaction(auth);
    try {
      eventData = await fsGet(auth, `events/${eventId}`, tx);
      if (!eventData) throw new Error("Evento não encontrado.");

      const tiers = [...(eventData.tiers || [])];
      const tierIndex = tiers.findIndex((t) => t.id === tierId);
      if (tierIndex === -1) throw new Error("Setor/Lote não encontrado.");

      selectedTier = tiers[tierIndex];
      const available =
        Number(selectedTier.totalQty || 0) -
        Number(selectedTier.soldQty || 0) -
        Number(selectedTier.reservedQty || 0);

      if (available < qty) {
        throw new Error("Ingressos insuficientes neste lote no momento.");
      }

      tiers[tierIndex] = {
        ...selectedTier,
        reservedQty: Number(selectedTier.reservedQty || 0) + qty
      };

      const rawUnitPriceCents = Math.max(100, Math.round(Number(selectedTier.price || 0) * 100));
      const rawSubtotalCents = rawUnitPriceCents * qty;

      // Valida o cupom promocional direto no servidor (nunca confia no navegador)
      if (cleanCouponInput) {
        const couponCheck = await evaluateCoupon(auth, cleanCouponInput, eventId, rawSubtotalCents);
        if (!couponCheck.valid) {
          throw new Error(couponCheck.error || "Cupom inválido ou desativado.");
        }
        appliedCouponCode = couponCheck.code;
        discountCents = couponCheck.discountCents;
      }

      ticketsSubtotalCents = Math.max(100, rawSubtotalCents - discountCents);
      unitPriceCents = Math.max(100, Math.round(ticketsSubtotalCents / qty));

      // Calcula a Taxa de Compra/Serviço no servidor (percentual + fixa por unidade)
      const feePercent = Math.max(0, Number(eventData.serviceFeePercent || 0));
      const feeFixed = Math.max(0, Number(eventData.serviceFeeFixed || 0));
      feeCents = Math.round(ticketsSubtotalCents * (feePercent / 100) + feeFixed * 100 * qty);
      totalCents = ticketsSubtotalCents + feeCents;

      const writes = [
        buildUpdateWrite(auth.projectId, `events/${eventId}`, { tiers }),
        buildSetWrite(auth.projectId, `orders/${orderNsu}`, {
          orderNsu,
          eventId,
          eventTitle: eventData.title || "Evento PulseVibe",
          eventDate: eventData.date || "",
          eventVenue: [eventData.venue, eventData.city].filter(Boolean).join(" • "),
          tierId: selectedTier.id,
          tierName: selectedTier.name,
          tierColor: selectedTier.color || "purple",
          quantity: qty,
          unitPriceCents,
          couponCode: appliedCouponCode,
          discountCents,
          ticketsSubtotalCents,
          feeCents,
          totalCents,
          buyerName: String(buyer.name).trim(),
          buyerCpf: String(buyer.cpf).replace(/\D/g, ""),
          buyerEmail: String(buyer.email).trim().toLowerCase(),
          buyerPhone: String(buyer.phone || "").replace(/\D/g, ""),
          status: "pending",
          expiresAt,
          createdAt: new Date()
        })
      ];

      await fsCommit(auth, writes, tx);
    } catch (err) {
      await fsRollback(auth, tx);
      throw err;
    }

    const origin = env.SITE_URL || new URL(request.url).origin;
    const webhookUrl = `${origin}/api/webhook`;
    const safeRedirectUrl =
      returnUrl && String(returnUrl).startsWith("https://")
        ? returnUrl
        : `${origin}/index.html`;

    const phoneDigits = String(buyer.phone || "").replace(/\D/g, "");

    // Quando há cupom aplicado, envia o subtotal exato em centavos para evitar diferença de arredondamento
    const ipItems = appliedCouponCode
      ? [
          {
            description: `${qty}x ${eventData.title} - ${selectedTier.name} (Cupom ${appliedCouponCode})`,
            quantity: 1,
            price: ticketsSubtotalCents
          }
        ]
      : [
          {
            description: `${eventData.title} - ${selectedTier.name}`,
            quantity: qty,
            price: unitPriceCents
          }
        ];

    // Discrimina a Taxa de Serviço separadamente na tela da InfinitePay quando houver
    if (feeCents > 0) {
      ipItems.push({
        description: "Taxa de Serviço",
        quantity: 1,
        price: feeCents
      });
    }

    const ipPayload = {
      handle,
      order_nsu: orderNsu,
      redirect_url: safeRedirectUrl,
      items: ipItems,
      customer: {
        name: String(buyer.name).trim(),
        email: String(buyer.email).trim().toLowerCase(),
        ...(phoneDigits.length >= 10 ? { phone_number: `+55${phoneDigits}` } : {})
      },
      webhook: {
        url: webhookUrl,
        events: ["paid", "refunded", "canceled", "payment_failed"]
      },
      options: {
        single_payment: true,
        valid_until: expiresAt.toISOString()
      }
    };

    const ipResponse = await fetch(`${INFINITEPAY_BASE}/links`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Api-Key": apiKey
      },
      body: JSON.stringify(ipPayload)
    });

    const ipData = await ipResponse.json();
    if (!ipResponse.ok || !ipData.url) {
      // Devolve a reserva ao estoque imediatamente se a InfinitePay recusar
      const undoTx = await fsBeginTransaction(auth);
      try {
        const evFresh = await fsGet(auth, `events/${eventId}`, undoTx);
        const writes = [];
        if (evFresh) {
          const tiers = [...(evFresh.tiers || [])];
          const idx = tiers.findIndex((t) => t.id === tierId);
          if (idx !== -1) {
            tiers[idx] = {
              ...tiers[idx],
              reservedQty: Math.max(0, Number(tiers[idx].reservedQty || 0) - qty)
            };
            writes.push(buildUpdateWrite(auth.projectId, `events/${eventId}`, { tiers }));
          }
        }
        writes.push(
          buildUpdateWrite(auth.projectId, `orders/${orderNsu}`, {
            status: "failed_gateway",
            gatewayError: JSON.stringify(ipData).slice(0, 400)
          })
        );
        await fsCommit(auth, writes, undoTx);
      } catch {
        await fsRollback(auth, undoTx);
      }

      const detail = ipData?.error || ipData?.message || "Erro ao gerar link na InfinitePay.";
      return jsonResponse({ error: `InfinitePay: ${detail}` }, 400);
    }

    await fsUpdate(auth, `orders/${orderNsu}`, { checkoutUrl: ipData.url });

    return jsonResponse({ orderNsu, checkoutUrl: ipData.url }, 200);
  } catch (err) {
    console.error("create-checkout error:", err);
    return jsonResponse({ error: err.message || "Falha ao iniciar pagamento." }, 400);
  }
}

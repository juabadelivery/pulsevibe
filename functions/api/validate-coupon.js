import {
  handleOptions,
  jsonResponse,
  readJsonBody,
  getGoogleAuth,
  evaluateCoupon
} from "../_lib/core.js";

/**
 * Responde às requisições de preflight CORS (OPTIONS).
 */
export function onRequestOptions() {
  return handleOptions();
}

/**
 * POST /api/validate-coupon
 * Valida o código de cupom digitado pelo cliente no checkout direto no servidor
 * (Cloudflare Worker + Firestore), evitando expor a lista de cupons no navegador (F12).
 */
export async function onRequestPost({ request, env }) {
  try {
    const body = await readJsonBody(request);
    const code = String(body.code || "").trim();
    const eventId = String(body.eventId || "").trim();

    if (!code) {
      return jsonResponse({ valid: false, error: "Informe o código do cupom." }, 400);
    }

    const auth = await getGoogleAuth(env);
    const result = await evaluateCoupon(auth, code, eventId, 0);

    if (!result.valid) {
      return jsonResponse({ valid: false, error: result.error }, 200);
    }

    return jsonResponse(
      {
        valid: true,
        code: result.code,
        discountType: result.discountType,
        discountValue: result.discountValue,
        label: result.label
      },
      200
    );
  } catch (err) {
    console.error("validate-coupon error:", err);
    return jsonResponse(
      { valid: false, error: "Não foi possível validar o cupom agora." },
      500
    );
  }
}

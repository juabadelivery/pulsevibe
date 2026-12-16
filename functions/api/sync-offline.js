import {
  handleOptions,
  jsonResponse,
  readJsonBody,
  getGoogleAuth,
  sha256Hex,
  fsQueryEq
} from "../_lib/core.js";

export function onRequestOptions() {
  return handleOptions();
}

/**
 * POST /api/sync-offline
 * Entrega ao App Android uma lista segura dos ingressos do evento contendo
 * APENAS o hash SHA-256 (nunca o qrToken original), permitindo validar
 * ingressos na portaria mesmo se a internet 4G/Wi-Fi cair durante a festa.
 */
export async function onRequestPost({ request, env }) {
  try {
    const authHeader = request.headers.get("Authorization") || "";
    const idToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : null;

    if (!idToken) {
      return jsonResponse({ error: "Operador não autenticado." }, 401);
    }

    const auth = await getGoogleAuth(env);

    // Valida o Firebase ID Token do operador
    const verifyRes = await fetch(
      `https://identitytoolkit.googleapis.com/v1/projects/${auth.projectId}/accounts:lookup`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${auth.accessToken}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({ idToken })
      }
    );
    const verifyData = await verifyRes.json();
    const userRecord = verifyData?.users?.[0];
    if (!verifyRes.ok || !userRecord?.email) {
      return jsonResponse({ error: "Sessão do operador inválida ou expirada." }, 401);
    }

    const staffEmail = userRecord.email.toLowerCase();
    const staffList = await fsQueryEq(auth, "staff_users", "email", staffEmail, 10);
    const activeStaff = staffList.find((s) => s.active === true);
    if (!activeStaff) {
      return jsonResponse({ error: "Acesso deste operador foi revogado pelo dono." }, 403);
    }

    const { eventId } = await readJsonBody(request);
    if (!eventId) {
      return jsonResponse({ error: "Informe o eventId para baixar a lista offline." }, 400);
    }

    // Busca todos os ingressos do evento (suporta eventos de até 3.000 ingressos por sync)
    const rawTickets = await fsQueryEq(auth, "tickets", "eventId", eventId, 3000);
    const safeTickets = [];

    for (const t of rawTickets) {
      const hash = t.offlineHash || (t.qrToken ? await sha256Hex(t.qrToken) : "");
      if (!hash) continue;

      safeTickets.push({
        id: t.id || t._id,
        offlineHash: hash,
        holderName: t.holderName || "Titular",
        maskedCpf: t.maskedCpf || "",
        tierName: t.tierName || "Ingresso",
        tierColor: t.tierColor || "purple",
        status: t.status || "valid",
        checkedInAt: t.checkedInAt || null,
        checkedInBy: t.checkedInBy || null,
        checkedInGate: t.checkedInGate || null
      });
    }

    return jsonResponse(
      {
        eventId,
        syncedAt: new Date().toISOString(),
        operatorName: activeStaff.name || staffEmail,
        count: safeTickets.length,
        tickets: safeTickets
      },
      200
    );
  } catch (err) {
    console.error("sync-offline error:", err);
    return jsonResponse(
      { error: err.message || "Falha ao baixar lista offline." },
      500
    );
  }
}

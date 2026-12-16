import {
  handleOptions,
  jsonResponse,
  readJsonBody,
  getGoogleAuth,
  signTicketToken,
  randomHex,
  fsQueryEq,
  fsBeginTransaction,
  fsGet,
  fsCommit,
  fsRollback,
  buildSetWrite,
  buildUpdateWrite
} from "../_lib/core.js";

export function onRequestOptions() {
  return handleOptions();
}

export async function onRequestPost({ request, env }) {
  try {
    const authHeader = request.headers.get("Authorization") || "";
    const idToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : null;

    if (!idToken) {
      return jsonResponse(
        { verdict: "UNAUTHORIZED", message: "Operador não autenticado." },
        401
      );
    }

    const auth = await getGoogleAuth(env);

    // Verifica o Firebase ID Token direto no servidor do Google Identity Toolkit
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
      return jsonResponse(
        { verdict: "UNAUTHORIZED", message: "Sessão do operador inválida ou expirada." },
        401
      );
    }

    const staffEmail = userRecord.email.toLowerCase();
    const staffList = await fsQueryEq(auth, "staff_users", "email", staffEmail, 10);
    const activeStaff = staffList.find((s) => s.active === true);

    if (!activeStaff) {
      return jsonResponse(
        { verdict: "STAFF_REVOKED", message: "Acesso deste operador foi revogado pelo dono." },
        403
      );
    }

    const { qrToken, eventId, deviceId } = await readJsonBody(request);
    const parts = String(qrToken || "").trim().split(".");

    if (parts.length !== 3 || parts[0] !== "PV1") {
      return jsonResponse(
        { verdict: "INVALID_FORMAT", message: "QR Code não pertence à PulseVibe." },
        200
      );
    }

    const [, ticketId] = parts;
    const expectedToken = await signTicketToken(ticketId, eventId, env);

    const tx = await fsBeginTransaction(auth);
    try {
      const ticket = await fsGet(auth, `tickets/${ticketId}`, tx);

      if (!ticket) {
        await fsRollback(auth, tx);
        return jsonResponse({ verdict: "NOT_FOUND", message: "Ingresso inexistente." }, 200);
      }

      if (ticket.eventId !== eventId) {
        await fsRollback(auth, tx);
        return jsonResponse(
          {
            verdict: "WRONG_EVENT",
            message: `Ingresso pertence a outro evento: ${ticket.eventTitle}`
          },
          200
        );
      }

      if (ticket.qrToken !== expectedToken || qrToken !== expectedToken) {
        await fsRollback(auth, tx);
        return jsonResponse(
          {
            verdict: "INVALID_SIGNATURE",
            message: "Assinatura criptográfica inválida (possível falsificação)."
          },
          200
        );
      }

      if (ticket.status === "cancelled") {
        await fsRollback(auth, tx);
        return jsonResponse(
          { verdict: "CANCELLED", message: "Ingresso cancelado ou estornado." },
          200
        );
      }

      if (ticket.status === "used") {
        await fsRollback(auth, tx);
        return jsonResponse(
          {
            verdict: "ALREADY_USED",
            message: "INGRESSO JÁ UTILIZADO!",
            checkedInAt: ticket.checkedInAt || null,
            checkedInBy: ticket.checkedInBy || "Operador",
            gate: ticket.checkedInGate || "Portaria",
            holderName: ticket.holderName,
            tierName: ticket.tierName
          },
          200
        );
      }

      const nowDate = new Date();
      const logId = `LOG${Date.now()}${randomHex(3)}`;
      const writes = [
        buildUpdateWrite(auth.projectId, `tickets/${ticketId}`, {
          status: "used",
          checkedInAt: nowDate,
          checkedInBy: activeStaff.name,
          checkedInGate: activeStaff.gate,
          checkedInDeviceId: deviceId || "android-app"
        }),
        buildSetWrite(auth.projectId, `checkin_logs/${logId}`, {
          ticketId,
          eventId,
          verdict: "VALID",
          operatorName: activeStaff.name,
          operatorEmail: staffEmail,
          gate: activeStaff.gate,
          deviceId: deviceId || "android-app",
          scannedAt: nowDate
        })
      ];

      await fsCommit(auth, writes, tx);

      return jsonResponse(
        {
          verdict: "VALID",
          message: "ENTRADA LIBERADA",
          holderName: ticket.holderName,
          maskedCpf: ticket.maskedCpf,
          tierName: ticket.tierName,
          tierColor: ticket.tierColor || "purple"
        },
        200
      );
    } catch (err) {
      await fsRollback(auth, tx);
      throw err;
    }
  } catch (err) {
    console.error("validate-ticket error:", err);
    return jsonResponse(
      { verdict: "ERROR", message: "Erro interno ao validar ingresso." },
      500
    );
  }
}
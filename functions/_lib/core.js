const INFINITEPAY_BASE = "https://api.checkout.infinitepay.io";

let cachedToken = { accessToken: null, expiresAt: 0 };

/* ==================== UTILITÁRIOS DE RESPOSTA & CORS ==================== */

export function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization"
  };
}

export function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...corsHeaders()
    }
  });
}

export function handleOptions() {
  return new Response(null, { status: 204, headers: corsHeaders() });
}

export async function readJsonBody(request) {
  try {
    return await request.json();
  } catch {
    return {};
  }
}

/* ==================== CRIPTOGRAFIA (WEB CRYPTO NATIVO) ==================== */

function base64UrlEncode(input) {
  let bytes;
  if (typeof input === "string") {
    bytes = new TextEncoder().encode(input);
  } else if (input instanceof Uint8Array) {
    bytes = input;
  } else {
    bytes = new Uint8Array(input);
  }
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function pemToArrayBuffer(pem) {
  const clean = pem
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s+/g, "");
  const binary = atob(clean);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

function bytesToHex(buffer) {
  return Array.from(new Uint8Array(buffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function randomHex(byteLength = 6) {
  const arr = new Uint8Array(byteLength);
  crypto.getRandomValues(arr);
  return bytesToHex(arr).toUpperCase();
}

export async function sha256Hex(value) {
  const data = new TextEncoder().encode(String(value));
  const hash = await crypto.subtle.digest("SHA-256", data);
  return bytesToHex(hash);
}

/**
 * Assinatura criptográfica HMAC-SHA256 para QR Code anti-fraude
 * Formato: PV1.<ticketId>.<assinatura24chars>
 */
export async function signTicketToken(ticketId, eventId, env) {
  const secret = env.TICKET_HMAC_SECRET;
  if (!secret) {
    throw new Error("Variável TICKET_HMAC_SECRET não configurada no Cloudflare.");
  }
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, enc.encode(`${ticketId}:${eventId}`));
  const sig = bytesToHex(sigBuf).slice(0, 24).toUpperCase();
  return `PV1.${ticketId}.${sig}`;
}

export function censorCPF(cpf) {
  const d = String(cpf || "").replace(/\D/g, "");
  if (d.length !== 11) return "***.***.***-**";
  return `***.${d.slice(3, 6)}.${d.slice(6, 9)}-**`;
}

/* ==================== AUTENTICAÇÃO GOOGLE (SERVICE ACCOUNT) ==================== */

function parseServiceAccount(env) {
  if (!env.FIREBASE_SERVICE_ACCOUNT_JSON) {
    throw new Error("Variável FIREBASE_SERVICE_ACCOUNT_JSON não configurada no Cloudflare.");
  }
  const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON);
  if (sa.private_key) {
    sa.private_key = sa.private_key.replace(/\\n/g, "\n");
  }
  return sa;
}

export async function getGoogleAuth(env) {
  const sa = parseServiceAccount(env);
  const nowSec = Math.floor(Date.now() / 1000);

  if (cachedToken.accessToken && cachedToken.expiresAt > nowSec + 120) {
    return { accessToken: cachedToken.accessToken, projectId: sa.project_id };
  }

  const header = base64UrlEncode(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const payload = base64UrlEncode(
    JSON.stringify({
      iss: sa.client_email,
      sub: sa.client_email,
      aud: "https://oauth2.googleapis.com/token",
      iat: nowSec,
      exp: nowSec + 3600,
      scope:
        "https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/identitytoolkit"
    })
  );

  const signingInput = `${header}.${payload}`;
  const key = await crypto.subtle.importKey(
    "pkcs8",
    pemToArrayBuffer(sa.private_key),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const sigBuf = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    new TextEncoder().encode(signingInput)
  );
  const jwt = `${signingInput}.${base64UrlEncode(sigBuf)}`;

  const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: jwt
    })
  });

  const tokenData = await tokenRes.json();
  if (!tokenRes.ok || !tokenData.access_token) {
    throw new Error(`Falha ao autenticar no Firebase: ${JSON.stringify(tokenData)}`);
  }

  cachedToken = {
    accessToken: tokenData.access_token,
    expiresAt: nowSec + Number(tokenData.expires_in || 3600)
  };

  return { accessToken: cachedToken.accessToken, projectId: sa.project_id };
}

/* ==================== FIRESTORE REST API HELPERS ==================== */

function toFsValue(val) {
  if (val === null || val === undefined) return { nullValue: null };
  if (val instanceof Date) return { timestampValue: val.toISOString() };
  if (typeof val === "boolean") return { booleanValue: val };
  if (typeof val === "number") {
    return Number.isInteger(val) ? { integerValue: String(val) } : { doubleValue: val };
  }
  if (typeof val === "string") return { stringValue: val };
  if (Array.isArray(val)) {
    return { arrayValue: { values: val.map(toFsValue) } };
  }
  if (typeof val === "object") {
    if (val.__fsTimestamp) return { timestampValue: val.__fsTimestamp };
    const fields = {};
    for (const [k, v] of Object.entries(val)) {
      if (v !== undefined) fields[k] = toFsValue(v);
    }
    return { mapValue: { fields } };
  }
  return { stringValue: String(val) };
}

function fromFsValue(fv) {
  if (!fv || typeof fv !== "object") return null;
  if ("nullValue" in fv) return null;
  if ("booleanValue" in fv) return Boolean(fv.booleanValue);
  if ("integerValue" in fv) return Number(fv.integerValue);
  if ("doubleValue" in fv) return Number(fv.doubleValue);
  if ("stringValue" in fv) return fv.stringValue;
  if ("timestampValue" in fv) return fv.timestampValue;
  if ("arrayValue" in fv) {
    return (fv.arrayValue.values || []).map(fromFsValue);
  }
  if ("mapValue" in fv) {
    const out = {};
    for (const [k, v] of Object.entries(fv.mapValue.fields || {})) {
      out[k] = fromFsValue(v);
    }
    return out;
  }
  return null;
}

export function toFsFields(obj) {
  const fields = {};
  for (const [k, v] of Object.entries(obj || {})) {
    if (v !== undefined) fields[k] = toFsValue(v);
  }
  return fields;
}

export function fromFsDoc(doc) {
  if (!doc || !doc.name) return null;
  const out = { _id: doc.name.split("/").pop(), _name: doc.name };
  for (const [k, v] of Object.entries(doc.fields || {})) {
    out[k] = fromFsValue(v);
  }
  return out;
}

export function fsDocName(projectId, path) {
  return `projects/${projectId}/databases/(default)/documents/${path}`;
}

function fsBaseUrl(projectId) {
  return `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents`;
}

export async function fsGet(auth, path, transaction = null) {
  const qs = transaction ? `?transaction=${encodeURIComponent(transaction)}` : "";
  const res = await fetch(`${fsBaseUrl(auth.projectId)}/${path}${qs}`, {
    headers: { Authorization: `Bearer ${auth.accessToken}` }
  });
  if (res.status === 404) return null;
  const data = await res.json();
  if (!res.ok) throw new Error(`Firestore GET ${path}: ${JSON.stringify(data)}`);
  return fromFsDoc(data);
}

export async function fsUpdate(auth, path, partialData) {
  const keys = Object.keys(partialData);
  const maskParams = keys
    .map((k) => `updateMask.fieldPaths=${encodeURIComponent(k)}`)
    .join("&");
  const res = await fetch(`${fsBaseUrl(auth.projectId)}/${path}?${maskParams}`, {
    method: "PATCH",
    headers: {
      Authorization: `Bearer ${auth.accessToken}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ fields: toFsFields(partialData) })
  });
  const data = await res.json();
  if (!res.ok) throw new Error(`Firestore PATCH ${path}: ${JSON.stringify(data)}`);
  return fromFsDoc(data);
}

export async function fsQueryEq(auth, collectionId, fieldPath, value, limit = 50) {
  const res = await fetch(`${fsBaseUrl(auth.projectId)}:runQuery`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${auth.accessToken}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      structuredQuery: {
        from: [{ collectionId }],
        where: {
          fieldFilter: {
            field: { fieldPath },
            op: "EQUAL",
            value: toFsValue(value)
          }
        },
        limit
      }
    })
  });
  const rows = await res.json();
  if (!res.ok) throw new Error(`Firestore QUERY ${collectionId}: ${JSON.stringify(rows)}`);
  return (rows || []).filter((r) => r.document).map((r) => fromFsDoc(r.document));
}

export async function fsBeginTransaction(auth) {
  const res = await fetch(`${fsBaseUrl(auth.projectId)}:beginTransaction`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${auth.accessToken}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ options: { readWrite: {} } })
  });
  const data = await res.json();
  if (!res.ok || !data.transaction) {
    throw new Error(`Firestore beginTransaction: ${JSON.stringify(data)}`);
  }
  return data.transaction;
}

export async function fsCommit(auth, writes, transaction = null) {
  const body = transaction ? { transaction, writes } : { writes };
  const res = await fetch(`${fsBaseUrl(auth.projectId)}:commit`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${auth.accessToken}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify(body)
  });
  const data = await res.json();
  if (!res.ok) throw new Error(`Firestore commit: ${JSON.stringify(data)}`);
  return data;
}

export async function fsRollback(auth, transaction) {
  try {
    await fetch(`${fsBaseUrl(auth.projectId)}:rollback`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${auth.accessToken}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ transaction })
    });
  } catch {
    // ignore rollback error
  }
}

export function buildSetWrite(projectId, path, data) {
  return {
    update: {
      name: fsDocName(projectId, path),
      fields: toFsFields(data)
    }
  };
}

export function buildUpdateWrite(projectId, path, partialData) {
  return {
    update: {
      name: fsDocName(projectId, path),
      fields: toFsFields(partialData)
    },
    updateMask: {
      fieldPaths: Object.keys(partialData)
    }
  };
}

/* ==================== INFINITEPAY CONFIG & NEGÓCIO ==================== */

export async function getInfinitePayConfig(auth, env) {
  let apiKey = env.INFINITEPAY_API_KEY || "";
  let handle = env.INFINITEPAY_HANDLE || "";

  try {
    const doc = await fsGet(auth, "private_settings/infinitepay");
    if (doc) {
      if (doc.apiKey && String(doc.apiKey).trim()) apiKey = String(doc.apiKey).trim();
      if (doc.handle && String(doc.handle).trim()) {
        handle = String(doc.handle).trim().replace(/^\$+/, "");
      }
    }
  } catch (err) {
    console.warn("getInfinitePayConfig fallback:", err.message);
  }

  return { apiKey, handle };
}

export async function releaseExpiredReservations(auth, targetEventId = null) {
  try {
    const nowMs = Date.now();
    const pendingOrders = await fsQueryEq(auth, "orders", "status", "pending", 40);

    for (const order of pendingOrders) {
      if (targetEventId && order.eventId !== targetEventId) continue;
      const expiresMs = order.expiresAt ? new Date(order.expiresAt).getTime() : 0;
      if (!expiresMs || expiresMs >= nowMs) continue;

      const tx = await fsBeginTransaction(auth);
      try {
        const freshOrder = await fsGet(auth, `orders/${order._id}`, tx);
        if (!freshOrder || freshOrder.status !== "pending") {
          await fsRollback(auth, tx);
          continue;
        }

        const writes = [];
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

        writes.push(
          buildUpdateWrite(auth.projectId, `orders/${order._id}`, {
            status: "expired",
            expiredAt: new Date()
          })
        );

        await fsCommit(auth, writes, tx);
      } catch {
        await fsRollback(auth, tx);
      }
    }
  } catch (err) {
    console.warn("releaseExpiredReservations warning:", err.message);
  }
}

/**
 * Confirma pagamento direto no /payment_check da InfinitePay e emite
 * os QR Codes anti-fraude (HMAC-SHA256 + SHA-256 offline) em transação atômica.
 */
export async function verifyAndIssueTickets(auth, env, { orderNsu, slug, transactionNsu, receiptUrl }) {
  const { apiKey, handle } = await getInfinitePayConfig(auth, env);
  if (!handle) {
    throw new Error(
      "InfiniteTag não configurada. Salve na aba 'Configurar InfinitePay' do Painel do Dono."
    );
  }

  const headers = { "Content-Type": "application/json" };
  if (apiKey) headers["X-Api-Key"] = apiKey;

  const checkRes = await fetch(`${INFINITEPAY_BASE}/payment_check`, {
    method: "POST",
    headers,
    body: JSON.stringify({
      handle,
      order_nsu: orderNsu,
      transaction_nsu: transactionNsu,
      slug
    })
  });

  const checkData = await checkRes.json();
  if (!checkRes.ok || !checkData || checkData.paid !== true) {
    return {
      paid: false,
      tickets: [],
      message: "Pagamento ainda não confirmado pela InfinitePay."
    };
  }

  const createdTickets = [];
  const tx = await fsBeginTransaction(auth);

  try {
    const order = await fsGet(auth, `orders/${orderNsu}`, tx);
    if (!order) throw new Error("Pedido não encontrado no banco de dados.");

    if (order.status === "paid") {
      await fsRollback(auth, tx);
    } else {
      const writes = [];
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
            ),
            soldQty: Number(tiers[idx].soldQty || 0) + Number(order.quantity || 0)
          };
          writes.push(buildUpdateWrite(auth.projectId, `events/${order.eventId}`, { tiers }));
        }
      }

      const captureMethod = checkData.capture_method || "unknown";
      const installments = Number(checkData.installments || 1);
      const paidAmountCents = Number(checkData.paid_amount || order.totalCents || 0);
      const nowDate = new Date();

      for (let i = 0; i < Number(order.quantity || 1); i++) {
        const ticketId = randomHex(6);
        const qrToken = await signTicketToken(ticketId, order.eventId, env);
        const offlineHash = await sha256Hex(qrToken);

        const ticketDoc = {
          id: ticketId,
          orderNsu,
          eventId: order.eventId,
          eventTitle: order.eventTitle,
          eventDate: order.eventDate || "",
          eventVenue: order.eventVenue || "",
          tierId: order.tierId,
          tierName: order.tierName,
          tierColor: order.tierColor || "purple",
          holderName: order.buyerName,
          maskedCpf: censorCPF(order.buyerCpf),
          buyerEmail: order.buyerEmail,
          qrToken,
          offlineHash,
          paymentMethod: captureMethod,
          installments,
          status: "valid",
          createdAt: nowDate
        };

        writes.push(buildSetWrite(auth.projectId, `tickets/${ticketId}`, ticketDoc));
        createdTickets.push({
          ...ticketDoc,
          createdAt: nowDate.toLocaleString("pt-BR")
        });
      }

      writes.push(
        buildUpdateWrite(auth.projectId, `orders/${orderNsu}`, {
          status: "paid",
          transactionNsu,
          invoiceSlug: slug,
          paymentMethod: captureMethod,
          installments,
          paidAmountCents,
          receiptUrl: receiptUrl || null,
          paidAt: nowDate
        })
      );

      await fsCommit(auth, writes, tx);
    }
  } catch (err) {
    await fsRollback(auth, tx);
    throw err;
  }

  // Idempotência: se o webhook já emitiu antes do retorno do cliente, busca os ingressos existentes
  if (createdTickets.length === 0) {
    const existing = await fsQueryEq(auth, "tickets", "orderNsu", orderNsu, 20);
    existing.forEach((t) => {
      createdTickets.push({
        ...t,
        createdAt: t.createdAt ? new Date(t.createdAt).toLocaleString("pt-BR") : ""
      });
    });
  }

  return {
    paid: true,
    tickets: createdTickets,
    paymentMethod: checkData.capture_method || null,
    installments: Number(checkData.installments || 1),
    paidAmountCents: Number(checkData.paid_amount || 0)
  };
}

export { INFINITEPAY_BASE };
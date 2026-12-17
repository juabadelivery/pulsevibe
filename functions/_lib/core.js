const INFINITEPAY_BASE = "https://api.checkout.infinitepay.io";

// Cache em memória do token OAuth2 do Google (evita gerar JWT a cada requisição)
let cachedToken = { accessToken: null, projectId: null, expiresAt: 0 };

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
  const clean = String(pem || "")
    .replace(/\\n/g, "\n")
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

/**
 * Formata datas no fuso horário de Brasília/Belém (UTC-3) para evitar deslocamento UTC do Worker.
 */
export function formatDateTimeBR(rawDate) {
  if (!rawDate) return "";
  const d = rawDate instanceof Date ? rawDate : new Date(rawDate);
  if (isNaN(d.getTime())) return String(rawDate);
  try {
    const parts = new Intl.DateTimeFormat("pt-BR", {
      timeZone: "America/Belem",
      day: "2-digit",
      month: "2-digit",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false
    }).formatToParts(d);
    const get = (t) => parts.find((p) => p.type === t)?.value || "00";
    return `${get("day")}/${get("month")}/${get("year")} às ${get("hour")}:${get("minute")}`;
  } catch {
    return d.toLocaleString("pt-BR");
  }
}

/* ==================== AUTENTICAÇÃO GOOGLE (SERVICE ACCOUNT) ==================== */

function getServiceAccountConfig(env) {
  if (env.FIREBASE_SERVICE_ACCOUNT_JSON) {
    const parsed = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON);
    return {
      projectId: parsed.project_id,
      clientEmail: parsed.client_email,
      privateKey: parsed.private_key
    };
  }
  if (env.FIREBASE_PROJECT_ID && env.FIREBASE_CLIENT_EMAIL && env.FIREBASE_PRIVATE_KEY) {
    return {
      projectId: env.FIREBASE_PROJECT_ID,
      clientEmail: env.FIREBASE_CLIENT_EMAIL,
      privateKey: env.FIREBASE_PRIVATE_KEY
    };
  }
  throw new Error(
    "Variável FIREBASE_SERVICE_ACCOUNT_JSON não configurada no Cloudflare Workers."
  );
}

/**
 * Gera e armazena em cache o Access Token OAuth2 do Google usando Web Crypto RS256.
 */
export async function getGoogleAuth(env) {
  const sa = getServiceAccountConfig(env);
  const nowSec = Math.floor(Date.now() / 1000);

  if (
    cachedToken.accessToken &&
    cachedToken.projectId === sa.projectId &&
    cachedToken.expiresAt > nowSec + 60
  ) {
    return {
      accessToken: cachedToken.accessToken,
      projectId: cachedToken.projectId
    };
  }

  const header = base64UrlEncode(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claimSet = base64UrlEncode(
    JSON.stringify({
      iss: sa.clientEmail,
      scope: "https://www.googleapis.com/auth/cloud-platform",
      aud: "https://oauth2.googleapis.com/token",
      iat: nowSec,
      exp: nowSec + 3600
    })
  );

  const signingInput = `${header}.${claimSet}`;
  const keyBuffer = pemToArrayBuffer(sa.privateKey);
  const cryptoKey = await crypto.subtle.importKey(
    "pkcs8",
    keyBuffer,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    cryptoKey,
    new TextEncoder().encode(signingInput)
  );
  const jwt = `${signingInput}.${base64UrlEncode(signature)}`;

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
    throw new Error(
      `Falha ao autenticar no Firebase: ${tokenData.error_description || tokenData.error || tokenRes.status}`
    );
  }

  cachedToken = {
    accessToken: tokenData.access_token,
    projectId: sa.projectId,
    expiresAt: nowSec + Number(tokenData.expires_in || 3500)
  };

  return {
    accessToken: cachedToken.accessToken,
    projectId: cachedToken.projectId
  };
}

/* ==================== FIRESTORE REST API v1 (TRANSAÇÕES ATÔMICAS) ==================== */

function fsBaseUrl(projectId) {
  return `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents`;
}

function fsDocName(projectId, path) {
  return `projects/${projectId}/databases/(default)/documents/${String(path).replace(/^\/+/, "")}`;
}

function toFsValue(val) {
  if (val === null || val === undefined) {
    return { nullValue: null };
  }
  if (typeof val === "boolean") {
    return { booleanValue: val };
  }
  if (typeof val === "number") {
    if (!Number.isFinite(val)) return { integerValue: "0" };
    return Number.isInteger(val) ? { integerValue: String(val) } : { doubleValue: val };
  }
  if (val instanceof Date) {
    return { timestampValue: val.toISOString() };
  }
  if (Array.isArray(val)) {
    return { arrayValue: { values: val.map((item) => toFsValue(item)) } };
  }
  if (typeof val === "object") {
    return { mapValue: { fields: toFsFields(val) } };
  }
  return { stringValue: String(val) };
}

function toFsFields(obj) {
  const fields = {};
  for (const [k, v] of Object.entries(obj || {})) {
    if (v !== undefined) {
      fields[k] = toFsValue(v);
    }
  }
  return fields;
}

function fromFsValue(v) {
  if (!v || typeof v !== "object") return null;
  if ("nullValue" in v) return null;
  if ("booleanValue" in v) return Boolean(v.booleanValue);
  if ("integerValue" in v) return Number(v.integerValue);
  if ("doubleValue" in v) return Number(v.doubleValue);
  if ("stringValue" in v) return v.stringValue;
  if ("timestampValue" in v) return v.timestampValue;
  if ("arrayValue" in v) {
    return (v.arrayValue.values || []).map((item) => fromFsValue(item));
  }
  if ("mapValue" in v) {
    const out = {};
    for (const [k, val] of Object.entries(v.mapValue.fields || {})) {
      out[k] = fromFsValue(val);
    }
    return out;
  }
  return null;
}

function fromFsDoc(doc) {
  if (!doc) return null;
  const out = {};
  for (const [k, val] of Object.entries(doc.fields || {})) {
    out[k] = fromFsValue(val);
  }
  if (doc.name) {
    const segs = doc.name.split("/");
    out._id = segs[segs.length - 1];
  }
  return out;
}

export async function fsGet(auth, path, transaction = null) {
  const cleanPath = String(path).replace(/^\/+/, "");
  const query = transaction ? `?transaction=${encodeURIComponent(transaction)}` : "";
  const res = await fetch(`${fsBaseUrl(auth.projectId)}/${cleanPath}${query}`, {
    method: "GET",
    headers: { Authorization: `Bearer ${auth.accessToken}` }
  });

  if (res.status === 404) return null;
  const data = await res.json();
  if (!res.ok) {
    throw new Error(`Firestore GET ${cleanPath} falhou: ${data?.error?.message || res.status}`);
  }
  return fromFsDoc(data);
}

export async function fsQueryEq(auth, collectionId, field, value, limit = 50) {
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
            field: { fieldPath: field },
            op: "EQUAL",
            value: toFsValue(value)
          }
        },
        limit
      }
    })
  });

  const rows = await res.json();
  if (!res.ok) {
    throw new Error(
      `Firestore query ${collectionId} falhou: ${rows?.[0]?.error?.message || rows?.error?.message || res.status}`
    );
  }
  if (!Array.isArray(rows)) return [];
  return rows.filter((r) => r.document).map((r) => fromFsDoc(r.document));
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
    throw new Error(`Firestore beginTransaction falhou: ${data?.error?.message || res.status}`);
  }
  return data.transaction;
}

export async function fsCommit(auth, writes, transaction = null) {
  const payload = { writes };
  if (transaction) payload.transaction = transaction;

  const res = await fetch(`${fsBaseUrl(auth.projectId)}:commit`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${auth.accessToken}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify(payload)
  });

  const data = await res.json();
  if (!res.ok) {
    throw new Error(`Firestore commit falhou: ${data?.error?.message || res.status}`);
  }
  return data;
}

export async function fsRollback(auth, transaction) {
  if (!transaction) return;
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
    // ignora falha de rollback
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

export async function fsUpdate(auth, path, partialData) {
  return fsCommit(auth, [buildUpdateWrite(auth.projectId, path, partialData)]);
}

/* ==================== CUPONS PROMOCIONAIS (SERVIDOR) ==================== */

/**
 * Valida um cupom promocional direto no Firestore (servidor) e calcula o desconto em centavos.
 */
export async function evaluateCoupon(auth, rawCode, eventId, rawSubtotalCents = 0) {
  const code = String(rawCode || "").trim().toUpperCase().replace(/[^A-Z0-9_-]/g, "");
  if (!code) {
    return { valid: false, error: "Digite um código de cupom válido." };
  }

  // Verifica se o dono desativou o sistema de cupons globalmente
  const storeSettings = await fsGet(auth, "public_settings/store");
  if (storeSettings && storeSettings.couponsEnabled === false) {
    return { valid: false, error: "Cupons promocionais estão desativados no momento." };
  }

  const coupon = await fsGet(auth, `coupons/${code}`);
  if (!coupon) {
    return { valid: false, error: "Cupom não encontrado ou inválido." };
  }

  if (coupon.active !== true) {
    return { valid: false, error: "Este cupom está desativado." };
  }

  if (coupon.eventId && coupon.eventId !== "all" && eventId && coupon.eventId !== eventId) {
    return { valid: false, error: "Este cupom não é válido para este evento." };
  }

  const maxUses = Math.max(0, Number(coupon.maxUses || 0));
  const usedCount = Math.max(0, Number(coupon.usedCount || 0));
  if (maxUses > 0 && usedCount >= maxUses) {
    return { valid: false, error: "Este cupom atingiu o limite máximo de usos." };
  }

  const discountType = coupon.discountType === "fixed" ? "fixed" : "percent";
  const discountValue = Math.max(0, Number(coupon.discountValue || 0));
  if (discountValue <= 0) {
    return { valid: false, error: "Cupom sem valor de desconto configurado." };
  }

  let discountCents = 0;
  if (rawSubtotalCents > 0) {
    if (discountType === "percent") {
      const clampedPct = Math.min(99, discountValue);
      discountCents = Math.round(rawSubtotalCents * (clampedPct / 100));
    } else {
      discountCents = Math.round(discountValue * 100);
    }
    // Garante valor mínimo de R$ 1,00 (100 centavos) exigido pela InfinitePay
    discountCents = Math.min(Math.max(0, rawSubtotalCents - 100), discountCents);
  }

  const label =
    discountType === "percent"
      ? `${discountValue}% OFF`
      : `R$ ${discountValue.toFixed(2).replace(".", ",")} OFF`;

  return {
    valid: true,
    code,
    discountType,
    discountValue,
    discountCents,
    label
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
      const couponDoc = order.couponCode
        ? await fsGet(auth, `coupons/${order.couponCode}`, tx)
        : null;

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
      const formattedPurchaseDate = formatDateTimeBR(nowDate);

      if (couponDoc && order.couponCode) {
        writes.push(
          buildUpdateWrite(auth.projectId, `coupons/${order.couponCode}`, {
            usedCount: Number(couponDoc.usedCount || 0) + 1
          })
        );
      }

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
          createdAt: formattedPurchaseDate,
          createdAtIso: nowDate.toISOString()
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
        createdAt: formatDateTimeBR(t.createdAt),
        createdAtIso: t.createdAt || null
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

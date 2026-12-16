import {
  handleOptions,
  jsonResponse,
  readJsonBody,
  getGoogleAuth,
  verifyAndIssueTickets,
  fsGet
} from "../_lib/core.js";

export function onRequestOptions() {
  return handleOptions();
}

export async function onRequestPost({ request, env }) {
  try {
    const body = await readJsonBody(request);
    const { order_nsu, slug, transaction_nsu, receipt_url } = body;

    if (!order_nsu || !slug || !transaction_nsu) {
      return jsonResponse({ paid: false, message: "Parâmetros de retorno incompletos." }, 400);
    }

    const auth = await getGoogleAuth(env);
    const result = await verifyAndIssueTickets(auth, env, {
      orderNsu: order_nsu,
      slug,
      transactionNsu: transaction_nsu,
      receiptUrl: receipt_url
    });

    const orderData = (await fsGet(auth, `orders/${order_nsu}`)) || {};
    const totalPaid =
      (result.paidAmountCents || orderData.paidAmountCents || orderData.totalCents || 0) / 100;

    return jsonResponse(
      {
        ...result,
        totalPaid,
        receiptUrl: receipt_url || orderData.receiptUrl || null
      },
      200
    );
  } catch (err) {
    console.error("confirm-return error:", err);
    return jsonResponse(
      { paid: false, message: err.message || "Não foi possível confirmar o pagamento." },
      400
    );
  }
}
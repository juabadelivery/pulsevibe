import * as createCheckout from "./functions/api/create-checkout.js";
import * as webhook from "./functions/api/webhook.js";
import * as confirmReturn from "./functions/api/confirm-return.js";
import * as validateTicket from "./functions/api/validate-ticket.js";
import * as myTickets from "./functions/api/my-tickets.js";
import * as syncOffline from "./functions/api/sync-offline.js";
import * as validateCoupon from "./functions/api/validate-coupon.js";

/**
 * Mapa oficial de rotas da API da PulseVibe rodando no Cloudflare Workers.
 * Todas as requisições /api/* passam primeiro por este Worker (definido em wrangler.jsonc).
 */
const API_ROUTES = {
  "/api/create-checkout": createCheckout,
  "/api/webhook": webhook,
  "/api/confirm-return": confirmReturn,
  "/api/validate-ticket": validateTicket,
  "/api/my-tickets": myTickets,
  "/api/sync-offline": syncOffline,
  "/api/validate-coupon": validateCoupon
};

export default {
  async fetch(request, env, ctx) {
    try {
      const url = new URL(request.url);
      const pathname = url.pathname.replace(/\/+$/, "");

      const routeModule = API_ROUTES[pathname];
      if (routeModule) {
        // Responde ao preflight CORS (OPTIONS)
        if (request.method === "OPTIONS") {
          if (typeof routeModule.onRequestOptions === "function") {
            return routeModule.onRequestOptions({ request, env, ctx });
          }
          return new Response(null, {
            status: 204,
            headers: {
              "Access-Control-Allow-Origin": "*",
              "Access-Control-Allow-Methods": "POST, OPTIONS",
              "Access-Control-Allow-Headers": "Content-Type, Authorization"
            }
          });
        }

        // Executa o endpoint POST correspondente
        if (request.method === "POST" && typeof routeModule.onRequestPost === "function") {
          return routeModule.onRequestPost({ request, env, ctx });
        }

        return new Response(JSON.stringify({ error: "Método não permitido." }), {
          status: 405,
          headers: { "Content-Type": "application/json; charset=utf-8" }
        });
      }

      // Serve index.html, admin.html e demais arquivos estáticos da pasta /public
      return env.ASSETS.fetch(request);
    } catch (err) {
      console.error("Worker fetch error:", err);
      return new Response(
        JSON.stringify({ error: "Erro interno no servidor Cloudflare Worker." }),
        {
          status: 500,
          headers: { "Content-Type": "application/json; charset=utf-8" }
        }
      );
    }
  }
};

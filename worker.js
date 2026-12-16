import * as createCheckout from "./functions/api/create-checkout.js";
import * as webhook from "./functions/api/webhook.js";
import * as confirmReturn from "./functions/api/confirm-return.js";
import * as validateTicket from "./functions/api/validate-ticket.js";
import * as myTickets from "./functions/api/my-tickets.js";
import * as syncOffline from "./functions/api/sync-offline.js";

const API_ROUTES = {
  "/api/create-checkout": createCheckout,
  "/api/webhook": webhook,
  "/api/confirm-return": confirmReturn,
  "/api/validate-ticket": validateTicket,
  "/api/my-tickets": myTickets,
  "/api/sync-offline": syncOffline
};

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const pathname = url.pathname.replace(/\/+$/, "");

    const routeModule = API_ROUTES[pathname];
    if (routeModule) {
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

      if (request.method === "POST" && typeof routeModule.onRequestPost === "function") {
        return routeModule.onRequestPost({ request, env, ctx });
      }

      return new Response(JSON.stringify({ error: "Método não permitido." }), {
        status: 405,
        headers: { "Content-Type": "application/json; charset=utf-8" }
      });
    }

    // Serve index.html, admin.html e demais arquivos da pasta /public grátis pela rede Cloudflare
    return env.ASSETS.fetch(request);
  }
};

// Entrada na Cloudflare (Worker). Substitui api/index.js + vercel.json da Vercel:
// - /api/*, /img/*, /uploads/* e /p/:id → o mesmo app Express (server/app.js) via httpServerHandler.
// - O resto → arquivos de public/ (binding ASSETS), com os mesmos headers que o express.static mandava.
import { httpServerHandler } from "cloudflare:node";
import { env } from "cloudflare:workers";
import app, { securityHeaders } from "../server/app.js";
import * as store from "../server/store.js";
import { createR2Backend } from "../server/storage/r2.js";

if (env.BUCKET) store.setBackend(createR2Backend(env.BUCKET, env.BLOB_PREFIX || undefined), "cloudflare-r2");

const PORT = 8080;
app.listen(PORT);
const express = httpServerHandler({ port: PORT });

const APP_ROUTE = /^\/(api|img|uploads)(\/|$)/;
const PROPOSAL_PAGE = /^\/p\/([A-Za-z0-9_-]{6,40})$/;

function toExpress(request, ctx) {
  // O rate limit usa req.ip (trust proxy 1 → último X-Forwarded-For): passa o IP real do visitante.
  const headers = new Headers(request.headers);
  const ip = request.headers.get("cf-connecting-ip");
  if (ip) headers.set("x-forwarded-for", ip);
  headers.set("x-forwarded-proto", "https");
  return express.fetch(new Request(request, { headers }), env, ctx);
}

function withStaticHeaders(res) {
  const out = new Response(res.body, res);
  for (const [k, v] of Object.entries(securityHeaders())) out.headers.set(k, v);
  if (res.status === 200 || res.status === 304) out.headers.set("Cache-Control", "no-cache");
  return out;
}

async function asset(request, pathname) {
  const url = new URL(request.url);
  url.pathname = pathname;
  return env.ASSETS.fetch(new Request(url, request));
}

export default {
  async fetch(request, _env, ctx) {
    const { pathname } = new URL(request.url);
    if (APP_ROUTE.test(pathname)) return toExpress(request, ctx);

    if (request.method === "GET" || request.method === "HEAD") {
      if (PROPOSAL_PAGE.test(pathname)) return withStaticHeaders(await asset(request, "/proposta.html"));
      // express.static: index.html na raiz e extensions: ["html"] (/proposta → proposta.html).
      const candidates = pathname.endsWith("/") ? [pathname + "index.html"] : [pathname];
      if (!pathname.endsWith("/") && !/\.[a-z0-9]+$/i.test(pathname)) candidates.push(pathname + ".html");
      for (const p of candidates) {
        if (p.split("/").some((seg) => seg.startsWith("."))) continue; // dotfiles: "deny"
        const res = await asset(request, p);
        if (res.status !== 404) return withStaticHeaders(res);
      }
    }
    // Não achou arquivo: o Express responde (404 JSON, /p/<id inválido>, etc.), igual na Vercel.
    return toExpress(request, ctx);
  },
};

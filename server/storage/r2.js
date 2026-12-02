// Backend Cloudflare R2: usado quando o app roda como Worker (binding BUCKET no wrangler.jsonc).
// Mesma interface do fs.js/blob.js. Tudo privado; as fotos são servidas pelo app em /uploads/:id.
import { Buffer } from "node:buffer";

export function createR2Backend(bucket, prefix = "fredy-orcamentos/") {
  async function readJson(name) {
    const obj = await bucket.get(prefix + name);
    if (!obj) return null;
    return JSON.parse(await obj.text());
  }
  return {
    async writeJson(name, obj) {
      await bucket.put(prefix + name, JSON.stringify(obj), { httpMetadata: { contentType: "application/json" } });
    },
    readJson,
    async listJson(p, { max = 80 } = {}) {
      const objects = [];
      let cursor;
      do {
        const page = await bucket.list({ prefix: prefix + p, cursor, limit: 1000 });
        objects.push(...page.objects);
        cursor = page.truncated ? page.cursor : undefined;
      } while (cursor && objects.length < 5000);
      objects.sort((a, b) => new Date(b.uploaded) - new Date(a.uploaded));
      const newest = objects.filter((o) => o.key.endsWith(".json")).slice(0, max);
      const docs = await Promise.all(newest.map((o) => readJson(o.key.slice(prefix.length)).catch(() => null)));
      return docs.filter(Boolean);
    },
    async writeImage(id, buf, mime) {
      await bucket.put(`${prefix}uploads/${id}`, buf, { httpMetadata: { contentType: mime } });
      return `/uploads/${id}`;
    },
    async readImage(id) {
      const obj = await bucket.get(`${prefix}uploads/${id}`);
      if (!obj) return null;
      return { buf: Buffer.from(await obj.arrayBuffer()), mime: obj.httpMetadata?.contentType || "application/octet-stream" };
    },
  };
}

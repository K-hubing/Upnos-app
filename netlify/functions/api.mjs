import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

export const config = { path: "/api/*" };

let S;
const J = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json" } });
const E = (m, s = 400) => J({ error: m }, s);
const get = async (k, def) => (await S.get(k, { type: "json" })) ?? def;
const put = (k, v) => S.setJSON(k, v);
const key = (s) => String(s || "").trim().toLowerCase();

async function secret() {
  let s = await S.get("secret");
  if (!s) { s = crypto.randomBytes(32).toString("hex"); await S.set("secret", s); }
  return s;
}
async function sign(p) {
  const body = Buffer.from(JSON.stringify(p)).toString("base64url");
  const sig = crypto.createHmac("sha256", await secret()).update(body).digest("base64url");
  return body + "." + sig;
}
async function verify(t) {
  if (!t) return null;
  const [body, sig] = t.split(".");
  if (!body || !sig) return null;
  const exp = crypto.createHmac("sha256", await secret()).update(body).digest("base64url");
  if (sig.length !== exp.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(exp))) return null;
  const p = JSON.parse(Buffer.from(body, "base64url").toString());
  return p.exp > Date.now() ? p : null;
}
const hash = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString("hex");
const mkUser = (name, role, pw) => { const salt = crypto.randomBytes(16).toString("hex"); return { name, role, salt, hash: hash(pw, salt) }; };

export default async (req) => {
  S = getStore({ name: "jdr", consistency: "strong" });
  const url = new URL(req.url);
  const path = url.pathname.replace(/^\/api\//, "");
  const q = url.searchParams;
  const m = req.method;
  const route = `${m} ${path}`;
  let users = await get("users", {});
  const hasGM = Object.values(users).some((u) => u.role === "gm");

  // ---- public ----
  if (route === "GET status") return J({ setup: hasGM });
  if (route === "POST setup") {
    if (hasGM) return E("Déjà configuré", 403);
    const { password } = await req.json();
    if (!password || password.length < 6) return E("Mot de passe : 6 caractères minimum");
    users.mj = mkUser("MJ", "gm", password);
    await put("users", users);
    return J({ ok: true });
  }
  if (route === "POST login") {
    const { pseudo, pin } = await req.json();
    const k = key(pseudo);
    const fails = await get("fails", {});
    const f = fails[k];
    if (f && f.n >= 5 && Date.now() - f.t < 10 * 60000) return E("Trop d'essais. Réessaie dans 10 minutes.", 429);
    const u = users[k];
    if (!u || hash(String(pin), u.salt) !== u.hash) {
      fails[k] = { n: (f && Date.now() - f.t < 10 * 60000 ? f.n : 0) + 1, t: Date.now() };
      await put("fails", fails);
      return E("Pseudo ou code incorrect", 401);
    }
    if (f) { delete fails[k]; await put("fails", fails); }
    const token = await sign({ u: k, r: u.role, exp: Date.now() + 30 * 86400000 });
    return J({ token, me: { u: k, name: u.name, r: u.role } });
  }

  // ---- auth ----
  const me = await verify((req.headers.get("authorization") || "").replace("Bearer ", ""));
  if (!me || !users[me.u]) return E("Non autorisé", 401);
  const gm = me.r === "gm";
  const needGM = () => (gm ? null : E("Réservé au maître du jeu", 403));

  // players
  if (route === "GET players") {
    const l = needGM(); if (l) return l;
    return J(Object.entries(users).filter(([, u]) => u.role === "player").map(([k, u]) => ({ key: k, name: u.name })));
  }
  if (route === "POST players") {
    const l = needGM(); if (l) return l;
    const { name, pin } = await req.json();
    const k = key(name);
    if (!k || k === "mj") return E("Pseudo invalide");
    if (!/^\d{4}$/.test(String(pin))) return E("Le code doit contenir 4 chiffres");
    users[k] = mkUser(String(name).trim(), "player", String(pin));
    await put("users", users);
    return J({ ok: true });
  }
  if (route === "DELETE players") {
    const l = needGM(); if (l) return l;
    const k = q.get("k");
    if (users[k]?.role === "player") { delete users[k]; await put("users", users); await S.delete("msgs/" + k); await S.delete("notes/" + k); }
    return J({ ok: true });
  }

  // files
  const files = await get("files", []);
  const SHAREABLE = ["doc", "photo", "video"];
  const canSee = (f) => f.ready && (gm || (SHAREABLE.includes(f.kind) && (f.shared || []).includes(me.u)));
  if (route === "GET files") return J(files.filter(canSee));
  if (route === "POST files") {
    const l = needGM(); if (l) return l;
    const b = await req.json();
    const id = crypto.randomUUID();
    files.push({ id, name: b.name, kind: b.kind, type: b.type, size: b.size, chunks: b.chunks, thumb: b.thumb || null, folder: String(b.folder || ""), shared: [], ready: false, ts: Date.now() });
    await put("files", files);
    return J({ id });
  }
  if (route === "PUT chunk") {
    const l = needGM(); if (l) return l;
    if (!files.find((f) => f.id === q.get("id"))) return E("Fichier inconnu", 404);
    await S.set(`f/${q.get("id")}/${q.get("n")}`, await req.arrayBuffer());
    return J({ ok: true });
  }
  if (route === "POST fileready") {
    const l = needGM(); if (l) return l;
    const { id } = await req.json();
    const f = files.find((x) => x.id === id);
    if (f) { f.ready = true; await put("files", files); }
    return J({ ok: true });
  }
  if (route === "GET chunk") {
    const f = files.find((x) => x.id === q.get("id"));
    if (!f || !canSee(f)) return E("Introuvable", 404);
    const buf = await S.get(`f/${f.id}/${q.get("n")}`, { type: "arrayBuffer" });
    if (!buf) return E("Introuvable", 404);
    return new Response(buf, { headers: { "content-type": "application/octet-stream" } });
  }
  if (route === "DELETE file") {
    const l = needGM(); if (l) return l;
    const i = files.findIndex((f) => f.id === q.get("id"));
    if (i >= 0) {
      const f = files[i];
      await Promise.all(Array.from({ length: f.chunks }, (_, n) => S.delete(`f/${f.id}/${n}`)));
      files.splice(i, 1);
      await put("files", files);
    }
    return J({ ok: true });
  }
  if (route === "POST share") {
    const l = needGM(); if (l) return l;
    const b = await req.json();
    const isPlayer = (k) => users[k]?.role === "player";
    if (b.ids) {
      for (const f of files) {
        if (!b.ids.includes(f.id) || !SHAREABLE.includes(f.kind)) continue;
        const s = new Set(f.shared || []);
        (b.add || []).filter(isPlayer).forEach((k) => s.add(k));
        (b.remove || []).forEach((k) => s.delete(k));
        f.shared = [...s];
      }
    } else {
      const f = files.find((x) => x.id === b.id);
      if (f && SHAREABLE.includes(f.kind)) f.shared = (b.shared || []).filter(isPlayer);
    }
    await put("files", files);
    return J({ ok: true });
  }
  if (route === "POST move") {
    const l = needGM(); if (l) return l;
    const { ids, folder } = await req.json();
    files.forEach((f) => { if (ids.includes(f.id)) f.folder = String(folder || ""); });
    await put("files", files);
    return J({ ok: true });
  }
  if (route === "GET folders") { const l = needGM(); if (l) return l; return J(await get("folders", {})); }
  if (route === "POST folders") {
    const l = needGM(); if (l) return l;
    const { kind, name } = await req.json();
    const n = String(name || "").trim().slice(0, 60);
    if (!["photo", "video"].includes(kind) || !n) return E("Dossier invalide");
    const fo = await get("folders", {});
    fo[kind] = [...new Set([...(fo[kind] || []), n])];
    await put("folders", fo);
    return J({ ok: true });
  }
  if (route === "DELETE folders") {
    const l = needGM(); if (l) return l;
    const kind = q.get("kind"), name = q.get("name");
    const fo = await get("folders", {});
    fo[kind] = (fo[kind] || []).filter((x) => x !== name);
    await put("folders", fo);
    files.forEach((f) => { if (f.kind === kind && f.folder === name) f.folder = ""; });
    await put("files", files);
    return J({ ok: true });
  }

  // écran de projection + scènes (MJ)
  if (route === "GET screen") { const l = needGM(); if (l) return l; return J(await get("screen", { v: 0, media: null })); }
  if (route === "PUT screen") {
    const l = needGM(); if (l) return l;
    const patch = await req.json();
    const cur = await get("screen", { v: 0, media: null });
    const nxt = { ...cur, ...patch, v: (cur.v || 0) + 1 };
    await put("screen", nxt);
    return J(nxt);
  }
  if (route === "GET scenes") { const l = needGM(); if (l) return l; return J(await get("scenes", [])); }
  if (route === "PUT scenes") { const l = needGM(); if (l) return l; await put("scenes", await req.json()); return J({ ok: true }); }

  // playlist
  if (route === "GET playlist") { const l = needGM(); if (l) return l; return J(await get("playlist", [])); }
  if (route === "PUT playlist") { const l = needGM(); if (l) return l; await put("playlist", await req.json()); return J({ ok: true }); }

  // notes
  if (route === "GET notes") return J({ text: (await S.get("notes/" + me.u)) || "" });
  if (route === "PUT notes") { const { text } = await req.json(); await S.set("notes/" + me.u, String(text).slice(0, 200000)); return J({ ok: true }); }

  // messages (un fil par joueur, partagé avec le MJ)
  const side = gm ? "mj" : me.u;
  const threadOf = (p) => (gm ? key(p) : me.u);
  if (route === "GET msgs") {
    const t = threadOf(q.get("p"));
    if (!users[t] || users[t].role !== "player") return J([]);
    const list = await get("msgs/" + t, []);
    let dirty = false;
    list.forEach((x) => { if (x.from !== side && !x.read) { x.read = true; dirty = true; } });
    if (dirty) await put("msgs/" + t, list);
    return J(list.slice(-200));
  }
  if (route === "POST msgs") {
    const { p, text } = await req.json();
    const t = threadOf(p);
    if (!users[t] || users[t].role !== "player" || !String(text || "").trim()) return E("Message invalide");
    const list = await get("msgs/" + t, []);
    list.push({ id: crypto.randomUUID(), from: side, text: String(text).slice(0, 4000), ts: Date.now(), read: false });
    await put("msgs/" + t, list.slice(-500));
    return J({ ok: true });
  }
  if (route === "GET poll") {
    const keys = gm ? Object.keys(users).filter((k) => users[k].role === "player") : [me.u];
    const unread = {};
    let total = 0;
    await Promise.all(keys.map(async (k) => {
      const n = (await get("msgs/" + k, [])).filter((x) => x.from !== side && !x.read).length;
      if (n) { unread[k] = n; total += n; }
    }));
    return J({ total, unread });
  }

  return E("Route inconnue", 404);
};

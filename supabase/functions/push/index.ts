// Onetrace alerts. Supabase > Edge Functions > Deploy a new function > name it "push",
// paste this file, deploy, then switch OFF "Verify JWT" (Enforce JWT verification) in its settings.
// It makes its own alert keys the first time it runs and keeps them in the locked database.
import webpush from "npm:web-push@3.6.7";
import postgres from "npm:postgres@3.4.5";

const sql = postgres(Deno.env.get("SUPABASE_DB_URL")!, { prepare: false, max: 2 });
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
};
// deno-lint-ignore no-explicit-any
const q = (text: string, params: any[] = []): Promise<any[]> => sql.unsafe(text, params);
const json = (b: unknown, s = 200) => new Response(JSON.stringify(b), { status: s, headers: { ...cors, "Content-Type": "application/json" } });

async function keys() {
  const rows = await q("select k, v from ot.secrets where k in ('vapid_public','vapid_private')");
  let pub = rows.find((r) => r.k === "vapid_public")?.v, prv = rows.find((r) => r.k === "vapid_private")?.v;
  if (!pub || !prv) {
    const k = webpush.generateVAPIDKeys();
    await q("insert into ot.secrets(k, v) values ('vapid_public', $1), ('vapid_private', $2) on conflict (k) do nothing", [k.publicKey, k.privateKey]);
    const again = await q("select k, v from ot.secrets where k in ('vapid_public','vapid_private')");
    pub = again.find((r) => r.k === "vapid_public")!.v; prv = again.find((r) => r.k === "vapid_private")!.v;
  }
  webpush.setVapidDetails("https://github.com/sheikhinator/onetrace", pub, prv);
  return pub as string;
}

async function sendTo(ids: string[], msg: { title: string; body: string; tag?: string }) {
  if (!ids.length) return 0;
  const subs = await q("select endpoint, sub from ot.push_subs where staff_id = any($1::text[])", [ids]);
  let n = 0;
  await Promise.all(subs.map(async (s) => {
    try { await webpush.sendNotification(s.sub, JSON.stringify(msg), { TTL: 3600 }); n++; }
    catch (e) { const c = (e as { statusCode?: number }).statusCode; if (c === 404 || c === 410) await q("delete from ot.push_subs where endpoint = $1", [s.endpoint]); }
  }));
  return n;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  try {
    const pub = await keys();
    if (req.method === "GET") return json({ key: pub });
    const b = await req.json().catch(() => ({}));
    const who = await q("select s.id, s.name, s.role from ot.sessions x join ot.staff s on s.id = x.staff_id" +
      " where x.token_hash = encode(extensions.digest($1, 'sha256'), 'hex') and x.expires > now() and x.kind = 'app' and s.active", [String(b.token ?? "")]);
    if (!who.length) return json({ error: "signed_out" }, 401);
    const me = who[0], first = String(me.name).split(" ")[0];
    let sent = 0;
    if (b.event === "test") {
      sent = await sendTo([me.id], { title: "Onetrace", body: "Alerts are working on this device.", tag: "test" });
    } else if (b.event === "submitted" && me.role === "promoter") {
      const t = await q("select coalesce(sum(l.sold),0)::int u, coalesce(sum(l.target),0)::int t from ot.logs l where l.staff_id = $1 and l.day = (now() at time zone 'Asia/Karachi')::date", [me.id]);
      const mgrs = await q("select id from ot.staff where role = 'manager' and active");
      const p = t[0].t ? Math.round((t[0].u / t[0].t) * 100) : 0;
      sent = await sendTo(mgrs.map((m) => m.id), { title: me.name + " sent today's sales", body: t[0].u + " of " + t[0].t + " units (" + p + "% of target). Tap to approve.", tag: "sub-" + me.id });
    } else if ((b.event === "approved" || b.event === "back") && me.role === "manager" && b.staff) {
      sent = await sendTo([String(b.staff)], b.event === "approved"
        ? { title: "Sales approved", body: first + " approved today's sales. Well done.", tag: "appr" }
        : { title: "Please check today's sales", body: first + " sent today's log back for a change.", tag: "back" });
    } else if (b.event === "remind" && me.role === "manager") {
      const due = await q("select s.id from ot.staff s left join ot.day_status d on d.staff_id = s.id and d.day = (now() at time zone 'Asia/Karachi')::date" +
        " where s.role = 'promoter' and s.active and coalesce(d.status, 'none') not in ('submitted','approved')");
      sent = await sendTo(due.map((r) => r.id), { title: "Send today's sales", body: first + " is waiting for today's numbers in Onetrace.", tag: "remind" });
    }
    return json({ sent });
  } catch (e) {
    return json({ error: String((e as Error).message ?? e) }, 500);
  }
});

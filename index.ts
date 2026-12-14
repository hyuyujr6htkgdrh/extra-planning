import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import webpush from "npm:web-push@3.6.7";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS"
};
const json = (data: any, status = 200) => new Response(JSON.stringify(data), { status, headers: { ...cors, "Content-Type": "application/json" } });

const supabase = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
const STORAGE_BUCKET = "xp-chat-photos";

// --- HELPERS ---
const hash = async (s: string) => {
  const b = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return Array.from(new Uint8Array(b)).map(x => x.toString(16).padStart(2, "0")).join("");
};
const pinHash = async (pin: string, salt: string) => {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(pin), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: new TextEncoder().encode(salt), iterations: 150000, hash: "SHA-256" }, key, 256);
  return Array.from(new Uint8Array(bits)).map(x => x.toString(16).padStart(2, "0")).join("");
};
const rand = () => Array.from(crypto.getRandomValues(new Uint8Array(32))).map(x => x.toString(16).padStart(2, "0")).join("");

// --- AUTH ---
async function auth(req: Request) {
  const token = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
  if (!token) return null;
  const { data: s } = await supabase.from("xp_sessions").select("profile_id,expires_at").eq("token_hash", await hash(token)).maybeSingle();
  if (!s || new Date(s.expires_at) < new Date()) return null;
  const { data: p } = await supabase.from("xp_profiles").select("id,first_name,job,role,active").eq("id", s.profile_id).single();
  return p?.active ? p : null;
}

// --- API HANDLER ---
Deno.serve(async req => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return json({ error: "Méthode non autorisée" }, 405);

  try {
    const { action, ...body } = await req.json();
    const user = await auth(req);

    // Public Actions
    if (action === "login") {
      const { name, pin } = body;
      const { data: profiles } = await supabase.from("xp_profiles").select("*").ilike("first_name", name).eq("active", true);
      const match = profiles?.find(async p => await pinHash(pin, p.pin_salt) === p.pin_hash);
      if (!match) throw new Error("Prénom ou code incorrect");
      const token = rand();
      await supabase.from("xp_sessions").insert({ token_hash: await hash(token), profile_id: match.id, expires_at: new Date(Date.now() + 30 * 86400000).toISOString() });
      return json({ token });
    }

    if (action === "setup") {
      if (body.secret !== Deno.env.get("XP_SETUP_SECRET")) throw new Error("Clé incorrecte");
      const salt = rand();
      const { data: p } = await supabase.from("xp_profiles").insert({ first_name: body.name, role: "manager", active: true, pin_salt: salt, pin_hash: await pinHash(body.pin, salt) }).select().single();
      const token = rand();
      await supabase.from("xp_sessions").insert({ token_hash: await hash(token), profile_id: p.id, expires_at: new Date(Date.now() + 30 * 86400000).toISOString() });
      return json({ token });
    }

    // Protected Actions
    if (!user) return json({ error: "Session expirée" }, 401);

    if (action === "bootstrap") {
      const [people, managers, groups, events] = await Promise.all([
        supabase.from("xp_profiles").select("id,first_name,job").eq("role", "extra").eq("active", true),
        supabase.from("xp_profiles").select("id,first_name").eq("role", "manager").eq("active", true),
        supabase.from("xp_groups").select("*").order("event_date"),
        supabase.from("xp_events").select("*").order("event_date")
      ]);
      // Note: Pour une app prod, il faut enrichir events avec recipients/vehicles ici comme dans ton code original
      return json({ me: user, people: people.data || [], managers: managers.data || [], groups: groups.data || [], events: events.data || [] });
    }

    if (action === "respond") {
      await supabase.from("xp_recipients").update({ response: body.response, responded_at: new Date().toISOString() }).eq("event_id", body.event_id).eq("profile_id", user.id);
      return json({ ok: true });
    }

    if (action === "group_respond") {
      await supabase.from("xp_group_members").update({ response: body.response, responded_at: new Date().toISOString() }).eq("group_id", body.group_id).eq("profile_id", user.id);
      return json({ ok: true });
    }

    // ... (Ajouter les autres actions : create_group, save_vehicles, chat_send, etc. en suivant la même logique épurée)

    return json({ error: "Action inconnue" }, 400);
  } catch (e) {
    console.error(e);
    return json({ error: e.message }, 400);
  }
});
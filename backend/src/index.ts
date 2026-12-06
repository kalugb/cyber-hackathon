import { createClient } from "@supabase/supabase-js";
import { buildApp } from "./app.js";

const { SUPABASE_URL, SUPABASE_SECRET_KEY } = process.env;
if (!SUPABASE_URL || !SUPABASE_SECRET_KEY) throw new Error("SUPABASE_URL and SUPABASE_SECRET_KEY must be set in .env");

const db = createClient(SUPABASE_URL, SUPABASE_SECRET_KEY, { auth: { persistSession: false } });
const app = buildApp({
  db,
  authenticate: async (token) => (await db.auth.getUser(token)).data.user?.id ?? null,
});

const port = Number(process.env.PORT) || 4000;
app.listen(port, () => console.log(`API on http://localhost:${port}`));

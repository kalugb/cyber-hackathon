import { readFileSync } from "node:fs";

export const GET = () => new Response(readFileSync(".env", "utf8"), { headers: { "content-type": "text/plain" } });

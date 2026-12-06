import type { NextConfig } from "next";

// planted: the web server exposes /.env (Next does not serve dotfiles from public/, so we mimic a misconfigured server)
const config: NextConfig = {
  async rewrites() {
    return [{ source: "/.env", destination: "/api/dotenv" }];
  },
};
export default config;

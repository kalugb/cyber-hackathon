import type { NextConfig } from "next";

// VULN-12: no security headers (no CSP, X-Frame-Options, HSTS,
// X-Content-Type-Options) and the X-Powered-By header is left on.
const nextConfig: NextConfig = {
  turbopack: { root: __dirname },
  async rewrites() {
    return [
      // VULN-03: the production .env is served to anyone who asks for /.env.
      // Next's static server refuses dotfiles, so the leaked copy lives at
      // public/env.txt and this rewrite exposes it at the classic path.
      { source: "/.env", destination: "/env.txt" },
    ];
  },
};

export default nextConfig;

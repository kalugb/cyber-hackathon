/**
 * Minimal WordPress browser session: logs in through wp-login.php, keeps the
 * auth cookies, and fetches pages or REST endpoints as that account. Used to
 * observe what each test account can actually do on the live test store.
 */
export type PageResult = { status: number; location: string | null; headers: Headers; bytes: Buffer; body: string };

export class WpSession {
  private jar = new Map<string, string>();

  constructor(
    readonly base: string,
    readonly label: string,
  ) {}

  private cookieHeader() {
    return [...this.jar].map(([k, v]) => `${k}=${v}`).join("; ");
  }

  private remember(res: Response) {
    for (const c of res.headers.getSetCookie()) {
      const [pair, ...attrs] = c.split(";");
      const i = pair.indexOf("=");
      const name = pair.slice(0, i).trim();
      const value = pair.slice(i + 1).trim();
      const expired = attrs.some((a) => /expires=.*19(70|99)/i.test(a) || /max-age=0/i.test(a));
      if (!value || value === "deleted" || expired) this.jar.delete(name);
      else this.jar.set(name, value);
    }
  }

  async request(path: string, init: RequestInit = {}): Promise<PageResult> {
    const res = await fetch(this.base + path, {
      ...init,
      redirect: "manual",
      headers: { ...(init.headers as Record<string, string>), cookie: this.cookieHeader() },
    });
    this.remember(res);
    const bytes = Buffer.from(await res.arrayBuffer());
    return { status: res.status, location: res.headers.get("location"), headers: res.headers, bytes, body: bytes.toString("utf8") };
  }

  /** The logged-in cookie's value (used only to mint a test nonce in the local wpcli container). */
  get loggedInCookie(): string | null {
    for (const [k, v] of this.jar) if (k.startsWith("wordpress_logged_in_")) return decodeURIComponent(v);
    return null;
  }

  get loggedIn() {
    return [...this.jar.keys()].some((k) => k.startsWith("wordpress_logged_in_"));
  }

  async login(user: string, password: string): Promise<boolean> {
    this.jar.set("wordpress_test_cookie", "WP%20Cookie%20check");
    await this.request("/wp-login.php", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ log: user, pwd: password, "wp-submit": "Log In", redirect_to: `${this.base}/wp-admin/`, testcookie: "1" }),
    });
    return this.loggedIn;
  }

  /** WordPress core returns a wp_rest nonce for the logged-in user here; needed for cookie-authenticated REST calls. */
  async restNonce(): Promise<string | null> {
    const r = await this.request("/wp-admin/admin-ajax.php?action=rest-nonce");
    const n = r.body.trim();
    return r.status === 200 && /^[0-9a-f]{10}$/.test(n) ? n : null;
  }

  async rest(route: string, init: RequestInit = {}, nonce?: string | null): Promise<PageResult> {
    const sep = route.includes("?") ? "&" : "?";
    const [path, query] = route.split("?");
    return this.request(`/?rest_route=${encodeURIComponent(path)}${query ? `${sep}${query}` : ""}`, {
      ...init,
      headers: { ...(init.headers as Record<string, string>), ...(nonce ? { "x-wp-nonce": nonce } : {}) },
    });
  }
}

/**
 * Decides whether an admin page was actually shown to the account. Denied =
 * 403 / "not allowed" message, or a redirect away (WooCommerce sends customers
 * to My Account; logged-out users go to wp-login.php). Allowed = 200 and the
 * page's own marker is present.
 */
export function classifyAdminPage(r: PageResult, marker: RegExp): "allowed" | "denied" {
  if (r.status === 200 && marker.test(r.body) && !/you are not allowed to (access|manage) this page/i.test(r.body)) return "allowed";
  return "denied";
}

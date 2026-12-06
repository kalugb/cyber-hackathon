import type { Metadata } from "next";
import Link from "next/link";
import { currentUser } from "@/lib/session";
import CookieBanner from "@/components/CookieBanner";
import "./globals.css";

export const metadata: Metadata = {
  title: "KedaiMaju - Barangan Tempatan Online",
  description: "Demo vulnerable e-commerce shop for the CaaS compliance scanner. Fake data only.",
};

// VULN-09: analytics and ad trackers load on every page BEFORE the visitor has
// answered the cookie banner. The ids are fake, but the scripts are real
// third-party tracker domains, so a Playwright check sees the requests fire
// pre-consent.
const GA_ID = "G-KEDAIDEMO1";
const META_PIXEL_ID = "000000000000000";

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  const user = await currentUser();

  return (
    <html lang="en">
      <head>
        <script async src={`https://www.googletagmanager.com/gtag/js?id=${GA_ID}`} />
        <script
          dangerouslySetInnerHTML={{
            __html: `window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments);}gtag('js',new Date());gtag('config','${GA_ID}');`,
          }}
        />
        <script
          dangerouslySetInnerHTML={{
            __html: `!function(f,b,e,v,n,t,s){if(f.fbq)return;n=f.fbq=function(){n.callMethod?n.callMethod.apply(n,arguments):n.queue.push(arguments)};if(!f._fbq)f._fbq=n;n.push=n;n.loaded=!0;n.version='2.0';n.queue=[];t=b.createElement(e);t.async=!0;t.src=v;s=b.getElementsByTagName(e)[0];s.parentNode.insertBefore(t,s)}(window,document,'script','https://connect.facebook.net/en_US/fbevents.js');fbq('init','${META_PIXEL_ID}');fbq('track','PageView');`,
          }}
        />
      </head>
      <body>
        <header className="site-header">
          <Link href="/" className="brand">
            🛒 KedaiMaju
          </Link>
          <form action="/search" className="search">
            <input name="q" placeholder="Cari produk..." aria-label="Search products" />
          </form>
          <nav>
            {user ? (
              <>
                <Link href="/account/orders">My orders</Link>
                <span className="muted">Hi, {user.full_name}</span>
                <a href="/api/auth/logout">Log out</a>
              </>
            ) : (
              <>
                <Link href="/login">Log in</Link>
                <Link href="/register">Register</Link>
              </>
            )}
          </nav>
        </header>
        <div className="demo-banner">
          Demo target for the CaaS scanner. Deliberately insecure. All data is fake.
        </div>
        <main>{children}</main>
        <footer className="site-footer">
          <span>© 2026 KedaiMaju Sdn. Bhd. (fictional)</span>
          <Link href="/privacy">Privacy</Link>
        </footer>
        <CookieBanner />
      </body>
    </html>
  );
}

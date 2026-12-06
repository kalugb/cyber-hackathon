export const dynamic = "force-dynamic";

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <head>
        {/* planted: tracker loads before any consent */}
        <script async src="https://www.googletagmanager.com/gtag/js?id=G-DEMO0000" />
      </head>
      <body>{children}</body>
    </html>
  );
}

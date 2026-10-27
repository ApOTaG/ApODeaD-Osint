// @part W07 Design system, landing, scope gate, shell | author: writer-07
import type { Metadata, Viewport } from "next";
import { headers } from "next/headers";
import { nonceBootstrapScript } from "@/lib/nonce";
import { Providers } from "./providers";
import "./globals.css";
import "../styles/app.css";

// Same mark as <Logo/> (ring, eye lens, pupil, teeth). A data-URI icon cannot read CSS variables, so the token values
// (--bg, --primary, --primary-hover) are inlined here on purpose.
const ICON_SVG =
  "<svg xmlns='http://www.w3.org/2000/svg' viewBox='-3 -3 38 38'><rect x='-3' y='-3' width='38' height='38' rx='9' fill='#0a0405'/>" +
  "<circle cx='16' cy='16' r='14.5' fill='none' stroke='#e5202f' stroke-width='1.6' pathLength='100' stroke-dasharray='34 4 24 4 28 4' stroke-linecap='round'/>" +
  "<path d='M5 16c5-6.5 17-6.5 22 0-5 6.5-17 6.5-22 0Z' fill='none' stroke='#ff3a4a' stroke-width='1.6' stroke-linejoin='round'/>" +
  "<circle cx='16' cy='16' r='3.3' fill='#e5202f'/>" +
  "<path d='M12.5 24.5v3M16 25.2v3.2M19.5 24.5v3' stroke='#ff3a4a' stroke-width='1.6' stroke-linecap='round'/></svg>";

export const metadata: Metadata = {
  title: { default: "ApODeaD Osint", template: "%s | ApODeaD Osint" },
  description: "Passive infrastructure mapping. Live dependency graphs from public datasets.",
  applicationName: "ApODeaD Osint",
  icons: { icon: `data:image/svg+xml,${encodeURIComponent(ICON_SVG)}` },
  robots: { index: false, follow: false }, // @fix Q1-10 | author: fixer-01
};
// The per-request CSP nonce (middleware) only reaches scripts of dynamically rendered pages.
export const dynamic = "force-dynamic";

export const viewport: Viewport = { themeColor: "#0a0405", colorScheme: "dark", width: "device-width", initialScale: 1 };

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  // The middleware forwards the per-request CSP nonce; webpack needs it for runtime-injected <style>/<script> tags.
  const nonce = (await headers()).get("x-nonce");
  const bootstrap = nonceBootstrapScript(nonce);
  return (
    <html lang="en">
      <body className="min-h-dvh">
        {bootstrap ? (
          // Browsers strip the nonce attribute from the DOM after parsing, so hydration must not compare it.
          <script nonce={nonce ?? undefined} suppressHydrationWarning dangerouslySetInnerHTML={{ __html: bootstrap }} />
        ) : null}
        <a href="#main" className="skip-link">
          Skip to content
        </a>
        <Providers nonce={nonce}>{children}</Providers>
      </body>
    </html>
  );
}

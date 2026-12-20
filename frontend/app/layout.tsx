import { Analytics } from "@vercel/analytics/next";
import type { Metadata } from "next";
import { ApiConnectionStatus } from "@/components/system/api-connection-status";
import { ThemeProvider } from "@/components/system/theme-control";
import { ToastViewport } from "@/components/ui/toast";
import { appearanceInitScript } from "@/lib/appearance";
import {
  SITE_DESCRIPTION,
  SITE_NAME,
  SITE_TITLE,
  SOCIAL_CARD_PATH,
  buildStructuredData,
  getGoogleSiteVerification,
  getSiteRoot,
  getSiteUrl
} from "@/lib/site";
import { DEFAULT_THEME, themeInitScript } from "@/lib/theme";
import "./globals.css";

const siteUrl = getSiteUrl();
const siteRoot = getSiteRoot();
const googleVerification = getGoogleSiteVerification();

export const metadata: Metadata = {
  metadataBase: new URL(siteUrl),
  applicationName: SITE_NAME,
  title: {
    default: SITE_TITLE,
    template: `%s | ${SITE_NAME}`
  },
  description: SITE_DESCRIPTION,
  keywords: [
    "external attack surface monitoring",
    "attack surface management",
    "domain security monitoring",
    "subdomain discovery",
    "SSL certificate monitoring",
    "SurfaceWatch"
  ],
  authors: [{ name: "Ayaan Irfan", url: "https://github.com/Ayaan-22" }],
  openGraph: {
    type: "website",
    locale: "en_US",
    url: siteRoot,
    siteName: SITE_NAME,
    title: SITE_TITLE,
    description: SITE_DESCRIPTION,
    images: [{ url: SOCIAL_CARD_PATH, width: 1200, height: 630, alt: "SurfaceWatch external attack surface monitoring" }]
  },
  twitter: {
    card: "summary_large_image",
    title: SITE_TITLE,
    description: SITE_DESCRIPTION,
    images: [SOCIAL_CARD_PATH]
  },
  robots: { index: true, follow: true },
  icons: { icon: [{ url: "/favicon.png", type: "image/png", sizes: "96x96" }] },
  ...(googleVerification ? { verification: { google: googleVerification } } : {})
};

const structuredData = buildStructuredData();

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" data-theme={DEFAULT_THEME} suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: `${themeInitScript}\n${appearanceInitScript}` }} />
        <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(structuredData).replace(/</g, "\\u003c") }} />
      </head>
      <body>
        <ThemeProvider>
          <ApiConnectionStatus />
          {children}
          <ToastViewport />
        </ThemeProvider>
        <Analytics />
      </body>
    </html>
  );
}

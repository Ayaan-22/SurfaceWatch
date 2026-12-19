import type { Metadata } from "next";
import { ApiConnectionStatus } from "@/components/system/api-connection-status";
import { ThemeProvider } from "@/components/system/theme-control";
import { ToastViewport } from "@/components/ui/toast";
import { appearanceInitScript } from "@/lib/appearance";
import { DEFAULT_THEME, themeInitScript } from "@/lib/theme";
import "./globals.css";

const siteUrl = (process.env.NEXT_PUBLIC_SITE_URL ?? "https://surface-watch-gamma.vercel.app").replace(/\/+$/, "");
const siteRoot = `${siteUrl}/`;
const siteDescription = "SurfaceWatch monitors authorized public domains, finds exposed services and security gaps, and turns scan evidence into clear remediation priorities.";

export const metadata: Metadata = {
  metadataBase: new URL(siteUrl),
  title: {
    default: "SurfaceWatch | External Attack Surface Monitoring",
    template: "%s | SurfaceWatch"
  },
  description: siteDescription,
  openGraph: {
    type: "website",
    url: siteRoot,
    siteName: "SurfaceWatch",
    title: "SurfaceWatch | External Attack Surface Monitoring",
    description: siteDescription,
    images: [{ url: "/social-card.png", width: 1200, height: 630, alt: "SurfaceWatch external attack surface monitoring" }]
  },
  twitter: {
    card: "summary_large_image",
    title: "SurfaceWatch | External Attack Surface Monitoring",
    description: siteDescription,
    images: ["/social-card.png"]
  },
  robots: { index: true, follow: true },
  icons: { icon: [{ url: "/favicon.png", type: "image/png", sizes: "96x96" }] },
  verification: {
    google: "w3PLqfI3bb8034M8-5lJpxxHNua52GjhLcb5C7VgeL8"
  }
};

const structuredData = {
  "@context": "https://schema.org",
  "@graph": [
    {
      "@type": "WebSite",
      "@id": `${siteUrl}/#website`,
      url: siteRoot,
      name: "SurfaceWatch",
      description: siteDescription,
      publisher: { "@id": `${siteUrl}/#owner` }
    },
    {
      "@type": "Person",
      "@id": `${siteUrl}/#owner`,
      name: "Ayaan Irfan",
      jobTitle: "Cyber Security student",
      description: "Cyber Security student focused on offensive security, penetration testing, and malware analysis.",
      sameAs: [
        "https://github.com/Ayaan-22",
        "https://linkedin.com/in/ayaan-irfan-819416227"
      ]
    },
    {
      "@type": "SoftwareApplication",
      "@id": `${siteUrl}/#software`,
      name: "SurfaceWatch",
      applicationCategory: "SecurityApplication",
      operatingSystem: "Web browser",
      description: siteDescription,
      url: siteRoot,
      creator: { "@id": `${siteUrl}/#owner` }
    }
  ]
};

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
      </body>
    </html>
  );
}

import type { Metadata } from "next";
import { ApiConnectionStatus } from "@/components/system/api-connection-status";
import { ThemeProvider } from "@/components/system/theme-control";
import { ToastViewport } from "@/components/ui/toast";
import { appearanceInitScript } from "@/lib/appearance";
import { DEFAULT_THEME, themeInitScript } from "@/lib/theme";
import "./globals.css";

export const metadata: Metadata = {
  title: "SurfaceWatch",
  description: "Safe attack surface monitoring for authorized public assets.",
  icons: { icon: [{ url: "/favicon.png", type: "image/png", sizes: "96x96" }] },
  verification: {
    google: "w3PLqfI3bb8034M8-5lJpxxHNua52GjhLcb5C7VgeL8"
  }
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" data-theme={DEFAULT_THEME} suppressHydrationWarning>
      <head><script dangerouslySetInnerHTML={{ __html: `${themeInitScript}\n${appearanceInitScript}` }} /></head>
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

import type { Metadata } from "next";
import { ApiConnectionStatus } from "@/components/system/api-connection-status";
import { ToastViewport } from "@/components/ui/toast";
import "./globals.css";

export const metadata: Metadata = {
  title: "SurfaceWatch",
  description: "Safe attack surface monitoring for authorized public assets."
};

const themeScript = `try { var t = localStorage.getItem("surfacewatch_theme"); document.documentElement.dataset.theme = t === "light" || (t === "system" && !matchMedia("(prefers-color-scheme: dark)").matches) ? "light" : "dark"; } catch {}`;

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head><script dangerouslySetInnerHTML={{ __html: themeScript }} /></head>
      <body>
        <ApiConnectionStatus />
        {children}
        <ToastViewport />
      </body>
    </html>
  );
}

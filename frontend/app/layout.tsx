import type { Metadata } from "next";
import { ApiConnectionStatus } from "@/components/system/api-connection-status";
import "./globals.css";

export const metadata: Metadata = {
  title: "SurfaceWatch",
  description: "Safe attack surface monitoring for authorized public assets."
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <ApiConnectionStatus />
        {children}
      </body>
    </html>
  );
}

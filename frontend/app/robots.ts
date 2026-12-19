import type { MetadataRoute } from "next";

const siteUrl = (process.env.NEXT_PUBLIC_SITE_URL ?? "https://surface-watch-gamma.vercel.app").replace(/\/+$/, "");

export default function robots(): MetadataRoute.Robots {
  return {
    rules: {
      userAgent: "*",
      allow: "/",
      disallow: ["/api/", "/dashboard", "/notifications", "/projects", "/scans", "/settings"]
    },
    sitemap: `${siteUrl}/sitemap.xml`
  };
}

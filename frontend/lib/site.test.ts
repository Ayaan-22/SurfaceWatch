import { describe, expect, it } from "vitest";
import { buildPageMetadata, buildStructuredData, getSiteRoot, getSiteUrl } from "./site";

function envOf(vars: Record<string, string | undefined>): NodeJS.ProcessEnv {
  return vars as unknown as NodeJS.ProcessEnv;
}

describe("site URL resolution", () => {
  it("prefers NEXT_PUBLIC_SITE_URL and strips paths and trailing slashes", () => {
    const url = getSiteUrl(
      envOf({
        NEXT_PUBLIC_SITE_URL: "https://surfacewatch.example/app/",
        VERCEL_PROJECT_PRODUCTION_URL: "prod.example",
        VERCEL_URL: "preview.example"
      })
    );
    expect(url).toBe("https://surfacewatch.example");
    expect(getSiteRoot(envOf({ NEXT_PUBLIC_SITE_URL: "https://surfacewatch.example/" }))).toBe(
      "https://surfacewatch.example/"
    );
  });

  it("falls back to Vercel runtime variables before localhost", () => {
    expect(
      getSiteUrl(
        envOf({
          VERCEL_PROJECT_PRODUCTION_URL: "app.example",
          VERCEL_URL: "preview.example"
        })
      )
    ).toBe("https://app.example");

    expect(
      getSiteUrl(
        envOf({
          VERCEL_URL: "preview.example"
        })
      )
    ).toBe("https://preview.example");
  });

  it("falls back to localhost when no deployment URL env var is set", () => {
    expect(getSiteUrl(envOf({}))).toBe("http://localhost:3000");
    expect(getSiteUrl(envOf({ PORT: "4000" }))).toBe("http://localhost:4000");
  });

  it("ignores invalid NEXT_PUBLIC_SITE_URL values and falls back safely", () => {
    expect(
      getSiteUrl(
        envOf({
          NEXT_PUBLIC_SITE_URL: "http://[invalid",
          VERCEL_URL: "fallback.example"
        })
      )
    ).toBe("https://fallback.example");
  });
});

describe("SEO metadata builders", () => {
  it("preserves full Open Graph and Twitter metadata on child pages", () => {
    const meta = buildPageMetadata({
      title: "Ethical Use Policy",
      description: "Authorized monitoring policy.",
      path: "/ethical-use"
    });

    expect(meta.alternates?.canonical).toBe("/ethical-use");
    expect(meta.openGraph).toMatchObject({
      type: "website",
      siteName: "SurfaceWatch",
      title: "Ethical Use Policy | SurfaceWatch",
      description: "Authorized monitoring policy.",
      url: "/ethical-use"
    });
    expect(meta.twitter).toMatchObject({
      card: "summary_large_image",
      title: "Ethical Use Policy | SurfaceWatch",
      description: "Authorized monitoring policy."
    });
  });

  it("builds structured data using the resolved site URL", () => {
    const data = buildStructuredData(envOf({ NEXT_PUBLIC_SITE_URL: "https://surfacewatch.example" }));
    expect(data["@graph"][0]).toMatchObject({
      "@type": "WebSite",
      "@id": "https://surfacewatch.example/#website",
      url: "https://surfacewatch.example/",
      inLanguage: "en"
    });
    expect(data["@graph"][2]).toMatchObject({
      "@type": "SoftwareApplication",
      "@id": "https://surfacewatch.example/#software",
      url: "https://surfacewatch.example/"
    });
  });
});

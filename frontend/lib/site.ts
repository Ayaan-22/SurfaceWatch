import type { Metadata } from "next";

export const SITE_NAME = "SurfaceWatch";
export const SITE_TITLE = "SurfaceWatch | External Attack Surface Monitoring";
export const SITE_DESCRIPTION =
  "SurfaceWatch monitors authorized public domains, finds exposed services and security gaps, and turns scan evidence into clear remediation priorities.";
export const SOCIAL_CARD_PATH = "/social-card.png";

const DEFAULT_GOOGLE_VERIFICATION = "w3PLqfI3bb8034M8-5lJpxxHNua52GjhLcb5C7VgeL8";

function normalizeOrigin(rawValue: string | undefined, defaultProtocol: "http" | "https" = "https"): string | null {
  const trimmed = rawValue?.trim();
  if (!trimmed) {
    return null;
  }

  const withProtocol = /^https?:\/\//i.test(trimmed) ? trimmed : `${defaultProtocol}://${trimmed}`;
  try {
    const parsed = new URL(withProtocol);
    return parsed.origin;
  } catch {
    return null;
  }
}

/**
 * Resolves the canonical site origin from environment variables without
 * hardcoding any deployment-specific hostname in source control.
 */
export function getSiteUrl(env: NodeJS.ProcessEnv = process.env): string {
  const explicit = normalizeOrigin(env.NEXT_PUBLIC_SITE_URL, "https");
  if (explicit) {
    return explicit;
  }

  const vercelProd = normalizeOrigin(env.VERCEL_PROJECT_PRODUCTION_URL, "https");
  if (vercelProd) {
    return vercelProd;
  }

  const vercelPreview = normalizeOrigin(env.VERCEL_URL, "https");
  if (vercelPreview) {
    return vercelPreview;
  }

  const port = env.PORT?.trim() || "3000";
  return `http://localhost:${port}`;
}

export function getSiteRoot(env: NodeJS.ProcessEnv = process.env): string {
  return `${getSiteUrl(env)}/`;
}

export function getGoogleSiteVerification(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const configured = env.NEXT_PUBLIC_GOOGLE_SITE_VERIFICATION?.trim();
  return configured || DEFAULT_GOOGLE_VERIFICATION;
}

interface PageMetadataOptions {
  title: string;
  description: string;
  path: string;
}

/**
 * Builds complete page-level Metadata including Open Graph and Twitter fields
 * so child routes do not lose parent layout social metadata on shallow merge.
 */
export function buildPageMetadata({ title, description, path }: PageMetadataOptions): Metadata {
  const fullTitle = `${title} | ${SITE_NAME}`;
  return {
    title,
    description,
    alternates: { canonical: path },
    openGraph: {
      type: "website",
      locale: "en_US",
      siteName: SITE_NAME,
      title: fullTitle,
      description,
      url: path,
      images: [
        {
          url: SOCIAL_CARD_PATH,
          width: 1200,
          height: 630,
          alt: `${SITE_NAME} external attack surface monitoring`
        }
      ]
    },
    twitter: {
      card: "summary_large_image",
      title: fullTitle,
      description,
      images: [SOCIAL_CARD_PATH]
    }
  };
}

export function buildStructuredData(env: NodeJS.ProcessEnv = process.env) {
  const siteUrl = getSiteUrl(env);
  const siteRoot = `${siteUrl}/`;

  return {
    "@context": "https://schema.org",
    "@graph": [
      {
        "@type": "WebSite",
        "@id": `${siteUrl}/#website`,
        url: siteRoot,
        name: SITE_NAME,
        description: SITE_DESCRIPTION,
        inLanguage: "en",
        publisher: { "@id": `${siteUrl}/#owner` }
      },
      {
        "@type": "Person",
        "@id": `${siteUrl}/#owner`,
        name: "Ayaan Irfan",
        jobTitle: "Cyber Security student",
        description: "Cyber Security student focused on offensive security, penetration testing, and malware analysis.",
        sameAs: ["https://github.com/Ayaan-22"]
      },
      {
        "@type": "SoftwareApplication",
        "@id": `${siteUrl}/#software`,
        name: SITE_NAME,
        applicationCategory: "SecurityApplication",
        operatingSystem: "Web browser",
        description: SITE_DESCRIPTION,
        url: siteRoot,
        creator: { "@id": `${siteUrl}/#owner` }
      }
    ]
  };
}

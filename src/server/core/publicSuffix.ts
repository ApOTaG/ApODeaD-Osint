// @part Q1 fixes | author: fixer-01
// @fix F1-1, N3 | author: fixer-01 Pure public-suffix helpers (no imports), shared by the engine, providers and the seed classifiers.

/** Two-label public suffixes that must not be mistaken for a registrable domain. Not a full public suffix list. */
export const TWO_LABEL_SUFFIXES: ReadonlySet<string> = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "nhs.uk", "com.au", "net.au", "org.au", "edu.au", "co.nz", "co.jp", "ne.jp",
  "or.jp", "com.br", "com.cn", "com.mx", "com.ar", "co.in", "co.za", "com.tr", "com.sg", "com.hk", "com.tw", "co.kr",
]);

/**
 * @fix F1-1 | author: fixer-01
 * Country-code second-level registries ("com.pl", "co.id", "gov.br", "org.il", "com.es" ...): a generic second-level label
 * followed by a two-letter country code. A bundled subset of the public suffix list (no runtime dependency); it errs on
 * the side of treating a name as a suffix, which only ever narrows the "own domain tree".
 */
const CC_SECOND_LEVEL = /^(?:com|co|org|net|gov|edu|ac|or|ne|go|mil)\.[a-z]{2}$/;

/**
 * @fix F1-1 | author: fixer-01
 * Multi-tenant platform suffixes (the private section of the public suffix list, plus the CDN / cloud suffixes that
 * graph/sharedInfra.ts treats as shared). Every label below them can belong to a different party, so a seed on one of these
 * owns only its own host.
 */
const PLATFORM_SUFFIXES: ReadonlySet<string> = new Set([
  "github.io", "githubusercontent.com", "github.dev", "gitlab.io", "herokuapp.com", "herokudns.com", "vercel.app", "now.sh",
  "netlify.app", "pages.dev", "workers.dev", "amazonaws.com", "cloudfront.net", "elasticbeanstalk.com",
  "awsglobalaccelerator.com", "azurewebsites.net", "azureedge.net", "azurefd.net", "cloudapp.net", "cloudapp.azure.com",
  "trafficmanager.net", "blob.core.windows.net", "appspot.com", "web.app", "firebaseapp.com", "run.app",
  "googleusercontent.com", "blogspot.com", "wordpress.com", "myshopify.com", "onrender.com", "fly.dev", "surge.sh",
  "glitch.me", "repl.co", "ngrok.io", "ngrok-free.app", "fastly.net", "fastlylb.net", "akamaihd.net", "akamaiedge.net",
  "edgekey.net", "edgesuite.net", "incapdns.net", "b-cdn.net", "stackpathcdn.com", "edgecastcdn.net", "cdn.cloudflare.net",
  "cloudflare.net", "readthedocs.io", "statuspage.io", "zendesk.com", "webflow.io", "wixsite.com", "squarespace.com",
]);

export function labelsOf(host: string): string[] {
  return host.toLowerCase().replace(/\.$/, "").split(".");
}

/** The longest platform suffix `host` is equal to or below, or null. */
export function platformSuffix(host: string): string | null {
  const labels = labelsOf(host);
  for (let i = 0; i < labels.length; i += 1) {
    const candidate = labels.slice(i).join(".");
    if (PLATFORM_SUFFIXES.has(candidate)) return candidate;
  }
  return null;
}

export function ccOrKnownTwoLabel(last2: string): boolean {
  return TWO_LABEL_SUFFIXES.has(last2) || CC_SECOND_LEVEL.test(last2);
}

/**
 * @fix Q1-1, F1-1 | author: fixer-01
 * Public suffix of a hostname under the bundled subset: a multi-tenant platform suffix, else a country-code second-level
 * registry ("com.pl", "co.uk"), else the last label.
 */
export function publicSuffix(host: string): string {
  const platform = platformSuffix(host);
  if (platform) return platform;
  const labels = labelsOf(host);
  const last2 = labels.slice(-2).join(".");
  return labels.length >= 2 && ccOrKnownTwoLabel(last2) ? last2 : (labels[labels.length - 1] ?? "");
}

/** True when `host` IS a public suffix ("com", "com.pl", "github.io"): nobody owns it. */
export function isPublicSuffix(host: string): boolean {
  return labelsOf(host).join(".") === publicSuffix(host);
}

/**
 * Registrable domain: one label above the public suffix ("a.b.example.co.uk" gives "example.co.uk", "x.acme.github.io"
 * gives "acme.github.io"). A host that is itself a public suffix is returned unchanged. Whether the result is really one
 * party's own tree is a separate question, see `isPlatformHost`.
 */
export function registrableDomain(host: string): string {
  const labels = labelsOf(host);
  const suffixLabels = publicSuffix(host).split(".").length;
  if (labels.length <= suffixLabels) return labels.join(".");
  return labels.slice(-(suffixLabels + 1)).join(".");
}

/** True when `host` sits under a multi-tenant platform suffix: a seed there owns its own host only. */
export function isPlatformHost(host: string): boolean {
  return platformSuffix(host) !== null;
}

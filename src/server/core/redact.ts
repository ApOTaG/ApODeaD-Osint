// @part W01 Security core + HTTP resilience | author: writer-01
/**
 * Secret scrubbing for anything that may reach logs, error bodies or evidence snippets.
 * Removes: values of secret-looking environment variables (names containing KEY, TOKEN, SECRET or PASSWORD, plus
 * URL/DSN-style variables that embed credentials), Authorization/Cookie/API-key headers, Bearer/Basic credentials,
 * credential-looking query parameters (`apikey=`, `refresh_token=`, `client_secret=`, ...), URL userinfo (including
 * the empty-user `redis://:pw@host` form) and well-known token shapes (GitHub, Slack, JWT, AWS, Google, `sk-`).
 */

const REDACTED = "[REDACTED]";
const SECRET_ENV_NAME = /KEY|TOKEN|SECRET|PASSWORD/i;
const URL_ENV_NAME = /URL|URI|DSN|CONN/i;
const URL_WITH_CREDENTIALS = /^[a-z][a-z0-9+.-]*:\/\/[^\s/@]*:[^\s/@]+@/i;
const TRIVIAL_VALUE = /^(?:true|false|yes|no|on|off|null|none|undefined|[01])$/i;
const MIN_SECRET_LENGTH = 6;
/** Input beyond this is dropped (with a marker) before any pattern runs, bounding the work on hostile error text. */
const MAX_INPUT_CHARS = 64 * 1024;
const MAX_ENV_URL_CHARS = 4096;

/** Property names whose values are always replaced when an object is serialized. */
const SENSITIVE_PROPERTY =
  /^(?:proxy-)?authorization$|^(?:set-)?cookie$|^key$|^auth$|api[-_]?key|apikey|secret|passw(?:or)?d|token|access[-_]?key|private[-_]?key|credential|^x-auth/i;

const HEADER_VALUE = String.raw`("[^"]*"|'[^']*'|[^\r\n]+)`;
const AUTH_HEADER = new RegExp(String.raw`("?(?:proxy-authorization|authorization|set-cookie|cookie)"?\s*[:=]\s*)` + HEADER_VALUE, "gi");
const KEY_HEADER = new RegExp(
  String.raw`(?<![A-Za-z0-9_-])("?(?:x-api-key|api-key|x-apikey|x-otx-api-key|x-auth-token)"?\s*:\s*)` + HEADER_VALUE,
  "gi",
);
// Bare `key` only counts as a header at the start of a line or as a quoted JSON property, so prose such as
// "The key: value pair" is left alone.
const BARE_KEY = new RegExp(String.raw`((?<![^\r\n])key\s*:\s*|"key"\s*:\s*)` + HEADER_VALUE, "gi");
const BEARER = /\b(Bearer)\s+[A-Za-z0-9\-._~+/]+=*/gi;
// Free-text "Basic <base64>": needs a digit, '+', '/' or a lower->upper transition so plain words ("Basic usage") survive.
const BASIC = /\b([Bb]asic)\s+(?=[A-Za-z0-9+/]*(?:[0-9+/]|[a-z][A-Z]))[A-Za-z0-9+/]{8,}={0,2}/g;
// Whole parameter name must be a credential name (compound names such as refresh_token / x-api-key included).
const QUERY_SECRET =
  /(?<![A-Za-z0-9_-])((?:[A-Za-z0-9_-]*(?:api[_-]?key|apikey|(?:private|access|secret|signing)[_-]?key|token|secret|passw(?:or)?d|passwd|credential|signature)|key)=)[^&\s"'#]+/gi;
// Lookbehind: a scheme can only start at the beginning of a token, which keeps the scan linear on long dotted runs.
const URL_USERINFO = /((?<![a-z0-9+.-])[a-z][a-z0-9+.-]*:\/\/)[^\s/@:]*(?::[^\s/@]*)?@/gi;
const TOKEN_SHAPES = new RegExp(
  [
    String.raw`\bgh[pousr]_[A-Za-z0-9]{20,}`,
    String.raw`\bgithub_pat_[A-Za-z0-9_]{20,}`,
    String.raw`\bxox[abpr]-[A-Za-z0-9-]{10,}`,
    String.raw`(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`,
    String.raw`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`,
    String.raw`\bAIza[0-9A-Za-z_-]{35}`,
    String.raw`\bsk-[A-Za-z0-9_-]{20,}`,
  ].join("|"),
  "g",
);

function secretEnvValues(): string[] {
  const values = new Set<string>();
  for (const [name, value] of Object.entries(process.env)) {
    if (!value) continue;
    const secretName = SECRET_ENV_NAME.test(name);
    const credentialUrl = URL_ENV_NAME.test(name) && value.length <= MAX_ENV_URL_CHARS && URL_WITH_CREDENTIALS.test(value.trim());
    if (!secretName && !credentialUrl) continue;
    const v = value.trim();
    if (v.length < MIN_SECRET_LENGTH || TRIVIAL_VALUE.test(v)) continue;
    values.add(v);
    // The value may later appear URL-encoded or JSON-escaped (after serialization).
    values.add(encodeURIComponent(v));
    values.add(JSON.stringify(v).slice(1, -1));
  }
  return [...values].sort((a, b) => b.length - a.length);
}

function stringify(input: unknown): string {
  if (typeof input === "string") return input;
  if (input instanceof Error) return `${input.name}: ${input.message}`;
  if (input === undefined) return "undefined";
  try {
    const out = JSON.stringify(input, (key, value: unknown) => {
      if (key !== "" && SENSITIVE_PROPERTY.test(key) && value !== null && value !== undefined) return REDACTED;
      if (typeof value === "bigint") return value.toString();
      if (value instanceof Error) return `${value.name}: ${value.message}`;
      return value;
    });
    return out ?? String(input);
  } catch {
    return "[Unserializable]";
  }
}

/** Returns a string rendering of `input` with secrets removed. Never throws. */
export function redact(input: unknown): string {
  let text = stringify(input);
  if (text.length > MAX_INPUT_CHARS) {
    text = `${text.slice(0, MAX_INPUT_CHARS)}[truncated ${text.length - MAX_INPUT_CHARS} chars]`;
  }
  for (const secret of secretEnvValues()) text = text.split(secret).join(REDACTED);
  return text
    .replace(URL_USERINFO, `$1${REDACTED}@`)
    .replace(AUTH_HEADER, `$1${REDACTED}`)
    .replace(KEY_HEADER, `$1${REDACTED}`)
    .replace(BARE_KEY, `$1${REDACTED}`)
    .replace(BEARER, `$1 ${REDACTED}`)
    .replace(BASIC, `$1 ${REDACTED}`)
    .replace(QUERY_SECRET, `$1${REDACTED}`)
    .replace(TOKEN_SHAPES, REDACTED);
}

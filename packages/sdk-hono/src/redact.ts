export const SENSITIVE_HEADER_NAMES = new Set<string>([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "payment-signature",
  "x-payment",
  "x-tinlab-key",
  "x-tintrace-key",
  "x-tinplate-key",
  "x-tinsuite-key",
  "x-a2a-notification-token",
  "x-mcp-token",
  "x-auth-token",
  "x-access-token",
  "api-key",
  "x-amz-security-token",
]);

export const SENSITIVE_JSON_KEYS = new Set<string>([
  ...SENSITIVE_HEADER_NAMES,
  "payment_signature",
  "apikey",
  "api_key",
  "secret",
  "client_secret",
  "access_token",
  "refresh_token",
  "oauth_token",
  "id_token",
  "password",
  "privatekey",
  "private_key",
  "private_key_pem",
  "signing_key",
  "webhook_secret",
  "seed",
  "mnemonic",
  "d",
  "hmac_salt",
  "token",
]);

export const MAX_REDACT_DEPTH = 64;

const EXACT_REDACTED_RE = /^\[REDACTED(?:_[A-Z0-9_]+)?\]$/;
const EXACT_HMAC_TAG_RE = /^hmac-sha256:[A-Za-z0-9_-]+:[0-9a-f]{64}$/;

export function isAlreadyRedactedValue(val: string): boolean {
  return EXACT_REDACTED_RE.test(val) || EXACT_HMAC_TAG_RE.test(val);
}

export function placeholderForKey(key: string): string {
  const lower = key.toLowerCase();
  if (lower === "payment-signature" || lower === "payment_signature" || lower === "x-payment") {
    return "[REDACTED_PAYMENT_SIG]";
  }
  if (
    lower === "authorization" ||
    lower === "proxy-authorization" ||
    lower === "cookie" ||
    lower === "set-cookie"
  ) {
    return "[REDACTED_AUTH_HEADER]";
  }
  if (lower === "private_key_pem") {
    return "[REDACTED_PEM_KEY]";
  }
  if (lower.includes("api-key") || lower.includes("api_key") || lower === "apikey") {
    return "[REDACTED_API_KEY]";
  }
  return "[REDACTED_SECRET]";
}

export function redactText(input: string): string {
  let out = input;

  // 1. Inline HTTP sensitive headers at line starts (checked before inline Bearer/sk rules)
  out = out.replace(
    /(^|\n)([A-Za-z0-9-]+):[ \t]*([^\r\n]*)/g,
    (full, lead: string, hdr: string, val: string) => {
      const lower = hdr.toLowerCase();
      if (!SENSITIVE_HEADER_NAMES.has(lower)) return full;
      if (isAlreadyRedactedValue(val.trim())) return full;
      return `${lead}${hdr}: ${placeholderForKey(lower)}`;
    },
  );

  // 2. PEM blocks
  out = out.replace(
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)/g,
    "[REDACTED_PEM_KEY]",
  );

  // 3. Canaries & typed inline tokens
  out = out.replace(/TIN(?:TRACE|LAB)_CANARY_[A-Za-z0-9_-]+/g, "[REDACTED_CANARY]");
  out = out.replace(
    /\b(?:github_pat_[A-Za-z0-9_-]{10,}|gh[pousr]_[A-Za-z0-9_-]{10,})\b/g,
    "[REDACTED_GITHUB_TOKEN]",
  );
  out = out.replace(/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, "[REDACTED_AWS_KEY]");
  out = out.replace(/\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]+\b/g, "[REDACTED_JWT]");
  out = out.replace(
    /\b(?:ts_live_|ts_test_|tp_live_|tl_live_|tl_test_)[A-Za-z0-9_-]{8,}\b/g,
    "[REDACTED_API_KEY]",
  );
  out = out.replace(/\b(?:sk-|sk_)[A-Za-z0-9_-]{12,}\b/g, "[REDACTED_API_KEY]");

  // 4. Inline JSON string fields for sensitive keys (e.g. "password": "...")
  out = out.replace(
    /"([A-Za-z0-9_-]+)"(\s*:\s*)"((?:\\.|[^"\\])*)"/g,
    (full, key: string, sep: string, val: string) => {
      const lower = key.toLowerCase();
      if (!SENSITIVE_JSON_KEYS.has(lower)) return full;
      if (
        isAlreadyRedactedValue(val) ||
        val.startsWith("TINLAB_CANARY_") ||
        val.startsWith("TINTRACE_CANARY_")
      ) {
        return full;
      }
      return `"${key}"${sep}"${placeholderForKey(lower)}"`;
    },
  );

  // 5. URL credentials, query secrets, and Bearer/Basic tokens
  out = out.replace(/(https?:\/\/)([^/@\s"']+)@/gi, (_, scheme: string, creds: string) =>
    isAlreadyRedactedValue(creds) ? `${scheme}${creds}@` : `${scheme}[REDACTED_URL_CREDENTIAL]@`,
  );
  out = out.replace(
    /([?&](?:api_key|apikey|token|access_token|refresh_token|id_token|secret|password|auth|payment_signature)=)([^&#\s"']+)/gi,
    (_, prefix: string, val: string) =>
      isAlreadyRedactedValue(val) ? `${prefix}${val}` : `${prefix}[REDACTED_QUERY_SECRET]`,
  );
  out = out.replace(
    /\b(Bearer|Basic)\s+([^\s"']+)/gi,
    (_, scheme: string, tok: string) =>
      isAlreadyRedactedValue(tok) ? `${scheme} ${tok}` : `${scheme} [REDACTED]`,
  );
  return out;
}

export function redactHeaders(
  headers: Headers | Record<string, string | undefined>,
): Record<string, string> {
  const result: Record<string, string> = {};
  const entries: Array<[string, string]> = [];
  if (headers instanceof Headers) {
    headers.forEach((value, key) => entries.push([key, value]));
  } else {
    for (const [key, value] of Object.entries(headers)) {
      if (typeof value === "string") entries.push([key, value]);
    }
  }

  for (const [rawKey, rawVal] of entries) {
    const lower = rawKey.toLowerCase();
    if (SENSITIVE_HEADER_NAMES.has(lower)) {
      result[lower] = isAlreadyRedactedValue(rawVal) ? rawVal : placeholderForKey(lower);
    } else {
      result[lower] = redactText(rawVal);
    }
  }
  return result;
}

const UNSAFE_OBJECT_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export function redactJsonValue(value: unknown, depth = 0): unknown {
  if (depth > MAX_REDACT_DEPTH) return "[REDACTED_DEPTH_LIMIT]";
  if (value === null || typeof value === "boolean" || typeof value === "number") {
    return value;
  }
  if (typeof value === "string") {
    return isAlreadyRedactedValue(value) ? value : redactText(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactJsonValue(item, depth + 1));
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (UNSAFE_OBJECT_KEYS.has(k)) continue;
      const lower = k.toLowerCase();
      const redacted =
        SENSITIVE_JSON_KEYS.has(lower) && v !== null && v !== undefined
          ? typeof v === "string" && isAlreadyRedactedValue(v)
            ? v
            : placeholderForKey(lower)
          : redactJsonValue(v, depth + 1);
      Object.defineProperty(out, k, {
        value: redacted,
        enumerable: true,
        configurable: true,
        writable: true,
      });
    }
    return out;
  }
  return String(value);
}

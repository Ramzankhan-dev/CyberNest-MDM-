// Provider-independent AI client for the CyberNest AI Support Assistant.
//
// The dashboard never talks to an AI provider directly — only this module
// does, from the Node backend, so the API key never reaches the browser.
//
// It speaks the OpenAI-compatible "chat completions" shape, which is
// supported by OpenAI, Azure OpenAI, OpenRouter, Groq, Together, local
// Ollama/LM Studio gateways and most other hosted providers. Switching
// provider is therefore a matter of changing environment variables — no
// chatbot code changes.
//
// Configuration (all read from the environment, never hard-coded):
//   AI_ENABLED            "true" (default) — set to "false" to disable AI
//                          and force the FAQ fallback.
//   AI_PROVIDER           free-text label, e.g. "openai" (informational).
//   AI_API_BASE_URL       base URL, e.g. https://api.openai.com/v1
//   AI_API_KEY            secret key (never logged).
//   AI_MODEL              model name, e.g. gpt-4o-mini
//   AI_MAX_TOKENS         response cap (default 500) — cost control.
//   AI_TEMPERATURE        default 0.2
//   AI_REQUEST_TIMEOUT_MS default 20000
//
// The module never throws: it always resolves to a result object so the
// caller can fall back to the verified FAQ knowledge base cleanly.

const DEFAULT_TIMEOUT_MS = 20000;
const DEFAULT_MAX_TOKENS = 500;

function env(name) {
  const v = process.env[name];
  return v === undefined || v === null ? "" : String(v).trim();
}

// Is a live provider configured? If not, the assistant uses FAQ-only mode.
function isConfigured() {
  if (env("AI_ENABLED").toLowerCase() === "false") return false;
  return !!(env("AI_API_KEY") && env("AI_API_BASE_URL") && env("AI_MODEL"));
}

function providerLabel() {
  return env("AI_PROVIDER") || "openai-compatible";
}

function modelLabel() {
  return env("AI_MODEL") || null;
}

// Server-console only (never sent to the browser). Never logs the API key.
function logFailure(type, detail) {
  console.warn(`[ai-provider] ${type}: ${detail}`);
}

function parseIntSafe(value, fallback) {
  const n = parseInt(value, 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

/**
 * Ask the configured provider to answer a question grounded in `context`.
 *
 * @param {object}   args
 * @param {string}   args.system   System prompt (identity + safety rules).
 * @param {string}   args.user     The user's question.
 * @param {string[]} args.context  Retrieved knowledge snippets.
 * @returns {Promise<{ok:boolean, text?:string, errorType?:string, error?:string}>}
 *   errorType ∈ config | auth | quota | timeout | network | server | empty
 */
async function generateAnswer({ system, user, context = [] }) {
  if (!isConfigured()) {
    return { ok: false, errorType: "config", error: "AI provider is not configured" };
  }

  const base = env("AI_API_BASE_URL").replace(/\/+$/, "");
  const url = `${base}/chat/completions`;
  const maxTokens = parseIntSafe(env("AI_MAX_TOKENS"), DEFAULT_MAX_TOKENS);
  const timeoutMs = parseIntSafe(env("AI_REQUEST_TIMEOUT_MS"), DEFAULT_TIMEOUT_MS);
  const temperature = Number.isFinite(parseFloat(env("AI_TEMPERATURE")))
    ? parseFloat(env("AI_TEMPERATURE"))
    : 0.2;

  // Only the retrieved snippets are sent — never whole tables or rows.
  const contextBlock = context.length
    ? context.map((c, i) => `[${i + 1}] Q: ${c.question}\nA: ${c.answer}`).join("\n\n")
    : "(no matching knowledge found)";

  const body = {
    model: env("AI_MODEL"),
    temperature,
    max_tokens: maxTokens,
    messages: [
      { role: "system", content: system },
      {
        role: "user",
        content: `CONTEXT (verified CyberNest documentation):\n${contextBlock}\n\nQUESTION: ${user}`,
      },
    ],
  };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${env("AI_API_KEY")}`,
      },
      body: JSON.stringify(body),
      signal: controller.signal,
    });

    if (res.status === 401 || res.status === 403) {
      logFailure("auth", `HTTP ${res.status} — the provider rejected AI_API_KEY`);
      return { ok: false, errorType: "auth", error: "AI provider rejected the API key" };
    }
    if (res.status === 429) {
      logFailure("quota", "HTTP 429 — rate limit or quota reached");
      return { ok: false, errorType: "quota", error: "AI provider rate limit or quota reached" };
    }
    if (res.status >= 500) {
      logFailure("server", `HTTP ${res.status} from the provider`);
      return { ok: false, errorType: "server", error: `AI provider error (${res.status})` };
    }

    const data = await res.json().catch(() => null);
    if (!res.ok) {
      const msg = data && data.error && data.error.message ? data.error.message : `AI provider error (${res.status})`;
      // 400/404 almost always mean a wrong AI_MODEL or AI_API_BASE_URL.
      logFailure("request rejected", `HTTP ${res.status} — ${String(msg).slice(0, 300)} (check AI_MODEL and AI_API_BASE_URL)`);
      return { ok: false, errorType: "badrequest", error: String(msg).slice(0, 200) };
    }

    const text = data?.choices?.[0]?.message?.content;
    if (!text || !String(text).trim()) {
      logFailure("empty", "the provider answered but returned no text");
      return { ok: false, errorType: "empty", error: "AI provider returned an empty response" };
    }
    return { ok: true, text: String(text).trim() };
  } catch (err) {
    if (err && (err.name === "AbortError" || err.code === "ABORT_ERR")) {
      logFailure("timeout", `no answer within ${timeoutMs} ms`);
      return { ok: false, errorType: "timeout", error: "AI provider request timed out" };
    }
    // Never surface the raw error to the browser — it could contain the URL.
    logFailure("network", (err && err.cause && (err.cause.code || err.cause.message)) || (err && err.message) || "unknown");
    return { ok: false, errorType: "network", error: "Could not reach the AI provider" };
  } finally {
    clearTimeout(timer);
  }
}

module.exports = { isConfigured, providerLabel, modelLabel, generateAnswer };

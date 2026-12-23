import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const GOBIZ_API_BASE = "https://api.gobiz.co.id";
const GOJEK_ANALYTICS_URL = "https://api.gojekapi.com/merchant-analytics/v2/merchants/transactions";
const GOBIZ_JOURNAL_URL = `${GOBIZ_API_BASE}/journals/search`;
const GOBIZ_CLIENT_ID = "go-biz-web-new";
const DEFAULT_APP_VERSION = "platform-v3.107.0-94ce5d57";
const DEFAULT_TIMEOUT_MS = 10_000;
const TOKEN_EXPIRY_BUFFER_MS = 60_000;
const ALLOWED_STATUSES = new Set(["SETTLEMENT", "CAPTURE"]);
const ALLOWED_PAYMENT_TYPES = new Set(["QRIS", "GOPAY"]);
const EXCLUDED_SOURCES = ["GOSAVE_ONLINE", "GoSave", "GODEALS_ONLINE"];

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_ENV_PATH = path.join(__dirname, ".env");
export const DEFAULT_SESSION_PATH = path.join(__dirname, ".gobiz-session.json");

export class GoBizAuthError extends Error {
  constructor(message) {
    super(message);
    this.name = "GoBizAuthError";
  }
}

/**
 * Minimal zero-dependency .env loader.
 * Loads KEY=VALUE pairs from file without overwriting existing process.env values.
 */
export function loadDotEnv(envPath = DEFAULT_ENV_PATH) {
  if (!fs.existsSync(envPath)) return false;
  const content = fs.readFileSync(envPath, "utf8");
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const cleaned = line.startsWith("export ") ? line.slice(7).trim() : line;
    const eqIdx = cleaned.indexOf("=");
    if (eqIdx <= 0) continue;
    const key = cleaned.slice(0, eqIdx).trim();
    if (!key || process.env[key] !== undefined) continue;
    let value = cleaned.slice(eqIdx + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"') && value.length >= 2) ||
      (value.startsWith("'") && value.endsWith("'") && value.length >= 2)
    ) {
      value = value.slice(1, -1);
    }
    process.env[key] = value;
  }
  return true;
}

export function hmacSha256Hex(message, secret) {
  return crypto.createHmac("sha256", secret).update(message, "utf8").digest("hex");
}

export function maskSecret(value) {
  if (!value || typeof value !== "string") return "(kosong)";
  const trimmed = value.trim();
  if (trimmed.length <= 10) return `${trimmed.slice(0, 2)}***`;
  return `${trimmed.slice(0, 6)}...${trimmed.slice(-4)}`;
}

export function buildGoBizHeaders(uniqueId, accessToken = null, extra = {}) {
  const appVersion = (process.env.GOBIZ_APP_VERSION ?? "").trim() || DEFAULT_APP_VERSION;
  return {
    Accept: "application/json, text/plain, */*",
    "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
    "Authentication-Type": "go-id",
    Authorization: accessToken ? `Bearer ${accessToken}` : "Bearer",
    "Content-Type": "application/json",
    "Gojek-Country-Code": "ID",
    "Gojek-Timezone": "Asia/Jakarta",
    Origin: "https://portal.gofoodmerchant.co.id",
    Referer: "https://portal.gofoodmerchant.co.id/",
    "Sec-Fetch-Dest": "empty",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Site": "cross-site",
    "User-Agent":
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36",
    "X-AppVersion": appVersion,
    "X-PhoneMake": "Windows 10 64-bit",
    "X-PhoneModel": "Chrome 149.0.0.0 on Windows 10 64-bit",
    "X-Platform": "Web",
    "X-User-Locale": "en-US",
    "X-User-Type": "merchant",
    "sec-ch-ua": '"Google Chrome";v="149", "Chromium";v="149", "Not)A;Brand";v="24"',
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"Windows"',
    "x-DeviceOS": "Web",
    "x-appId": "go-biz-web-dashboard",
    "x-uniqueid": uniqueId,
    ...extra,
  };
}

function parseJsonSafe(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function extractGoBizError(data, fallback) {
  const err = data?.errors?.[0];
  if (err?.message) return err.message;
  if (typeof data?.error_description === "string") return data.error_description;
  if (typeof data?.message === "string") return data.message;
  return fallback;
}

function postJsonViaCurl(url, headers, bodyObj, timeoutMs = DEFAULT_TIMEOUT_MS, signal = null) {
  const maxTimeSec = String(Math.max(5, Math.ceil(timeoutMs / 1000)));
  const args = ["-4", "-sS", "--max-time", maxTimeSec, "-w", "\n%{http_code}", "-X", "POST", url];
  for (const [k, v] of Object.entries(headers)) {
    args.push("-H", `${k}: ${v}`);
  }
  // SECURITY: pass JSON payload via stdin (--data-binary @-) so passwords/tokens never appear in CLI args or error logs.
  args.push("--data-binary", "@-");

  return new Promise((resolve, reject) => {
    let settled = false;
    let totalBytes = 0;
    const maxBytes = 2 * 1024 * 1024;
    const stdoutChunks = [];
    const stderrChunks = [];

    const child = spawn("curl", args, { stdio: ["pipe", "pipe", "pipe"] });

    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (signal && onAbort) {
        signal.removeEventListener("abort", onAbort);
      }
      if (err) reject(err);
      else resolve(val);
    };

    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      finish(new Error(`curl fallback timeout setelah ${timeoutMs}ms`));
    }, timeoutMs + 3_000);

    const onAbort = signal
      ? () => {
          child.kill("SIGTERM");
          finish(new Error("curl fallback dibatalkan (shutdown)"));
        }
      : null;

    if (signal) {
      if (signal.aborted) {
        onAbort();
        return;
      }
      signal.addEventListener("abort", onAbort, { once: true });
    }

    child.stdout.on("data", (chunk) => {
      totalBytes += chunk.length;
      if (totalBytes <= maxBytes) {
        stdoutChunks.push(chunk);
      }
    });
    child.stderr.on("data", (chunk) => {
      if (stderrChunks.length < 4) {
        stderrChunks.push(chunk);
      }
    });

    child.on("error", (err) => {
      if (err?.code === "ENOENT") {
        finish(new Error("Binary curl tidak ditemukan di container/host (set GOBIZ_USE_CURL_LOGIN=false atau install curl)."));
      } else {
        finish(new Error(`curl fallback gagal dijalankan (${err?.code || "spawn_error"}).`));
      }
    });

    child.on("close", (code) => {
      if (settled) return;
      if (code !== 0) {
        const stderrMsg = Buffer.concat(stderrChunks).toString("utf8").trim().slice(0, 140);
        finish(new Error(`curl fallback gagal (exit ${code})${stderrMsg ? `: ${stderrMsg}` : ""}`));
        return;
      }
      const stdout = Buffer.concat(stdoutChunks).toString("utf8");
      const lastNewline = stdout.lastIndexOf("\n");
      const rawBody = lastNewline >= 0 ? stdout.slice(0, lastNewline) : stdout;
      const statusStr = lastNewline >= 0 ? stdout.slice(lastNewline + 1).trim() : "0";
      const status = Number.parseInt(statusStr, 10) || 0;
      finish(null, { status, ok: status >= 200 && status < 300, rawBody, data: parseJsonSafe(rawBody) });
    });

    child.stdin.on("error", () => {
      // Ignore EPIPE if curl exited early
    });
    child.stdin.end(JSON.stringify(bodyObj), "utf8");
  });
}

async function postJsonViaFetch(url, headers, bodyObj, timeoutMs = DEFAULT_TIMEOUT_MS, signal = null) {
  const timeoutSig = AbortSignal.timeout(timeoutMs);
  const combinedSignal = signal ? AbortSignal.any([timeoutSig, signal]) : timeoutSig;
  const res = await fetch(url, {
    method: "POST",
    headers,
    body: JSON.stringify(bodyObj),
    signal: combinedSignal,
  });
  const rawBody = await res.text();
  return { status: res.status, ok: res.ok, rawBody, data: parseJsonSafe(rawBody) };
}

function parseIsoOrNull(value) {
  if (!value) return null;
  const ms = Date.parse(String(value));
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
}

function cleanStrOrNull(value) {
  if (value === undefined || value === null) return null;
  const s = String(value).trim();
  return s.length > 0 ? s : null;
}

/**
 * Normalize raw Analytics or Journal entries into strict GoBizMutation DTOs.
 * Fixes all 4 upstream bugs:
 * 1. Unwraps Journal item.metadata.transaction properly.
 * 2. Strictly allows SETTLEMENT / CAPTURE only (never refunds).
 * 3. Strictly allows QRIS / GOPAY only.
 * 4. Deterministic minor-unit (sen = IDR * 100) -> integer IDR conversion.
 */
export function normalizeGoBizMutations(items, source, logger = console) {
  if (!Array.isArray(items)) return [];
  const results = [];
  const batchSeen = new Set();

  for (const item of items) {
    if (!item || typeof item !== "object") continue;
    const isJournal = source === "journal";
    const tx = isJournal ? item.metadata?.transaction : item;
    if (!tx || typeof tx !== "object") continue;

    const status = String(tx.status ?? "").trim().toUpperCase();
    if (!ALLOWED_STATUSES.has(status)) continue;

    const paymentType = String(tx.payment_type ?? "").trim().toUpperCase();
    if (!ALLOWED_PAYMENT_TYPES.has(paymentType)) continue;

    const rawGross = Number(tx.gross_amount);
    if (!Number.isFinite(rawGross) || rawGross <= 0) continue;
    if (rawGross % 100 !== 0) {
      logger.warn?.(
        `[GoBiz] Melewati transaksi dengan nominal sen tidak bulat (gross_amount=${rawGross}, source=${source}).`,
      );
      continue;
    }
    const amount = Math.round(rawGross / 100);
    if (!Number.isSafeInteger(amount) || amount <= 0) continue;

    const transactionId = cleanStrOrNull(
      tx.transaction_id ?? tx.id ?? tx.order_id ?? (isJournal ? item.id : null),
    );
    if (!transactionId || batchSeen.has(transactionId)) continue;
    batchSeen.add(transactionId);

    const meta = isJournal ? item.metadata ?? {} : {};
    results.push({
      transactionId,
      orderId: cleanStrOrNull(tx.order_id ?? meta.order_id),
      amount,
      paidAt: parseIsoOrNull(tx.transaction_time ?? (isJournal ? item.time : null)),
      paymentType,
      status,
      issuer: cleanStrOrNull(tx.issuer ?? tx.issuer_name ?? tx.acquirer_name ?? meta.issuer),
      acquirer: cleanStrOrNull(tx.acquirer ?? meta.acquirer) ?? "gopay",
      rrn: cleanStrOrNull(tx.rrn ?? tx.reference_id ?? meta.rrn),
      approvalCode: cleanStrOrNull(tx.approval_code ?? meta.approval_code),
      customerName: cleanStrOrNull(tx.customer_name ?? tx.payer_name ?? meta.customer_name),
      source,
    });
  }

  return results;
}

export class GoBizClient {
  constructor(options = {}) {
    this.email = (options.email ?? process.env.GOBIZ_EMAIL ?? "").trim();
    this.password = options.password ?? process.env.GOBIZ_PASSWORD ?? "";
    this.envAccessToken = (options.accessToken ?? process.env.GOBIZ_ACCESS_TOKEN ?? "").trim();
    this.envRefreshToken = (options.refreshToken ?? process.env.GOBIZ_REFRESH_TOKEN ?? "").trim();
    this.envMerchantId = (options.merchantId ?? process.env.GOBIZ_MERCHANT_ID ?? "").trim();
    const rawCurlMode = String(options.useCurlLogin ?? process.env.GOBIZ_USE_CURL_LOGIN ?? "auto")
      .trim()
      .toLowerCase();
    this.useCurlLogin = ["auto", "true", "false"].includes(rawCurlMode) ? rawCurlMode : "auto";
    this.sessionPath =
      (options.sessionPath ?? process.env.GOBIZ_SESSION_FILE ?? "").trim() || DEFAULT_SESSION_PATH;
    this.timeoutMs = Number(options.timeoutMs) || DEFAULT_TIMEOUT_MS;
    this.logger = options.logger ?? console;

    this.accessToken = null;
    this.refreshToken = null;
    this.expiresAt = null;
    this.merchantId = null;
    this.merchantName = null;
    this.authState = "not_authenticated";
    this.authMethod = null;
    this.lastAuthEvent = null;
    this.lastAuthAt = null;
    this.lastAuthError = null;
    this._sessionLoaded = false;
  }

  _recordAuth(state, { method = this.authMethod, event = null, error = null } = {}) {
    this.authState = state;
    if (method !== undefined) this.authMethod = method;
    if (event) this.lastAuthEvent = event;
    this.lastAuthAt = new Date().toISOString();
    this.lastAuthError = error;
  }

  getAuthSnapshot() {
    return {
      authState: this.authState,
      authMethod: this.authMethod,
      merchantId: this.merchantId,
      merchantName: this.merchantName,
      tokenExpiresAt: this.expiresAt,
      lastAuthEvent: this.lastAuthEvent,
      lastAuthAt: this.lastAuthAt,
      lastAuthError: this.lastAuthError,
    };
  }

  async readSessionFile() {
    try {
      const raw = await fsp.readFile(this.sessionPath, "utf8");
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === "object" ? parsed : {};
    } catch {
      return {};
    }
  }

  async writeSessionPatch(patch) {
    const current = await this.readSessionFile();
    const next = { ...current, ...patch, updatedAt: new Date().toISOString() };
    await fsp.mkdir(path.dirname(this.sessionPath), { recursive: true });
    const tmpPath = `${this.sessionPath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
    await fsp.writeFile(tmpPath, JSON.stringify(next), {
      encoding: "utf8",
      mode: 0o600,
    });
    await fsp.chmod(tmpPath, 0o600).catch(() => {});
    await fsp.rename(tmpPath, this.sessionPath);
    return next;
  }

  async loadSession() {
    if (this._sessionLoaded) return;
    const saved = await this.readSessionFile();
    const envCredentialsHash =
      this.envAccessToken || this.envRefreshToken
        ? crypto
            .createHash("sha256")
            .update(`${this.envAccessToken}\n${this.envRefreshToken}`)
            .digest("hex")
            .slice(0, 16)
        : null;
    const envTokenChanged = Boolean(
      envCredentialsHash && envCredentialsHash !== saved.envCredentialsHash,
    );

    this.accessToken = envTokenChanged
      ? cleanStrOrNull(this.envAccessToken) || cleanStrOrNull(saved.accessToken)
      : cleanStrOrNull(saved.accessToken) || cleanStrOrNull(this.envAccessToken);
    this.refreshToken = envTokenChanged
      ? cleanStrOrNull(this.envRefreshToken) || cleanStrOrNull(saved.refreshToken)
      : cleanStrOrNull(saved.refreshToken) || cleanStrOrNull(this.envRefreshToken);
    this.expiresAt = envTokenChanged && this.envAccessToken ? null : parseIsoOrNull(saved.expiresAt);
    this.merchantId = cleanStrOrNull(this.envMerchantId) || cleanStrOrNull(saved.merchantId);
    this.merchantName = cleanStrOrNull(saved.merchantName);
    this._sessionLoaded = true;

    if (this.accessToken && !this.isTokenNearExpiry()) {
      this._recordAuth("authenticated", {
        method: envTokenChanged && this.envAccessToken ? "manual_token" : "session_cache",
        event: "session_loaded",
        error: null,
      });
    }

    if (envTokenChanged) {
      await this.writeSessionPatch({
        accessToken: this.accessToken,
        refreshToken: this.refreshToken,
        expiresAt: this.expiresAt,
        envCredentialsHash,
      }).catch(() => {});
    }
  }

  isTokenNearExpiry() {
    if (!this.accessToken) return true;
    if (!this.expiresAt) return false;
    return Date.now() >= Date.parse(this.expiresAt) - TOKEN_EXPIRY_BUFFER_MS;
  }

  async _postAuthEndpoint(url, headers, bodyObj, signal = null) {
    if (this.useCurlLogin === "true") {
      return postJsonViaCurl(url, headers, bodyObj, this.timeoutMs, signal);
    }

    try {
      const res = await postJsonViaFetch(url, headers, bodyObj, this.timeoutMs, signal);
      const needsCurlFallback =
        this.useCurlLogin === "auto" && (res.status === 403 || (res.status >= 500 && !res.data));
      if (!needsCurlFallback) return res;
      this.logger.warn?.(
        `[GoBiz] Auth fetch ke ${url} diblokir (HTTP ${res.status}), mencoba fallback curl -4...`,
      );
    } catch (err) {
      if (this.useCurlLogin !== "auto" || signal?.aborted) throw err;
      this.logger.warn?.(
        `[GoBiz] Auth fetch ke ${url} gagal (${err.message}), mencoba fallback curl -4...`,
      );
    }

    return postJsonViaCurl(url, headers, bodyObj, this.timeoutMs, signal);
  }

  async _persistAuthResult(tokenData) {
    const accessToken = cleanStrOrNull(tokenData?.access_token);
    if (!accessToken) {
      throw new Error(extractGoBizError(tokenData, "GoBiz tidak mengembalikan access_token"));
    }
    const refreshToken = cleanStrOrNull(tokenData?.refresh_token) ?? this.refreshToken;
    const expiresInSec = Number(tokenData?.expires_in);
    const expiresAt =
      Number.isFinite(expiresInSec) && expiresInSec > 0
        ? new Date(Date.now() + expiresInSec * 1000).toISOString()
        : null;

    this.accessToken = accessToken;
    this.refreshToken = refreshToken;
    this.expiresAt = expiresAt;

    await this.writeSessionPatch({
      accessToken: this.accessToken,
      refreshToken: this.refreshToken,
      expiresAt: this.expiresAt,
      merchantId: this.merchantId,
    });

    return {
      accessToken: this.accessToken,
      refreshToken: this.refreshToken,
      expiresAt: this.expiresAt,
    };
  }

  async refreshAccessToken() {
    if (!this.refreshToken) return null;
    const uniqueId = crypto.randomUUID();
    const headers = buildGoBizHeaders(uniqueId);
    const payloads = [
      {
        client_id: GOBIZ_CLIENT_ID,
        grant_type: "refresh_token",
        data: { refresh_token: this.refreshToken },
      },
      {
        client_id: GOBIZ_CLIENT_ID,
        grant_type: "refresh_token",
        refresh_token: this.refreshToken,
      },
    ];

    for (const payload of payloads) {
      try {
        const res = await this._postAuthEndpoint(`${GOBIZ_API_BASE}/goid/token`, headers, payload);
        if (res.ok && res.data?.access_token) {
          this.logger.info?.("[GoBiz] Access token berhasil diperbarui via refresh_token.");
          const persisted = await this._persistAuthResult(res.data);
          this._recordAuth("authenticated", {
            method: "refresh_token",
            event: "token_refreshed",
            error: null,
          });
          return persisted;
        }
      } catch (err) {
        this.logger.warn?.(`[GoBiz] Percobaan refresh_token gagal: ${err.message}`);
      }
    }

    return null;
  }

  async loginWithPassword(signal = null) {
    if (!this.email || !this.password) {
      throw new GoBizAuthError(
        "Kredensial GoBiz belum lengkap: isi GOBIZ_EMAIL & GOBIZ_PASSWORD atau GOBIZ_ACCESS_TOKEN.",
      );
    }

    const uniqueId = crypto.randomUUID();
    const headers = buildGoBizHeaders(uniqueId);

    const reqRes = await this._postAuthEndpoint(
      `${GOBIZ_API_BASE}/goid/login/request`,
      headers,
      {
        email: this.email,
        login_type: "password",
        client_id: GOBIZ_CLIENT_ID,
      },
      signal,
    );
    if (reqRes.data?.errors?.length > 0) {
      this.logger.warn?.(`[GoBiz] Peringatan login/request: ${reqRes.data.errors[0].message}`);
    }

    const tokenRes = await this._postAuthEndpoint(
      `${GOBIZ_API_BASE}/goid/token`,
      headers,
      {
        client_id: GOBIZ_CLIENT_ID,
        grant_type: "password",
        data: { email: this.email, password: this.password },
      },
      signal,
    );

    if (!tokenRes.ok || tokenRes.data?.errors?.length > 0 || !tokenRes.data?.access_token) {
      const msg = `Login GoBiz gagal (HTTP ${tokenRes.status}): ${extractGoBizError(
        tokenRes.data,
        "Password salah, OTP diperlukan, atau diblokir WAF",
      )}`;
      this._recordAuth("auth_error", { method: "password", event: "auth_error", error: msg });
      throw new GoBizAuthError(msg);
    }

    this.logger.info?.(`[GoBiz] Login password berhasil (${this.email}).`);
    const persisted = await this._persistAuthResult(tokenRes.data);
    this._recordAuth("authenticated", {
      method: "password",
      event: "login_success",
      error: null,
    });
    return persisted;
  }

  async ensureAuthenticated({ forceRefresh = false, signal = null } = {}) {
    await this.loadSession();

    if (!forceRefresh && this.accessToken && !this.isTokenNearExpiry()) {
      return this.accessToken;
    }

    if (this.refreshToken) {
      const refreshed = await this.refreshAccessToken();
      if (refreshed?.accessToken) return refreshed.accessToken;
    }

    if (this.email && this.password) {
      const loggedIn = await this.loginWithPassword(signal);
      return loggedIn.accessToken;
    }

    if (!forceRefresh && this.accessToken) {
      return this.accessToken;
    }

    const msg =
      "Token GoBiz expired/tidak tersedia dan tidak ada GOBIZ_EMAIL/GOBIZ_PASSWORD untuk re-login.";
    this._recordAuth("logged_out", { event: "logged_out", error: msg });
    throw new GoBizAuthError(msg);
  }

  async _fetchWithAuthRetry(url, initFactory, signal = null) {
    await this.ensureAuthenticated({ signal });
    const buildSignal = () => {
      const t = AbortSignal.timeout(this.timeoutMs);
      return signal ? AbortSignal.any([t, signal]) : t;
    };
    let res = await fetch(url, { ...initFactory(this.accessToken), signal: buildSignal() });
    if (res.status === 401) {
      this.logger.warn?.("[GoBiz] HTTP 401 diterima, menyegarkan sesi GoBiz...");
      this.accessToken = null;
      await this.ensureAuthenticated({ forceRefresh: true, signal });
      res = await fetch(url, { ...initFactory(this.accessToken), signal: buildSignal() });
      if (res.status === 401) {
        const msg = "GoBiz mengembalikan HTTP 401 (sesi berakhir / ke-logout).";
        this._recordAuth("logged_out", { event: "logged_out", error: msg });
        throw new GoBizAuthError(msg);
      }
    }
    return res;
  }

  async discoverMerchants() {
    const res = await this._fetchWithAuthRetry(`${GOBIZ_API_BASE}/v1/merchants/search`, (token) => ({
      method: "POST",
      headers: buildGoBizHeaders(crypto.randomUUID(), token),
      body: JSON.stringify({ from: 0, to: 50, _source: ["id", "merchant_name"] }),
    }));
    const rawBody = await res.text();
    const data = parseJsonSafe(rawBody);
    if (!res.ok) {
      throw new Error(
        `Gagal mengambil daftar merchant GoBiz (HTTP ${res.status}): ${extractGoBizError(data, res.statusText)}`,
      );
    }

    let list = [];
    if (Array.isArray(data)) {
      list = data;
    } else if (Array.isArray(data?.merchants)) {
      list = data.merchants;
    } else if (Array.isArray(data?.hits)) {
      list = data.hits;
    } else if (Array.isArray(data?.hits?.hits)) {
      list = data.hits.hits.map((h) => h?._source || h);
    } else if (Array.isArray(data?.data)) {
      list = data.data;
    }

    return list
      .map((m) => ({
        id: cleanStrOrNull(m?.id ?? m?.merchant_id),
        merchantName: cleanStrOrNull(m?.merchant_name ?? m?.name) ?? "Tidak diketahui",
      }))
      .filter((m) => Boolean(m.id));
  }

  async ensureMerchantId() {
    await this.loadSession();
    if (this.merchantId) return { merchantId: this.merchantId, merchantName: null };

    const merchants = await this.discoverMerchants();
    if (merchants.length === 0) {
      throw new Error("Tidak ada merchant GoBiz yang terasosiasi dengan akun ini.");
    }

    this.merchantId = merchants[0].id;
    this.merchantName = merchants[0].merchantName;
    await this.writeSessionPatch({ merchantId: this.merchantId, merchantName: this.merchantName });
    this.logger.info?.(`[GoBiz] Merchant terdeteksi: ${merchants[0].merchantName} (${this.merchantId})`);
    return { merchantId: this.merchantId, merchantName: this.merchantName };
  }

  async verifySessionLive(signal = null) {
    const res = await this._fetchWithAuthRetry(
      `${GOBIZ_API_BASE}/v1/merchants/search`,
      (token) => ({
        method: "POST",
        headers: buildGoBizHeaders(crypto.randomUUID(), token),
        body: JSON.stringify({ from: 0, to: 1, _source: ["id", "merchant_name"] }),
      }),
      signal,
    );
    const rawBody = await res.text();
    const data = parseJsonSafe(rawBody);
    if (!res.ok) {
      throw new Error(
        `Verifikasi live GoBiz gagal (HTTP ${res.status}): ${extractGoBizError(data, res.statusText)}`,
      );
    }

    let list = [];
    if (Array.isArray(data)) list = data;
    else if (Array.isArray(data?.merchants)) list = data.merchants;
    else if (Array.isArray(data?.hits)) list = data.hits;
    else if (Array.isArray(data?.hits?.hits)) list = data.hits.hits.map((h) => h?._source || h);
    else if (Array.isArray(data?.data)) list = data.data;

    const first = list[0];
    if (first) {
      const id = cleanStrOrNull(first?.id ?? first?.merchant_id);
      const name = cleanStrOrNull(first?.merchant_name ?? first?.name);
      if (!this.merchantId && id) this.merchantId = id;
      if (name) this.merchantName = name;
    }

    this._recordAuth("authenticated", {
      event: this.lastAuthEvent ?? "session_loaded",
      error: null,
    });
    return this.getAuthSnapshot();
  }

  async _fetchAnalyticsRaw({ startTimeIso, endTimeIso, size, signal = null }) {
    const url = new URL(GOJEK_ANALYTICS_URL);
    url.searchParams.set("from", "0");
    url.searchParams.set("size", String(size));
    url.searchParams.set("statuses", "SETTLEMENT,CAPTURE");
    url.searchParams.set("payment_types", "QRIS,GOPAY");
    url.searchParams.set("start_time", startTimeIso);
    url.searchParams.set("end_time", endTimeIso);
    url.searchParams.set("merchant_ids", this.merchantId);

    const res = await this._fetchWithAuthRetry(
      url.toString(),
      (token) => ({
        method: "GET",
        headers: buildGoBizHeaders(crypto.randomUUID(), token),
      }),
      signal,
    );
    const rawBody = await res.text();
    const data = parseJsonSafe(rawBody);
    if (!res.ok) {
      throw new Error(`Analytics HTTP ${res.status}: ${extractGoBizError(data, res.statusText)}`);
    }
    if (!Array.isArray(data?.transactions)) {
      throw new Error("Format respons Analytics tidak memiliki array transactions");
    }
    return data.transactions;
  }

  async _fetchJournalsRaw({ startTimeIso, endTimeIso, size, signal = null }) {
    const body = {
      from: 0,
      size,
      sort: { time: { order: "desc" } },
      included_categories: { incoming: ["transaction_share", "action"] },
      query: [
        {
          op: "and",
          clauses: [
            {
              op: "not",
              clauses: [
                {
                  op: "or",
                  clauses: [
                    { field: "metadata.source", op: "in", value: EXCLUDED_SOURCES },
                    { field: "metadata.gopay.source", op: "in", value: EXCLUDED_SOURCES },
                  ],
                },
              ],
            },
            { field: "metadata.transaction.status", op: "in", value: ["settlement", "capture"] },
            { field: "metadata.transaction.payment_type", op: "in", value: ["qris", "gopay"] },
            { field: "metadata.transaction.transaction_time", op: "gte", value: startTimeIso },
            { field: "metadata.transaction.transaction_time", op: "lte", value: endTimeIso },
            { field: "metadata.transaction.merchant_id", op: "equal", value: this.merchantId },
          ],
        },
      ],
    };

    const res = await this._fetchWithAuthRetry(
      GOBIZ_JOURNAL_URL,
      (token) => ({
        method: "POST",
        headers: buildGoBizHeaders(crypto.randomUUID(), token, {
          Accept: "application/json, text/plain, */*, application/vnd.journal.v1+json",
        }),
        body: JSON.stringify(body),
      }),
      signal,
    );
    const rawBody = await res.text();
    const data = parseJsonSafe(rawBody);
    if (!res.ok) {
      throw new Error(`Journals HTTP ${res.status}: ${extractGoBizError(data, res.statusText)}`);
    }
    if (!Array.isArray(data?.data)) {
      throw new Error("Format respons Journals tidak memiliki array data");
    }
    return data.data;
  }

  async fetchSettledQrisMutations({
    startTime = new Date(Date.now() - 30 * 60_000),
    endTime = new Date(Date.now() + 60_000),
    size = 50,
    signal = null,
  } = {}) {
    await this.ensureAuthenticated({ signal });
    await this.ensureMerchantId();

    const startTimeIso = startTime instanceof Date ? startTime.toISOString() : new Date(startTime).toISOString();
    const endTimeIso = endTime instanceof Date ? endTime.toISOString() : new Date(endTime).toISOString();
    const clampedSize = Math.min(50, Math.max(1, Number(size) || 50));

    try {
      const rawTx = await this._fetchAnalyticsRaw({ startTimeIso, endTimeIso, size: clampedSize, signal });
      return {
        source: "analytics",
        mutations: normalizeGoBizMutations(rawTx, "analytics", this.logger),
      };
    } catch (analyticsErr) {
      // Do NOT fallback to Journals on auth errors (avoids double password login per tick)
      if (analyticsErr instanceof GoBizAuthError || signal?.aborted) {
        throw analyticsErr;
      }
      this.logger.warn?.(
        `[GoBiz] Feed Analytics gagal (${analyticsErr.message}), beralih ke fallback Journals...`,
      );
      const rawJournals = await this._fetchJournalsRaw({
        startTimeIso,
        endTimeIso,
        size: clampedSize,
        signal,
      });
      return {
        source: "journal",
        mutations: normalizeGoBizMutations(rawJournals, "journal", this.logger),
      };
    }
  }
}

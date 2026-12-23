import crypto from "node:crypto";
import http from "node:http";
import { GoBizAuthError, GoBizClient, hmacSha256Hex, loadDotEnv } from "./gobiz-client.mjs";

loadDotEnv();

const GATEWAY_BASE_URL = (process.env.GATEWAY_BASE_URL ?? "").trim().replace(/\/+$/, "");
const GOBIZ_WEBHOOK_SECRET = (process.env.GOBIZ_WEBHOOK_SECRET ?? "").trim();

const IDLE_MIN_INTERVAL_MS = Math.max(
  3_000,
  Number(process.env.IDLE_MIN_INTERVAL_MS || process.env.IDLE_CHECK_INTERVAL_MS) || 10_000,
);
const IDLE_MAX_INTERVAL_MS = Math.max(
  IDLE_MIN_INTERVAL_MS,
  Number(process.env.IDLE_MAX_INTERVAL_MS) || 60_000,
);
const POLL_INTERVAL_MS = Math.max(2_500, Number(process.env.POLL_INTERVAL_MS) || 4_000);
const ACTIVE_GATEWAY_REFRESH_MS = Math.max(
  5_000,
  Number(process.env.ACTIVE_GATEWAY_REFRESH_MS) || 20_000,
);
const LOOKBACK_BUFFER_MS = Math.max(30_000, Number(process.env.LOOKBACK_BUFFER_MS) || 300_000);
const AGENT_PORT = Number(process.env.AGENT_PORT ?? process.env.PORT) || 3100;
const AGENT_HOST = (process.env.AGENT_HOST ?? "0.0.0.0").trim() || "0.0.0.0";

const MAX_BACKOFF_MS = 60_000;
const AUTH_BACKOFF_STEPS_MS = [5 * 60_000, 15 * 60_000, 30 * 60_000];
const MAX_BATCH_SIZE = 15;
const MAX_SEEN_IDS = 1_000;
const MAX_UNMATCHED_RETRIES = 2;
const GATEWAY_GET_TIMEOUT_MS = 10_000;
const GATEWAY_POST_TIMEOUT_MS = 25_000;
const CLOCK_SKEW_WARN_INTERVAL_MS = 30 * 60_000;

function formatLog(level, message) {
  const ts = new Date().toISOString();
  const fn = level === "error" ? console.error : level === "warn" ? console.warn : console.log;
  fn(`${ts} [GoBizAgent] ${message}`);
}

const logger = {
  info: (msg) => formatLog("info", msg),
  warn: (msg) => formatLog("warn", msg),
  error: (msg) => formatLog("error", msg),
};

if (!GATEWAY_BASE_URL) {
  logger.error("FATAL: GATEWAY_BASE_URL wajib diisi (env atau file .env).");
  process.exit(1);
}
if (!GOBIZ_WEBHOOK_SECRET) {
  logger.error("FATAL: GOBIZ_WEBHOOK_SECRET wajib diisi (env atau file .env).");
  process.exit(1);
}

const webhookEndpoint = `${GATEWAY_BASE_URL}/api/webhooks/gobiz`;
const client = new GoBizClient({ logger });
const startedAtMs = Date.now();
const shutdownAbort = new AbortController();

let shuttingDown = false;
let timerHandle = null;
let inFlightPromise = null;
let tickScheduledImmediate = false;
let wakeRequested = false;

let lastActiveState = null;
let consecutiveIdleChecks = 0;
let consecutiveErrors = 0;
let consecutiveAuthErrors = 0;
let lastSuccessAtMs = 0;
let lastClockWarnAtMs = 0;

// Cached gateway active-window state (kept fresh by GET or piggybacked POST response)
let gatewayState = {
  active: false,
  pendingCount: 0,
  oldestCreatedAt: null,
  amounts: new Set(),
  refreshedAtMs: 0,
};

let seenIds = new Set();
let seenDirty = false;
const unmatchedAttempts = new Map();

function constantTimeEquals(a, b) {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length || bufA.length === 0) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function extractRequestSecret(req) {
  const headerSecret = String(req.headers["x-gobiz-secret"] ?? "").trim();
  if (headerSecret) return headerSecret;
  const authHeader = String(req.headers.authorization ?? "").trim();
  if (authHeader.toLowerCase().startsWith("bearer ")) {
    const token = authHeader.slice(7).trim();
    if (token) return token;
  }
  return "";
}

function addSeenId(txId) {
  if (!txId || seenIds.has(txId)) return;
  seenIds.add(txId);
  unmatchedAttempts.delete(txId);
  seenDirty = true;
  if (seenIds.size > MAX_SEEN_IDS) {
    const excess = seenIds.size - MAX_SEEN_IDS;
    let i = 0;
    for (const id of seenIds) {
      seenIds.delete(id);
      if (++i >= excess) break;
    }
  }
}

function recordUnmatchedAttempt(txId) {
  const nextCount = (unmatchedAttempts.get(txId) ?? 0) + 1;
  if (nextCount >= MAX_UNMATCHED_RETRIES) {
    addSeenId(txId);
    return;
  }
  unmatchedAttempts.set(txId, nextCount);
  if (unmatchedAttempts.size > 500) {
    const firstKey = unmatchedAttempts.keys().next().value;
    if (firstKey !== undefined) unmatchedAttempts.delete(firstKey);
  }
}

async function loadSeenIds() {
  const session = await client.readSessionFile();
  if (Array.isArray(session.seenIds)) {
    for (const id of session.seenIds.slice(-MAX_SEEN_IDS)) {
      if (typeof id === "string" && id.trim()) seenIds.add(id.trim());
    }
  }
}

async function flushSeenIds() {
  if (!seenDirty) return;
  seenDirty = false;
  try {
    await client.writeSessionPatch({ seenIds: [...seenIds] });
  } catch (err) {
    seenDirty = true;
    logger.warn(`Gagal menyimpan seenIds ke sesi: ${err.message}`);
  }
}

function applyGatewayWindowState(data) {
  if (!data || typeof data.active !== "boolean") return;
  const amounts = new Set();
  if (Array.isArray(data.pendingAmounts)) {
    for (const n of data.pendingAmounts) {
      const val = Number(n);
      if (Number.isSafeInteger(val) && val > 0) amounts.add(val);
    }
  }
  gatewayState = {
    active: data.active,
    pendingCount: Number(data.pendingCount) || 0,
    oldestCreatedAt: data.oldestCreatedAt ?? null,
    amounts,
    refreshedAtMs: Date.now(),
  };

  if (data.serverTime) {
    const serverMs = Date.parse(data.serverTime);
    if (Number.isFinite(serverMs)) {
      const driftSec = Math.round((Date.now() - serverMs) / 1000);
      if (Math.abs(driftSec) > 120 && Date.now() - lastClockWarnAtMs > CLOCK_SKEW_WARN_INTERVAL_MS) {
        lastClockWarnAtMs = Date.now();
        logger.warn(
          `Selisih jam VPS vs Gateway ${driftSec}s (>120s)! Sinkronkan NTP agar signature webhook tidak ditolak.`,
        );
      }
    }
  }
}

function getNextIdleDelayMs() {
  // Smooth adaptive ramp: 10s -> 20s -> 30s -> 60s (or configured IDLE_MIN..IDLE_MAX)
  const factor =
    consecutiveIdleChecks <= 6 ? 1 : consecutiveIdleChecks <= 12 ? 2 : consecutiveIdleChecks <= 18 ? 3 : 6;
  return Math.min(IDLE_MAX_INTERVAL_MS, IDLE_MIN_INTERVAL_MS * factor);
}

async function checkGatewayActive() {
  const res = await fetch(webhookEndpoint, {
    method: "GET",
    headers: {
      Accept: "application/json",
      Authorization: `Bearer ${GOBIZ_WEBHOOK_SECRET}`,
    },
    signal: AbortSignal.any([AbortSignal.timeout(GATEWAY_GET_TIMEOUT_MS), shutdownAbort.signal]),
  });

  const text = await res.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {
    // handled below
  }

  if (!res.ok || !data || typeof data.active !== "boolean") {
    throw new Error(
      `Gateway GET /api/webhooks/gobiz gagal (HTTP ${res.status}): ${data?.error || text.slice(0, 160)}`,
    );
  }
  applyGatewayWindowState(data);
  return data;
}

async function pushMutationsBatch(mutations) {
  const rawBody = JSON.stringify({ mutations });
  const timestamp = String(Math.floor(Date.now() / 1000));
  const signature = hmacSha256Hex(`${timestamp}.${rawBody}`, GOBIZ_WEBHOOK_SECRET);

  const res = await fetch(webhookEndpoint, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Gobiz-Timestamp": timestamp,
      "X-Gobiz-Signature": signature,
    },
    body: rawBody,
    signal: AbortSignal.any([AbortSignal.timeout(GATEWAY_POST_TIMEOUT_MS), shutdownAbort.signal]),
  });

  const text = await res.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {
    // handled below
  }

  if (!res.ok || !data?.ok) {
    throw new Error(
      `Gateway POST /api/webhooks/gobiz gagal (HTTP ${res.status}): ${data?.error || text.slice(0, 160)}`,
    );
  }

  // Piggyback fresh window state directly from POST response (saves an extra GET!)
  if (typeof data.active === "boolean") {
    applyGatewayWindowState(data);
  }

  return Array.isArray(data.results) ? data.results : [];
}

function requestImmediateTick(reason = "wake") {
  if (shuttingDown) return;
  wakeRequested = true;
  if (inFlightPromise) {
    tickScheduledImmediate = true;
    return;
  }
  if (timerHandle) {
    clearTimeout(timerHandle);
    timerHandle = null;
  }
  logger.info(`Wake signal diterima (${reason}), mengecek gateway sekarang...`);
  void tick();
}

async function runCycle() {
  const nowMs = Date.now();
  const needGatewayRefresh =
    wakeRequested ||
    !gatewayState.active ||
    nowMs - gatewayState.refreshedAtMs >= ACTIVE_GATEWAY_REFRESH_MS;

  wakeRequested = false;

  if (needGatewayRefresh) {
    await checkGatewayActive();
  }

  lastSuccessAtMs = Date.now();

  if (!gatewayState.active) {
    consecutiveIdleChecks++;
    if (lastActiveState !== false) {
      logger.info(
        `Mode IDLE: tidak ada transaksi gobiz_qris pending (0 request ke GoBiz, cek adaptif ${IDLE_MIN_INTERVAL_MS / 1000}s–${IDLE_MAX_INTERVAL_MS / 1000}s).`,
      );
      lastActiveState = false;
    }
    return getNextIdleDelayMs();
  }

  consecutiveIdleChecks = 0;
  if (lastActiveState !== true) {
    logger.info(
      `Mode AKTIF: ${gatewayState.pendingCount} transaksi gobiz_qris menunggu pembayaran (oldest=${gatewayState.oldestCreatedAt ?? "-"}, poll ${POLL_INTERVAL_MS / 1000}s).`,
    );
    lastActiveState = true;
  }

  const parsedOldestMs = gatewayState.oldestCreatedAt ? Date.parse(gatewayState.oldestCreatedAt) : NaN;
  const startTime = Number.isFinite(parsedOldestMs)
    ? new Date(parsedOldestMs - LOOKBACK_BUFFER_MS)
    : new Date(Date.now() - 30 * 60_000);
  const endTime = new Date(Date.now() + 60_000);

  const { source, mutations } = await client.fetchSettledQrisMutations({
    startTime,
    endTime,
    size: 50,
    signal: shutdownAbort.signal,
  });

  const unseen = mutations.filter((m) => !seenIds.has(m.transactionId));
  if (unseen.length === 0) {
    return POLL_INTERVAL_MS;
  }

  // Pre-filter mutations by gateway pendingAmounts to avoid spamming Vercel with walk-in QRIS
  let candidates = unseen;
  if (gatewayState.amounts.size > 0) {
    let matched = unseen.filter((m) => gatewayState.amounts.has(m.amount));
    if (matched.length < unseen.length && Date.now() - gatewayState.refreshedAtMs > 4_000) {
      // Refresh gateway once in case a new order was created between polls
      await checkGatewayActive();
      if (!gatewayState.active) {
        return getNextIdleDelayMs();
      }
      matched = unseen.filter((m) => gatewayState.amounts.has(m.amount));
    }
    // Skip obvious non-gateway walk-in QRIS whose nominal is not pending on gateway
    const skippedWalkIn = unseen.filter((m) => !gatewayState.amounts.has(m.amount));
    for (const m of skippedWalkIn) {
      recordUnmatchedAttempt(m.transactionId);
    }
    candidates = matched;
  }

  if (candidates.length === 0) {
    await flushSeenIds();
    return POLL_INTERVAL_MS;
  }

  let paidCount = 0;
  let dupCount = 0;
  let unmatchedCount = 0;
  let ignoredCount = 0;

  for (let i = 0; i < candidates.length; i += MAX_BATCH_SIZE) {
    const batch = candidates.slice(i, i + MAX_BATCH_SIZE);
    const results = await pushMutationsBatch(batch);

    for (const r of results) {
      if (r.status === "paid") {
        paidCount++;
        addSeenId(r.transactionId);
      } else if (r.status === "duplicate") {
        dupCount++;
        addSeenId(r.transactionId);
      } else if (r.status === "ignored") {
        ignoredCount++;
        addSeenId(r.transactionId);
      } else {
        unmatchedCount++;
        recordUnmatchedAttempt(r.transactionId);
      }
    }
  }

  await flushSeenIds();

  if (paidCount > 0 || unmatchedCount > 0 || dupCount > 0) {
    logger.info(
      `Sync (${source}) kirim ${candidates.length} mutasi -> paid=${paidCount}, duplicate=${dupCount}, unmatched=${unmatchedCount}, ignored=${ignoredCount} | sisaPending=${gatewayState.pendingCount}.`,
    );
  }

  if (!gatewayState.active) {
    consecutiveIdleChecks = 1;
    lastActiveState = false;
    logger.info("Semua transaksi gobiz_qris selesai -> kembali ke Mode IDLE.");
    return getNextIdleDelayMs();
  }

  return POLL_INTERVAL_MS;
}

function scheduleNext(delayMs) {
  if (shuttingDown) return;
  timerHandle = setTimeout(() => {
    timerHandle = null;
    void tick();
  }, delayMs);
}

async function tick() {
  if (shuttingDown || inFlightPromise) return;
  let nextDelay = IDLE_MIN_INTERVAL_MS;

  inFlightPromise = (async () => {
    try {
      nextDelay = await runCycle();
      consecutiveErrors = 0;
      consecutiveAuthErrors = 0;
    } catch (err) {
      if (shuttingDown) return;
      if (err instanceof GoBizAuthError) {
        consecutiveAuthErrors++;
        const stepIdx = Math.min(consecutiveAuthErrors - 1, AUTH_BACKOFF_STEPS_MS.length - 1);
        nextDelay = AUTH_BACKOFF_STEPS_MS[stepIdx];
        logger.error(
          `Auth circuit-breaker #${consecutiveAuthErrors}: ${err.message} (cooldown ${Math.round(nextDelay / 60_000)}m)`,
        );
      } else {
        consecutiveErrors++;
        const base = lastActiveState ? POLL_INTERVAL_MS : IDLE_MIN_INTERVAL_MS;
        nextDelay = Math.min(MAX_BACKOFF_MS, base * 2 ** Math.min(consecutiveErrors - 1, 4));
        logger.error(
          `Error siklus #${consecutiveErrors}: ${err.message} (backoff ${Math.round(nextDelay / 1000)}s)`,
        );
      }
    }
  })();

  await inFlightPromise;
  inFlightPromise = null;

  if (tickScheduledImmediate) {
    tickScheduledImmediate = false;
    scheduleNext(50);
    return;
  }
  scheduleNext(nextDelay);
}

function readJsonBody(req, maxBytes = 16 * 1024) {
  return new Promise((resolve) => {
    let bytes = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      bytes += chunk.length;
      if (bytes <= maxBytes) chunks.push(chunk);
    });
    req.on("end", () => {
      if (bytes === 0 || bytes > maxBytes) {
        resolve(null);
        return;
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        resolve(null);
      }
    });
    req.on("error", () => resolve(null));
  });
}

function sendJson(res, status, payload) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(JSON.stringify(payload));
}

const server = http.createServer(async (req, res) => {
  const urlPath = (req.url ?? "/").split("?")[0];

  if (req.method === "GET" && (urlPath === "/healthz" || urlPath === "/health")) {
    const staleLimitMs = Math.max(180_000, IDLE_MAX_INTERVAL_MS * 3);
    const startupGrace = Date.now() - startedAtMs < 60_000;
    const isStale = lastSuccessAtMs > 0 && Date.now() - lastSuccessAtMs > staleLimitMs;
    const ok = consecutiveAuthErrors < 3 && (startupGrace || (!isStale && lastSuccessAtMs > 0));
    sendJson(res, ok ? 200 : 503, {
      ok,
      mode: gatewayState.active ? "active" : "idle",
      pendingCount: gatewayState.pendingCount,
      lastSuccessAt: lastSuccessAtMs > 0 ? new Date(lastSuccessAtMs).toISOString() : null,
      consecutiveErrors,
      consecutiveAuthErrors,
      uptimeSec: Math.floor((Date.now() - startedAtMs) / 1000),
    });
    return;
  }

  if (req.method === "GET" && urlPath === "/status") {
    const provided = extractRequestSecret(req);
    if (!provided || !constantTimeEquals(provided, GOBIZ_WEBHOOK_SECRET)) {
      sendJson(res, 401, { ok: false, error: "Unauthorized" });
      return;
    }

    const reqUrl = new URL(req.url ?? "/status", "http://127.0.0.1");
    const verifyParam = (reqUrl.searchParams.get("verify") ?? "").trim().toLowerCase();
    const shouldVerify = verifyParam === "1" || verifyParam === "true";
    let verifiedLive = false;

    if (shouldVerify) {
      try {
        await client.verifySessionLive(shutdownAbort.signal);
        verifiedLive = true;
      } catch (err) {
        if (!client.lastAuthError) {
          client._recordAuth("auth_error", {
            event: "auth_error",
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }
    }

    sendJson(res, 200, {
      ok: true,
      agentOnline: true,
      verifiedLive,
      ...client.getAuthSnapshot(),
      mode: gatewayState.active ? "active" : "idle",
      pendingCount: gatewayState.pendingCount,
      consecutiveErrors,
      consecutiveAuthErrors,
      lastGatewaySyncAt: lastSuccessAtMs > 0 ? new Date(lastSuccessAtMs).toISOString() : null,
      uptimeSec: Math.floor((Date.now() - startedAtMs) / 1000),
    });
    return;
  }

  if (req.method === "POST" && urlPath === "/wake") {
    const provided = extractRequestSecret(req);
    if (!provided || !constantTimeEquals(provided, GOBIZ_WEBHOOK_SECRET)) {
      sendJson(res, 401, { ok: false, error: "Unauthorized" });
      return;
    }

    const body = await readJsonBody(req);
    const amount = Number(body?.totalAmount);
    if (Number.isSafeInteger(amount) && amount > 0) {
      gatewayState.amounts.add(amount);
    }
    if (body?.createdAt && !gatewayState.oldestCreatedAt) {
      gatewayState.oldestCreatedAt = String(body.createdAt);
    }
    gatewayState.active = true;
    if (gatewayState.pendingCount < 1) {
      gatewayState.pendingCount = 1;
    }

    sendJson(res, 200, { ok: true, woken: true });
    requestImmediateTick(amount > 0 ? `order Rp ${amount}` : "manual");
    return;
  }

  sendJson(res, 404, { ok: false, error: "Not found" });
});

async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  logger.info(`Menerima sinyal ${signal}, menghentikan agent secara bersih...`);
  if (timerHandle) {
    clearTimeout(timerHandle);
    timerHandle = null;
  }
  shutdownAbort.abort();
  server.close();
  if (inFlightPromise) {
    await Promise.race([inFlightPromise, new Promise((r) => setTimeout(r, 3_000))]);
  }
  await flushSeenIds();
  logger.info("Agent berhenti.");
  process.exit(0);
}

process.on("SIGINT", () => void shutdown("SIGINT"));
process.on("SIGTERM", () => void shutdown("SIGTERM"));

await loadSeenIds();
server.listen(AGENT_PORT, AGENT_HOST, () => {
  logger.info(
    `HTTP /healthz, /status & /wake listening di http://${AGENT_HOST}:${AGENT_PORT} | gateway=${GATEWAY_BASE_URL} | poll=${POLL_INTERVAL_MS}ms | idle=${IDLE_MIN_INTERVAL_MS}..${IDLE_MAX_INTERVAL_MS}ms | seenCache=${seenIds.size}`,
  );
});

// Pre-warm GoBiz session on startup so first customer payment detects faster
try {
  await client.ensureAuthenticated({ signal: shutdownAbort.signal });
  await client.ensureMerchantId();
  logger.info(`Pre-warm GoBiz OK (merchantId=${client.merchantId}).`);
} catch (err) {
  logger.warn(`Pre-warm GoBiz belum berhasil (${err.message}); akan dicoba ulang saat ada transaksi aktif.`);
}

void tick();

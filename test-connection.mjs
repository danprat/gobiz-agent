import { GoBizClient, loadDotEnv, maskSecret } from "./gobiz-client.mjs";

loadDotEnv();

const GATEWAY_BASE_URL = (process.env.GATEWAY_BASE_URL ?? "").trim().replace(/\/+$/, "");
const GOBIZ_WEBHOOK_SECRET = (process.env.GOBIZ_WEBHOOK_SECRET ?? "").trim();

let failed = false;

console.log("=== GoBiz Mini-Agent Diagnostic ===\n");

// 1. Test Gateway GET /api/webhooks/gobiz
console.log("[1/3] Menguji koneksi ke Payment Gateway (GET /api/webhooks/gobiz)...");
if (!GATEWAY_BASE_URL || !GOBIZ_WEBHOOK_SECRET) {
  console.error("  GAGAL: GATEWAY_BASE_URL atau GOBIZ_WEBHOOK_SECRET belum diisi di gobiz-agent/.env");
  failed = true;
} else {
  try {
    const res = await fetch(`${GATEWAY_BASE_URL}/api/webhooks/gobiz`, {
      method: "GET",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${GOBIZ_WEBHOOK_SECRET}`,
      },
      signal: AbortSignal.timeout(10_000),
    });
    const text = await res.text();
    let data = null;
    try {
      data = JSON.parse(text);
    } catch {
      // non-json response
    }

    if (!res.ok || !data) {
      console.error(`  GAGAL (HTTP ${res.status}): ${data?.error || text.slice(0, 160)}`);
      failed = true;
    } else {
      const serverMs = data.serverTime ? Date.parse(data.serverTime) : NaN;
      const driftSec = Number.isFinite(serverMs) ? Math.round((Date.now() - serverMs) / 1000) : null;
      console.log(`  OK (HTTP ${res.status})`);
      console.log(`  - active          : ${data.active}`);
      console.log(`  - pendingCount    : ${data.pendingCount}`);
      console.log(`  - pendingAmounts  : ${Array.isArray(data.pendingAmounts) ? data.pendingAmounts.length : 0}`);
      console.log(`  - oldestCreatedAt : ${data.oldestCreatedAt ?? "-"}`);
      console.log(`  - serverTime      : ${data.serverTime ?? "-"}${driftSec !== null ? ` (selisih jam ${driftSec}s)` : ""}`);
      if (driftSec !== null && Math.abs(driftSec) > 120) {
        console.warn("  PERINGATAN: Selisih jam VPS vs Gateway > 120 detik! Sinkronkan NTP agar signature tidak ditolak.");
      }
    }
  } catch (err) {
    console.error(`  GAGAL: ${err.message}`);
    failed = true;
  }
}

// 2. Test GoBiz Auth & Merchant Discovery
console.log("\n[2/3] Menguji autentikasi GoBiz & deteksi Merchant ID...");
const client = new GoBizClient();
let authOk = false;
try {
  const token = await client.ensureAuthenticated();
  const merchant = await client.ensureMerchantId();
  authOk = true;
  console.log("  OK");
  console.log(`  - accessToken  : ${maskSecret(token)}`);
  console.log(`  - refreshToken : ${client.refreshToken ? maskSecret(client.refreshToken) : "(tidak ada)"}`);
  console.log(`  - expiresAt    : ${client.expiresAt ?? "(tidak diketahui)"}`);
  console.log(`  - merchantId   : ${merchant.merchantId}${merchant.merchantName ? ` (${merchant.merchantName})` : ""}`);
  console.log(`  - sessionFile  : ${client.sessionPath}`);
  console.log(`  - curlLoginMode: ${client.useCurlLogin}`);
} catch (err) {
  console.error(`  GAGAL: ${err.message}`);
  failed = true;
}

// 3. Test Fetch Settled QRIS Mutations (6 hours)
console.log("\n[3/3] Mengambil mutasi QRIS/GoPay SETTLEMENT 6 jam terakhir...");
if (!authOk) {
  console.log("  DILEWATI (autentikasi GoBiz gagal di langkah sebelumnya).");
} else {
  try {
    const startTime = new Date(Date.now() - 6 * 60 * 60_000);
    const endTime = new Date(Date.now() + 60_000);
    const { source, mutations } = await client.fetchSettledQrisMutations({
      startTime,
      endTime,
      size: 20,
    });
    console.log(`  OK (source=${source}, ditemukan ${mutations.length} mutasi QRIS/GoPay settled)`);
    for (const m of mutations.slice(0, 3)) {
      console.log(
        `  - tx=${maskSecret(m.transactionId)} | Rp ${m.amount.toLocaleString("id-ID")} | ${m.paymentType}/${m.status} | ${m.paidAt ?? "-"} | issuer=${m.issuer ?? "-"}`,
      );
    }
  } catch (err) {
    console.error(`  GAGAL: ${err.message}`);
    failed = true;
  }
}

console.log(`\n=== Hasil: ${failed ? "ADA ERROR (lihat detail di atas)" : "SEMUA CHECK BERHASIL"} ===`);
process.exit(failed ? 1 : 0);

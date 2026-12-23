import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import {
  GoBizAuthError,
  GoBizClient,
  maskEmail,
  maskPhone,
  normalizePhoneNumber,
} from "../gobiz-client.mjs";
import { createRequestHandler } from "../index.mjs";

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

const TEST_SECRET = "test-webhook-secret-xyz-123456";
const FAKE_OTP_TOKEN = "otp-tok-SUPER-SECRET-987654";
const FAKE_OTP_CODE = "482913";
const FAKE_ACCESS_TOKEN = "eyJhbGciOiJIUzI1NiJ9.FAKE_ACCESS_TOKEN_SECRET.sig123";
const FAKE_REFRESH_TOKEN = "rt_FAKE_REFRESH_TOKEN_SECRET_abc456";
const EXISTING_ACCESS_TOKEN = "eyJhbGciOiJIUzI1NiJ9.EXISTING_VALID_TOKEN.sig999";
const EXISTING_REFRESH_TOKEN = "rt_EXISTING_VALID_REFRESH_xyz999";

let tempDir;
let seq = 0;

function nextSessionPath(name = "session") {
  seq += 1;
  return path.join(tempDir, `${name}-${seq}.json`);
}

function createSilentLogger() {
  const entries = { info: [], warn: [], error: [] };
  return {
    entries,
    info: (msg) => entries.info.push(String(msg)),
    warn: (msg) => entries.warn.push(String(msg)),
    error: (msg) => entries.error.push(String(msg)),
  };
}

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function assertNoSecretsInText(text, secrets, context = "output") {
  for (const secret of secrets) {
    assert.equal(
      text.includes(secret),
      false,
      `Expected ${context} not to contain raw secret "${secret}"`,
    );
  }
}

async function startTestServer(handler) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;
  return {
    baseUrl,
    close: () => new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

async function httpJson(url, { method = "GET", headers = {}, body = undefined } = {}) {
  const init = { method, headers: { ...headers } };
  if (body !== undefined) {
    if (typeof body === "string") {
      init.body = body;
    } else {
      init.headers["Content-Type"] ??= "application/json";
      init.body = JSON.stringify(body);
    }
  }
  const res = await fetch(url, init);
  const raw = await res.text();
  let json = null;
  try {
    json = JSON.parse(raw);
  } catch {
    // non-json response
  }
  return { status: res.status, raw, json };
}

before(async () => {
  tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "gobiz-agent-test-"));
});

describe("GoBiz OTP Auth helpers", () => {
  it("normalizes Indonesian phone formats", () => {
    assert.deepEqual(normalizePhoneNumber("081234567890"), {
      countryCode: "+62",
      phoneNumber: "81234567890",
    });
    assert.deepEqual(normalizePhoneNumber("+6281234567890"), {
      countryCode: "+62",
      phoneNumber: "81234567890",
    });
    assert.deepEqual(normalizePhoneNumber("6281234567890"), {
      countryCode: "+62",
      phoneNumber: "81234567890",
    });
    assert.deepEqual(normalizePhoneNumber("81234567890"), {
      countryCode: "+62",
      phoneNumber: "81234567890",
    });
    assert.deepEqual(normalizePhoneNumber("+62 812-3456-(7890)."), {
      countryCode: "+62",
      phoneNumber: "81234567890",
    });
    assert.deepEqual(normalizePhoneNumber("00812 3456 789"), {
      countryCode: "+62",
      phoneNumber: "8123456789",
    });
  });

  it("supports custom countryCode", () => {
    assert.deepEqual(normalizePhoneNumber("+65 9123-4567", "+65"), {
      countryCode: "+65",
      phoneNumber: "91234567",
    });
    assert.deepEqual(normalizePhoneNumber("60123456789", "60"), {
      countryCode: "+60",
      phoneNumber: "123456789",
    });
    assert.deepEqual(normalizePhoneNumber("0123456789", "60"), {
      countryCode: "+60",
      phoneNumber: "123456789",
    });
  });

  it("throws GoBizAuthError(400) for invalid phone numbers or country codes", () => {
    const invalidCases = [
      ["", "+62"],
      ["12345", "+62"],
      ["0812abc67890", "+62"],
      ["08123456789012345678", "+62"],
      ["081234567890", "+"],
      ["081234567890", "+12345"],
      ["081234567890", "id"],
    ];
    for (const [phone, cc] of invalidCases) {
      assert.throws(
        () => normalizePhoneNumber(phone, cc),
        (err) => {
          assert.ok(err instanceof GoBizAuthError);
          assert.equal(err.statusCode, 400);
          assert.equal(err.code, "invalid_phone");
          return true;
        },
        `Expected error for phone="${phone}", countryCode="${cc}"`,
      );
    }
  });

  it("masks phone numbers safely including short values", () => {
    const masked = maskPhone("+62", "8123456789");
    assert.equal(masked, "+62812****89");

    const shortMasked = maskPhone("+62", "1234");
    assert.ok(typeof shortMasked === "string" && shortMasked.includes("+62"));
    assert.equal(shortMasked.includes("1234"), false);
  });

  it("masks email addresses safely including short local parts", () => {
    const masked = maskEmail("merchant@example.com");
    assert.ok(masked.endsWith("@example.com"));
    assert.ok(masked.startsWith("me"));
    assert.ok(masked.includes("***"));
    assert.equal(masked.includes("merchant"), false);

    const short1 = maskEmail("a@example.com");
    assert.ok(short1.endsWith("@example.com"));
    assert.ok(short1.includes("***"));

    const short2 = maskEmail("ab@example.com");
    assert.ok(short2.endsWith("@example.com"));
    assert.ok(short2.includes("***"));

    const invalid = maskEmail("not-an-email");
    assert.ok(typeof invalid === "string");
  });
});

describe("GoBizClient.requestOtp", () => {
  it("sends normalized phone payload and extracts nested otp_token without logging it", async () => {
    const calls = [];
    const logger = createSilentLogger();
    const client = new GoBizClient({
      sessionPath: nextSessionPath("req-phone"),
      logger,
      postAuthEndpoint: async (url, headers, body) => {
        calls.push({ url, headers, body });
        return {
          status: 200,
          ok: true,
          rawBody: "",
          data: {
            data: {
              otp_token: FAKE_OTP_TOKEN,
              otp_expires_in: 180,
              otp_length: 6,
              channel: "whatsapp",
            },
          },
        };
      },
    });

    const result = await client.requestOtp({ phone: "0812-3456-7890" });
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, "https://api.gobiz.co.id/goid/login/request");
    assert.deepEqual(calls[0].body, {
      client_id: "go-biz-web-new",
      phone_number: "81234567890",
      country_code: "+62",
    });
    assert.ok(calls[0].headers["x-uniqueid"]);

    assert.equal(result.channel, "phone");
    assert.equal(result.target, "+62812****90");
    assert.equal(result.otpLength, 6);
    assert.equal(result.deliveryChannel, "whatsapp");
    assert.ok(result.challengeId);
    assert.ok(Date.parse(result.expiresAt) > Date.now());
    assert.equal("otpToken" in result, false);
    assert.equal("otp_token" in result, false);
    assert.equal(client.getPendingOtpCount(), 1);
    assert.equal(client.getAuthSnapshot().pendingOtpChallenges, 1);

    assertNoSecretsInText(JSON.stringify(result), [FAKE_OTP_TOKEN], "requestOtp result");
    assertNoSecretsInText(JSON.stringify(logger.entries), [FAKE_OTP_TOKEN], "requestOtp logs");
  });

  it("sends email payload and extracts top-level otp_token", async () => {
    const calls = [];
    const client = new GoBizClient({
      sessionPath: nextSessionPath("req-email"),
      logger: createSilentLogger(),
      postAuthEndpoint: async (url, headers, body) => {
        calls.push({ url, headers, body });
        return {
          status: 200,
          ok: true,
          rawBody: "",
          data: {
            otp_token: FAKE_OTP_TOKEN,
          },
        };
      },
    });

    const result = await client.requestOtp({ email: "owner@warung.id" });
    assert.deepEqual(calls[0].body, {
      email: "owner@warung.id",
      client_id: "go-biz-web-new",
    });
    assert.equal(result.channel, "email");
    assert.equal(result.deliveryChannel, "email");
    assert.ok(result.target.endsWith("@warung.id"));
    assert.equal(result.target.includes("owner"), false);
    assert.equal(client.getPendingOtpCount(), 1);
  });

  it("enforces cooldown with 429 and retryAfterSec", async () => {
    const client = new GoBizClient({
      sessionPath: nextSessionPath("req-cooldown"),
      logger: createSilentLogger(),
      otpCooldownMs: 15_000,
      postAuthEndpoint: async () => ({
        status: 200,
        ok: true,
        rawBody: "",
        data: { data: { otp_token: FAKE_OTP_TOKEN } },
      }),
    });

    await client.requestOtp({ phone: "081234567890" });
    await assert.rejects(
      () => client.requestOtp({ phone: "081234567890" }),
      (err) => {
        assert.ok(err instanceof GoBizAuthError);
        assert.equal(err.statusCode, 429);
        assert.equal(err.code, "otp_cooldown");
        assert.ok(Number.isInteger(err.retryAfterSec) && err.retryAfterSec >= 1);
        return true;
      },
    );
  });

  it("rejects invalid or missing identifiers with 400", async () => {
    const client = new GoBizClient({
      sessionPath: nextSessionPath("req-invalid"),
      logger: createSilentLogger(),
      postAuthEndpoint: async () => {
        throw new Error("Should not call upstream");
      },
    });

    await assert.rejects(
      () => client.requestOtp({}),
      (err) => err instanceof GoBizAuthError && err.statusCode === 400 && err.code === "missing_identifier",
    );
    await assert.rejects(
      () => client.requestOtp({ channel: "email", email: "bad-email" }),
      (err) => err instanceof GoBizAuthError && err.statusCode === 400 && err.code === "invalid_email",
    );
    await assert.rejects(
      () => client.requestOtp({ channel: "phone", phone: "12" }),
      (err) => err instanceof GoBizAuthError && err.statusCode === 400 && err.code === "invalid_phone",
    );
  });

  it("preserves upstream 4xx status codes and maps 500 to 502", async () => {
    for (const upstreamStatus of [400, 401, 403, 429]) {
      const client = new GoBizClient({
        sessionPath: nextSessionPath(`req-err-${upstreamStatus}`),
        logger: createSilentLogger(),
        postAuthEndpoint: async () => ({
          status: upstreamStatus,
          ok: false,
          rawBody: "",
          data: { errors: [{ message: `Upstream error ${upstreamStatus}` }] },
        }),
      });
      await assert.rejects(
        () => client.requestOtp({ phone: "081234567890" }),
        (err) =>
          err instanceof GoBizAuthError &&
          err.statusCode === upstreamStatus &&
          err.code === "otp_request_failed",
      );
    }

    const client500 = new GoBizClient({
      sessionPath: nextSessionPath("req-err-500"),
      logger: createSilentLogger(),
      postAuthEndpoint: async () => ({
        status: 500,
        ok: false,
        rawBody: "",
        data: { message: "Internal error" },
      }),
    });
    await assert.rejects(
      () => client500.requestOtp({ phone: "081234567890" }),
      (err) => err instanceof GoBizAuthError && err.statusCode === 502 && err.code === "otp_request_failed",
    );
  });
});

describe("GoBizClient.verifyOtp", () => {
  it("reuses x-uniqueid, sends exact grant_type=otp payload, discovers merchant, and persists merchantName", async () => {
    const authCalls = [];
    const fetchCalls = [];
    const sessionPath = nextSessionPath("verify-ok");
    const logger = createSilentLogger();

    const client = new GoBizClient({
      sessionPath,
      logger,
      postAuthEndpoint: async (url, headers, body) => {
        authCalls.push({ url, headers, body });
        if (url.endsWith("/goid/login/request")) {
          return {
            status: 200,
            ok: true,
            rawBody: "",
            data: { data: { otp_token: FAKE_OTP_TOKEN } },
          };
        }
        return {
          status: 200,
          ok: true,
          rawBody: "",
          data: {
            access_token: FAKE_ACCESS_TOKEN,
            refresh_token: FAKE_REFRESH_TOKEN,
            expires_in: 3600,
          },
        };
      },
      fetchImpl: async (url, init) => {
        fetchCalls.push({ url, init });
        return jsonResponse({
          hits: [{ id: "M-OTP-123", merchant_name: "Warung OTP Test" }],
        });
      },
    });

    const req = await client.requestOtp({ phone: "081234567890" });
    const snapshot = await client.verifyOtp({ challengeId: req.challengeId, otp: FAKE_OTP_CODE });

    assert.equal(authCalls.length, 2);
    assert.equal(authCalls[1].url, "https://api.gobiz.co.id/goid/token");
    assert.equal(
      authCalls[1].headers["x-uniqueid"],
      authCalls[0].headers["x-uniqueid"],
      "verifyOtp must reuse the exact x-uniqueid header from requestOtp",
    );
    assert.deepEqual(authCalls[1].body, {
      client_id: "go-biz-web-new",
      grant_type: "otp",
      data: { otp: FAKE_OTP_CODE, otp_token: FAKE_OTP_TOKEN },
    });

    assert.equal(fetchCalls.length, 1);
    assert.equal(fetchCalls[0].url, "https://api.gobiz.co.id/v1/merchants/search");

    assert.equal(snapshot.authState, "authenticated");
    assert.equal(snapshot.authMethod, "otp_phone");
    assert.equal(snapshot.merchantId, "M-OTP-123");
    assert.equal(snapshot.merchantName, "Warung OTP Test");
    assert.equal(snapshot.hasAccessToken, true);
    assert.equal(snapshot.hasRefreshToken, true);
    assert.equal(snapshot.pendingOtpChallenges, 0);
    assert.equal(snapshot.merchantWarning, undefined);

    const disk = JSON.parse(await fs.readFile(sessionPath, "utf8"));
    assert.equal(disk.accessToken, FAKE_ACCESS_TOKEN);
    assert.equal(disk.refreshToken, FAKE_REFRESH_TOKEN);
    assert.equal(disk.merchantId, "M-OTP-123");
    assert.equal(disk.merchantName, "Warung OTP Test");

    assertNoSecretsInText(
      JSON.stringify(snapshot),
      [FAKE_ACCESS_TOKEN, FAKE_REFRESH_TOKEN, FAKE_OTP_TOKEN, FAKE_OTP_CODE],
      "verifyOtp snapshot",
    );
    assertNoSecretsInText(
      JSON.stringify(logger.entries),
      [FAKE_ACCESS_TOKEN, FAKE_REFRESH_TOKEN, FAKE_OTP_TOKEN, FAKE_OTP_CODE],
      "verifyOtp logs",
    );
  });

  it("attaches merchantWarning non-fatally when merchant discovery fails", async () => {
    const client = new GoBizClient({
      sessionPath: nextSessionPath("verify-merchant-warn"),
      logger: createSilentLogger(),
      postAuthEndpoint: async (url) => {
        if (url.endsWith("/goid/login/request")) {
          return { status: 200, ok: true, rawBody: "", data: { otp_token: FAKE_OTP_TOKEN } };
        }
        return {
          status: 200,
          ok: true,
          rawBody: "",
          data: {
            access_token: FAKE_ACCESS_TOKEN,
            refresh_token: FAKE_REFRESH_TOKEN,
            expires_in: 3600,
          },
        };
      },
      fetchImpl: async () => jsonResponse({ message: "server error" }, 500),
    });

    const req = await client.requestOtp({ email: "a@b.co" });
    const snapshot = await client.verifyOtp({ challengeId: req.challengeId, otp: "123456" });
    assert.equal(snapshot.authState, "authenticated");
    assert.equal(snapshot.authMethod, "otp_email");
    assert.ok(typeof snapshot.merchantWarning === "string" && snapshot.merchantWarning.length > 0);
  });

  it("rejects expired challenges", async () => {
    const client = new GoBizClient({
      sessionPath: nextSessionPath("verify-expired"),
      logger: createSilentLogger(),
      otpTtlMs: 1_000,
      postAuthEndpoint: async () => ({
        status: 200,
        ok: true,
        rawBody: "",
        data: { otp_token: FAKE_OTP_TOKEN },
      }),
    });

    const req = await client.requestOtp({ phone: "081234567890" });
    // Expire challenge deterministically without sleeping
    const challenge = client._otpChallenges.get(req.challengeId);
    challenge.expiresAtMs = Date.now() - 1;

    await assert.rejects(
      () => client.verifyOtp({ challengeId: req.challengeId, otp: "123456" }),
      (err) => err instanceof GoBizAuthError && err.statusCode === 400 && err.code === "otp_expired",
    );
    assert.equal(client.getPendingOtpCount(), 0);
  });

  it("deletes challenge after 5 failed attempts (lockout)", async () => {
    const client = new GoBizClient({
      sessionPath: nextSessionPath("verify-lockout"),
      logger: createSilentLogger(),
      postAuthEndpoint: async (url) => {
        if (url.endsWith("/goid/login/request")) {
          return { status: 200, ok: true, rawBody: "", data: { otp_token: FAKE_OTP_TOKEN } };
        }
        return {
          status: 400,
          ok: false,
          rawBody: "",
          data: { errors: [{ message: "OTP salah" }] },
        };
      },
    });

    const req = await client.requestOtp({ phone: "081234567890" });
    for (let i = 1; i <= 4; i++) {
      await assert.rejects(
        () => client.verifyOtp({ challengeId: req.challengeId, otp: "000000" }),
        (err) => err instanceof GoBizAuthError && err.statusCode === 400 && err.code === "otp_verify_failed",
      );
      assert.equal(client.getPendingOtpCount(), 1, `Challenge should remain after attempt ${i}`);
    }

    await assert.rejects(
      () => client.verifyOtp({ challengeId: req.challengeId, otp: "000000" }),
      (err) => err instanceof GoBizAuthError && err.statusCode === 400 && err.code === "otp_verify_failed",
    );
    assert.equal(client.getPendingOtpCount(), 0, "Challenge must be deleted on 5th failed attempt");

    await assert.rejects(
      () => client.verifyOtp({ challengeId: req.challengeId, otp: "000000" }),
      (err) => err instanceof GoBizAuthError && err.statusCode === 400 && err.code === "otp_expired",
    );
  });

  it("preserves an existing valid session on failed OTP verify", async () => {
    const sessionPath = nextSessionPath("verify-preserve");
    await fs.writeFile(
      sessionPath,
      JSON.stringify({
        accessToken: EXISTING_ACCESS_TOKEN,
        refreshToken: EXISTING_REFRESH_TOKEN,
        expiresAt: new Date(Date.now() + 3600_000).toISOString(),
        merchantId: "M-KEEP",
        merchantName: "Existing Merchant",
      }),
    );

    const client = new GoBizClient({
      sessionPath,
      logger: createSilentLogger(),
      postAuthEndpoint: async (url) => {
        if (url.endsWith("/goid/login/request")) {
          return { status: 200, ok: true, rawBody: "", data: { otp_token: FAKE_OTP_TOKEN } };
        }
        return {
          status: 401,
          ok: false,
          rawBody: "",
          data: { errors: [{ message: "OTP invalid" }] },
        };
      },
    });

    await client.loadSession();
    assert.equal(client.authState, "authenticated");

    const req = await client.requestOtp({ phone: "081234567890" });
    await assert.rejects(
      () => client.verifyOtp({ challengeId: req.challengeId, otp: "111111" }),
      (err) => err instanceof GoBizAuthError && err.statusCode === 401,
    );

    assert.equal(client.accessToken, EXISTING_ACCESS_TOKEN);
    assert.equal(client.refreshToken, EXISTING_REFRESH_TOKEN);
    assert.equal(client.merchantId, "M-KEEP");
    assert.equal(client.merchantName, "Existing Merchant");
    assert.equal(client.authState, "authenticated");

    const disk = JSON.parse(await fs.readFile(sessionPath, "utf8"));
    assert.equal(disk.accessToken, EXISTING_ACCESS_TOKEN);
  });

  it("rejects invalid OTP format and requires challengeId when multiple challenges exist", async () => {
    const client = new GoBizClient({
      sessionPath: nextSessionPath("verify-multi"),
      logger: createSilentLogger(),
      otpCooldownMs: 0,
      postAuthEndpoint: async () => ({
        status: 200,
        ok: true,
        rawBody: "",
        data: { otp_token: FAKE_OTP_TOKEN },
      }),
    });

    await assert.rejects(
      () => client.verifyOtp({ otp: "12ab" }),
      (err) => err instanceof GoBizAuthError && err.statusCode === 400 && err.code === "invalid_otp",
    );

    await client.requestOtp({ phone: "081234567890" });
    await client.requestOtp({ email: "second@warung.id" });

    await assert.rejects(
      () => client.verifyOtp({ otp: "123456" }),
      (err) => err instanceof GoBizAuthError && err.statusCode === 400 && err.code === "challenge_id_required",
    );
  });
});

describe("GoBizClient.importSessionTokens", () => {
  it("verifies token live, persists tokens & merchant info, and preserves seenIds/envCredentialsHash", async () => {
    const sessionPath = nextSessionPath("import-ok");
    await fs.writeFile(
      sessionPath,
      JSON.stringify({
        seenIds: ["tx-1", "tx-2"],
        envCredentialsHash: "deadbeef12345678",
      }),
    );

    const fetchCalls = [];
    const client = new GoBizClient({
      sessionPath,
      logger: createSilentLogger(),
      fetchImpl: async (url, init) => {
        fetchCalls.push({ url, init });
        return jsonResponse({
          merchants: [{ id: "M-IMP-1", merchant_name: "Imported Shop" }],
        });
      },
    });

    const expIso = new Date(Date.now() + 7200_000).toISOString();
    const snapshot = await client.importSessionTokens({
      accessToken: FAKE_ACCESS_TOKEN,
      refreshToken: FAKE_REFRESH_TOKEN,
      expiresAt: expIso,
    });

    assert.equal(fetchCalls.length, 1);
    assert.equal(fetchCalls[0].url, "https://api.gobiz.co.id/v1/merchants/search");
    assert.equal(fetchCalls[0].init.headers.Authorization, `Bearer ${FAKE_ACCESS_TOKEN}`);

    assert.equal(snapshot.authState, "authenticated");
    assert.equal(snapshot.authMethod, "manual_token");
    assert.equal(snapshot.merchantId, "M-IMP-1");
    assert.equal(snapshot.merchantName, "Imported Shop");
    assert.equal(snapshot.hasAccessToken, true);
    assert.equal(snapshot.hasRefreshToken, true);
    assert.equal(snapshot.tokenExpiresAt, expIso);

    const disk = JSON.parse(await fs.readFile(sessionPath, "utf8"));
    assert.equal(disk.accessToken, FAKE_ACCESS_TOKEN);
    assert.equal(disk.refreshToken, FAKE_REFRESH_TOKEN);
    assert.deepEqual(disk.seenIds, ["tx-1", "tx-2"]);
    assert.equal(disk.envCredentialsHash, "deadbeef12345678");
    assert.equal(disk.merchantId, "M-IMP-1");
    assert.equal(disk.merchantName, "Imported Shop");
  });

  it("does not mutate memory or disk when live verification fails", async () => {
    const sessionPath = nextSessionPath("import-fail");
    const originalDisk = {
      accessToken: EXISTING_ACCESS_TOKEN,
      refreshToken: EXISTING_REFRESH_TOKEN,
      expiresAt: new Date(Date.now() + 3600_000).toISOString(),
      merchantId: "M-ORIG",
      merchantName: "Original Shop",
      seenIds: ["tx-keep"],
    };
    await fs.writeFile(sessionPath, JSON.stringify(originalDisk));

    const client = new GoBizClient({
      sessionPath,
      logger: createSilentLogger(),
      fetchImpl: async () => jsonResponse({ message: "Unauthorized" }, 401),
    });
    await client.loadSession();

    await assert.rejects(
      () => client.importSessionTokens({ accessToken: "bad-token-123" }),
      (err) => err instanceof GoBizAuthError && err.statusCode === 401 && err.code === "invalid_token",
    );

    assert.equal(client.accessToken, EXISTING_ACCESS_TOKEN);
    assert.equal(client.refreshToken, EXISTING_REFRESH_TOKEN);
    assert.equal(client.merchantId, "M-ORIG");
    assert.equal(client.merchantName, "Original Shop");

    const diskAfter = JSON.parse(await fs.readFile(sessionPath, "utf8"));
    assert.deepEqual(diskAfter, originalDisk);
  });

  it("skips live check when verify: false and rejects missing accessToken", async () => {
    let called = false;
    const client = new GoBizClient({
      sessionPath: nextSessionPath("import-skip"),
      logger: createSilentLogger(),
      fetchImpl: async () => {
        called = true;
        return jsonResponse({}, 500);
      },
    });

    await assert.rejects(
      () => client.importSessionTokens({ accessToken: "   " }),
      (err) => err instanceof GoBizAuthError && err.statusCode === 400 && err.code === "missing_access_token",
    );

    const snapshot = await client.importSessionTokens({
      accessToken: FAKE_ACCESS_TOKEN,
      merchantId: "M-MANUAL",
      verify: false,
    });
    assert.equal(called, false);
    assert.equal(snapshot.authState, "authenticated");
    assert.equal(snapshot.merchantId, "M-MANUAL");
    assert.equal(snapshot.hasAccessToken, true);
    assert.equal(snapshot.hasRefreshToken, false);
  });
});

describe("GoBizClient.clearSession", () => {
  it("clears auth fields, preserves seenIds, and sends DELETE /goid/token when revokeRemote=true", async () => {
    const sessionPath = nextSessionPath("clear-session");
    await fs.writeFile(
      sessionPath,
      JSON.stringify({
        accessToken: FAKE_ACCESS_TOKEN,
        refreshToken: FAKE_REFRESH_TOKEN,
        expiresAt: new Date(Date.now() + 3600_000).toISOString(),
        merchantId: "M-1",
        merchantName: "Shop 1",
        seenIds: ["tx-a", "tx-b"],
      }),
    );

    const fetchCalls = [];
    const client = new GoBizClient({
      sessionPath,
      logger: createSilentLogger(),
      fetchImpl: async (url, init) => {
        fetchCalls.push({ url, init });
        return jsonResponse({ ok: true });
      },
    });

    const snapshot = await client.clearSession({ revokeRemote: true });
    assert.equal(fetchCalls.length, 1);
    assert.equal(fetchCalls[0].url, "https://api.gobiz.co.id/goid/token");
    assert.equal(fetchCalls[0].init.method, "DELETE");
    assert.equal(fetchCalls[0].init.headers.Authorization, `Bearer ${FAKE_ACCESS_TOKEN}`);
    assert.deepEqual(JSON.parse(fetchCalls[0].init.body), { client_id: "go-biz-web-new" });

    assert.equal(snapshot.authState, "logged_out");
    assert.equal(snapshot.authMethod, null);
    assert.equal(snapshot.hasAccessToken, false);
    assert.equal(snapshot.hasRefreshToken, false);
    assert.equal(snapshot.merchantId, null);
    assert.equal(snapshot.merchantName, null);
    assert.equal(snapshot.pendingOtpChallenges, 0);

    const disk = JSON.parse(await fs.readFile(sessionPath, "utf8"));
    assert.equal(disk.accessToken, null);
    assert.equal(disk.refreshToken, null);
    assert.equal(disk.expiresAt, null);
    assert.equal(disk.merchantName, null);
    assert.deepEqual(disk.seenIds, ["tx-a", "tx-b"]);
  });

  it("ignores network errors during remote revoke and still clears local session", async () => {
    const sessionPath = nextSessionPath("clear-net-err");
    await fs.writeFile(
      sessionPath,
      JSON.stringify({
        accessToken: FAKE_ACCESS_TOKEN,
        refreshToken: FAKE_REFRESH_TOKEN,
        seenIds: ["tx-keep"],
      }),
    );

    const client = new GoBizClient({
      sessionPath,
      logger: createSilentLogger(),
      fetchImpl: async () => {
        throw new Error("network down");
      },
    });

    const snapshot = await client.clearSession({ revokeRemote: true });
    assert.equal(snapshot.authState, "logged_out");
    assert.equal(snapshot.hasAccessToken, false);
    const disk = JSON.parse(await fs.readFile(sessionPath, "utf8"));
    assert.deepEqual(disk.seenIds, ["tx-keep"]);
  });
});

describe("HTTP /auth/* integration", () => {
  it("requires valid secret on all 4 /auth/* routes", async () => {
    const client = new GoBizClient({
      sessionPath: nextSessionPath("http-401"),
      logger: createSilentLogger(),
    });
    const srv = await startTestServer(
      createRequestHandler({
        client,
        webhookSecret: TEST_SECRET,
        getState: () => ({
          active: false,
          pendingCount: 0,
          lastSuccessAtMs: Date.now(),
          consecutiveErrors: 0,
          consecutiveAuthErrors: 0,
          startedAtMs: Date.now(),
          idleMaxIntervalMs: 60_000,
        }),
        logger: createSilentLogger(),
      }),
    );

    try {
      const routes = [
        "/auth/otp/request",
        "/auth/otp/verify",
        "/auth/session",
        "/auth/logout",
      ];
      for (const route of routes) {
        const noAuth = await httpJson(`${srv.baseUrl}${route}`, { method: "POST", body: {} });
        assert.equal(noAuth.status, 401, `Expected 401 without auth on ${route}`);

        const badHeader = await httpJson(`${srv.baseUrl}${route}`, {
          method: "POST",
          headers: { "X-Gobiz-Secret": "wrong-secret" },
          body: {},
        });
        assert.equal(badHeader.status, 401, `Expected 401 with bad X-Gobiz-Secret on ${route}`);

        const badBearer = await httpJson(`${srv.baseUrl}${route}`, {
          method: "POST",
          headers: { Authorization: "Bearer wrong-secret" },
          body: {},
        });
        assert.equal(badBearer.status, 401, `Expected 401 with bad Bearer token on ${route}`);
      }
    } finally {
      await srv.close();
    }
  });

  it("handles full OTP flow, GET /status, session import, logout with empty body, onAuthSuccess, and zero secret leaks", async () => {
    const logger = createSilentLogger();
    const authEvents = [];
    let consecutiveAuthErrors = 2;

    const client = new GoBizClient({
      sessionPath: nextSessionPath("http-flow"),
      logger,
      otpCooldownMs: 0,
      postAuthEndpoint: async (url) => {
        if (url.endsWith("/goid/login/request")) {
          return {
            status: 200,
            ok: true,
            rawBody: "",
            data: { data: { otp_token: FAKE_OTP_TOKEN, otp_length: 6, channel: "whatsapp" } },
          };
        }
        return {
          status: 200,
          ok: true,
          rawBody: "",
          data: {
            access_token: FAKE_ACCESS_TOKEN,
            refresh_token: FAKE_REFRESH_TOKEN,
            expires_in: 3600,
          },
        };
      },
      fetchImpl: async (url, init) => {
        if (url.endsWith("/v1/merchants/search")) {
          const auth = init.headers.Authorization;
          if (auth === "Bearer invalid-tok") {
            return jsonResponse({ message: "Unauthorized" }, 401);
          }
          return jsonResponse({
            hits: [{ id: "M-HTTP-1", merchant_name: "HTTP Warung" }],
          });
        }
        return jsonResponse({ ok: true });
      },
    });

    const srv = await startTestServer(
      createRequestHandler({
        client,
        webhookSecret: TEST_SECRET,
        getState: () => ({
          active: false,
          pendingCount: 0,
          lastSuccessAtMs: Date.now(),
          consecutiveErrors: 0,
          consecutiveAuthErrors,
          startedAtMs: Date.now(),
          idleMaxIntervalMs: 60_000,
        }),
        onAuthSuccess: (reason) => {
          authEvents.push(reason);
          consecutiveAuthErrors = 0;
        },
        logger,
      }),
    );

    const authHeaders = { Authorization: `Bearer ${TEST_SECRET}` };
    const secretValues = [FAKE_ACCESS_TOKEN, FAKE_REFRESH_TOKEN, FAKE_OTP_TOKEN, FAKE_OTP_CODE];

    try {
      // 1. OTP request
      const reqRes = await httpJson(`${srv.baseUrl}/auth/otp/request`, {
        method: "POST",
        headers: authHeaders,
        body: { phone: "081234567890" },
      });
      assert.equal(reqRes.status, 200);
      assert.equal(reqRes.json.ok, true);
      assert.ok(reqRes.json.challengeId);
      assertNoSecretsInText(reqRes.raw, secretValues, "POST /auth/otp/request");

      // 2. OTP verify
      const verRes = await httpJson(`${srv.baseUrl}/auth/otp/verify`, {
        method: "POST",
        headers: { "X-Gobiz-Secret": TEST_SECRET },
        body: { challengeId: reqRes.json.challengeId, otp: FAKE_OTP_CODE },
      });
      assert.equal(verRes.status, 200);
      assert.equal(verRes.json.ok, true);
      assert.equal(verRes.json.authenticated, true);
      assert.equal(verRes.json.authState, "authenticated");
      assert.equal(verRes.json.hasAccessToken, true);
      assert.equal(verRes.json.hasRefreshToken, true);
      assert.equal(verRes.json.pendingOtpChallenges, 0);
      assert.deepEqual(authEvents, ["otp_login_success"]);
      assert.equal(consecutiveAuthErrors, 0);
      assertNoSecretsInText(verRes.raw, secretValues, "POST /auth/otp/verify");

      // 3. GET /status
      const statusRes = await httpJson(`${srv.baseUrl}/status`, { headers: authHeaders });
      assert.equal(statusRes.status, 200);
      assert.equal(statusRes.json.authState, "authenticated");
      assert.equal(statusRes.json.hasAccessToken, true);
      assert.equal(statusRes.json.hasRefreshToken, true);
      assert.equal(statusRes.json.pendingOtpChallenges, 0);
      assert.equal(statusRes.json.consecutiveAuthErrors, 0);
      assertNoSecretsInText(statusRes.raw, secretValues, "GET /status");

      // 4. POST /auth/session invalid token -> 401
      const badImp = await httpJson(`${srv.baseUrl}/auth/session`, {
        method: "POST",
        headers: authHeaders,
        body: { accessToken: "invalid-tok" },
      });
      assert.equal(badImp.status, 401);
      assert.equal(badImp.json.ok, false);
      assertNoSecretsInText(badImp.raw, ["invalid-tok"], "POST /auth/session (invalid)");

      // 5. POST /auth/session happy path
      consecutiveAuthErrors = 3;
      const goodImp = await httpJson(`${srv.baseUrl}/auth/session`, {
        method: "POST",
        headers: authHeaders,
        body: { accessToken: FAKE_ACCESS_TOKEN, refreshToken: FAKE_REFRESH_TOKEN },
      });
      assert.equal(goodImp.status, 200);
      assert.equal(goodImp.json.ok, true);
      assert.equal(goodImp.json.authenticated, true);
      assert.equal(goodImp.json.authMethod, "manual_token");
      assert.deepEqual(authEvents, ["otp_login_success", "token_imported"]);
      assert.equal(consecutiveAuthErrors, 0);
      assertNoSecretsInText(goodImp.raw, secretValues, "POST /auth/session");

      // 6. POST /auth/logout with empty body
      const logoutRes = await httpJson(`${srv.baseUrl}/auth/logout`, {
        method: "POST",
        headers: authHeaders,
      });
      assert.equal(logoutRes.status, 200);
      assert.equal(logoutRes.json.ok, true);
      assert.equal(logoutRes.json.authState, "logged_out");
      assert.equal(logoutRes.json.hasAccessToken, false);
      assert.equal(logoutRes.json.hasRefreshToken, false);

      // 7. Logs never leaked any raw secrets
      assertNoSecretsInText(JSON.stringify(logger.entries), secretValues, "HTTP server logs");
    } finally {
      await srv.close();
    }
  });

  it("returns 400 for invalid JSON body on OTP/session endpoints and 429 on cooldown", async () => {
    const client = new GoBizClient({
      sessionPath: nextSessionPath("http-errors"),
      logger: createSilentLogger(),
      otpCooldownMs: 30_000,
      postAuthEndpoint: async () => ({
        status: 200,
        ok: true,
        rawBody: "",
        data: { otp_token: FAKE_OTP_TOKEN },
      }),
    });
    const srv = await startTestServer(
      createRequestHandler({
        client,
        webhookSecret: TEST_SECRET,
        getState: () => ({
          active: false,
          pendingCount: 0,
          lastSuccessAtMs: Date.now(),
          consecutiveErrors: 0,
          consecutiveAuthErrors: 0,
          startedAtMs: Date.now(),
          idleMaxIntervalMs: 60_000,
        }),
        logger: createSilentLogger(),
      }),
    );

    const headers = { "X-Gobiz-Secret": TEST_SECRET, "Content-Type": "application/json" };
    try {
      for (const route of ["/auth/otp/request", "/auth/otp/verify", "/auth/session"]) {
        const res = await httpJson(`${srv.baseUrl}${route}`, {
          method: "POST",
          headers,
          body: "{not-json",
        });
        assert.equal(res.status, 400, `Expected 400 on invalid JSON for ${route}`);
        assert.equal(res.json.ok, false);
      }

      const first = await httpJson(`${srv.baseUrl}/auth/otp/request`, {
        method: "POST",
        headers,
        body: { phone: "081234567890" },
      });
      assert.equal(first.status, 200);

      const second = await httpJson(`${srv.baseUrl}/auth/otp/request`, {
        method: "POST",
        headers,
        body: { phone: "081234567890" },
      });
      assert.equal(second.status, 429);
      assert.equal(second.json.ok, false);
      assert.equal(second.json.code, "otp_cooldown");
      assert.ok(Number.isInteger(second.json.retryAfterSec) && second.json.retryAfterSec >= 1);
    } finally {
      await srv.close();
    }
  });

  it("allows importing index.mjs without GATEWAY_BASE_URL or GOBIZ_WEBHOOK_SECRET", async () => {
    const cleanEnv = { ...process.env };
    delete cleanEnv.GATEWAY_BASE_URL;
    delete cleanEnv.GOBIZ_WEBHOOK_SECRET;

    const { stdout } = await execFileAsync(
      process.execPath,
      [
        "--input-type=module",
        "-e",
        'import { createRequestHandler } from "./index.mjs"; console.log(typeof createRequestHandler);',
      ],
      { cwd: REPO_ROOT, env: cleanEnv },
    );
    assert.equal(stdout.trim(), "function");
  });
});

after(async () => {
  if (tempDir) {
    await fs.rm(tempDir, { recursive: true, force: true });
  }
});

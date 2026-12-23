# GoBiz Mini-Agent (VPS Docker + Portainer Ready)

Agent pendamping **0 dependency npm** (Node.js >= 20 ESM, `~35–50 MB RAM`) untuk memantau mutasi QRIS / GoPay Merchant **SETTLEMENT/CAPTURE** lalu mengirim webhook bertanda tangan HMAC-SHA256 ke Payment Gateway di Vercel.

## Fitur Optimasi Utama
- **Adaptive Idle + Optional Push `/wake`:** Saat tidak ada transaksi, `GET /api/webhooks/gobiz` diperlambat bertahap (`10s → 60s`). Jika kamu aktifkan Reverse Proxy `/wake` + env `GOBIZ_AGENT_WAKE_URL` di Vercel, agent langsung bangun dalam **<100ms** setiap order baru dibuat — sehingga `IDLE_MAX_INTERVAL_MS=120000` menghemat **~96% kuota Vercel**!
- **Pre-filter `pendingAmounts`:** Transaksi QRIS walk-in/offline yang nominalnya tidak ada di gateway langsung di-skip di RAM VPS (0 spam `POST` ke Vercel).
- **Piggyback state dari `POST`:** Respons `POST` sekaligus mengembalikan `{ active, pendingCount, pendingAmounts }`, sehingga hemat request `GET` tambahan.
- **Keamanan `curl -4` stdin:** Fallback `curl -4` mengirim body login lewat `stdin` (`--data-binary @-`), sehingga password/token tidak pernah muncul di argumen CLI atau log Portainer.
- **Auth circuit breaker:** Error login tidak memicu fallback Journals ganda, dan otomatis backoff `5m → 15m → 30m` agar akun/IP aman.
- **Docker Healthcheck:** Built-in `GET /healthz` langsung menampilkan status **healthy/unhealthy** di Portainer.

---

## Deploy via Docker + Portainer (Disarankan)

1. **Siapkan Stack di Portainer** (pilih **Stacks → Add stack → Repository**):
   - Repository URL: `https://github.com/danprat/gobiz-agent.git`
   - Reference: `refs/heads/main`
   - Compose path: `docker-compose.yml`
2. **Isi Environment Variables** di Portainer Stack UI:
   - `GATEWAY_BASE_URL=https://qris-payment-proxy.vercel.app`
   - `GOBIZ_WEBHOOK_SECRET=<secret yang sama dari Admin Settings → Provider → GoBiz>`
   - *(Opsional — kosongkan jika memakai Login OTP)* `GOBIZ_EMAIL` & `GOBIZ_PASSWORD`: tidak wajib diisi lagi. Jika login dilakukan via OTP (Admin UI atau CLI), token otomatis tersimpan permanen di `/data/gobiz-session.json` dan diperbarui otomatis lewat `refresh_token`.
   - *(Opsional alternatif token manual)* `GOBIZ_ACCESS_TOKEN` + `GOBIZ_REFRESH_TOKEN`.
   - *(Opsional Turbo Mode dengan Reverse Proxy `/wake`):*
     - `IDLE_MIN_INTERVAL_MS=60000`
     - `IDLE_MAX_INTERVAL_MS=120000`
3. Klik **Deploy the stack**. Container hanya makan ~35–50 MB RAM (limit `128m`) dan sesi tersimpan permanen di named volume `gobiz_agent_data` (`/data/gobiz-session.json`).

---

## Login OTP dari Admin Payment Proxy (Zero-Touch VPS)

Jika Reverse Proxy sudah mengarah ke `gobiz-agent` (port `3100`), kamu bisa langsung **login OTP GoBiz (Nomor HP WhatsApp/SMS atau Email)**, impor token manual, atau logout langsung dari **Admin Dashboard Payment Proxy → Pengaturan → Provider → GoBiz** tanpa SSH ke VPS.

- **CloudPanel:** template Reverse Proxy bawaan CloudPanel meneruskan seluruh path (termasuk `/auth/*`, `/wake`, `/status`, `/healthz`) ke upstream `127.0.0.1:3100` secara otomatis — **tidak perlu mengubah konfigurasi vhost**.
- **Caddy:** `reverse_proxy 127.0.0.1:3100` otomatis meneruskan seluruh path termasuk `/auth/*`.
- **Nginx custom:** pastikan blok `location /auth/` ditambahkan bersama `/wake`, `/status`, dan `/healthz` (lihat contoh di bawah).
- **Ganti domain reverse proxy:** jika suatu saat domain reverse proxy berubah, cukup perbarui URL-nya di **Admin Settings → Provider → GoBiz** — **tidak perlu ubah VPS, Docker, atau Vercel**.

Token sesi OTP tersimpan di `/data/gobiz-session.json` (volume persisten `gobiz_agent_data`) dan otomatis di-refresh lewat `refresh_token`, sehingga `GOBIZ_EMAIL` dan `GOBIZ_PASSWORD` boleh dikosongkan.

---

## Setup Reverse Proxy untuk Push `/wake` & `/auth/*` (Turbo Mode — Hemat ~96% Vercel)

Arahkan subdomain (mis. `https://gobiz-agent.domainmu.com`) ke `http://127.0.0.1:3100` (atau service `gobiz-agent:3100` jika Caddy/Nginx/Cloudflare Tunnel satu Docker network).

**Contoh Caddy** (otomatis meneruskan semua path termasuk `/auth/*`):
```caddy
gobiz-agent.domainmu.com {
    reverse_proxy 127.0.0.1:3100
}
```

**Contoh Nginx custom:**
```nginx
location /auth/ {
    proxy_pass http://127.0.0.1:3100/auth/;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
}
location /wake {
    proxy_pass http://127.0.0.1:3100/wake;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
}
location /status {
    proxy_pass http://127.0.0.1:3100/status;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
}
location /healthz {
    proxy_pass http://127.0.0.1:3100/healthz;
}
```

Lalu di **Admin Dashboard Payment Proxy → Pengaturan → Provider → GoBiz**, tempel URL domain reverse proxy kamu di kolom **URL Reverse Proxy VPS Agent** (tidak perlu set env di Vercel atau redeploy!):
```
https://gobiz-agent.domainmu.com
```
*(Alternatif: tetap mendukung fallback env `GOBIZ_AGENT_WAKE_URL` di Vercel jika kolom di UI dikosongkan.)*

Setelah itu set di Portainer:
```
IDLE_MIN_INTERVAL_MS=60000
IDLE_MAX_INTERVAL_MS=120000
```
Endpoint `/wake`, `/status`, dan `/auth/*` tetap aman karena dilindungi `Authorization: Bearer <GOBIZ_WEBHOOK_SECRET>` atau header `X-Gobiz-Secret` (`timingSafeEqual`). Tombol **Tes Koneksi** di Admin Settings → Provider → GoBiz memanggil `GET /status?verify=1` untuk cek manual status login live GoBiz (online/ke-logout/expired token) tanpa membebani DB.

---

## Kontrak API Auth VPS Agent

Semua endpoint di bawah wajib menyertakan `Authorization: Bearer <GOBIZ_WEBHOOK_SECRET>` atau header `X-Gobiz-Secret: <GOBIZ_WEBHOOK_SECRET>`. Respons tidak pernah mengembalikan raw `accessToken`, `refreshToken`, `otpToken`, atau kode OTP.

| Endpoint | Method | Body Request (JSON) | Keterangan |
| --- | --- | --- | --- |
| `/auth/otp/request` | `POST` | `{ channel?, phone?, countryCode?, email? }` | Meminta kode OTP ke GoBiz (`channel`: `"phone"` / `"email"`, default otomatis dari field yang diisi; `countryCode` default `"+62"`). Mengembalikan `{ ok, challengeId, channel, target, expiresAt, otpLength, deliveryChannel }`. |
| `/auth/otp/verify` | `POST` | `{ challengeId, otp }` | Memverifikasi OTP dan menyimpan token ke file sesi (auto-refresh aktif). Mengembalikan `{ ok, authenticated, ...statusSnapshot, merchantWarning? }`. |
| `/auth/session` | `POST` | `{ accessToken, refreshToken?, expiresAt?, merchantId?, verify? }` | Impor token sesi manual (default `verify: true` memverifikasi live ke GoBiz sebelum menyimpan). Mengembalikan `{ ok, authenticated, ...statusSnapshot }`. |
| `/auth/logout` | `POST` | `{ revokeRemote? }` *(body kosong diperbolehkan)* | Menghapus sesi auth lokal (tetap mempertahankan cache `seenIds`). Jika `revokeRemote: true`, ikut mencoba `DELETE /goid/token` ke GoBiz (best-effort). |
| `/status?verify=1` | `GET` | — | Status agent + autentikasi live. Selain field lama (`authState`, `authMethod`, `merchantId`, `merchantName`, `tokenExpiresAt`, `lastAuthEvent`, `lastAuthAt`, `lastAuthError`), sekarang juga menyertakan `hasAccessToken`, `hasRefreshToken`, dan `pendingOtpChallenges`. |

---

## Login OTP via CLI (Opsional)

Jika ingin login OTP langsung dari terminal (tanpa lewat Admin UI):

```bash
# Mode interaktif (pilih Nomor HP atau Email)
npm run login:otp

# Langsung dengan nomor HP / email
node login-otp.mjs --phone 08123456789
node login-otp.mjs --email merchant@example.com

# Jika berjalan di dalam Docker
docker exec -it gobiz-agent node login-otp.mjs
```

---

## Menjalankan Tanpa Docker (PM2 / Node >= 20)

```bash
cp .env.example .env
nano .env
# Opsional jika ingin login OTP tanpa password di .env:
npm run login:otp
node test-connection.mjs
pm2 start ecosystem.config.cjs && pm2 save
```

## Catatan Migrasi DB Covering Index

Untuk memaksimalkan penghematan Turso (Index-Only Scan `0–1` baris per idle poll), index `transactions_mode_status_expires_idx` otomatis dibuat oleh `TursoRepo.ensurePerfIndexesOnce()`. SQL manualnya tersedia di `drizzle/0012_gobiz_perf_index.sql`.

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
   - `GOBIZ_EMAIL=<email gobiz>`
   - `GOBIZ_PASSWORD=<password gobiz>` *(atau gunakan `GOBIZ_ACCESS_TOKEN` + `GOBIZ_REFRESH_TOKEN`)*
   - *(Opsional Turbo Mode dengan Reverse Proxy `/wake`):*
     - `IDLE_MIN_INTERVAL_MS=60000`
     - `IDLE_MAX_INTERVAL_MS=120000`
3. Klik **Deploy the stack**. Container hanya makan ~35–50 MB RAM (limit `128m`) dan sesi tersimpan permanen di named volume `gobiz_agent_data` (`/data/gobiz-session.json`).

---

## Setup Reverse Proxy untuk Push `/wake` (Turbo Mode — Hemat ~96% Vercel)

Arahkan subdomain (mis. `https://gobiz-agent.domainmu.com`) ke `http://127.0.0.1:3100` (atau service `gobiz-agent:3100` jika Caddy/Nginx/Cloudflare Tunnel satu Docker network).

**Contoh Caddy:**
```caddy
gobiz-agent.domainmu.com {
    reverse_proxy 127.0.0.1:3100
}
```

**Contoh Nginx:**
```nginx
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
Endpoint `/wake` dan `/status` tetap aman karena dilindungi Bearer `GOBIZ_WEBHOOK_SECRET` (`timingSafeEqual`). Tombol **Tes Koneksi** di Admin Settings → Provider → GoBiz memanggil `GET /status?verify=1` untuk cek manual status login live GoBiz (online/ke-logout/expired token) tanpa membebani DB.

---

## Menjalankan Tanpa Docker (PM2 / Node >= 20)

```bash
cp .env.example .env
nano .env
node test-connection.mjs
pm2 start ecosystem.config.cjs && pm2 save
```

## Catatan Migrasi DB Covering Index

Untuk memaksimalkan penghematan Turso (Index-Only Scan `0–1` baris per idle poll), index `transactions_mode_status_expires_idx` otomatis dibuat oleh `TursoRepo.ensurePerfIndexesOnce()`. SQL manualnya tersedia di `drizzle/0012_gobiz_perf_index.sql`.

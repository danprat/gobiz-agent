import readline from "node:readline/promises";
import { stdin as input, stdout as output } from "node:process";
import { GoBizClient, loadDotEnv, maskSecret } from "./gobiz-client.mjs";

loadDotEnv();

function printUsage() {
  console.log(`Penggunaan:
  node login-otp.mjs
  node login-otp.mjs --phone 08123456789 [--country +62]
  node login-otp.mjs --email merchant@example.com

Opsi:
  --phone <nomor>     Nomor HP GoBiz/GoPay Merchant (contoh: 0812..., +62812...)
  --country <kode>    Kode negara untuk nomor HP (default: +62)
  --email <email>     Email akun GoBiz/GoPay Merchant
  -h, --help          Tampilkan bantuan ini`);
}

function parseArgs(argv) {
  const opts = { phone: null, country: null, email: null, help: false };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      opts.help = true;
      continue;
    }

    const eqIdx = arg.indexOf("=");
    const flag = eqIdx >= 0 ? arg.slice(0, eqIdx) : arg;
    const inlineVal = eqIdx >= 0 ? arg.slice(eqIdx + 1) : null;

    if (flag === "--phone" || flag === "--country" || flag === "--email") {
      const value = inlineVal !== null ? inlineVal : argv[++i];
      if (!value || (inlineVal === null && value.startsWith("--"))) {
        throw new Error(`Opsi ${flag} membutuhkan nilai.`);
      }
      const trimmed = value.trim();
      if (!trimmed) {
        throw new Error(`Nilai untuk opsi ${flag} tidak boleh kosong.`);
      }
      if (flag === "--phone") opts.phone = trimmed;
      else if (flag === "--country") opts.country = trimmed;
      else if (flag === "--email") opts.email = trimmed;
      continue;
    }

    throw new Error(`Opsi tidak dikenal: ${arg}. Gunakan --help untuk melihat panduan.`);
  }

  if (opts.phone && opts.email) {
    throw new Error("Pilih salah satu: --phone atau --email (jangan keduanya sekaligus).");
  }

  return opts;
}

async function main() {
  let exitCode = 0;
  let rl = null;

  try {
    const args = parseArgs(process.argv.slice(2));
    if (args.help) {
      printUsage();
      return;
    }

    console.log("=== GoBiz Mini-Agent Login OTP ===\n");

    rl = readline.createInterface({ input, output });
    const client = new GoBizClient();

    let channel;
    let phone;
    let countryCode = args.country || "+62";
    let email;

    if (args.phone) {
      channel = "phone";
      phone = args.phone;
    } else if (args.email) {
      channel = "email";
      email = args.email;
    } else {
      console.log("Pilih metode login OTP:");
      console.log("  1) Nomor HP (WhatsApp/SMS)");
      console.log("  2) Email");
      const choice = (await rl.question("Pilihan [1/2]: ")).trim();

      if (choice === "1") {
        channel = "phone";
        if (!args.country) {
          const inputCountry = (await rl.question("Kode negara [+62]: ")).trim();
          if (inputCountry) countryCode = inputCountry;
        }
        phone = (await rl.question("Nomor HP (contoh 08123456789): ")).trim();
        if (!phone) {
          throw new Error("Nomor HP tidak boleh kosong.");
        }
      } else if (choice === "2") {
        channel = "email";
        email = (await rl.question("Email GoBiz: ")).trim();
        if (!email) {
          throw new Error("Email tidak boleh kosong.");
        }
      } else {
        throw new Error("Pilihan tidak valid. Masukkan 1 atau 2.");
      }
    }

    console.log("\n[1/2] Meminta kode OTP ke GoBiz...");
    const otpReq = await client.requestOtp(
      channel === "email"
        ? { channel: "email", email }
        : { channel: "phone", phone, countryCode },
    );

    console.log("  OTP berhasil dikirim!");
    console.log(`  - Target   : ${otpReq.target}`);
    console.log(`  - Channel  : ${otpReq.deliveryChannel ?? otpReq.channel}`);
    console.log(`  - Expired  : ${otpReq.expiresAt}`);

    const lengthHint = otpReq.otpLength ? ` (${otpReq.otpLength} digit)` : "";
    const otp = (await rl.question(`\n[2/2] Masukkan kode OTP${lengthHint}: `)).trim();
    if (!otp) {
      throw new Error("Kode OTP tidak boleh kosong.");
    }

    console.log("\nMemverifikasi kode OTP...");
    const result = await client.verifyOtp({
      challengeId: otpReq.challengeId,
      otp,
    });

    console.log("\nLogin OTP GoBiz berhasil!");
    console.log(
      `  - Merchant     : ${result.merchantId ?? "(belum terdeteksi)"}${result.merchantName ? ` (${result.merchantName})` : ""}`,
    );
    if (result.merchantWarning) {
      console.warn(`  - Peringatan   : ${result.merchantWarning}`);
    }
    console.log(`  - accessToken  : ${maskSecret(client.accessToken)}`);
    console.log(
      `  - refreshToken : ${client.refreshToken ? maskSecret(client.refreshToken) : "(tidak ada)"}`,
    );
    console.log(`  - expiresAt    : ${result.tokenExpiresAt ?? client.expiresAt ?? "(tidak diketahui)"}`);
    console.log(`  - sessionFile  : ${client.sessionPath}`);
  } catch (err) {
    exitCode = 1;
    console.error(`\nGAGAL: ${err instanceof Error ? err.message : String(err)}`);
  } finally {
    rl?.close();
  }

  process.exit(exitCode);
}

void main();

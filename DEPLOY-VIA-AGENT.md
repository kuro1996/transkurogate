# Deploy TransKuroGate LEWAT DOMPET AGENT — JALUR TERVERIFIKASI

Status: **JALUR ADA, preview bersih untuk bytecode LAMA** (dicek 2026-11-19
~14:10 WIB, kontrak AgentGate lama). **Bytecode BARU (TransKuroGate v2 — Agent
Safety Passport, 11 lapis, 28 Nov 2026) BELUM di-preview — preview baru
WAJIB dibuat saat execute.** Tidak butuh private key siapa pun. Yang masih
kurang HANYA top-up gas + konfirmasi Bos untuk execute (Safety Rails:
konfirmasi signing pertama tiap sesi). **PERHATIAN: deploy v2 jauh lebih
besar (runtime 22.173 byte, Phase 2) — top-up lama ~0,0003 BNB SUDAH TIDAK CUKUP;
lihat § Biaya gas.**

## Kenapa bisa
- `baw` 1.12.0 TIDAK punya perintah deploy, dan `contract-call preview`
  WAJIB `--to` untuk EVM (dites: tanpa `--to` → error "to is required for
  EVM contract-call"). Deploy langsung (CREATE) lewat baw = TIDAK BISA.
- Tapi: panggil **factory CREATE2 universal** (deterministic-deployment-proxy
  Nick Johnson) sebagai `--to` — factory yang melakukan CREATE2. Ini contract
  call biasa, jadi baw bisa.
- Factory `0x4e59b44847b379578588920cA78FbF26c0B4956C` — **terverifikasi ada di
  BSC** (eth_getCode mengembalikan bytecode proxy kanonis). Data yang dikirim
  = salt 32 byte + init code (tanpa function selector, sesuai spek proxy).
- Salt tetap: `keccak256("TransKuroGate-v2")` =
  `0x504c3b28aa014494e2c091ea9a866fa95c28882c0a4ae4d15280bc01cf2cb374`.
  (Salt LAMA `keccak256("AttestGate-v1")` = `0xf30ac7f3…28c9c` TIDAK berlaku
  lagi — bytecode berubah oleh lapisan Safety Passport.)
- Init code = creation bytecode TransKuroGate + arg konstruktor (alamat Agent ID
  `0x60b9262456de011f7d15a54cdd8c48baaa8b022f`, ABI-encoded). Regenerasi:
  `python3 prepare_deploy_calldata.py` (di folder ini; butuh `forge build`
  dulu). Script ini mencetak `inputData` lengkap + alamat prediksi.
- **Alamat kontrak prediksi (CREATE2, Phase 2): `0x87628219c201871c82cb27c8a04d99561d1cf036`**
  — dihitung 28 Nov 2026 dari factory + salt v2 + keccak(initCode) TransKuroGate
  v2 (init bytes 21.862). Alamat LAMA `0x2da541b975a73d2feb95284d6e61a3bb4e362a23`
  adalah AttestGate v1 (nama lama sebelum rename 28 Nov 2026, reputasi saja) dan SUDAH TIDAK BERLAKU.
  WAJIB dicocokkan dengan receipt setelah execute; bila build berubah
  (solc/optimizer), alamat berubah.

## Bukti preview (2026-11-19 ~14:10 WIB, requestId kedaluwarsa — buat baru saat execute)
- `baw contract-call preview --binanceChainId 56 --from 0x9210…f7b3
  --to 0x4e59b44847b379578588920cA78FbF26c0B4956C --value 0
  --inputData <dari script> --gasLimit 1200000 --json`
- Hasil: `success: true`, `simulationErrorDetail: null`, `balanceChanges: []`,
  `authorityChanges: []`, `allowanceChanges: []`, `riskDetails: []`,
  `riskBehaviors: []` — BERSIH. Preview TIDAK broadcast, TIDAK spend gas.

## Biaya gas (terukur 28 Nov 2026: deploy langsung 4.771.834 gas di Foundry;
runtime 22.173 byte < batas EIP-170 24.576 byte; gas live 2026-11-19:
eth_gasPrice 0,05 gwei; baw low 0,0897 / medium 0,124 / high 0,308 gwei)
- Deploy langsung 4.771.834 gas (naik dari 1.747.315 — lapisan Safety
  Passport); via factory ~4,9 jt gas (overhead ~100k).
- Via factory: @ 0,05 gwei ≈ 0,000245 BNB; @ 0,124 gwei (baw medium) ≈
  0,000607 BNB; @ 1 gwei ≈ 0,0049 BNB.
- Saldo dompet agent: ~0,00000026 BNB — TIDAK CUKUP di harga gas berapa pun.
- **Top-up: minimum ~0,00061 BNB (deploy saja @ medium); disarankan
  ~0,0008 BNB (deploy + tx uji di harga gas sekarang) atau ~0,001 BNB
  untuk margin bila gas melonjak.** Angka lama ~0,0003 BNB SUDAH TIDAK
  CUKUP untuk deploy v2 (0,000607 @ medium, belum termasuk tx uji).

## Langkah execute (SETELAH top-up + konfirmasi Bos)
1. `forge build` → `python3 prepare_deploy_calldata.py` → catat inputData +
   alamat prediksi.
2. Preview BARU (requestId lama kedaluwarsa ±5 menit) → cek bersih seperti di atas.
3. Bos konfirmasi execute (Safety Rails) → `baw contract-call execute
   --requestId <id-baru> --json` → ambil `data.txHash`.
4. Tunggu receipt 0x1 → baca alamat kontrak dari receipt → cocokkan dengan
   alamat prediksi (`0x87628219c201871c82cb27c8a04d99561d1cf036`) → verifikasi
   source di BscScan (constructor arg = alamat Agent ID) → isi
   `NEXT_PUBLIC_TRANSKUROGATE_ADDRESS` + deploy block di frontend.
5. M4: uji claim + attestasi + skor reputasi + paspor (governor, heartbeat,
   validasi) end-to-end.

# Deploy AttestGate LEWAT DOMPET AGENT — JALUR TERVERIFIKASI

Status: **JALUR ADA, preview bersih untuk bytecode LAMA** (dicek 2026-11-19
~14:10 WIB, kontrak AgentGate lama). **Bytecode BARU (AttestGate, lapisan
reputasi, 28 Nov 2026) BELUM di-preview — preview baru WAJIB dibuat saat
execute.** Tidak butuh private key siapa pun. Yang masih kurang HANYA top-up
gas + konfirmasi Bos untuk execute (Safety Rails: konfirmasi signing pertama
tiap sesi).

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
- Salt tetap: `keccak256("AttestGate-v1")` =
  `0xf30ac7f30bc9733013029110fdc4527600cc41168e722c929f972adf39728c9c`.
  (Salt LAMA `keccak256("AgentGate-v1")` = `0x40925ad4…8a3a` TIDAK berlaku lagi.)
- Init code = creation bytecode AttestGate + arg konstruktor (alamat Agent ID
  `0x60b9262456de011f7d15a54cdd8c48baaa8b022f`, ABI-encoded). Regenerasi:
  `python3 prepare_deploy_calldata.py` (di folder ini; butuh `forge build`
  dulu). Script ini mencetak `inputData` lengkap + alamat prediksi.
- **Alamat kontrak prediksi (CREATE2): `0x2da541b975a73d2feb95284d6e61a3bb4e362a23`**
  — dihitung 28 Nov 2026 dari factory + salt baru + keccak(initCode) AttestGate
  (init bytes 7.873). Alamat LAMA `0x482ee334ab4d216db933fce185aa2de969f2015a`
  adalah AgentGate pra-reputasi dan SUDAH TIDAK BERLAKU.
  WAJIB dicocokkan dengan receipt setelah execute; bila build berubah
  (solc/optimizer), alamat berubah.

## Bukti preview (2026-11-19 ~14:10 WIB, requestId kedaluwarsa — buat baru saat execute)
- `baw contract-call preview --binanceChainId 56 --from 0x9210…f7b3
  --to 0x4e59b44847b379578588920cA78FbF26c0B4956C --value 0
  --inputData <dari script> --gasLimit 1200000 --json`
- Hasil: `success: true`, `simulationErrorDetail: null`, `balanceChanges: []`,
  `authorityChanges: []`, `allowanceChanges: []`, `riskDetails: []`,
  `riskBehaviors: []` — BERSIH. Preview TIDAK broadcast, TIDAK spend gas.

## Biaya gas (terukur 28 Nov 2026: deploy langsung 1.747.315 gas di Foundry;
gas live 2026-11-19: eth_gasPrice 0,05 gwei; baw low 0,0897 / medium 0,124 /
high 0,308 gwei)
- Deploy langsung 1.747.315 gas (naik dari 957.467 — lapisan reputasi);
  via factory ~1,85 jt gas (overhead ~100k).
- Via factory: @ 0,05 gwei ≈ 0,0000925 BNB; @ 0,124 gwei (baw medium) ≈
  0,000229 BNB; @ 1 gwei ≈ 0,00185 BNB.
- Saldo dompet agent: ~0,00000026 BNB — TIDAK CUKUP di harga gas berapa pun.
- **Top-up: minimum ~0,00023 BNB (deploy saja @ medium); disarankan ~0,0003 BNB
  (deploy + tx uji di harga gas sekarang) atau ~0,001 BNB untuk margin bila
  gas melonjak.** Angka 0,0002 BNB dari rencana lama SUDAH TIDAK CUKUP untuk
  deploy + uji @ medium (0,000229 + tx uji).

## Langkah execute (SETELAH top-up + konfirmasi Bos)
1. `forge build` → `python3 prepare_deploy_calldata.py` → catat inputData +
   alamat prediksi.
2. Preview BARU (requestId lama kedaluwarsa ±5 menit) → cek bersih seperti di atas.
3. Bos konfirmasi execute (Safety Rails) → `baw contract-call execute
   --requestId <id-baru> --json` → ambil `data.txHash`.
4. Tunggu receipt 0x1 → baca alamat kontrak dari receipt → cocokkan dengan
   alamat prediksi (`0x2da541b975a73d2feb95284d6e61a3bb4e362a23`) → verifikasi
   source di BscScan (constructor arg = alamat Agent ID) → isi
   `NEXT_PUBLIC_ATTESTGATE_ADDRESS` + deploy block di frontend.
5. M4: uji claim + attestasi + skor reputasi end-to-end.

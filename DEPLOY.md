# DEPLOY.md — TransKuroGate (BSC) + verifikasi BscScan

> PANDUAN SAJA — jangan jalankan langkah deploy sebelum Bos top-up gas dan
> memberi konfirmasi. Tidak ada transaksi yang dieksekusi saat menulis file ini.
> Kontrak + test: `transkurogate/` (repo ini). Frontend: `transkurogate-web/`
> (https://kuro1996.github.io/transkurogate-web/).

## 0. Yang sudah terverifikasi (BSC RPC bsc-dataseed)

| Fakta | Bukti |
|---|---|
| Kontrak Agent ID `0x60b9262456de011f7d15a54cdd8c48baaa8b022f` | `name()` = "SPACE ID Agent ID", `symbol()` = "AI" |
| Wallet agent `0x9210…f7b3` memegang Agent ID | `balanceOf` = 1 (dicek live, 19 Nov) |
| **BUKAN ERC721Enumerable** | `supportsInterface(0x780e9d63)` = false |
| `tokenOfOwnerByIndex(wallet, 0)` / `totalSupply()` | revert (empty data) |
| BscScan API tanpa key | diblokir Cloudflare |

**Konsekuensi desain:** tokenId TIDAK bisa diambil on-chain dari alamat wallet.
`claim(mintId, tokenId)` — pemanggil menyerahkan tokenId-nya sendiri, kontrak
memverifikasi `ownerOf(tokenId) == msg.sender`. Pengguna melihat tokenId-nya
sendiri di halaman token BscScan untuk wallet mereka (atau event Transfer saat
mint). Jangan pernah menebak tokenId orang lain. Fungsi skill dan reputasi
(`registerSkill`/`attestSkill`/`attest`) tidak butuh tokenId: cukup
`balanceOf(msg.sender) > 0` — cek yang didokumentasikan pengumuman.

## 1. Angka gas (diukur 28 Nov 2026, bukan tebakan)

Diukur dengan Foundry 1.10.0, solc 0.8.28, optimizer runs 1, via_ir,
`forge test` — `transkurogate/test/TransKuroGate.t.sol` (49 test) +
`test/TransKuroGatePassport.t.sol` (79 test) +
`test/TransKuroGatePhase2.t.sol` (39 test), semua lolos (167 total):

| Operasi | Gas | BNB @ 0.05 gwei | BNB @ 0.124 gwei (baw medium) |
|---|---|---|---|
| Deploy (creation) v2 Phase 2 — Safety Passport | **4.888.358** | 0,000244 | 0,000607 |
| Deploy via factory CREATE2 | ~4,9 jt | ~0,000245 | ~0,000607 |
| `claim(mintId, tokenId)` | ~102.663 | 0,0000051 | 0,0000127 |
| `attest` (reputasi) | ~224.169 | 0,0000112 | 0,0000278 |
| `attestSkill` | ~102.297 | 0,0000051 | 0,0000127 |
| `setSpendPolicy` | ~42.030 | 0,0000021 | 0,0000052 |
| `deposit` | ~60.523 | 0,0000030 | 0,0000075 |
| `spend` | ~129.537 | 0,0000065 | 0,0000161 |
| `heartbeat` | ~75.449 | 0,0000038 | 0,0000094 |
| `requestValidation` | ~105.226 | 0,0000053 | 0,0000130 |
| `respondValidation` (+ stake 0,001 BNB) | ~187.561 | 0,0000094 | 0,0000233 |
| `anchorMemory` | ~105.631 | 0,0000053 | 0,0000131 |
| `registerScopedKey` | ~238.850 | 0,0000119 | 0,0000296 |
| `logVersion` | ~123.202 | 0,0000062 | 0,0000153 |
| `bindPQKey` | ~52.040 | 0,0000026 | 0,0000065 |
| `safetyScoreOf` (view) | ~54.836 | — | — |
| `canTrust` (view) | ~63.602 | — | — |
| `anchorEvidence` (Phase 2) | ~298.525 | 0,0000149 | 0,0000370 |
| `challengeEvidence` (Phase 2) | ~60.441 | 0,0000030 | 0,0000075 |
| `resolveEvidenceChallenge` (Phase 2) | ~52.560 | 0,0000026 | 0,0000065 |
| `flagThreat` (Phase 2) | ~134.247 | 0,0000067 | 0,0000166 |
| `registerMemoryGateway` (Phase 2) | ~62.869 | 0,0000031 | 0,0000078 |
| `anchorMemoryViaGateway` (Phase 2) | ~139.991 | 0,0000070 | 0,0000174 |

Runtime kontrak 22.173 byte < batas EIP-170 24.576 byte (margin 2.403).

**Top-up yang disarankan: ~0,0008 BNB** ke dompet deploy (deploy v2 +
tx uji di harga gas sekarang) atau ~0,001 BNB untuk margin bila gas
melonjak. Angka lama ~0,0003 BNB SUDAH TIDAK CUKUP (deploy saja
0,000607 @ medium). Dompet agent saat ini ~0,00000026 BNB — TIDAK cukup
di harga gas berapa pun.

## 2. Prasyarat deploy

1. Bos top-up ~0,0008 BNB ke dompet agent `0x9210…f7b3` (deploy v2 +
   tx uji; ~0,001 BNB bila mau margin).
2. `baw` login aktif (28 Nov 09:13 WIB: LOGGED IN, sesi s/d ~30 Nov 09:13 WIB.
   Bila deploy lewat 30 Nov, Bos login ulang di aplikasi Binance sebelum deploy).
3. BscScan API key (gratis, dari akun BscScan Bos) untuk verifikasi.
4. `forge` tersedia di `~/.foundry/bin` (Foundry 1.10.0).

## 3. Deploy — JALUR UTAMA: factory CREATE2 lewat dompet agent (baw)

Tidak butuh private key siapa pun. Detail lengkap + bukti preview lama di
`DEPLOY-VIA-AGENT.md`. Ringkasnya:

```bash
export PATH="$HOME/.foundry/bin:$PATH"
cd ~/workspace/agent-id-hackathon/transkurogate

forge build
PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages \
  python3 prepare_deploy_calldata.py   # catat inputData + alamat prediksi
# Alamat prediksi: 0x87628219c201871c82cb27c8a04d99561d1cf036
# (salt "TransKuroGate-v2"; alamat Phase 1 0x687f…5d84 SUDAH TIDAK BERLAKU)

# Preview BARU (wajib — preview 19 Nov adalah bytecode lama):
baw contract-call preview --binanceChainId 56 --from 0x921012ec43EC5d103E05117AdB7B0911d360F7B3 \
  --to 0x4e59b44847b379578588920cA78FbF26c0B4956C --value 0 \
  --inputData <dari script> --gasLimit 6000000 --json
# Cek bersih: simulationErrorDetail null, balance/authority/allowance
# changes kosong, riskDetails + riskBehaviors kosong.

# Setelah konfirmasi Bos (Safety Rails):
baw contract-call execute --requestId <id-baru> --json   # ambil data.txHash
# Tunggu receipt 0x1 → cocokkan alamat kontrak dengan prediksi.
```

Jalur alternatif (Foundry + private key deployer Bos, bila baw bermasalah):

```bash
forge script script/Deploy.s.sol:Deploy \
  --rpc-url https://bsc-dataseed.binance.org \
  --broadcast --verify --verifier etherscan \
  --etherscan-api-key "$BSCSCAN_API_KEY" \
  --private-key "$DEPLOYER_KEY"
```

Verifikasi manual bila otomatis gagal (di BscScan → Contract → Verify):
- Compiler: solc 0.8.28, optimizer ON, runs 1, via-IR ON, license MIT.
- Constructor arg: alamat Agent ID `0x60b9262456de011f7d15a54cdd8c48baaa8b022f`
  (ABI-encoded, 32 byte). Alamat ini immutable di kontrak.
- Hasil yang diharapkan: status "exact match" / centang hijau + source tampil.

## 4. Setelah deploy — sambungkan frontend

Frontend di GitHub Pages (repo `kuro1996/transkurogate-web`, branch `gh-pages`).
Set environment variables, lalu rebuild + redeploy:

```
NEXT_PUBLIC_TRANSKUROGATE_ADDRESS=0x<alamat kontrak hasil deploy>
NEXT_PUBLIC_TRANSKUROGATE_DEPLOY_BLOCK=<nomor blok deploy>
NEXT_PUBLIC_BSC_RPC=https://bsc-dataseed.binance.org
```

Tanpa kedua var pertama, frontend tetap mode "belum deploy": skor 500
(netral) tidak tampil, daftar mint kosong, profil agen menampilkan status
pra-deploy — tapi cek Agent ID dan pencarian katalog skill sudah jalan penuh.

Perbarui katalog bila ada batch skill baru:

```bash
cd ~/workspace/agent-id-hackathon/transkurogate-web/data
python3 export_skills.py   # tulis ulang skills.json, lalu rebuild + redeploy
```

## 5. Uji end-to-end (setelah deploy)

1. Dari wallet pemegang Agent ID (mis. kuro `0x9210…f7b3`, balanceOf = 1):
   cari tokenId sendiri di BscScan → token page Agent ID.
2. Daftarkan satu mint uji: `createMint(keccak256("test"), <kontrak NFT>, 3)`
   (gas ditanggung pendaftar).
3. Panggil `claim(mintId, tokenId)` dari wallet pemegang Agent ID
   (~104k gas). Preview dulu: value 0, tanpa approval.
4. Cek receipt 0x1 + event `Claimed(mintId, wallet, tokenId)` di BscScan.
5. Buka halaman utama frontend — mint uji muncul dengan 1/3 slot terisi;
   cek kelayakan dengan wallet + tokenId yang sama → "Eligible".
6. Uji skill: `registerSkill("solidity_auditor")` dari wallet A, lalu
   `attestSkill(A, "solidity_auditor")` dari wallet B (butuh 2 pemegang
   Agent ID) → profil A menampilkan 1 attestasi.
7. Uji reputasi: wallet B `attest(A, +1, evidenceHash, "")` → `scoreOf(A)`
   = 625; wallet C dan D ikut attest SAFE → skor 750, `isTrusted(A)` =
   true. Uji negatif: wallet tanpa Agent ID memanggil `attest` → revert
   `NotAgentIdHolder`; attestasi diri sendiri → `SelfAttestation`;
   attestasi kedua sebelum 7 hari → `AttestCooldown`; verdict 2 →
   `InvalidVerdict`.
8. Uji negatif allowlist: wallet tanpa Agent ID memanggil `claim` → revert
   `NotTokenOwner`; klaim kedua kali → `AlreadyClaimed`; klaim ke-4 saat
   kuota 3 → `QuotaExhausted`.
9. Uji paspor: `setSpendPolicy(1 ether, 10 ether, 5 ether)` →
   `deposit{value: 1 ether}()` → `spend(B, 0.5 ether)` → saldo vault
   berkurang 0,5; `spend(B, 2 ether)` → revert `SpendCapExceeded`;
   `heartbeat(keccak(endpoint))` → `livenessOf(A)` = ALIVE;
   `requestValidation(A, hash, "ipfs://…")` dari B + `respondValidation`
   dari C (stake 0,001 BNB, skor 90) → `validationScoreOf(A)` = (90, true);
   `anchorMemory(root, 2, 0)` → `registerScopedKey(hash, [target],
   [selector], 1 ether, 0)` → `logVersion(hash, 1, "v1")` →
   `safetyScoreOf(A)` naik ke ~925 (bila reputasi 750) dan
   `canTrust(A, 0.5 ether)` = (true, 0, 925).
10. Uji negatif paspor: `spend` tanpa policy → `NoSpendPolicy`; tanpa
    Agent ID → `NotAgentIdHolder`; pause → `GovernorPaused`; 10 spend
    dalam 1 jam → spend ke-11 revert `GovernorFrozenError`; validasi
    diri sendiri → `SelfValidation`; stake salah → `StakeMismatch`;
    tier memori 3 → `InvalidTrustTier`; major 0 → `InvalidMajor`.

## 6. Isian formulir submit hackathon (disiapkan, BUKAN disubmit di sini)

- Nama proyek: TransKuroGate — JANGAN pakai "Binance"/"BNB" di nama
  proyek/domain (red line).
- Website: https://kuro1996.github.io/transkurogate-web/
- Alamat kontrak: alamat TransKuroGate hasil langkah 3 (BSC, terverifikasi).
- Deskripsi pemakaian Agent ID: reputasi on-chain — hanya pemegang Agent ID
  yang bisa meng-attestasi (SAFE/HOLD/BLOCK + evidence hash + tag skill);
  skor 0–1000 dihitung on-chain, dibobot reputasi attestor, decay 0,5%/hari,
  Trusted butuh ≥3 attestor; allowlist mint anti-sybil (1 klaim per Agent ID
  per mint, verifikasi `ownerOf(tokenId)` on-chain) + registry skill yang
  hanya bisa di-attestasi pemegang Agent ID lain; katalog 3.859 skill
  teknologi sebagai taksonomi. **v2 — Agent Safety Passport:** satu skor
  keamanan 0–1000 dari 7 komponen (reputasi 300 + governor 200 + liveness
  100 + validasi 100 + memori 100 + scoped keys 100 + versi 100) dan satu
  panggilan `canTrust(subject, amount)` → ya/tidak + alasan. Semua fungsi
  paspor (governor, heartbeat, validasi, memori, scoped keys, versi, PQ)
  juga WAJIB Agent ID — tanpa Agent ID, kontrak tidak melakukan apa-apa.
- Alamat penerima hadiah: KEPUTUSAN BOS saat submit (`0x9210…f7b3` atau
  `0x1c59…2486d`).
- Deadline submit: **9 Des 2026 15:00 WIB**. Submit dilakukan Bos
  (tombol "Submit Project Now" di pengumuman resmi).

## 7. Catatan / risiko

- Kontrak TIDAK bisa di-upgrade (tanpa proxy, sengaja): bila ada bug,
  deploy kontrak baru + ganti env var frontend. `AGENT_ID` immutable.
- Tidak ada fungsi withdraw/pause/owner global — tidak ada dana yang bisa
  ditarik oleh siapa pun kecuali pemiliknya sendiri: saldo vault hanya
  bisa keluar lewat `withdrawOwn` (ke alamat pemilik sendiri) atau
  `spend` (sesuai kebijakan pemilik sendiri); stake validasi hanya bisa
  ditarik kembali oleh validator yang menyetornya. Tidak ada pungutan
  biaya; kontrak memegang BNB HANYA sebagai saldo vault per-agent +
  bond stake validasi.
- `createMint` permissionless: siapa saja bisa mendaftarkan mint apa saja.
  Frontend menampilkan semua mint apa adanya — proyek yang memakai gate
  harus memverifikasi sendiri mintContract yang didaftarkan sebelum
  menggunakannya sebagai allowlist (nama mintId tidak membuktikan
  pemilik proyek). Bila spam muncul, tambahkan kurasi di frontend.
- `attest` permissionless untuk pemegang Agent ID: siapa saja bisa memberi
  BLOCK. Itu disengaja — BLOCK dari satu akun tidak cukup merusak skor
  (1 BLOCK = 375, dan butuh mayoritas berbobot untuk menekan skor),
  evidence hash membuat tuduhan bisa diperiksa, dan subject bisa membalas
  dengan membangun reputasi positif. Bila abuse massal terjadi, mitigasi
  pasca-hackathon: bobot attestor dari riwayat interaksi on-chain.
- Halaman daftar mint + profil agen + skor membaca log via public RPC dalam
  chunk 1.000 blok. Bila riwayat melewati ~200 ribu blok, butuh indexer kecil.
- Target Innovation: ≥30 alamat Agent ID berinteraksi selama periode
  submit — ini pekerjaan distribusi (posting X Bos + komunitas), bukan
  teknis. Tiap claim, registerSkill, attestSkill, dan attest = 1 interaksi.
  Lihat rencana interaksi di `../submission-pack.md` §4.

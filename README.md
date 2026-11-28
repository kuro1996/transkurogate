# TransKuroGate — Agent Safety Passport for AI agents, bound to Agent ID

WO-12 Agent ID Hackathon (Binance Wallet + BNB Chain, $60,000 USDC).
Track: **Innovation**. Deadline submit: **9 Des 2026 15:00 WIB**.
Formerly "AgentGate" (renamed 28 Nov 2026 when the project evolved from an
allowlist into a reputation protocol — see `../reputation-research.md`).
v2 (28 Nov 2026): the reputation protocol grew into the **Agent Safety
Passport** — 11 layers, one 0–1000 Safety Score, one `canTrust()` call.
("SafeGate" was the working name for the passport; it collides with 20
GitHub repos + a banking product, so everything stays under TransKuroGate.)

## Ide dalam satu kalimat

Pemegang Agent ID saling meng-attestasi SAFE / HOLD / BLOCK dengan bukti
(evidence hash); kontrak menghitung skor reputasi 0–1000 **on-chain** —
dibobot reputasi si attestor, decay 0,5%/hari, dan butuh ≥3 attestor berbeda
untuk status Trusted. Tanpa stake, tanpa escrow, tanpa token, tanpa owner.
Identitasnya non-transferable (Agent ID: 1 orang 1 nama), jadi reputasi
menempel pada agen sungguhan, bukan NFT yang bisa diperjualbelikan.

Kenapa ini belum ada: ERC-8004 mencatat feedback tapi tidak membobotnya dan
feedback-nya bisa dipadatkan Sybil; EAS meng-attestasi apa saja tanpa skor;
EigenLayer butuh modal; x402 membayar tapi tidak menilai kepercayaan.
TransKuroGate mengisi slot itu — gratis untuk masuk, skor dihitung on-chain dan
bisa dibaca kontrak lain. Riset + referensi lengkap:
`../reputation-research.md`.

## Agent Safety Passport — 11 lapis dalam satu kontrak

Sebelum Agent A membayar Agent B, A cukup memanggil
`canTrust(B, jumlah)` — jawabannya ya/tidak + alasannya. Satu panggilan,
gambaran lengkap. Skor Keamanan 0–1000 = Reputasi 300 + Governor 200 +
Liveness 100 + Validasi 100 + Memori 100 + Scoped Keys 100 + Versi 100.

| # | Lapis | v2 |
|---|---|---|
| 1 | Reputation | SAFE/HOLD/BLOCK + bobot attestor + decay + diversity |
| 2 | Spend Governor | vault + cap per-tx/harian/per-jam + allowlist + pause + circuit breaker 10 spend/jam |
| 3 | Liveness | heartbeat; alive ≤30d, dormant 30–90d, dead >90d |
| 4 | Evidence Ledger | Phase 2 (feedback butuh bukti bayar x402 / hash tugas) |
| 5 | Threat Feed | Hook dicadangkan (slot + reason code); writer Phase 2 |
| 6 | PQ Readiness | `bindPQKey` (record); enforcement cutoff Phase 3 |
| 7 | Safety Score + `canTrust` | satu skor + satu panggilan pre-flight, threshold 700 |
| 8 | Validation | stake-secured request/response (0,001 BNB bond, lock 7 hari); validasi gagal −100 |
| 9 | Memory Integrity | anchor memory root + trust tier 0–2 + expiry + quarantine |
| 10 | Scoped Keys | registry ERC-7579-style (hash kunci saja, revocable, expirable) |
| 11 | Version Accountability | major bump → reputasi decay 25% + flag re-certify |

## Tiga registry dalam satu kontrak (v1, tetap utuh)

```
src/TransKuroGate.sol          # SATU kontrak, tanpa owner/pause/withdraw
  1) Mint allowlist         # createMint / claim — 1 klaim per Agent ID
                            # per mint, kuota keras on-chain
  2) Skill registry         # registerSkill / attestSkill — vouche hanya
                            # dari pemegang Agent ID lain
  3) Reputation             # attest(subject, verdict, evidenceHash, skill)
                            # scoreOf / scoreOfSkill / isTrusted /
                            # attestationCountOf / getAttestation
  + Passport (v2)           # setSpendPolicy / deposit / spend /
                            # heartbeat / requestValidation /
                            # respondValidation / anchorMemory /
                            # registerScopedKey / logVersion / bindPQKey /
                            # safetyScoreOf / safetyBreakdownOf / canTrust
```

Rumus skor: `500 + 500 × weightedSum ÷ (totalWeight + 300)` — anchor 300
menahan bukti tipis di dekat netral: 1 SAFE = 625, 3 SAFE = 750, 10 SAFE ≈
885, 1 BLOCK = 375. Bobot attestor: 100 (netral) s.d. 200 (skor maks).
Skor decay 0,5%/hari saat tidak aktif dan kembali penuh ke netral setelah
~1 tahun diam. Trusted = skor ≥ 700 DAN ≥ 3 attestor berbeda.

## Struktur

```
transkurogate/                 # kontrak (Foundry)
  src/TransKuroGate.sol        # kontrak + views; tanpa owner/pause/withdraw
  test/TransKuroGate.t.sol     # 49 test v1 + MockAgentId (fuzz kuota 256 run)
  test/TransKuroGatePassport.t.sol  # 78 test paspor v2 (fuzz caps + skor)
  script/Deploy.s.sol       # skrip deploy (TIDAK dieksekusi)
  foundry.toml              # solc 0.8.28, optimizer 200 runs
  prepare_deploy_calldata.py# regenerasi calldata CREATE2 + alamat prediksi
  deploy-calldata-v2.txt    # inputData lengkap v2 (salt TransKuroGate-v2)
  DEPLOY-VIA-AGENT.md       # jalur deploy lewat dompet agent (baw factory)
  DEPLOY.md                 # panduan deploy + verifikasi + uji end-to-end
../transkurogate-web/          # frontend (Next.js 15, App Router, viem)
  app/page.tsx              # paspor: skor keamanan + lapis + canTrust
  app/skills/page.tsx       # katalog skill (cari + paginasi) + profil agen
  lib/transkurogate.ts         # read-only on-chain (eth_call, eth_getLogs)
  lib/skills.ts             # baca + cari katalog (static import)
  data/skills.json          # 3.859 skill teknologi
  data/export_skills.py     # skrip ekspor katalog (jalankan ulang tiap batch)
```

## Skill yang dipakai (dari library yang dikumpulkan)

- `solidity_auditor` — pola audit 12-agen; diterapkan sebagai checklist
  desain, bukan scan penuh.
- `web3_audit` — 10 kelas bug: cek kepemilikan bukan eksistensi
  (`ownerOf == msg.sender` + try/catch), CEI, boundary `maxClaims`,
  tidak ada modifier yang hilang karena tidak ada peran istimewa.
- `foundry_testing` — pola forge test + fork; pengukuran gas per fungsi.
- `smart_contract_testing` — lapisan test: unit happy + revert tiap fungsi
  publik, fuzz kuota, gas; invariant "klaim per mint ≤ maxClaims"
  dibuktikan fuzz, bukan hanya unit test.

## Hasil test (Foundry 1.10.0, solc 0.8.28)

`forge test` di `transkurogate/`: **167/167 PASS** (49 v1 + 79 paspor +
39 Phase 2, termasuk 4 fuzz). Runtime kontrak 22.173 byte < batas EIP-170
24.576 byte (build: solc 0.8.28, optimizer runs 1, via_ir).
Fuzz membuktikan klaim sukses selalu tepat = maxClaims (tidak pernah lebih)
dan spend tidak pernah melampaui cap.

| Operasi | Gas (diukur 28 Nov 2026) |
|---|---|
| Deploy (creation) v2 Phase 2 | 4.888.358 |
| `claim` | ~102.663 |
| `attest` (reputasi, baru) | ~224.169 |
| `attestSkill` | ~102.297 |
| `setSpendPolicy` | ~42.030 |
| `deposit` | ~60.523 |
| `spend` | ~129.537 |
| `heartbeat` | ~75.449 |
| `requestValidation` | ~105.226 |
| `respondValidation` | ~187.561 |
| `anchorMemory` | ~105.631 |
| `registerScopedKey` | ~238.850 |
| `logVersion` | ~123.202 |
| `bindPQKey` | ~52.040 |
| `safetyScoreOf` / `canTrust` (view) | ~54.836 / ~63.602 |
| `anchorEvidence` (Phase 2) | ~298.525 |
| `challengeEvidence` (Phase 2) | ~60.441 |
| `resolveEvidenceChallenge` (Phase 2) | ~52.560 |
| `flagThreat` (Phase 2) | ~134.247 |
| `registerMemoryGateway` (Phase 2) | ~62.869 |
| `anchorMemoryViaGateway` (Phase 2) | ~139.991 |

## Deploy (menunggu top-up gas Bos)

- Jalur: factory CREATE2 `0x4e59b44847b379578588920cA78FbF26c0B4956C`,
  salt `keccak256("TransKuroGate-v2")` — lihat `DEPLOY-VIA-AGENT.md`.
- **Alamat prediksi: `0x87628219c201871c82cb27c8a04d99561d1cf036`**
  (init bytes 22.408; alamat Phase 1 `0x687f…5d84` SUDAH TIDAK BERLAKU,
  alamat v1 `0x2da5…362a23` juga sudah tidak berlaku; dihitung via
  `prepare_deploy_calldata.py` + verifikasi `cast compute-address`).
- Via factory ~4,9 jt gas ≈ 0,000245 BNB @ 0,05 gwei / ~0,000607 BNB @
  0,124 gwei (baw medium). **Top-up disarankan ~0,0008 BNB** (deploy +
  tx uji; ~0,001 BNB untuk margin). Angka lama ~0,0003 BNB SUDAH TIDAK
  CUKUP untuk deploy v2.
- Frontend: https://kuro1996.github.io/transkurogate-web/ (GitHub Pages, gratis).
- Submit formulir dilakukan Bos (tombol "Submit Project Now" di pengumuman
  resmi). Deadline **9 Des 2026 15:00 WIB**.

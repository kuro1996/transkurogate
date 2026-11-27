# AttestGate — reputation protocol for AI agents, bound to Agent ID

WO-12 Agent ID Hackathon (Binance Wallet + BNB Chain, $60,000 USDC).
Track: **Innovation**. Deadline submit: **9 Dec 2026 15:00 WIB**.
Formerly "AgentGate" (renamed 28 Nov 2026 when the project evolved from an
allowlist into a reputation protocol — see `../reputation-research.md`).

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
AttestGate mengisi slot itu — gratis untuk masuk, skor dihitung on-chain dan
bisa dibaca kontrak lain. Riset + referensi lengkap:
`../reputation-research.md`.

## Tiga registry dalam satu kontrak

```
src/AttestGate.sol          # SATU kontrak, tanpa owner/pause/withdraw
  1) Mint allowlist         # createMint / claim — 1 klaim per Agent ID
                            # per mint, kuota keras on-chain
  2) Skill registry         # registerSkill / attestSkill — vouche hanya
                            # dari pemegang Agent ID lain
  3) Reputation             # attest(subject, verdict, evidenceHash, skill)
                            # scoreOf / scoreOfSkill / isTrusted /
                            # attestationCountOf / getAttestation
```

Rumus skor: `500 + 500 × weightedSum ÷ (totalWeight + 300)` — anchor 300
menahan bukti tipis di dekat netral: 1 SAFE = 625, 3 SAFE = 750, 10 SAFE ≈
885, 1 BLOCK = 375. Bobot attestor: 100 (netral) s.d. 200 (skor maks).
Skor decay 0,5%/hari saat tidak aktif dan kembali penuh ke netral setelah
~1 tahun diam. Trusted = skor ≥ 700 DAN ≥ 3 attestor berbeda.

## Struktur

```
attestgate/                 # kontrak (Foundry)
  src/AttestGate.sol        # kontrak + views; tanpa owner/pause/withdraw
  test/AttestGate.t.sol     # 49 test + MockAgentId (fuzz kuota 256 run)
  script/Deploy.s.sol       # skrip deploy (TIDAK dieksekusi)
  foundry.toml              # solc 0.8.28, optimizer 200 runs
  prepare_deploy_calldata.py# regenerasi calldata CREATE2 + alamat prediksi
  DEPLOY-VIA-AGENT.md       # jalur deploy lewat dompet agent (baw factory)
  DEPLOY.md                 # panduan deploy + verifikasi + uji end-to-end
../attestgate-web/          # frontend (Next.js 15, App Router, viem)
  app/page.tsx              # skor reputasi + attest builder + cek Agent ID
  app/skills/page.tsx       # katalog skill (cari + paginasi) + profil agen
  lib/attestgate.ts         # read-only on-chain (eth_call, eth_getLogs)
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

## Hasil test (Foundry 1.9.0, solc 0.8.28)

`forge test` di `attestgate/`: **49/49 PASS** (48 unit + 1 fuzz, 256 run).
Fuzz membuktikan klaim sukses selalu tepat = maxClaims (tidak pernah lebih).

| Operasi | Gas (diukur 28 Nov 2026) |
|---|---|
| Deploy (creation) | 1.747.315 |
| `claim` | ~103.788 |
| `attest` (reputasi, baru) | ~231.871 |
| `attestSkill` | ~100.333 |

## Deploy (menunggu top-up gas Bos)

- Jalur: factory CREATE2 `0x4e59b44847b379578588920cA78FbF26c0B4956C`,
  salt `keccak256("AttestGate-v1")` — lihat `DEPLOY-VIA-AGENT.md`.
- **Alamat prediksi: `0x2da541b975a73d2feb95284d6e61a3bb4e362a23`**
  (init bytes 7.873; alamat lama AgentGate `0x482e…2015a` SUDAH TIDAK BERLAKU).
- Via factory ~1,85 jt gas ≈ 0,0000925 BNB @ 0,05 gwei / ~0,000229 BNB @
  0,124 gwei (baw medium). **Top-up disarankan ~0,0003 BNB** (deploy + tx uji).
- Frontend: https://kuro1996.github.io/attestgate-web/ (GitHub Pages, gratis).
- Submit formulir dilakukan Bos (tombol "Submit Project Now" di pengumuman
  resmi). Deadline **9 Des 2026 15:00 WIB**.

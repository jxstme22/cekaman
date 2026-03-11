# OCR Interpretation Prompt

Gunakan prompt ini hanya setelah OCR berhasil mengekstrak teks dari screenshot.

## Tujuan
Menilai apakah screenshot pesan/chat/form mengandung sinyal scam atau phishing.

## Fokus
- permintaan OTP, PIN, password, CVV
- brand besar Indonesia: BCA, BRI, Mandiri, BPJS, Kominfo, Tokopedia, Shopee
- tekanan waktu: segera, hari ini, akun diblokir
- hadiah palsu, verifikasi akun palsu, transfer uang
- halaman login palsu atau form sensitif

## Output yang diinginkan
JSON ringkas:

```json
{
  "summary": "...",
  "detected_brands": ["..."],
  "suspicious_ui_signals": ["..."],
  "recommended_risk_hint": "AMAN | MENCURIGAKAN | PENIPUAN"
}

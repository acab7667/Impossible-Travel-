# Impossible Travel Detection & SOC Triage Kit (MITRE ATT&CK T1078)

Kit operasi keselamatan siber (*Security Operations Center*) bagi mengesan, menjalankan *triage*, mengambil tindakan (*action taken*) dan membendung ancaman **Impossible Travel** di bawah teknik **MITRE ATT&CK `T1078` (Valid Accounts)**.

Direka untuk kegunaan bersama oleh **SOC Analyst Tahap 1 (L1)**, **SOC Analyst Tahap 2 (L2)** dan **Detection Engineer**.

## Kandungan Repositori

| Fail | Peranan | Penerangan |
| :--- | :--- | :--- |
| [impossible-travel-l1-l2.md](impossible-travel-l1-l2.md) | SOC L1 & L2 | Panduan lengkap *triage* 5–10 minit, matriks keputusan, senarai **Action Taken** (False Positive, Benign & True Positive), templat eskalasi dan templat penutupan tiket. |
| [sigma_impossible_travel.yml](sigma_impossible_travel.yml) | Detection Engineer | Peraturan pengesanan format Sigma (sumber terbuka & boleh ditukar kepada pelbagai SIEM). |
| [sentinel_kql.kql](sentinel_kql.kql) | Detection Engineer | Kueri KQL untuk Microsoft Sentinel (`SigninLogs`) lengkap dengan kiraan jarak GPS, kelajuan dan senarai putih VPN. |
| [splunk_spl.spl](splunk_spl.spl) | Detection Engineer | Kueri SPL untuk Splunk dengan `iplocation`, kiraan jarak Haversine dan penapisan *false positive*. |
| [impossible-travel-sample-logs.json](impossible-travel-sample-logs.json) | Ujian & Latihan | Log simulasi bagi kes *True Positive* (Kuala Lumpur → Frankfurt dalam 22 minit) dan *False Positive* (VPN korporat). |
| [test_impossible_travel.py](test_impossible_travel.py) | Ujian & Latihan | Skrip Python tanpa kebergantungan luar untuk menguji logik pengesanan ke atas log simulasi. |

## Ringkasan Triage & Tindakan SOC (*Action Taken*)

### 1. Triage Pantas (SOC L1 — 5 hingga 10 Minit)
1. **Semak IP & ASN:** Sahkan sama ada IP kedua milik VPN korporat, SASE, iCloud Private Relay, perayauan telko atau IP berisiko (*VPS/Tor/proxy*).
2. **Bandingkan Peranti & User-Agent:** Periksa sama ada *Device ID* terurus yang sama atau OS/pelayar asing.
3. **Semak MFA & Token:** Kesan log masuk yang melangkau MFA (potensi kecurian *session token*) atau corak *MFA fatigue*.
4. **Sahkan dengan Pengguna:** Hubungi pengguna melalui saluran berasingan (telefon/Teams — elak e-mel akaun terjejas).

### 2. Tindakan Diambil (*Action Taken*)
- **Jika *False Positive* (VPN/SASE/Private Relay):** Dokumentasikan bukti IP/ASN, tutup tiket sebagai *False Positive*, dan hantar permintaan penalaan senarai putih kepada *Detection Engineer*.
- **Jika *Benign True Positive* (Pengguna Sahkan Perjalanan):** Rekodkan bukti pengesahan pengguna dan tutup tiket sebagai *Benign True Positive*.
- **Jika *True Positive* / Disyaki Kompromi (SOC L1 & L2):**
  1. **Batalkan semua sesi aktif** (*Revoke Sign-in Sessions*).
  2. **Set semula kata laluan** & paksa pendaftaran semula MFA (*Require Re-register MFA*).
  3. **Buang perubahan penyerang** (kaedah MFA asing, peraturan *inbox forwarding*, aplikasi OAuth tidak sah).
  4. **Siasat aktiviti 24–72 jam** (e-mel keluar/BEC, muat turun fail OneDrive/SharePoint, akses VPN).
  5. **Sekat IP/ASN berbahaya** pada *Conditional Access* atau *Firewall* dan lengkapkan rekod penutupan tiket.

> Rujuk panduan penuh, matriks keputusan serta templat salin-tampal dalam [impossible-travel-l1-l2.md](impossible-travel-l1-l2.md).

## Cara Menjalankan Skrip Ujian

```bash
# Windows
py test_impossible_travel.py

# Linux / macOS
python3 test_impossible_travel.py
```

## Tip Penalaan (*False Positive Tuning*)

- Kecualikan julat IP / ASN **VPN korporat** dan gerbang **SASE** (seperti Zscaler).
- Pertimbangkan pengecualian bagi **Apple iCloud Private Relay** dan rangkaian perayauan telko.
- Gunakan ambang gabungan yang realistik: **jarak >= 500 km**, **kelajuan >= 800 km/j** dalam **tempoh <= 2 jam**.

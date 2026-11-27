# Impossible Travel Detection & SOC Triage Kit (MITRE ATT&CK T1078)

Kit operasi keselamatan siber (*Security Operations Center*) bagi mengesan, menyiasat dan membendung ancaman **Impossible Travel** di bawah teknik **MITRE ATT&CK `T1078` (Valid Accounts)**.

Direka untuk kegunaan bersama oleh **SOC Analyst Tahap 1 (L1)**, **SOC Analyst Tahap 2 (L2)** dan **Detection Engineer**.

## Kandungan Repositori

| Fail | Peranan | Penerangan |
| :--- | :--- | :--- |
| [impossible-travel-l1-l2.md](impossible-travel-l1-l2.md) | SOC L1 & L2 | Senarai semak *triage* 5–10 minit, matriks keputusan *True/False Positive*, templat eskalasi, langkah siasatan pasca log masuk dan pembendungan. |
| [sigma_impossible_travel.yml](sigma_impossible_travel.yml) | Detection Engineer | Peraturan pengesanan format Sigma (sumber terbuka & boleh ditukar kepada pelbagai SIEM). |
| [sentinel_kql.kql](sentinel_kql.kql) | Detection Engineer | Kueri KQL untuk Microsoft Sentinel (`SigninLogs`) lengkap dengan kiraan jarak GPS, kelajuan dan senarai putih VPN. |
| [splunk_spl.spl](splunk_spl.spl) | Detection Engineer | Kueri SPL untuk Splunk dengan `iplocation`, kiraan jarak Haversine dan penapisan *false positive*. |
| [impossible-travel-sample-logs.json](impossible-travel-sample-logs.json) | Ujian & Latihan | Log simulasi bagi kes *True Positive* (Kuala Lumpur → Frankfurt dalam 22 minit) dan *False Positive* (VPN korporat). |
| [test_impossible_travel.py](test_impossible_travel.py) | Ujian & Latihan | Skrip Python tanpa kebergantungan luar untuk menguji logik pengesanan ke atas log simulasi. |

## Cara Menjalankan Skrip Ujian

Jalankan skrip ujian ke atas fail log simulasi:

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

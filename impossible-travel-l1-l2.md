# Playbook SOC: Triage & Tindakan Diambil (*Action Taken*) — Impossible Travel (MITRE ATT&CK T1078)

**Tahap Risiko:** Tinggi – Kritikal  
**Sasaran Pengguna:** SOC Analyst Tahap 1 (L1), SOC Analyst Tahap 2 (L2) & Detection Engineer  
**SLA Triage Awal:** <= 15 Minit

---

## 1. Langkah Triage Pantas (SOC Analyst L1 — 5 hingga 10 Minit)

Semak 5 petunjuk utama ini bagi kedua-dua log masuk (**Log Masuk 1** dan **Log Masuk 2**):

| No. | Perkara Disemak | Sumber / Alat | Tanda Mencurigakan (*Red Flag*) |
| :--- | :--- | :--- | :--- |
| **1** | **IP Sumber, ASN & Reputasi** | SIEM, AbuseIPDB, VirusTotal, IPinfo | IP daripada *hosting/VPS*, *Tor exit node*, VPN awam murah atau negara berisiko tinggi. |
| **2** | **Peranti & User-Agent** | Entra ID / Okta / Log Aplikasi | *Device ID* berbeza, peranti tidak terurus (*unmanaged*), OS/pelayar asing atau skrip (`curl`, `python-requests`). |
| **3** | **Status MFA & Sesi Token** | Sign-in Logs / MFA Logs | Log masuk berjaya tanpa cabaran MFA baharu (tanda kecurian *session cookie/token*) atau banyak permintaan MFA ditolak (*MFA fatigue*). |
| **4** | **Corak Masa & Jarak** | SIEM / Skrip Ujian | Dua negara berbeza dalam tempoh < 2 jam dengan kelajuan perjalanan mustahil (> 800 km/j). |
| **5** | **Pengesahan Pengguna** | Telefon / Teams / HR Travel Log | Pengguna menafikan log masuk atau tiada rekod perjalanan rasmi/cuti ke luar negara. *(Elak hubungi melalui e-mel akaun yang mungkin telah dikompromi.)* |

---

## 2. Matriks Keputusan & Tindakan Diambil (*Action Taken*)

### A. Kes 1: *False Positive* (VPN Korporat / SASE / Private Relay / Perayauan Telko)
**Kriteria:** IP kedua sah milik gerbang VPN syarikat, SASE (Zscaler/Cloudflare), Apple iCloud Private Relay atau perayauan mudah alih, serta menggunakan peranti terurus yang sama.

**Action Taken (SOC L1):**
1. Rekodkan bukti IP, ASN dan *Device ID* yang sepadan dalam tiket insiden.
2. Tutup amaran sebagai **`False Positive — Benign Activity`**.
3. Hantar permintaan penalaan (*Tuning Request*) kepada **Detection Engineer** untuk menambah IP/ASN sah ke dalam senarai putih peraturan SIEM.

---

### B. Kes 2: *Benign True Positive* (Pengguna Sah di Luar Negara / VPN Peribadi)
**Kriteria:** Pengguna mengesahkan sendiri melalui saluran berasingan (telefon/Teams) bahawa mereka sedang berada di luar negara atau mengaktifkan VPN peribadi.

**Action Taken (SOC L1):**
1. Rekodkan masa, saluran pengesahan dan jawapan pengguna dalam tiket.
2. Ingatkan pengguna tentang polisi penggunaan VPN peribadi syarikat (jika berkaitan).
3. Tutup amaran sebagai **`Benign True Positive — User Confirmed`**.

---

### C. Kes 3: *True Positive* / Disyaki Kompromi Akaun (Tindakan Segera SOC L1 & L2)
**Kriteria:** Pengguna menafikan log masuk (atau tidak dapat dihubungi bagi akaun berkeistimewaan tinggi), IP/ASN berisiko, peranti tidak dikenali, atau terdapat tanda kecurian token/MFA.

#### Tindakan Segera SOC L1 (Pembendungan Awal & Eskalasi)
1. **Eskalasi segera ke SOC L2** dengan keutamaan **Tinggi/Kritikal** menggunakan templat di Bahagian 3.
2. Jika diberi kuasa dalam SOP organisasi, lakukan pembendungan awal:
   - **Batalkan sesi aktif** (*Revoke Sign-in Sessions*) bagi akaun terjejas.
   - **Sekat log masuk sementara** (*Block Sign-in*) jika serangan sedang aktif.

#### Tindakan Siasatan & Pembendungan SOC L2 (*Action Taken*)
1. **Hentikan Akses Penyerang (*Containment*):**
   - Laksanakan **`Revoke Sign-in Sessions`** / *Sign out everywhere* (Entra ID, M365, Google Workspace, VPN).
   - **Set semula kata laluan** akaun yang terjejas.
   - **Paksa pendaftaran semula MFA** (*Require Re-register MFA*) dan buang sebarang peranti MFA asing yang baru didaftarkan.
2. **Bersihkan Mekanisme Kekal Penyerang (*Eradication*):**
   - Semak dan padam peraturan e-mel mencurigakan (*Inbox Forwarding*, *Auto-Delete*, *RSS/Archive Rules*).
   - Semak dan batalkan kebenaran aplikasi OAuth pihak ketiga yang mencurigakan (*Enterprise Applications / Consent Grants*).
   - Sekat IP atau ASN penyerang melalui *Conditional Access* atau *Firewall* jika perlu.
3. **Siasat Impak Pasca Log Masuk (24–72 Jam):**
   - Semak e-mel keluar (*Sent Items* / *Message Trace*) untuk mengesan penghantaran *phishing* dalaman atau luaran (*BEC*).
   - Semak log akses data (OneDrive, SharePoint, Google Drive) bagi sebarang muat turun atau perkongsian fail luar biasa.
   - Semak log EDR/VPN bagi tanda pergerakan dalaman (*lateral movement*) jika penyerang mencapai rangkaian korporat.
4. **Pemulihan & Pengajaran (*Recovery & Lessons Learned*):**
   - Aktifkan semula akaun hanya selepas pengguna selesai menukar kata laluan & mendaftar semula MFA yang disahkan.
   - Hantar laporan ringkas dan cadangan penambahbaikan (*Conditional Access* / peraturan pengesanan) kepada **Detection Engineer**.

---

## 3. Templat Eskalasi L1 ke L2

```text
[ESKALASI SOC L1 -> L2] Amaran Impossible Travel (MITRE ATT&CK T1078)
Keutamaan         : Tinggi / Kritikal
Akaun Pengguna    : <nama.pengguna@syarikat.com>
Log Masuk 1       : <Masa UTC+8> | <Bandar, Negara> | <IP 1> | <ASN 1> | <Peranti/UA 1>
Log Masuk 2       : <Masa UTC+8> | <Bandar, Negara> | <IP 2> | <ASN 2> | <Peranti/UA 2>
Jarak & Kelajuan  : <Jarak km> dalam <Tempoh minit> (~<Kelajuan km/j>)
Reputasi IP 2     : <Bersih / Berisiko - AbuseIPDB/VirusTotal>
Status MFA        : <Lulus MFA / Tiada cabaran MFA (potensi curi token)>
Pengesahan        : <Pengguna menafikan / Tidak dapat dihubungi>
Tindakan Awal L1  : <Tiada / Revoke session dijalankan / Eskalasi segera ke L2>
```

---

## 4. Templat Rekod *Action Taken* & Penutupan Tiket (Jira / ServiceNow / TheHive)

```text
Klasifikasi Akhir : True Positive / Benign True Positive / False Positive
Ringkasan Siasatan:
- <Nyatakan hasil semakan IP, ASN, Device ID, MFA dan pengesahan pengguna>

Tindakan Diambil (Action Taken):
- [ ] Sesi log masuk aktif dibatalkan (Revoke Sign-in Sessions)
- [ ] Kata laluan diset semula & MFA didaftarkan semula
- [ ] Peraturan peti masuk (inbox rules) & aplikasi OAuth disemak/dibersihkan
- [ ] Log akses fail & penghantaran e-mel (24-72 jam) disahkan bersih / direkodkan
- [ ] IP penyerang disekat pada Conditional Access / Firewall
- [ ] Maklum balas penalaan dihantar kepada Detection Engineer (jika False Positive)

Status Akhir      : Ditutup / Dipantau 24 Jam
```

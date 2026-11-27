# Playbook SOC: Impossible Travel (MITRE ATT&CK T1078)

**Tahap Risiko:** Tinggi – Kritikal  
**Sasaran Pengguna:** SOC Analyst L1, SOC Analyst L2 & Detection Engineer

---

## Bahagian 1: Senarai Semak Triage Pantas (SOC Analyst L1 — 5 hingga 10 Minit)

1. **Semak Reputasi IP & Pemilik ASN**
   - Bandingkan kedua-dua IP sumber (contohnya di AbuseIPDB, VirusTotal, IPinfo).
   - Sahkan sama ada IP kedua milik **VPN korporat**, gerbang **SASE/Zscaler**, **Apple iCloud Private Relay**, atau rangkaian telko perayauan (*roaming*).
2. **Bandingkan Peranti & User-Agent**
   - Adakah kedua-dua log masuk datang daripada *Device ID* yang sama (peranti terurus Intune/MDM)?
   - Perhatikan jika log masuk kedua menggunakan OS/pelayar asing atau alat skrip (seperti `python-requests` atau `curl`).
3. **Semak Status MFA & Kaedah Log Masuk**
   - Adakah log masuk kedua berjaya tanpa cabaran MFA baharu (petunjuk potensi kecurian *session token/cookie*)?
   - Adakah terdapat cubaan *MFA fatigue* sebelum log masuk berjaya?
4. **Sahkan Konteks Pengguna**
   - Semak jika pengguna sedang bercuti/bertugas di luar negara.
   - Jika ragu-ragu, hubungi pengguna melalui saluran luar e-mel (telefon atau panggilan Teams).

### Matriks Keputusan L1

| Petunjuk | Keputusan | Tindakan |
| :--- | :--- | :--- |
| IP milik VPN korporat / Private Relay + peranti terurus sama | **False Positive** | Tutup tiket dengan bukti & cadangkan penalaan senarai putih. |
| Negara asing + IP berisiko + peranti tidak dikenali / MFA dilangkau | **True Positive (Disyaki)** | Eskalasi segera ke **SOC L2** dengan templat di bawah. |

### Templat Eskalasi L1 ke L2

```text
Ringkasan Insiden : Amaran Impossible Travel (T1078)
Akaun Pengguna    : <user@syarikat.com>
Log Masuk 1       : <Masa UTC+8> | <Bandar, Negara> | <IP 1> | <Peranti/UA>
Log Masuk 2       : <Masa UTC+8> | <Bandar, Negara> | <IP 2> | <Peranti/UA>
Jarak & Kelajuan  : <Jarak km> dalam <Tempoh> (<Kelajuan km/j>)
Status Reputasi   : <Reputasi IP 2 / ASN>
Status Pengesahan : <Belum disahkan / Pengguna nafi log masuk>
```

---

## Bahagian 2: Siasatan Mendalam & Pembendungan (SOC Analyst L2)

### A. Siasatan Pasca Log Masuk (24–72 Jam)
- **Audit E-mel (Exchange / M365 / Google Workspace):** Semak penciptaan peraturan *inbox forwarding*, pemadaman automatik, atau penghantaran e-mel pancingan data dalaman.
- **Identiti & MFA:** Semak jika penyerang mendaftarkan peranti MFA baharu atau memberi kebenaran kepada aplikasi OAuth pihak ketiga.
- **Akses Data:** Semak muat turun fail luar biasa di OneDrive, SharePoint atau Google Drive daripada IP penyerang.

### B. Tindakan Pembendungan (*Containment*)
1. **Batalkan semua sesi aktif** (*Revoke Sign-in Sessions* / *Sign out everywhere*).
2. **Set semula kata laluan** akaun yang terjejas.
3. **Buang perubahan tidak sah** (kaedah MFA asing, peraturan *inbox*, aplikasi OAuth berbahaya).
4. **Sekat IP/ASN berbahaya** pada *Conditional Access* atau *firewall*.

### C. Gelung Maklum Balas ke Detection Engineer
- Rekodkan ASN/julat IP sah yang menyebabkan *false positive* untuk dimasukkan ke dalam senarai putih peraturan.
- Kemas kini ambang jarak/kelajuan jika perlu mengikut pola kerja hibrid organisasi.

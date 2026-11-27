#!/usr/bin/env python3
"""
Skrip ujian ringkas bagi logik pengesanan Impossible Travel (MITRE ATT&CK T1078).
Menggunakan pustaka piawai Python sahaja (tiada kebergantungan luar).
"""

from __future__ import annotations

import argparse
import json
import math
from datetime import datetime
from pathlib import Path

# Parameter pengesanan (selaras dengan kueri Sentinel KQL & Splunk SPL)
JARAK_MINIMUM_KM = 500.0
KELAJUAN_MAKS_KMJ = 800.0
TEMPOH_MAKS_JAM = 2.0
SENARAI_PUTIH_IP = {
    "203.0.113.10",  # Contoh VPN Pejabat HQ / SG
    "198.51.100.25",  # Contoh Gerbang SASE
}


def kira_jarak_haversine(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Mengira jarak permukaan bumi (km) antara dua koordinat GPS."""
    jejari_bumi_km = 6371.0
    dlat = math.radians(lat2 - lat1)
    dlon = math.radians(lon2 - lon1)
    a = (
        math.sin(dlat / 2) ** 2
        + math.cos(math.radians(lat1))
        * math.cos(math.radians(lat2))
        * math.sin(dlon / 2) ** 2
    )
    return jejari_bumi_km * 2 * math.asin(math.sqrt(a))


def analisis_senario(senario: dict) -> dict:
    """Menilai satu senario log masuk dan mengembalikan keputusan pengesanan."""
    nama = senario.get("scenario", "TIDAK_DINAMAKAN")
    peristiwa = senario.get("events", [])
    if len(peristiwa) < 2:
        return {"senario": nama, "amaran": False, "status": "Kurang daripada 2 log masuk."}

    ev1, ev2 = peristiwa[0], peristiwa[1]
    ip1, ip2 = ev1["IPAddress"], ev2["IPAddress"]
    pengguna = ev2["UserPrincipalName"]

    if ip1 in SENARAI_PUTIH_IP or ip2 in SENARAI_PUTIH_IP:
        return {
            "senario": nama,
            "pengguna": pengguna,
            "amaran": False,
            "status": "DITAPIS (False Positive - IP Senarai Putih VPN/SASE)",
            "ip1": ip1,
            "ip2": ip2,
        }

    masa1 = datetime.fromisoformat(ev1["TimeGenerated"])
    masa2 = datetime.fromisoformat(ev2["TimeGenerated"])
    beza_jam = abs((masa2 - masa1).total_seconds()) / 3600.0

    loc1 = ev1["LocationDetails"]
    loc2 = ev2["LocationDetails"]
    jarak_km = kira_jarak_haversine(
        loc1["geoCoordinates"]["latitude"],
        loc1["geoCoordinates"]["longitude"],
        loc2["geoCoordinates"]["latitude"],
        loc2["geoCoordinates"]["longitude"],
    )
    kelajuan_kmj = jarak_km / beza_jam if beza_jam > 0 else float("inf")

    berbeza_negara = loc1["countryOrRegion"] != loc2["countryOrRegion"]
    cetus_amaran = (
        berbeza_negara
        and 0 < beza_jam <= TEMPOH_MAKS_JAM
        and jarak_km >= JARAK_MINIMUM_KM
        and kelajuan_kmj >= KELAJUAN_MAKS_KMJ
    )

    return {
        "senario": nama,
        "pengguna": pengguna,
        "lokasi1": f"{loc1['city']}, {loc1['countryOrRegion']}",
        "lokasi2": f"{loc2['city']}, {loc2['countryOrRegion']}",
        "ip1": ip1,
        "ip2": ip2,
        "jarak_km": round(jarak_km, 1),
        "beza_minit": round(beza_jam * 60, 1),
        "kelajuan_kmj": round(kelajuan_kmj, 1),
        "amaran": cetus_amaran,
        "status": "AMARAN KRITIKAL (Impossible Travel Dikesan)" if cetus_amaran else "TIADA AMARAN",
    }


def cari_fail_log_lalai() -> Path:
    akar = Path(__file__).resolve().parent
    calon = [
        akar / "impossible-travel-sample-logs.json",
        akar.parent / "samples" / "impossible-travel-sample-logs.json",
    ]
    for p in calon:
        if p.exists():
            return p
    return calon[0]


def main() -> None:
    parser = argparse.ArgumentParser(description="Uji logik pengesanan Impossible Travel (T1078).")
    parser.add_argument(
        "--fail-log",
        type=Path,
        default=cari_fail_log_lalai(),
        help="Laluan ke fail JSON log simulasi.",
    )
    args = parser.parse_args()

    with args.fail_log.open("r", encoding="utf-8") as f:
        senarai_senario = json.load(f)

    print("=== Keputusan Ujian Pengesanan Impossible Travel (MITRE T1078) ===\n")
    jumlah_amaran = 0
    for item in senarai_senario:
        hasil = analisis_senario(item)
        if hasil.get("amaran"):
            jumlah_amaran += 1

        print(f"Senario  : {hasil['senario']}")
        print(f"Pengguna : {hasil.get('pengguna', '-')}")
        if "jarak_km" in hasil:
            print(f"Laluan   : {hasil['lokasi1']} ({hasil['ip1']}) -> {hasil['lokasi2']} ({hasil['ip2']})")
            print(f"Ukuran   : {hasil['jarak_km']} km dalam {hasil['beza_minit']} minit (~{hasil['kelajuan_kmj']} km/j)")
        else:
            print(f"IP       : {hasil.get('ip1')} -> {hasil.get('ip2')}")
        print(f"Keputusan: {hasil['status']}\n")

    print(f"Ringkasan: {jumlah_amaran} daripada {len(senarai_senario)} senario mencetuskan amaran.")


if __name__ == "__main__":
    main()

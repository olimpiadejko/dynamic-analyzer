from datetime import datetime
import json
import math
import os
import re
import time
import pefile

DEFAULT_SUSPICIOUS_APIS = (
    "virtualalloc",
    "virtualprotect",
    "createremotethread",
    "writeprocessmemory",
    "loadlibrary",
    "getprocaddress",
    "urldownloadtofile",
    "regsetvalue",
    "shellexecute",
)


def calculate_section_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    entropy = 0.0
    data_len = len(data)
    for x in range(256):
        p_x = data.count(bytes([x])) / data_len
        if p_x > 0:
            entropy += -p_x * math.log2(p_x)
    return entropy


def extract_iocs_from_binary(data: bytes) -> dict:
    raw_urls = set(
        re.findall(rb"https?://[a-zA-Z0-9.\-_:/?#\[\]@!$&'()*+,;=]{5,120}", data)
    )
    benign_url_domains = (
        "microsoft.com",
        "windowsupdate.com",
        "digicert.com",
        "verisign.com",
        "globalsign.com",
        "sectigo.com",
        "entrust.net",
        "w3.org",
        "xml.org",
        "schemas.",
        "crl.",
        "ocsp.",
    )
    decoded_urls = []
    for u in raw_urls:
        url_str = u.decode("ascii", errors="ignore").rstrip("0Z")
        if not any(domain in url_str.lower() for domain in benign_url_domains):
            decoded_urls.append(url_str)

    ipv4_pattern = (
        rb"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
        rb"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
    )
    raw_ips = set(re.findall(ipv4_pattern, data))
    valid_ips = []
    for ip_bytes in raw_ips:
        ip_str = ip_bytes.decode("ascii", errors="ignore")
        parts = [int(p) for p in ip_str.split(".")]
        if parts[0] in (0, 1, 2, 4, 6, 10, 16, 127) or parts[0] >= 224:
            continue
        if parts[0] == 192 and parts[1] == 168:
            continue
        if parts[0] == 172 and 16 <= parts[1] <= 31:
            continue
        if parts[3] == 0:
            continue
        valid_ips.append(ip_str)

    suspicious_patterns = {
        "vssadmin": "Próba usunięcia kopii zapasowych (Ransomware)",
        "wbadmin": "Modyfikacja kopii zapasowych systemu",
        "bcdedit": "Modyfikacja rozruchu Windows",
        "currentversion\\run": "Ścieżka autostartu w rejestrze",
        "powershell": "Odwołanie do PowerShell",
        "-encodedcommand": "Ukryta komenda PowerShell Base64",
        "cmd.exe /c": "Uruchamianie powłoki CMD",
        "isdebuggerpresent": "Wykrywanie debuggera (Anti-Debug)",
        "vboxguest": "Wykrywanie VirtualBox (Anti-VM)",
        "vmware": "Wykrywanie VMware (Anti-VM)",
    }
    lower_data = data.lower()
    found_behaviors = []
    for pattern, desc in suspicious_patterns.items():
        if pattern.encode("ascii") in lower_data or pattern.encode("utf-16le") in lower_data:
            found_behaviors.append(f"{pattern} ({desc})")

    return {
        "urls": sorted(list(set(decoded_urls)))[:10],
        "ips": sorted(list(set(valid_ips)))[:10],
        "behaviors": found_behaviors,
    }


def calculate_risk_level(score: int) -> str:
    if score >= 7:
        return "Wysokie"
    if score > 3:
        return "Średnie"
    return "Niskie"


def run_static_analysis(
    file_path: str,
    original_filename: str,
    content: bytes,
    md5_hash: str,
    sha256_hash: str,
    custom_apis: str = "",
) -> tuple[dict, list[dict], int]:
    current_time = datetime.now().strftime("%H:%M:%S")
    events: list[dict] = []
    risk_score = 0

    static_summary = {
        "md5": md5_hash,
        "sha256": sha256_hash,
        "sections_count": None,
        "imports_count": None,
        "authenticode": "Nieznany",
        "urls": [],
        "ips": [],
        "behaviors": [],
        "urls_count": 0,
        "ips_count": 0,
        "suspicious_behaviors_count": 0,
    }

    events.append({
        "time": current_time,
        "message": f"Wgrano plik ({original_filename}). SHA-256: {sha256_hash}",
        "type": "Plik",
    })
    events.append({
        "time": current_time,
        "message": f"MD5: {md5_hash}",
        "type": "Plik",
    })

    iocs = extract_iocs_from_binary(content)
    static_summary["urls"] = iocs["urls"]
    static_summary["ips"] = iocs["ips"]
    static_summary["behaviors"] = iocs["behaviors"]
    static_summary["urls_count"] = len(iocs["urls"])
    static_summary["ips_count"] = len(iocs["ips"])
    static_summary["suspicious_behaviors_count"] = len(iocs["behaviors"])

    if iocs["urls"]:
        risk_score += 2
        events.append({
            "time": current_time,
            "message": f"Wykryte adresy URL w pliku ({len(iocs['urls'])}): {', '.join(iocs['urls'][:3])}",
            "type": "Sieć",
        })
    if iocs["ips"]:
        risk_score += 1
        events.append({
            "time": current_time,
            "message": f"Wykryte adresy IP w pliku ({len(iocs['ips'])}): {', '.join(iocs['ips'][:5])}",
            "type": "Sieć",
        })
    if iocs["behaviors"]:
        risk_score += min(2, len(iocs["behaviors"]))
        events.append({
            "time": current_time,
            "message": f"Podejrzane ciągi znaków w pliku: {', '.join(iocs['behaviors'][:4])}",
            "type": "Proces",
        })

    try:
        pe = pefile.PE(file_path, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )

        sections_count = len(pe.sections) if hasattr(pe, "sections") else 0
        static_summary["sections_count"] = sections_count

        if hasattr(pe, "FILE_HEADER") and hasattr(pe.FILE_HEADER, "TimeDateStamp"):
            ts = pe.FILE_HEADER.TimeDateStamp
            current_ts = int(time.time())
            if ts > current_ts + 86400 or ts < 631152000:
                risk_score += 2
                events.append({
                    "time": current_time,
                    "message": "Podejrzana data kompilacji (Timestomping — data z przyszłości lub przed 1990 r.)",
                    "type": "Plik",
                })

        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
        ]
        if sec_dir.VirtualAddress > 0 and sec_dir.Size > 0:
            risk_score = max(0, risk_score - 3)
            static_summary["authenticode"] = "Obecny katalog certyfikatu"
            events.append({
                "time": current_time,
                "message": "Plik zawiera certyfikat podpisu cyfrowego (Authenticode).",
                "type": "Plik",
            })
        else:
            static_summary["authenticode"] = "Brak"
            events.append({
                "time": current_time,
                "message": "Brak podpisu cyfrowego w nagłówku PE.",
                "type": "Plik",
            })

        events.append({
            "time": current_time,
            "message": f"Przeanalizowano nagłówek PE. Liczba sekcji: {sections_count}",
            "type": "Proces",
        })

        if hasattr(pe, "sections"):
            for section in pe.sections:
                sec_name = section.Name.decode("utf-8", errors="ignore").strip("\x00")
                if section.SizeOfRawData == 0 and section.Misc_VirtualSize > 0:
                    risk_score += 2
                    events.append({
                        "time": current_time,
                        "message": f"Sekcja '{sec_name}' ma 0 bajtów na dysku, ale {section.Misc_VirtualSize} B w RAM (typowe dla packerów)",
                        "type": "Zasoby",
                    })

                entropy = calculate_section_entropy(section.get_data())
                if entropy > 7.2:
                    risk_score += 2
                    events.append({
                        "time": current_time,
                        "message": f"Sekcja '{sec_name}': Entropia = {entropy:.2f} - WYSOKA (Możliwy packer/szyfrowanie)",
                        "type": "Zasoby",
                    })

        suspicious_imports = []
        all_imports = []

        if custom_apis.strip():
            target_apis = tuple(
                api.strip().lower() for api in custom_apis.split(",") if api.strip()
            )
        else:
            target_apis = DEFAULT_SUSPICIOUS_APIS

        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode("utf-8", errors="ignore")
                for imported_function in entry.imports:
                    function_name = (
                        imported_function.name.decode("utf-8", errors="ignore")
                        if imported_function.name
                        else f"Ordinal {imported_function.ordinal}"
                    )
                    all_imports.append(f"{dll_name}: {function_name}")
                    if any(api in function_name.lower() for api in target_apis):
                        suspicious_imports.append(f"{dll_name}: {function_name}")

        static_summary["imports_count"] = len(all_imports)

        if suspicious_imports:
            risk_score += min(2, len(suspicious_imports) // 2)
            events.append({
                "time": current_time,
                "message": f"Wykryte podejrzane funkcje API ({len(suspicious_imports)}): {', '.join(suspicious_imports[:5])}",
                "type": "Proces",
            })

        events.append({
            "time": current_time,
            "message": f"Liczba wykrytych importów łącznie: {len(all_imports)}",
            "type": "Plik",
        })
        pe.close()
    except Exception:
        events.append({
            "time": current_time,
            "message": "Ostrzeżenie strukturalne PE: Plik ma niestandardową strukturę nagłówka.",
            "type": "Zasoby",
        })

    return static_summary, events, risk_score


def parse_sysmon_json(
    json_path: str, sample_filename: str, risk_score: int
) -> tuple[list[dict], int, int]:
    events: list[dict] = []
    if not os.path.exists(json_path):
        return events, risk_score, 0

    with open(json_path, "r", encoding="utf-8-sig") as jf:
        sysmon_events = json.load(jf)
        if isinstance(sysmon_events, dict):
            sysmon_events = [sysmon_events]

    tracked_guids = set()
    for ev in sysmon_events:
        ev_data = ev.get("Data") or ev.get("EventData") or {}
        image = str(ev_data.get("Image", ""))
        parent_image = str(ev_data.get("ParentImage", ""))
        proc_guid = ev_data.get("ProcessGuid")
        parent_guid = ev_data.get("ParentProcessGuid")

        if (
            sample_filename.lower() in image.lower()
            or sample_filename.lower() in parent_image.lower()
        ):
            if proc_guid:
                tracked_guids.add(proc_guid)
            if parent_guid and sample_filename.lower() in parent_image.lower():
                tracked_guids.add(parent_guid)

    added_new = True
    while added_new:
        added_new = False
        for ev in sysmon_events:
            ev_data = ev.get("Data") or ev.get("EventData") or {}
            parent_guid = ev_data.get("ParentProcessGuid")
            proc_guid = ev_data.get("ProcessGuid")
            if parent_guid in tracked_guids and proc_guid and proc_guid not in tracked_guids:
                tracked_guids.add(proc_guid)
                added_new = True

    for ev in sysmon_events:
        ev_id = int(ev.get("EventId", 0))
        ev_data = ev.get("Data") or ev.get("EventData") or {}
        image = str(ev_data.get("Image", ""))
        parent = str(ev_data.get("ParentImage", ""))
        proc_guid = ev_data.get("ProcessGuid")
        source_guid = ev_data.get("SourceProcessGuid")

        is_related = (
            sample_filename.lower() in image.lower()
            or sample_filename.lower() in parent.lower()
            or (proc_guid and proc_guid in tracked_guids)
            or (source_guid and source_guid in tracked_guids)
        )
        if not is_related:
            continue

        now_s = datetime.now().strftime("%H:%M:%S")
        proc_name = os.path.basename(image) if image else "Nieznany proces"

        if ev_id == 1:
            cmd_line = str(ev_data.get("CommandLine", ""))
            if any(
                lolbin in proc_name.lower()
                for lolbin in ("powershell.exe", "cmd.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe")
            ):
                risk_score += 2
            events.append({
                "time": now_s,
                "message": f"[Sysmon] Uruchomiono proces: {proc_name} | Polecenie: {cmd_line[:140]}",
                "type": "Proces",
            })
        elif ev_id == 5:
            events.append({
                "time": now_s,
                "message": f"[Sysmon] Proces zakończył działanie: {proc_name}",
                "type": "Proces",
            })
        elif ev_id == 8:
            risk_score += 4
            target_img = os.path.basename(str(ev_data.get("TargetImage", "")))
            events.append({
                "time": now_s,
                "message": f"[Sysmon] WSTRZYKNIĘCIE WĄTKU (CreateRemoteThread): {proc_name} -> {target_img}",
                "type": "Proces",
            })
        elif ev_id == 10:
            target_img = os.path.basename(str(ev_data.get("TargetImage", "")))
            if "lsass.exe" in target_img.lower():
                risk_score += 5
                events.append({
                    "time": now_s,
                    "message": f"[Sysmon] Krytyczny dostęp do pamięci procesu LSASS przez {proc_name}!",
                    "type": "Proces",
                })
        elif ev_id == 11:
            target_file = str(ev_data.get("TargetFilename", ""))
            if any(ext in target_file.lower() for ext in (".exe", ".dll", ".bat", ".ps1", ".vbs")):
                risk_score += 2
            events.append({
                "time": now_s,
                "message": f"[Sysmon] Utworzono plik: {target_file}",
                "type": "Plik",
            })
        elif ev_id in (12, 13, 14):
            target_obj = str(ev_data.get("TargetObject", ""))
            details = str(ev_data.get("Details", ""))
            if any(key in target_obj.lower() for key in ("\\run", "winlogon", "services", "windows defender")):
                risk_score += 3
            msg_details = f" = {details[:80]}" if details else ""
            events.append({
                "time": now_s,
                "message": f"[Sysmon] Zmiana w rejestrze: {target_obj}{msg_details}",
                "type": "Zasoby",
            })
        elif ev_id == 22:
            risk_score += 1
            query_name = str(ev_data.get("QueryName", ""))
            events.append({
                "time": now_s,
                "message": f"[Sysmon] Zapytanie DNS ({proc_name}): {query_name}",
                "type": "Sieć",
            })
        elif ev_id in (23, 26):
            target_file = str(ev_data.get("TargetFilename", ""))
            events.append({
                "time": now_s,
                "message": f"[Sysmon] Usunięto plik: {target_file}",
                "type": "Plik",
            })

    return events, risk_score, len(tracked_guids)

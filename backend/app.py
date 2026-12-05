from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.responses import FileResponse, Response
import html
import os
import hashlib
import pefile
from datetime import datetime
import time
import uuid
import math
import json
import csv
import shutil
import re
from backend.sandbox.virtualbox import (
    restore_snapshot,
    start_vm,
    poweroff_vm,
    get_vm_state,
    copy_file_to_guest,
    run_sample_in_guest,
    export_and_fetch_sysmon_json,
    start_procmon_analysis_in_guest,
    fetch_procmon_csv
)
from starlette.concurrency import run_in_threadpool
from playwright.sync_api import sync_playwright

def render_pdf_sync(html_content: str) -> bytes:
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page()
        page.set_content(html_content, wait_until="load")
        pdf_bytes = page.pdf(
            format="A4",
            print_background=True,
            margin={"top": "15mm", "right": "15mm", "bottom": "15mm", "left": "15mm"}
        )
        browser.close()
        return pdf_bytes

app = FastAPI(title="Mini Dynamic Analyzer", version="1.2")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.abspath(os.path.join(BASE_DIR, "../frontend"))
UPLOADS_DIR = os.path.join(BASE_DIR, "uploads")
HISTORY_FILE = os.path.join(BASE_DIR, "history.json")
os.makedirs(UPLOADS_DIR, exist_ok=True)


def load_history() -> list:
    if os.path.exists(HISTORY_FILE):
        try:
            with open(HISTORY_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return []
    return []


def save_history(history_list: list):
    try:
        with open(HISTORY_FILE, "w", encoding="utf-8") as f:
            json.dump(history_list[:50], f, ensure_ascii=False, indent=2)
    except Exception as e:
        print(f"Błąd zapisu historii: {e}")


ANALYSIS_HISTORY = load_history()


@app.get("/")
async def serve_index():
    return FileResponse(os.path.join(FRONTEND_DIR, "index.html"))


@app.get("/style.css")
async def serve_css():
    return FileResponse(os.path.join(FRONTEND_DIR, "style.css"))


@app.get("/app.js")
async def serve_js():
    return FileResponse(os.path.join(FRONTEND_DIR, "app.js"))


def calculate_section_entropy(data: bytes) -> float:
    """Oblicza entropię Shannona dla danych sekcji pliku PE (zakres 0.0 - 8.0)."""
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
    """Wyciąga z pliku binarnego zakodowane adresy URL, IP oraz podejrzane polecenia/klucze."""
    raw_urls = set(re.findall(rb"https?://[a-zA-Z0-9.\-_:/?#\[\]@!$&'()*+,;=]{5,120}", data))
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
        "ocsp."
    )
    decoded_urls = []
    for u in raw_urls:
        url_str = u.decode("ascii", errors="ignore").rstrip("0Z")
        if not any(domain in url_str.lower() for domain in benign_url_domains):
            decoded_urls.append(url_str)

    # Poprawny regex IPv4 (oktety 0-255) z odfiltrowaniem zakresów technicznych i typowych OID
    ipv4_pattern = rb"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
    raw_ips = set(re.findall(ipv4_pattern, data))
    valid_ips = []
    for ip_bytes in raw_ips:
        ip_str = ip_bytes.decode("ascii", errors="ignore")
        parts = [int(p) for p in ip_str.split(".")]
        # Pomijamy 0.x.x.x, 127.x.x.x, 10.x.x.x, 192.168.x.x, 224+, kończące się na .0 oraz typowe OID (np. 1.3.6.1, 2.16.840.1, 4.1.311.x)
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
        "vmware": "Wykrywanie VMware (Anti-VM)"
    }
    lower_data = data.lower()
    found_behaviors = []
    for pattern, desc in suspicious_patterns.items():
        ascii_pat = pattern.encode("ascii")
        utf16_pat = pattern.encode("utf-16le")
        if ascii_pat in lower_data or utf16_pat in lower_data:
            found_behaviors.append(f"{pattern} ({desc})")

    return {
        "urls": sorted(list(set(decoded_urls)))[:10],
        "ips": sorted(list(set(valid_ips)))[:10],
        "behaviors": found_behaviors
    }

def parse_procmon_csv(csv_path: str) -> list:
    """Odczytuje zdarzenia Procmon z pliku CSV."""

    parsed_events = []

    with open(csv_path, "r", encoding="utf-8-sig", newline="") as csv_file:
        reader = csv.DictReader(csv_file)

        for row in reader:
            process_name = row.get("Process Name", "Nieznany proces")
            operation = row.get("Operation", "Nieznana operacja")
            path = row.get("Path", "")
            result = row.get("Result", "")
            detail = row.get("Detail", "")
            event_time = row.get("Time of Day", datetime.now().strftime("%H:%M:%S"))

            operation_lower = operation.lower()

            if any(x in operation_lower for x in ("reg", "registry")):
                event_type = "Zasoby"
            elif any(x in operation_lower for x in ("tcp", "udp", "network")):
                event_type = "Sieć"
            elif any(x in operation_lower for x in ("process", "thread", "image")):
                event_type = "Proces"
            else:
                event_type = "Plik"

            message = (
                f"[Procmon] {process_name} | {operation} | "
                f"{path} | Wynik: {result}"
            )

            if detail:
                message += f" | Szczegóły: {detail}"

            parsed_events.append({
                "time": event_time,
                "message": message,
                "type": event_type
            })

            # Ograniczenie liczby zdarzeń dodawanych do raportu
            if len(parsed_events) >= 500:
                break

    return parsed_events

def calculate_risk_level(score: int) -> str:
    if score >= 7:
        return "Wysokie"
    elif score > 3:
        return "Średnie"
    return "Niskie"


@app.post("/api/analyze")
async def analyze_file(
    file: UploadFile = File(...),
    custom_apis: str = Form(""),
    timeout: int = Form(5),
    autodelete: str = Form("true")
):
    analysis_start_time = time.monotonic()
    safe_filename = f"{uuid.uuid4()}.exe"
    file_path = os.path.join(UPLOADS_DIR, safe_filename)
    temp_sysmon_dir = os.path.join(UPLOADS_DIR, f"sysmon_{uuid.uuid4()}")
    temp_procmon_dir = os.path.join(UPLOADS_DIR, f"procmon_{uuid.uuid4()}")

    try:
        if not file.filename or not file.filename.lower().endswith(".exe"):
            raise HTTPException(status_code=400, detail="Dozwolone są wyłącznie pliki z rozszerzeniem .exe.")

        content = await file.read()
        if len(content) == 0 or len(content) > 150 * 1024 * 1024:
            raise HTTPException(status_code=400, detail="Plik przekracza dozwolony limit rozmiaru (maksymalnie 150 MB).")

        with open(file_path, "wb") as f:
            f.write(content)

        events = []
        current_time = datetime.now().strftime("%H:%M:%S")
        risk_score = 0
        dynamic_analysis_status = "failed"

        static_analysis = {
            "md5": "",
            "sha256": "",
            "pe_valid": False,
            "sections_count": 0,
            "timestamp": "Brak danych",
            "authenticode": "Nieznany",
            "high_entropy_sections": [],
            "suspicious_imports": [],
            "imports_count": 0,
            "iocs_urls": [],
            "iocs_ips": [],
            "suspicious_behaviors": []
        }

        # 1. Hashowanie
        md5_hash = hashlib.md5(content).hexdigest()
        sha256_hash = hashlib.sha256(content).hexdigest()
        static_analysis["md5"] = md5_hash
        static_analysis["sha256"] = sha256_hash

        events.append({
            "time": current_time,
            "message": f"Wgrano plik ({file.filename}). SHA-256: {sha256_hash}",
            "type": "Plik"
        })
        events.append({
            "time": current_time,
            "message": f"MD5: {md5_hash}",
            "type": "Plik"
        })

        # 2. Analiza statyczna PE + ekstrakcja IOC (Strings)
        iocs = extract_iocs_from_binary(content)
        static_analysis["iocs_urls"] = iocs["urls"]
        static_analysis["iocs_ips"] = iocs["ips"]
        static_analysis["suspicious_behaviors"] = iocs["behaviors"]

        if iocs["urls"]:
            risk_score += 2
            events.append({
                "time": current_time,
                "message": f"Wykryte adresy URL w pliku ({len(iocs['urls'])}): {', '.join(iocs['urls'][:3])}",
                "type": "Sieć"
            })
        if iocs["ips"]:
            risk_score += 1
            events.append({
                "time": current_time,
                "message": f"Wykryte adresy IP w pliku ({len(iocs['ips'])}): {', '.join(iocs['ips'][:5])}",
                "type": "Sieć"
            })
        if iocs["behaviors"]:
            risk_score += min(2, len(iocs["behaviors"]))
            events.append({
                "time": current_time,
                "message": f"Podejrzane ciągi znaków w pliku: {', '.join(iocs['behaviors'][:4])}",
                "type": "Proces"
            })

        try:
            pe = pefile.PE(file_path, fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])

            sections_count = len(pe.sections) if hasattr(pe, 'sections') else 0
            static_analysis["pe_valid"] = True
            static_analysis["sections_count"] = sections_count

            if hasattr(pe, 'FILE_HEADER') and hasattr(pe.FILE_HEADER, 'TimeDateStamp'):
                try:
                    static_analysis["timestamp"] = datetime.fromtimestamp(
                        pe.FILE_HEADER.TimeDateStamp
                    ).strftime("%Y-%m-%d %H:%M:%S")
                except (ValueError, OSError, OverflowError):
                    static_analysis["timestamp"] = "Nieprawidłowa data"

            # Sprawdzenie anomalii daty kompilacji (Timestomping)
            if hasattr(pe, 'FILE_HEADER') and hasattr(pe.FILE_HEADER, 'TimeDateStamp'):
                ts = pe.FILE_HEADER.TimeDateStamp
                current_ts = int(time.time())
                if ts > current_ts + 86400 or ts < 631152000:
                    risk_score += 2
                    events.append({
                        "time": current_time,
                        "message": "Podejrzana data kompilacji (Timestomping — data z przyszłości lub przed 1990 r.)",
                        "type": "Plik"
                    })

            # Sprawdzenie podpisu cyfrowego (Authenticode)
            sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_SECURITY']]
            if sec_dir.VirtualAddress > 0 and sec_dir.Size > 0:
                static_analysis["authenticode"] = "Obecny katalog certyfikatu"
                risk_score = max(0, risk_score - 3)
                events.append({
                    "time": current_time,
                    "message": "Plik zawiera certyfikat podpisu cyfrowego (Authenticode).",
                    "type": "Plik"
                })
            else:
                static_analysis["authenticode"] = "Brak katalogu certyfikatu"

                events.append({
                    "time": current_time,
                    "message": "Brak podpisu cyfrowego w nagłówku PE.",
                    "type": "Plik"
                })
                

            events.append({
                "time": current_time,
                "message": f"Przeanalizowano nagłówek PE. Liczba sekcji: {sections_count}",
                "type": "Proces"
            })

            # Jedna połączona pętla analizy sekcji PE (entropia + rozbieżność rozmiarów)
            if hasattr(pe, 'sections'):
                for section in pe.sections:
                    sec_name = section.Name.decode('utf-8', errors='ignore').strip('\x00')
                    if section.SizeOfRawData == 0 and section.Misc_VirtualSize > 0:
                        risk_score += 2
                        events.append({
                            "time": current_time,
                            "message": f"Sekcja '{sec_name}' ma 0 bajtów na dysku, ale {section.Misc_VirtualSize} B w RAM (typowe dla packerów)",
                            "type": "Zasoby"
                        })

                    sec_data = section.get_data()
                    entropy = calculate_section_entropy(sec_data)
                    if entropy > 7.2:
                        static_analysis["high_entropy_sections"].append({
                            "name": sec_name,
                            "entropy": round(entropy, 2)
                        })
                        risk_score += 2
                        events.append({
                            "time": current_time,
                            "message": f"Sekcja '{sec_name}': Entropia = {entropy:.2f} - WYSOKA (Możliwy packer/szyfrowanie)",
                            "type": "Zasoby"
                        })

            suspicious_imports = []
            all_imports = []

            if custom_apis.strip():
                target_apis = tuple(api.strip().lower() for api in custom_apis.split(",") if api.strip())
            else:
                target_apis = (
                    'virtualalloc', 'virtualprotect', 'createremotethread',
                    'writeprocessmemory', 'loadlibrary', 'getprocaddress',
                    'urldownloadtofile', 'regsetvalue', 'shellexecute'
                )

            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll_name = entry.dll.decode('utf-8', errors='ignore')
                    for imported_function in entry.imports:
                        function_name = (
                            imported_function.name.decode('utf-8', errors='ignore')
                            if imported_function.name else f"Ordinal {imported_function.ordinal}"
                        )
                        all_imports.append(f"{dll_name}: {function_name}")
                        if any(api in function_name.lower() for api in target_apis):
                            suspicious_imports.append(f"{dll_name}: {function_name}")

            # Zapisanie wszystkich importów
            static_analysis["suspicious_imports"] = suspicious_imports
            static_analysis["imports_count"] = len(all_imports)

            # Sprawdzenie podejrzanych importów
            if suspicious_imports:
                risk_score += min(2, len(suspicious_imports) // 2)
                sus_preview = ", ".join(suspicious_imports[:5])

                events.append({
                    "time": current_time,
                    "message": f"Wykryte podejrzane funkcje API ({len(suspicious_imports)}): {sus_preview}",
                    "type": "Proces"
                })

            # Informacja o wszystkich importach
            events.append({
                "time": current_time,
                "message": f"Liczba wykrytych importów łącznie: {len(all_imports)}",
                "type": "Plik"
            })

            pe.close()
        except Exception:
            events.append({
                "time": current_time,
                "message": "Ostrzeżenie strukturalne PE: Plik ma niestandardową strukturę nagłówka.",
                "type": "Zasoby"
            })

        # 3. Analiza dynamiczna w piaskownicy VirtualBox
        try:
            events.append({
                "time": datetime.now().strftime("%H:%M:%S"),
                "message": "Przywracanie czystego stanu maszyny wirtualnej (snapshot 'CzystyStan_Sysmon')...",
                "type": "Proces"
            })

            if get_vm_state() != "poweroff":
                poweroff_vm()

            restore_snapshot("CzystyStan_Sysmon")
            start_vm()

            guest_exe = f"C:\\Temp\\{safe_filename}"
            copy_file_to_guest(file_path, "C:\\Temp\\")

            # Uruchomienie monitorowania Procmon przed próbką
            events.append({
                "time": datetime.now().strftime("%H:%M:%S"),
                "message": "Uruchamianie monitorowania Procmon...",
                "type": "Proces"
            })

            previous_procmon_csv = start_procmon_analysis_in_guest()

            events.append({
                "time": datetime.now().strftime("%H:%M:%S"),
                "message": f"Uruchamianie próbki {file.filename} w izolowanej piaskownicy (czas obserwacji: {timeout}s)...",
                "type": "Proces"
            })

            run_sample_in_guest(guest_exe)

            # Pobranie nowego CSV po zakończeniu eksportu przez Procmon.
            os.makedirs(temp_procmon_dir, exist_ok=True)
            expected_csv_path = os.path.join(temp_procmon_dir, "latest.csv")

            downloaded_csv_path = fetch_procmon_csv(
                expected_csv_path,
                previous_csv=previous_procmon_csv,
            )
            
            procmon_events = parse_procmon_csv(downloaded_csv_path)
            events.extend(procmon_events)

            events.append({
                "time": datetime.now().strftime("%H:%M:%S"),
                "message": f"Procmon: odczytano {len(procmon_events)} zdarzeń z pliku CSV.",
                "type": "Proces"
            })

            events.append({
                "time": datetime.now().strftime("%H:%M:%S"),
                "message": "Pobrano plik CSV z monitorowania Procmon.",
                "type": "Proces"
            })

            # Eksport logów Sysmon
            os.makedirs(temp_sysmon_dir, exist_ok=True)
            expected_json_path = os.path.join(temp_sysmon_dir, "latest.json")
            downloaded_json_path = export_and_fetch_sysmon_json(expected_json_path)

            if not downloaded_json_path or not os.path.isfile(downloaded_json_path):
                raise RuntimeError("Nie udało się pobrać pliku z logami Sysmon.")

            with open(downloaded_json_path, "r", encoding="utf-8-sig") as jf:
                sysmon_events = json.load(jf)

            if isinstance(sysmon_events, dict):
                sysmon_events = [sysmon_events]

            if not isinstance(sysmon_events, list):
                raise RuntimeError("Nieprawidłowy format logów Sysmon.")

            tracked_guids = set()
            if os.path.exists(downloaded_json_path):
                with open(downloaded_json_path, "r", encoding="utf-8-sig") as jf:
                    sysmon_events = json.load(jf)
                    if isinstance(sysmon_events, dict):
                        sysmon_events = [sysmon_events]

                for ev in sysmon_events:
                    ev_data = ev.get("Data") or ev.get("EventData") or {}
                    image = str(ev_data.get("Image", ""))
                    parent_image = str(ev_data.get("ParentImage", ""))
                    proc_guid = ev_data.get("ProcessGuid")
                    parent_guid = ev_data.get("ParentProcessGuid")

                    if safe_filename.lower() in image.lower() or safe_filename.lower() in parent_image.lower():
                        if proc_guid:
                            tracked_guids.add(proc_guid)
                        if parent_guid and safe_filename.lower() in parent_image.lower():
                            tracked_guids.add(parent_guid)

                for _ in range(2):
                    for ev in sysmon_events:
                        ev_data = ev.get("Data") or ev.get("EventData") or {}
                        if ev_data.get("ParentProcessGuid") in tracked_guids and ev_data.get("ProcessGuid"):
                            tracked_guids.add(ev_data.get("ProcessGuid"))

                for ev in sysmon_events:
                    ev_id = int(ev.get("EventId", 0))
                    ev_data = ev.get("Data") or ev.get("EventData") or {}
                    image = str(ev_data.get("Image", ""))
                    parent = str(ev_data.get("ParentImage", ""))
                    proc_guid = ev_data.get("ProcessGuid")
                    source_guid = ev_data.get("SourceProcessGuid")

                    is_related = (
                        safe_filename.lower() in image.lower()
                        or safe_filename.lower() in parent.lower()
                        or (proc_guid and proc_guid in tracked_guids)
                        or (source_guid and source_guid in tracked_guids)
                    )
                    if not is_related:
                        continue

                    now_s = datetime.now().strftime("%H:%M:%S")
                    proc_name = os.path.basename(image) if image else "Nieznany proces"

                    if ev_id == 1:
                        cmd_line = ev_data.get("CommandLine", "")
                        if any(lolbin in proc_name.lower() for lolbin in ("powershell.exe", "cmd.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe")):
                            risk_score += 2
                        events.append({
                            "time": now_s,
                            "message": f"[Sysmon] Uruchomiono proces: {proc_name} | Polecenie: {cmd_line[:140]}",
                            "type": "Proces"
                        })

                    elif ev_id == 5:
                        events.append({
                            "time": now_s,
                            "message": f"[Sysmon] Proces zakończył działanie: {proc_name}",
                            "type": "Proces"
                        })

                    elif ev_id == 8:
                        risk_score += 4
                        target_img = os.path.basename(str(ev_data.get("TargetImage", "")))
                        events.append({
                            "time": now_s,
                            "message": f"[Sysmon] WSTRZYKNIĘCIE WĄTKU (CreateRemoteThread): {proc_name} -> {target_img}",
                            "type": "Proces"
                        })

                    elif ev_id == 10:
                        target_img = os.path.basename(str(ev_data.get("TargetImage", "")))
                        if "lsass.exe" in target_img.lower():
                            risk_score += 5
                            events.append({
                                "time": now_s,
                                "message": f"[Sysmon] Krytyczny dostęp do pamięci procesu LSASS przez {proc_name}!",
                                "type": "Proces"
                            })

                    elif ev_id == 11:
                        target_file = str(ev_data.get("TargetFilename", ""))
                        if any(ext in target_file.lower() for ext in (".exe", ".dll", ".bat", ".ps1", ".vbs")):
                            risk_score += 2
                        events.append({
                            "time": now_s,
                            "message": f"[Sysmon] Utworzono plik: {target_file}",
                            "type": "Plik"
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
                            "type": "Zasoby"
                        })

                    elif ev_id == 22:
                        risk_score += 1
                        query_name = ev_data.get("QueryName", "")
                        events.append({
                            "time": now_s,
                            "message": f"[Sysmon] Zapytanie DNS ({proc_name}): {query_name}",
                            "type": "Sieć"
                        })

                    elif ev_id in (23, 26):
                        target_file = str(ev_data.get("TargetFilename", ""))
                        events.append({
                            "time": now_s,
                            "message": f"[Sysmon] Usunięto plik: {target_file}",
                            "type": "Plik"
                        })

            dynamic_analysis_status = "completed"

            events.append({
                "time": datetime.now().strftime("%H:%M:%S"),
                "message": f"Analiza dynamiczna zakończona. Śledzone procesy w drzewie: {max(1, len(tracked_guids))}.",
                "type": "Proces"
            })

        except Exception as box_err:
            dynamic_analysis_status = "failed"
            events.append({
                "time": datetime.now().strftime("%H:%M:%S"),
                "message": f"Ostrzeżenie piaskownicy VM: {str(box_err)}",
                "type": "Zasoby"
            })
        finally:
            try:
                if get_vm_state() != "poweroff":
                    poweroff_vm()
            except Exception:
                pass

            if os.path.exists(temp_sysmon_dir):
                shutil.rmtree(temp_sysmon_dir, ignore_errors=True)

            if os.path.exists(temp_procmon_dir):
                shutil.rmtree(temp_procmon_dir, ignore_errors=True)

        if autodelete.lower() == "true" and os.path.exists(file_path):
            try:
                os.remove(file_path)
            except Exception:
                pass

        elapsed_sec = round(time.monotonic() - analysis_start_time, 1)
        events.append({
            "time": datetime.now().strftime("%H:%M:%S"),
            "message": f"Podsumowanie sesji: Całkowity czas analizy: {elapsed_sec}s | Punkty ryzyka: {risk_score}",
            "type": "Zasoby"
        })

        risk_level = calculate_risk_level(risk_score)

        history_entry = {
            "id": str(uuid.uuid4())[:8],
            "filename": file.filename,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "size_mb": round(len(content) / (1024 * 1024), 2),
            "risk_level": risk_level,
            "risk_score": risk_score,
            "dynamic_analysis_status": dynamic_analysis_status,
            "static_analysis": static_analysis,
            "events": events
        }
        ANALYSIS_HISTORY.insert(0, history_entry)
        save_history(ANALYSIS_HISTORY)

        return {
            "status": "completed" if dynamic_analysis_status == "completed" else "partial",
            "dynamic_analysis_status": dynamic_analysis_status,
            "message": (
                "Analiza hybrydowa zakończona pomyślnie"
                if dynamic_analysis_status == "completed"
                else "Analiza statyczna zakończona, ale analiza dynamiczna nie powiodła się"
            ),
            "id": history_entry["id"],
            "risk_level": risk_level,
            "filename": file.filename,
            "size_bytes": len(content),
            "risk_score": risk_score,
            "events": events
        }

    except HTTPException as he:
        raise he
    except Exception as e:
        print(f"BŁĄD SERWERA: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Błąd wewnętrzny serwera: {str(e)}")


@app.get("/api/history")
async def get_history():
    summary_history = [
        {
            "id": item["id"],
            "filename": item["filename"],
            "timestamp": item["timestamp"],
            "size_mb": item["size_mb"],
            "risk_level": item["risk_level"]
        }
        for item in ANALYSIS_HISTORY
    ]
    return {"history": summary_history}


@app.delete("/api/history")
async def clear_history():
    ANALYSIS_HISTORY.clear()
    save_history(ANALYSIS_HISTORY)
    return {"status": "cleared"}


@app.get("/api/report/{analysis_id}")
async def download_report(analysis_id: str):
    target = next((item for item in ANALYSIS_HISTORY if item["id"] == analysis_id), None)
    if not target:
        raise HTTPException(status_code=404, detail="Nie znaleziono raportu o takim ID.")

    template_path = os.path.join(BASE_DIR, "report_template.html")
    with open(template_path, "r", encoding="utf-8") as f:
        template_content = f.read()

    def build_event_rows(events):
        rows = ""

        for e in events:
            event_type = e.get("type", "Proces")

            tag_class = "tag-process"
            if event_type == "Plik":
                tag_class = "tag-file"
            elif event_type == "Sieć":
                tag_class = "tag-network"
            elif event_type == "Zasoby":
                tag_class = "tag-resources"

            rows += (
                f"<tr>"
                f"<td>{html.escape(str(e.get('time', '')))}</td>"
                f"<td>{html.escape(str(e.get('message', '')))}</td>"
                f"<td><span class='tag {tag_class}'>"
                f"{html.escape(str(event_type))}</span></td>"
                f"</tr>"
            )

        return rows


    all_events = target.get("events", [])

    procmon_events = [
        e for e in all_events
        if "[Procmon]" in str(e.get("message", ""))
    ]

    sysmon_events = [
        e for e in all_events
        if "[Sysmon]" in str(e.get("message", ""))
    ]

    other_events = [
        e for e in all_events
        if "[Procmon]" not in str(e.get("message", ""))
        and "[Sysmon]" not in str(e.get("message", ""))
    ]

    static_data = target.get("static_analysis", {})

    static_rows = ""

    static_labels = {
        "md5": "MD5",
        "sha256": "SHA-256",
        "pe_valid": "Poprawna struktura PE",
        "sections_count": "Liczba sekcji PE",
        "timestamp": "Data kompilacji",
        "authenticode": "Katalog certyfikatu",
        "imports_count": "Liczba importów",
        "iocs_urls": "Wykryte adresy URL",
        "iocs_ips": "Wykryte adresy IP",
        "suspicious_behaviors": "Podejrzane ciągi znaków",
        "suspicious_imports": "Podejrzane importy API",
        "high_entropy_sections": "Sekcje o wysokiej entropii"
    }

    for key, label in static_labels.items():
        value = static_data.get(key, "Brak danych")

        if isinstance(value, (list, dict)):
            value = json.dumps(value, ensure_ascii=False)

        static_rows += (
            f"<tr>"
            f"<td>{html.escape(label)}</td>"
            f"<td>{html.escape(str(value))}</td>"
            f"</tr>"
        )

    events_rows = build_event_rows(other_events)
    procmon_rows = build_event_rows(procmon_events)
    sysmon_rows = build_event_rows(sysmon_events)

    risk_class = "risk-low"
    if target['risk_level'] == "Średnie":
        risk_class = "risk-medium"
    elif target['risk_level'] == "Wysokie":
        risk_class = "risk-high"

    final_html = (
    template_content
    .replace("{filename}", html.escape(target["filename"]))
    .replace("{timestamp}", html.escape(target["timestamp"]))
    .replace("{analysis_id}", html.escape(target["id"]))
    .replace("{size_mb}", str(target["size_mb"]))
    .replace("{risk_level}", html.escape(target["risk_level"]))
    .replace("{risk_class}", risk_class)
    .replace("{risk_score}", str(target.get("risk_score", "Brak danych")))
    .replace(
        "{dynamic_status}",
        html.escape(target.get("dynamic_analysis_status", "Nieznany"))
    )
    .replace("{static_rows}", static_rows)
    .replace("{procmon_rows}", procmon_rows)
    .replace("{sysmon_rows}", sysmon_rows)
    .replace("{events_rows}", events_rows)
)

    # Konwersja HTML -> PDF z zachowaniem 100% wyglądu CSS
    pdf_bytes = await run_in_threadpool(render_pdf_sync, final_html)

    safe_pdf_name = f"raport_{os.path.splitext(target['filename'])[0]}_{target['id']}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{safe_pdf_name}"'}
    )
import asyncio
from datetime import datetime
import hashlib
import json
import os
import shutil
import time
import uuid

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, Response
from starlette.concurrency import run_in_threadpool

from backend.analyzer_core import (
    calculate_risk_level,
    parse_sysmon_json,
    run_static_analysis,
)
from backend.report_service import build_report_pdf
from backend.sandbox.config import GUEST_TEMP_DIR, SNAPSHOT_NAME
from backend.sandbox.virtualbox import (
    copy_file_to_guest,
    export_and_fetch_sysmon_json,
    get_vm_state,
    poweroff_vm,
    restore_snapshot,
    run_sample_in_guest,
    start_vm,
    wait_for_guest_additions,
)

app = FastAPI(
    title="Mini Dynamic Analyzer",
    version="1.4",
    description=(
        "API do statycznej analizy plików wykonywalnych (.exe), "
        "uruchamiania próbki w izolowanym środowisku maszyny wirtualnej (VirtualBox) "
        "z eksportem zdarzeń Sysmon oraz generowania raportów PDF."
    ),
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.abspath(os.path.join(BASE_DIR, "../frontend"))
UPLOADS_DIR = os.path.join(BASE_DIR, "uploads")
HISTORY_FILE = os.path.join(BASE_DIR, "history.json")
os.makedirs(UPLOADS_DIR, exist_ok=True)

VM_LOCK = asyncio.Lock()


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


def cleanup_uploaded_file(path: str):
    if path and os.path.exists(path):
        try:
            os.remove(path)
        except OSError:
            pass


ANALYSIS_HISTORY = load_history()


@app.get("/", include_in_schema=False)
async def serve_index():
    return FileResponse(os.path.join(FRONTEND_DIR, "index.html"))


@app.get("/style.css", include_in_schema=False)
async def serve_css():
    return FileResponse(os.path.join(FRONTEND_DIR, "style.css"))


@app.get("/app.js", include_in_schema=False)
async def serve_js():
    return FileResponse(os.path.join(FRONTEND_DIR, "app.js"))


@app.post(
    "/api/analyze",
    summary="Uruchamia analizę statyczną i opcjonalnie dynamiczną pliku .exe",
    description=(
        "Przyjmuje plik wykonywalny (.exe) do 150 MB oraz parametry analizy "
        "(własne podejrzane funkcje API, limit czasu obserwacji w VM, "
        "automatyczne usunięcie pliku po analizie oraz flagę uruchomienia VM). "
        "Zwraca ocenę ryzyka i listę wykrytych zdarzeń."
    ),
)
async def analyze_file(
    file: UploadFile = File(..., description="Plik wykonywalny Windows (.exe), maks. 150 MB."),
    custom_apis: str = Form(
        "",
        description="Opcjonalna lista funkcji API oddzielonych przecinkami, np. VirtualAlloc, RegSetValueEx.",
    ),
    timeout: int = Form(5, description="Czas obserwacji próbki w maszynie wirtualnej w sekundach (1–60)."),
    autodelete: str = Form("true", description="Czy usunąć wgrany plik z serwera po analizie ('true' lub 'false')."),
    run_dynamic: str = Form("true", description="Czy wykonać analizę dynamiczną w VM ('true' lub 'false')."),
):
    analysis_start_time = time.monotonic()
    safe_filename = f"{uuid.uuid4()}.exe"
    file_path = os.path.join(UPLOADS_DIR, safe_filename)
    temp_sysmon_dir = os.path.join(UPLOADS_DIR, f"sysmon_{uuid.uuid4()}")
    should_autodelete = autodelete.lower() == "true"

    try:
        if not file.filename or not file.filename.lower().endswith(".exe"):
            raise HTTPException(
                status_code=400, detail="Dozwolone są wyłącznie pliki z rozszerzeniem .exe."
            )

        content = await file.read()
        if len(content) == 0 or len(content) > 150 * 1024 * 1024:
            raise HTTPException(
                status_code=400,
                detail="Plik przekracza dozwolony limit rozmiaru (maksymalnie 150 MB).",
            )

        with open(file_path, "wb") as f:
            f.write(content)

        md5_hash = hashlib.md5(content).hexdigest()
        sha256_hash = hashlib.sha256(content).hexdigest()
        safe_timeout = max(1, min(int(timeout), 60))
        should_run_dynamic = run_dynamic.lower() == "true"

        static_summary, events, risk_score = await run_in_threadpool(
            run_static_analysis,
            file_path,
            file.filename,
            content,
            md5_hash,
            sha256_hash,
            custom_apis,
        )

        dynamic_status = "skipped"

        if should_run_dynamic:
            async with VM_LOCK:
                try:
                    dynamic_status = "running"
                    vm_state_before = await run_in_threadpool(get_vm_state)
                    events.append({
                        "time": datetime.now().strftime("%H:%M:%S"),
                        "message": (
                            f"Stan VM przed przywróceniem: {vm_state_before}. "
                            f"Przywracanie czystego stanu VM (snapshot '{SNAPSHOT_NAME}')..."
                        ),
                        "type": "Proces",
                    })

                    if vm_state_before != "poweroff":
                        await run_in_threadpool(poweroff_vm)

                    await run_in_threadpool(restore_snapshot, SNAPSHOT_NAME)
                    await run_in_threadpool(start_vm)
                    await run_in_threadpool(wait_for_guest_additions)

                    guest_exe = await run_in_threadpool(
                        copy_file_to_guest, file_path, GUEST_TEMP_DIR
                    )

                    events.append({
                        "time": datetime.now().strftime("%H:%M:%S"),
                        "message": (
                            f"Uruchamianie próbki {file.filename} w izolowanej piaskownicy "
                            f"(czas obserwacji: {safe_timeout}s)..."
                        ),
                        "type": "Proces",
                    })
                    await run_in_threadpool(run_sample_in_guest, guest_exe)
                    await asyncio.sleep(safe_timeout)

                    os.makedirs(temp_sysmon_dir, exist_ok=True)
                    expected_json_path = os.path.join(temp_sysmon_dir, "latest.json")
                    downloaded_json_path = await run_in_threadpool(
                        export_and_fetch_sysmon_json, expected_json_path
                    )

                    sysmon_events, risk_score, tracked_count = await run_in_threadpool(
                        parse_sysmon_json, downloaded_json_path, safe_filename, risk_score
                    )
                    events.extend(sysmon_events)

                    dynamic_status = "completed"
                    events.append({
                        "time": datetime.now().strftime("%H:%M:%S"),
                        "message": (
                            f"Analiza dynamiczna zakończona. Śledzone procesy w drzewie: "
                            f"{max(1, tracked_count)}."
                        ),
                        "type": "Proces",
                    })

                except Exception as box_err:
                    dynamic_status = "failed"
                    events.append({
                        "time": datetime.now().strftime("%H:%M:%S"),
                        "message": f"Ostrzeżenie piaskownicy VM: {str(box_err)}",
                        "type": "Zasoby",
                    })
                finally:
                    try:
                        if await run_in_threadpool(get_vm_state) != "poweroff":
                            await run_in_threadpool(poweroff_vm)
                    except Exception:
                        pass

                    if os.path.exists(temp_sysmon_dir):
                        shutil.rmtree(temp_sysmon_dir, ignore_errors=True)
        else:
            events.append({
                "time": datetime.now().strftime("%H:%M:%S"),
                "message": "Analiza dynamiczna pominięta zgodnie z ustawieniami użytkownika.",
                "type": "Zasoby",
            })

        elapsed_sec = round(time.monotonic() - analysis_start_time, 1)
        events.append({
            "time": datetime.now().strftime("%H:%M:%S"),
            "message": f"Podsumowanie sesji: Całkowity czas analizy: {elapsed_sec}s | Punkty ryzyka: {risk_score}",
            "type": "Zasoby",
        })

        risk_level = calculate_risk_level(risk_score)
        response_status = "completed" if dynamic_status in ("completed", "skipped") else "partial"
        response_message = (
            "Analiza zakończona pomyślnie"
            if response_status == "completed"
            else "Analiza częściowa — analiza statyczna zakończona, etap dynamiczny zgłosił ostrzeżenie"
        )

        history_entry = {
            "id": str(uuid.uuid4())[:8],
            "filename": file.filename,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "size_mb": round(len(content) / (1024 * 1024), 2),
            "risk_level": risk_level,
            "risk_score": risk_score,
            "dynamic_analysis_status": dynamic_status,
            "static_analysis": static_summary,
            "events": events,
        }
        ANALYSIS_HISTORY.insert(0, history_entry)
        save_history(ANALYSIS_HISTORY)

        return {
            "status": response_status,
            "message": response_message,
            "id": history_entry["id"],
            "risk_level": risk_level,
            "risk_score": risk_score,
            "dynamic_analysis_status": dynamic_status,
            "filename": file.filename,
            "size_bytes": len(content),
            "events": events,
        }

    except HTTPException:
        raise
    except Exception as e:
        print(f"BŁĄD SERWERA: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Błąd wewnętrzny serwera: {str(e)}")
    finally:
        if should_autodelete:
            cleanup_uploaded_file(file_path)


@app.get(
    "/api/history",
    summary="Zwraca listę zapisanych analiz",
    description="Zwraca skróconą listę wykonanych analiz wraz z identyfikatorem, datą, rozmiarem oraz oceną ryzyka.",
)
async def get_history():
    summary_history = [
        {
            "id": item["id"],
            "filename": item["filename"],
            "timestamp": item["timestamp"],
            "size_mb": item["size_mb"],
            "risk_level": item["risk_level"],
            "risk_score": item.get("risk_score", 0),
            "dynamic_analysis_status": item.get("dynamic_analysis_status", "unknown"),
        }
        for item in ANALYSIS_HISTORY
    ]
    return {"history": summary_history}


@app.get(
    "/api/history/{analysis_id}",
    summary="Zwraca pełne szczegóły wybranej analizy",
    description="Zwraca kompletny rekord analizy (podsumowanie statyczne, hashe, IoC oraz pełną listę zdarzeń) dla wskazanego ID.",
)
async def get_history_detail(analysis_id: str):
    target = next((item for item in ANALYSIS_HISTORY if item["id"] == analysis_id), None)
    if not target:
        raise HTTPException(status_code=404, detail="Nie znaleziono analizy o takim ID.")
    return target


@app.delete(
    "/api/history",
    summary="Czyści historię analiz",
    description="Usuwa wszystkie zapisane wpisy historii analiz z pamięci i pliku history.json.",
)
async def clear_history():
    ANALYSIS_HISTORY.clear()
    save_history(ANALYSIS_HISTORY)
    return {"status": "cleared"}


@app.get(
    "/api/report/{analysis_id}",
    summary="Generuje i pobiera raport PDF dla wskazanej analizy",
    description="Renderuje szablon HTML na podstawie wyników zapisanej analizy i zwraca gotowy plik PDF (application/pdf).",
)
async def download_report(analysis_id: str):
    target = next((item for item in ANALYSIS_HISTORY if item["id"] == analysis_id), None)
    if not target:
        raise HTTPException(status_code=404, detail="Nie znaleziono raportu o takim ID.")

    template_path = os.path.join(BASE_DIR, "report_template.html")
    pdf_bytes, safe_pdf_name = await run_in_threadpool(
        build_report_pdf, target, template_path
    )

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{safe_pdf_name}"'},
    )

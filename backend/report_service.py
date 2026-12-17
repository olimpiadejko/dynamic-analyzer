import html
import os
from playwright.sync_api import sync_playwright


def render_pdf_sync(html_content: str) -> bytes:
    with sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            page = browser.new_page()
            page.set_content(html_content, wait_until="load")
            pdf_bytes = page.pdf(
                format="A4",
                print_background=True,
                margin={"top": "15mm", "right": "15mm", "bottom": "15mm", "left": "15mm"},
            )
            return pdf_bytes
        finally:
            browser.close()


def build_report_pdf(target: dict, template_path: str) -> tuple[bytes, str]:
    with open(template_path, "r", encoding="utf-8") as f:
        template_content = f.read()

    sysmon_rows = ""
    other_events_rows = ""

    for e in target["events"]:
        tag_class = "tag-process"
        if e["type"] == "Plik":
            tag_class = "tag-file"
        elif e["type"] == "Sieć":
            tag_class = "tag-network"
        elif e["type"] == "Zasoby":
            tag_class = "tag-resources"

        msg_str = str(e["message"])
        row_html = (
            f"<tr>"
            f"<td>{html.escape(str(e['time']))}</td>"
            f"<td>{html.escape(msg_str)}</td>"
            f"<td><span class='tag {tag_class}'>{html.escape(str(e['type']))}</span></td>"
            f"</tr>"
        )
        if msg_str.startswith("[Sysmon]"):
            sysmon_rows += row_html
        else:
            other_events_rows += row_html

    if not sysmon_rows:
        sysmon_rows = "<tr><td colspan='3'>Brak zarejestrowanych zdarzeń Sysmon dla tej próbki.</td></tr>"
    if not other_events_rows:
        other_events_rows = "<tr><td colspan='3'>Brak dodatkowych zdarzeń.</td></tr>"

    static_data = target.get("static_analysis") or {}
    static_items = [
        ("MD5", static_data.get("md5", "brak danych")),
        ("SHA-256", static_data.get("sha256", "brak danych")),
        ("Liczba sekcji PE", static_data.get("sections_count", "brak danych")),
        ("Liczba importów", static_data.get("imports_count", "brak danych")),
        ("Podpis Authenticode", static_data.get("authenticode", "brak danych")),
        ("Wykryte URL-e", ", ".join(static_data.get("urls") or []) or "brak"),
        ("Wykryte IP", ", ".join(static_data.get("ips") or []) or "brak"),
    ]
    static_rows = "".join(
        f"<tr><td><strong>{html.escape(str(k))}</strong></td><td>{html.escape(str(v))}</td></tr>"
        for k, v in static_items
    )

    risk_class = "risk-low"
    if target["risk_level"] == "Średnie":
        risk_class = "risk-medium"
    elif target["risk_level"] == "Wysokie":
        risk_class = "risk-high"

    final_html = (
        template_content
        .replace("{filename}", html.escape(target["filename"]))
        .replace("{timestamp}", html.escape(target["timestamp"]))
        .replace("{analysis_id}", html.escape(target["id"]))
        .replace("{size_mb}", str(target["size_mb"]))
        .replace("{risk_level}", html.escape(target["risk_level"]))
        .replace("{risk_class}", risk_class)
        .replace("{risk_score}", html.escape(str(target.get("risk_score", "brak danych"))))
        .replace("{dynamic_status}", html.escape(str(target.get("dynamic_analysis_status", "brak danych"))))
        .replace("{static_rows}", static_rows)
        .replace("{sysmon_rows}", sysmon_rows)
        .replace("{events_rows}", other_events_rows)
    )

    pdf_bytes = render_pdf_sync(final_html)
    safe_base = os.path.splitext(target["filename"])[0]
    safe_pdf_name = f"raport_{safe_base}_{target['id']}.pdf"
    return pdf_bytes, safe_pdf_name

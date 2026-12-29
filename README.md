# dynamic-analyzer
Dynamic analyzer do dynamicznej analizy oprogramowania

## Analiza statyczna (Semgrep)

Konfiguracja reguł własnych znajduje się w `.semgrep.yml` (wykluczenia w `.semgrepignore`).
Workflow `.github/workflows/semgrep.yml` generuje raport `semgrep-full.sarif`, zapisuje go jako artefakt oraz (w miarę uprawnień repozytorium) wysyła do zakładki Security / Code Scanning.



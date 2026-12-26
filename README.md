# dynamic-analyzer
Dynamic analyzer do dynamicznej analizy oprogramowania

## Analiza statyczna kodu (Semgrep)

```bash
semgrep scan --config p/python --config p/javascript --config .semgrep.yml backend frontend
semgrep scan --config p/python --config p/javascript --config .semgrep.yml --sarif -o semgrep.sarif backend frontend


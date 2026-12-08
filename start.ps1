$ErrorActionPreference = "Stop"

if (-not $env:INTRASOCIAL_API_PORT) { $env:INTRASOCIAL_API_PORT = "8080" }
if (-not $env:INTRASOCIAL_API_URL) { $env:INTRASOCIAL_API_URL = "http://127.0.0.1:8080" }
$env:STREAMLIT_SERVER_HEADLESS = "true"
$env:STREAMLIT_BROWSER_GATHER_USAGE_STATS = "false"

python run.py

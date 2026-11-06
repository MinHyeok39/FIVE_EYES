import os
import tempfile
from pathlib import Path

# Tests must not depend on the CORS_ORIGINS of the local backend/.env; set before app.main is imported.
os.environ['CORS_ORIGINS'] = 'http://localhost:5173,http://127.0.0.1:5173'

# Tests never touch the operating ticket database: this wins over backend/.env and the default path.
os.environ['SOC_DATA_DIR'] = tempfile.mkdtemp(prefix='five-eyes-test-db-')

# A small stand-in build, so the static routes are tested without depending on frontend/dist.
_dist = Path(tempfile.mkdtemp(prefix='five-eyes-dist-'))
(_dist / 'assets').mkdir()
(_dist / 'index.html').write_text('<!doctype html><title>spa-shell</title>')
(_dist / 'assets' / 'app-abc123.js').write_text('console.log(1)')
os.environ['FRONTEND_DIST'] = str(_dist)

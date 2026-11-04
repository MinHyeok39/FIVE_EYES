import os

# Tests must not depend on the CORS_ORIGINS of the local backend/.env; set before app.main is imported.
os.environ['CORS_ORIGINS'] = 'http://localhost:5173,http://127.0.0.1:5173'

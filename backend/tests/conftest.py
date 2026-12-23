import os

# Modules such as certsilo.db / certsilo.main read settings at import time.
os.environ.setdefault("CERTSILO_ENCRYPTION_KEY", "test-only-encryption-key")

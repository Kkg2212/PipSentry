# Test data only: configuration read from the environment is normal application code.
import os

DEBUG = os.environ.get("APP_DEBUG", "0") == "1"
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///local.db")

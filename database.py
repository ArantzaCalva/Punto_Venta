import os
from contextlib import contextmanager
from pathlib import Path

import psycopg2
from dotenv import load_dotenv


# Carpeta donde está este archivo
BASE_DIR = Path(__file__).resolve().parent

# Cargar el .env ubicado en la carpeta del proyecto
ENV_FILE = BASE_DIR / ".env"

load_dotenv(ENV_FILE)


DATABASE_URL = os.getenv("DATABASE_URL")


if not DATABASE_URL:
    raise RuntimeError(
        "No se encontró DATABASE_URL en el archivo .env"
    )


@contextmanager
def get_connection():

    conn = psycopg2.connect(
        DATABASE_URL
    )

    try:

        yield conn

        conn.commit()

    except Exception:

        conn.rollback()

        raise

    finally:

        conn.close()
import os
from pathlib import Path
from dotenv import load_dotenv
from sqlalchemy import URL

# Locate the backend directory and load the local .env file
BASE_DIR = Path(__file__).resolve().parent.parent.parent
load_dotenv(BASE_DIR / ".env")


class Settings:
    PROJECT_NAME: str = "VulnPilot"

    # Database settings loaded from environment
    POSTGRES_USER: str = os.getenv("POSTGRES_USER", "vulnpilot_app")
    POSTGRES_PASSWORD: str = os.getenv("POSTGRES_PASSWORD", "")
    POSTGRES_HOST: str = os.getenv("POSTGRES_HOST", "localhost")
    POSTGRES_PORT: int = int(os.getenv("POSTGRES_PORT", "5432"))
    POSTGRES_DB: str = os.getenv("POSTGRES_DB", "vulnpilot")

    # Allowed root directories for local repository scanning (semicolon-separated)
    SCAN_ALLOWED_ROOTS: str = os.getenv("SCAN_ALLOWED_ROOTS", "")

    @property
    def allowed_scan_roots(self) -> list[Path]:
        """Parses semicolon-separated approved root directories for repository scanning.

        Fails closed: if no roots are specified or the setting is empty,
        returns an empty list so no repository path is accepted.
        """
        raw = self.SCAN_ALLOWED_ROOTS.strip()
        if not raw:
            return []

        roots: list[Path] = []
        for item in raw.split(";"):
            cleaned = item.strip()
            if cleaned:
                roots.append(Path(cleaned))
        return roots

    @property
    def DATABASE_URL(self) -> URL:
        """Constructs the SQLAlchemy 2.x + Psycopg 3 connection URL safely.

        Using URL.create() automatically handles escaping of special
        characters in passwords and obscures credentials in log output.
        """
        return URL.create(
            drivername="postgresql+psycopg",
            username=self.POSTGRES_USER,
            password=self.POSTGRES_PASSWORD,
            host=self.POSTGRES_HOST,
            port=self.POSTGRES_PORT,
            database=self.POSTGRES_DB,
        )


settings = Settings()

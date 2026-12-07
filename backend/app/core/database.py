from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.core.config import settings

# 1. Engine: Central connection pipeline to PostgreSQL
# echo=False by default to keep terminal output clean during standard operation
engine = create_engine(
    settings.DATABASE_URL,
    echo=False,
)

# 2. SessionLocal: A factory that creates individual database transactions/sessions
SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
)

# 3. DeclarativeBase: Modern SQLAlchemy 2.x base class for all ORM models
class Base(DeclarativeBase):
    pass


# 4. Dependency: Provides a clean database session to API endpoints and safely closes it
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


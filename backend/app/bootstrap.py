from app.config import get_settings
from app.database import Base, SessionLocal, engine
from app.seed import seed_demo_data


def main() -> None:
    settings = get_settings()
    if settings.environment == "production":
        raise SystemExit("Demo seeding is available only in development and test environments.")
    if not settings.demo_admin_password or len(settings.demo_admin_password) < 16:
        raise SystemExit("Set DEMO_ADMIN_PASSWORD to a unique password of at least 16 characters before demo seeding.")
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_demo_data(db, settings.demo_admin_password)
    finally:
        db.close()
    print("SurfaceWatch database initialized with demo data.")


if __name__ == "__main__":
    main()

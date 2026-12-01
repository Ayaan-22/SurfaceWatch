from app.config import get_settings
from app.database import Base, SessionLocal, engine
from app.seed import seed_demo_data


def main() -> None:
    if get_settings().environment == "production":
        raise SystemExit("Demo seeding is available only in development and test environments.")
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_demo_data(db)
    finally:
        db.close()
    print("SurfaceWatch database initialized with demo data.")


if __name__ == "__main__":
    main()

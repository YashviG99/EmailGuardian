import os
from dotenv import load_dotenv
load_dotenv()
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from emailguardian.db.models import Base
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./data/emailguardian.db").strip()
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL must not be empty.")
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, pool_pre_ping=True, connect_args=connect_args)
SessionLocal=sessionmaker(bind=engine,autoflush=False,autocommit=False)
def init_db():
    os.makedirs("data",exist_ok=True); Base.metadata.create_all(bind=engine)
def get_db():
    db=SessionLocal()
    try: yield db
    finally: db.close()

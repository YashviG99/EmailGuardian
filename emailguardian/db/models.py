from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy import String, Text, DateTime, Integer, JSON, ForeignKey, func
class Base(DeclarativeBase): pass
class User(Base):
    __tablename__="users"
    id: Mapped[int]=mapped_column(primary_key=True); email: Mapped[str]=mapped_column(String(320),unique=True,index=True)
    password_hash: Mapped[str]=mapped_column(String(512)); role: Mapped[str]=mapped_column(String(32),default="user")
    created_at: Mapped[object]=mapped_column(DateTime(timezone=True),server_default=func.now())
class Scan(Base):
    __tablename__="email_scans"
    id: Mapped[int]=mapped_column(primary_key=True); user_id: Mapped[int|None]=mapped_column(ForeignKey("users.id"),nullable=True,index=True)
    subject: Mapped[str]=mapped_column(String(998),default=""); result_json: Mapped[dict]=mapped_column(JSON)
    created_at: Mapped[object]=mapped_column(DateTime(timezone=True),server_default=func.now())
class Feedback(Base):
    __tablename__="user_feedback"
    id: Mapped[int]=mapped_column(primary_key=True); user_id: Mapped[int|None]=mapped_column(ForeignKey("users.id"),nullable=True)
    scan_id: Mapped[int|None]=mapped_column(ForeignKey("email_scans.id"),nullable=True); label: Mapped[str]=mapped_column(String(32))
    comment: Mapped[str]=mapped_column(Text,default=""); status: Mapped[str]=mapped_column(String(32),default="pending_review")
    created_at: Mapped[object]=mapped_column(DateTime(timezone=True),server_default=func.now())
class ProcessingJob(Base):
    __tablename__="processing_jobs"
    id: Mapped[int]=mapped_column(primary_key=True)
    celery_task_id: Mapped[str]=mapped_column(String(64),unique=True,index=True)
    user_id: Mapped[int]=mapped_column(ForeignKey("users.id"),index=True)
    status: Mapped[str]=mapped_column(String(32),default="queued")
    created_at: Mapped[object]=mapped_column(DateTime(timezone=True),server_default=func.now())

from sqlalchemy.orm import Session
from emailguardian.db.models import User, Scan, Feedback
from emailguardian.security.auth import hash_password, verify_password

def create_user(db: Session,email: str,password: str):
    email=email.strip().lower()
    if db.query(User).filter_by(email=email).first(): raise ValueError("Email already registered.")
    user=User(email=email,password_hash=hash_password(password)); db.add(user); db.commit(); db.refresh(user); return user
def authenticate(db: Session,email: str,password: str):
    user=db.query(User).filter_by(email=email.strip().lower()).first()
    return user if user and verify_password(password,user.password_hash) else None
def save_scan(db: Session,subject: str,result: dict,user_id: int|None=None):
    row=Scan(subject=subject[:998],result_json=result,user_id=user_id); db.add(row); db.commit(); db.refresh(row); return row
def save_feedback(db: Session,label: str,comment: str,scan_id: int|None=None,user_id: int|None=None):
    if scan_id is not None and not db.query(Scan).filter_by(id=scan_id,user_id=user_id).first():
        raise ValueError("The referenced investigation was not found for this account.")
    row=Feedback(label=label,comment=comment[:1000],scan_id=scan_id,user_id=user_id); db.add(row); db.commit(); db.refresh(row); return row

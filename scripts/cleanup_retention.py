"""Delete expired EmailGuardian database records. Schedule with a trusted job runner."""
import os,datetime
from emailguardian.db.session import SessionLocal,init_db
from emailguardian.db.models import Scan,Feedback,ProcessingJob

def main():
 days=int(os.getenv("DATA_RETENTION_DAYS","30"))
 if days<1:raise SystemExit("DATA_RETENTION_DAYS must be at least 1 day.")
 cutoff=datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(days=days)
 init_db();db=SessionLocal()
 try:
  old_scan_ids=[x[0] for x in db.query(Scan.id).filter(Scan.created_at<cutoff).all()]
  if old_scan_ids:db.query(Feedback).filter(Feedback.scan_id.in_(old_scan_ids)).delete(synchronize_session=False)
  feedback_count=db.query(Feedback).filter(Feedback.created_at<cutoff).delete(synchronize_session=False)
  scan_count=db.query(Scan).filter(Scan.created_at<cutoff).delete(synchronize_session=False)
  job_count=db.query(ProcessingJob).filter(ProcessingJob.created_at<cutoff).delete(synchronize_session=False)
  db.commit();print({"retention_days":days,"scans_deleted":scan_count,"feedback_deleted":feedback_count,"jobs_deleted":job_count})
 finally:db.close()
if __name__=="__main__":main()

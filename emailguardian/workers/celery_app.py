import os
from dotenv import load_dotenv
load_dotenv()
from celery import Celery
redis_url=os.getenv("REDIS_URL","redis://localhost:6379/0")
app=Celery("emailguardian",broker=redis_url,backend=redis_url)
app.conf.update(
    task_serializer="json",result_serializer="json",accept_content=["json"],
    task_track_started=True,worker_prefetch_multiplier=1,task_acks_late=True,
    result_expires=86400,task_soft_time_limit=840,task_time_limit=900,
    worker_max_tasks_per_child=100,
)

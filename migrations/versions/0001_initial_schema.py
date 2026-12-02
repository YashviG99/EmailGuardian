"""Initial EmailGuardian schema."""
from alembic import op
import sqlalchemy as sa
revision="0001_initial";down_revision=None;branch_labels=None;depends_on=None

def upgrade():
 op.create_table("users",sa.Column("id",sa.Integer(),primary_key=True),sa.Column("email",sa.String(320),nullable=False),sa.Column("password_hash",sa.String(512),nullable=False),sa.Column("role",sa.String(32),nullable=False,server_default="user"),sa.Column("created_at",sa.DateTime(timezone=True),server_default=sa.func.now()))
 op.create_index("ix_users_email","users",["email"],unique=True)
 op.create_table("email_scans",sa.Column("id",sa.Integer(),primary_key=True),sa.Column("user_id",sa.Integer(),sa.ForeignKey("users.id"),nullable=True),sa.Column("subject",sa.String(998),nullable=False,server_default=""),sa.Column("result_json",sa.JSON(),nullable=False),sa.Column("created_at",sa.DateTime(timezone=True),server_default=sa.func.now()))
 op.create_index("ix_email_scans_user_id","email_scans",["user_id"])
 op.create_table("user_feedback",sa.Column("id",sa.Integer(),primary_key=True),sa.Column("user_id",sa.Integer(),sa.ForeignKey("users.id"),nullable=True),sa.Column("scan_id",sa.Integer(),sa.ForeignKey("email_scans.id"),nullable=True),sa.Column("label",sa.String(32),nullable=False),sa.Column("comment",sa.Text(),nullable=False,server_default=""),sa.Column("status",sa.String(32),nullable=False,server_default="pending_review"),sa.Column("created_at",sa.DateTime(timezone=True),server_default=sa.func.now()))
 op.create_table("processing_jobs",sa.Column("id",sa.Integer(),primary_key=True),sa.Column("celery_task_id",sa.String(64),nullable=False,unique=True),sa.Column("user_id",sa.Integer(),sa.ForeignKey("users.id"),nullable=False),sa.Column("status",sa.String(32),nullable=False,server_default="queued"),sa.Column("created_at",sa.DateTime(timezone=True),server_default=sa.func.now()))
 op.create_index("ix_processing_jobs_celery_task_id","processing_jobs",["celery_task_id"],unique=True)
 op.create_index("ix_processing_jobs_user_id","processing_jobs",["user_id"])
def downgrade():
 op.drop_index("ix_processing_jobs_user_id",table_name="processing_jobs");op.drop_index("ix_processing_jobs_celery_task_id",table_name="processing_jobs");op.drop_table("processing_jobs")
 op.drop_table("user_feedback");op.drop_index("ix_email_scans_user_id",table_name="email_scans");op.drop_table("email_scans");op.drop_index("ix_users_email",table_name="users");op.drop_table("users")

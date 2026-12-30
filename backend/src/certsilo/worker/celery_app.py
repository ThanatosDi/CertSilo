from celery import Celery
from celery.schedules import crontab
from celery.signals import worker_process_init

from certsilo.config import get_settings

settings = get_settings()

# A host that does not answer keeps a process busy until the timeout: these tasks have their own
# worker (certsilo.serve), so that they cannot delay issuing and renewing.
DEPLOY_QUEUE = "deploy"

celery_app = Celery(
    "certsilo",
    broker=settings.redis_url,
    backend=settings.redis_url,
    include=["certsilo.worker.tasks"],
)
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    timezone="UTC",
    task_routes={"certsilo.worker.tasks.sync_target": {"queue": DEPLOY_QUEUE}},
    beat_schedule={
        "scan-renewals": {
            "task": "certsilo.worker.tasks.scan_renewals",
            "schedule": crontab(hour=settings.renew_scan_hour, minute=0),
        },
        "remind-expiring-secret-managers": {
            "task": "certsilo.worker.tasks.remind_expiring_secret_managers",
            "schedule": crontab(hour=settings.renew_scan_hour, minute=15),
        },
        "remind-expiring-deploy-tokens": {
            "task": "certsilo.worker.tasks.remind_expiring_deploy_tokens",
            "schedule": crontab(hour=settings.renew_scan_hour, minute=20),
        },
        "sync-targets": {
            "task": "certsilo.worker.tasks.sync_targets",
            "schedule": crontab(minute=10),
        },
        "find-stale-hosts": {
            "task": "certsilo.worker.tasks.find_stale_hosts",
            "schedule": crontab(minute=45),
        },
        "purge-audit-logs": {
            "task": "certsilo.worker.tasks.purge_audit_logs",
            "schedule": crontab(hour=settings.renew_scan_hour, minute=30),
        },
    },
)


@worker_process_init.connect
def _init_cipher(**_kwargs) -> None:
    # Fail fast in every worker process if the encryption key is missing / wrong.
    from certsilo.bootstrap import init_cipher
    from certsilo.db import SessionLocal

    with SessionLocal() as session:
        init_cipher(session, settings)

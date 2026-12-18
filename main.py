from modules.db import init_db
from modules.runner import run_job

if __name__ == "__main__":
    init_db()
    run_job()

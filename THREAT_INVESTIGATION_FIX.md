# Threat Investigation form fix

- Displays Flask flash errors on the Threat Investigation page. Previously exceptions were flashed but not rendered there, so failures looked like no response.
- Shows an “Investigating…” state while the synchronous request is running.
- Logs server-side traceback and shows exception type/message to the user.

Changed: `dashboard/app.py`, `dashboard/templates/threat_investigation.html`.

Validation: Python syntax compilation passed. Full Flask/browser integration testing requires installing project requirements in the target environment.

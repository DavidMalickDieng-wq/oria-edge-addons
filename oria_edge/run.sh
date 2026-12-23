#!/usr/bin/with-contenv bashio
# Oria Edge add-on entrypoint. The HA base image runs under s6-overlay; the
# with-contenv wrapper loads the supervisor's container_environment (incl.
# SUPERVISOR_TOKEN) which a plain #!/bin/sh does NOT get. The options arrive
# in /data/options.json; the app reads them itself.
# 0.1.12: launcher.py wraps the app + reports startup crashes as a HA
# persistent_notification (readable via the REST API) - the diagnostic build.
exec python3 /app/launcher.py

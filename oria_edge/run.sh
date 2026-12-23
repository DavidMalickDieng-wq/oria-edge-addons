#!/usr/bin/with-contenv bashio
# Oria Edge add-on entrypoint. The HA base image runs under s6-overlay; the
# with-contenv wrapper loads the supervisor's container_environment (incl.
# SUPERVISOR_TOKEN) which a plain #!/bin/sh does NOT get. The options arrive
# in /data/options.json; the app reads them itself.
# 0.1.14: launcher.py = the minimal crash reporter (traceback -> the HA
# persistent_notification, no probes, no keep-alive).
exec python3 /app/launcher.py

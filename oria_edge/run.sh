#!/usr/bin/with-contenv bashio
# Oria Edge add-on entrypoint. The HA base image runs under s6-overlay; the
# with-contenv wrapper loads the supervisor's container_environment (incl.
# SUPERVISOR_TOKEN) which a plain #!/bin/sh does NOT get. The options arrive
# in /data/options.json; the app reads them itself.
exec python3 /app/main.py

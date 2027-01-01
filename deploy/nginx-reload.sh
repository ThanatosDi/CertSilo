#!/bin/sh
# For the nginx image: reload when the certificate changes. No access to Docker is needed.
(
    last=$(readlink /certs/current)
    while sleep 60; do
        now=$(readlink /certs/current)
        if [ "$now" != "$last" ] && nginx -t && nginx -s reload; then last=$now; fi
    done
) &

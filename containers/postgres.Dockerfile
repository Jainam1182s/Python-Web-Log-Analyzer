FROM postgres:16.16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93
# The entrypoint only uses gosu when launched as root. Start directly as postgres.
RUN apk upgrade --no-cache && mkdir -p /var/run/postgresql && chown 70:70 /var/run/postgresql && rm /usr/local/bin/su-exec /usr/local/bin/gosu
COPY --chmod=755 pg-start.sh /usr/local/bin/pg-start
USER 70:70
ENTRYPOINT ["pg-start"]
CMD ["postgres"]

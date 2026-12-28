# Existing Infra pinned Python base, disposable CI fixture only.
FROM python:3.13-slim-bookworm@sha256:281d39ff02e3b389401586134ff9e6572954687822a58055ec07a60ded4e0b7f
ARG PILOT_VARIANT
RUN test "$PILOT_VARIANT" = a -o "$PILOT_VARIANT" = b && mkdir -p /app /data && \
    printf '%s\n' "$PILOT_VARIANT" > /app/variant && touch /data/.pilot-marker && chown -R 65532:65532 /data
LABEL io.shadowops.runtime-fixture="true" io.shadowops.runtime-fixture.variant="$PILOT_VARIANT"
COPY application.py container_entrypoint.py container_probe.py /app/
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/python3","-I","-B","/app/container_entrypoint.py"]

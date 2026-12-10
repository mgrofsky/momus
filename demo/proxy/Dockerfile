# Local browser bridge for the lab only. It has no app data, secrets, or scanner network.
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e
RUN install -d -m 0755 /app
COPY --chown=10001:10001 --chmod=0444 proxy/server.py /app/server.py
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["python3", "-I", "-B", "/app/server.py"]

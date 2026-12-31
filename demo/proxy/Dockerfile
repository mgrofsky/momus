# Local browser bridge for the lab only. It has no app data, secrets, or scanner network.
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
RUN install -d -m 0755 /app
COPY --chown=10001:10001 --chmod=0444 proxy/server.py /app/server.py
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["python3", "-I", "-B", "/app/server.py"]

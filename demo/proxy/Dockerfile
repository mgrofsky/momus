# Local browser bridge for the lab only. It has no app data, secrets, or scanner network.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
RUN install -d -m 0755 /app
COPY --chown=10001:10001 --chmod=0444 proxy/server.py /app/server.py
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["python3", "-I", "-B", "/app/server.py"]

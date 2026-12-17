# Local browser bridge for the lab only. It has no app data, secrets, or scanner network.
FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d
RUN install -d -m 0755 /app
COPY --chown=10001:10001 --chmod=0444 proxy/server.py /app/server.py
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["python3", "-I", "-B", "/app/server.py"]

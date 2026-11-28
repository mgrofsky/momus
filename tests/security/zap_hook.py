"""A zap-baseline.py hook for tests/security/run_zap.sh: before ZAP shuts down, write every URL it saw to
/zap/wrk/urls.txt, so the runner can show that the signed-in scan reached pages only a signed-in person can open."""


def zap_pre_shutdown(zap):
    with open("/zap/wrk/urls.txt", "w", encoding="utf-8") as fh:
        fh.write("\n".join(sorted(set(zap.core.urls()))) + "\n")

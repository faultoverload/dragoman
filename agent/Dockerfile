# The agent image (README.md). Built by the deployment's compose stack from this folder.
FROM python:3.13.13-slim-trixie
RUN pip install --no-cache-dir cryptography==46.0.3 asyncssh==2.21.0
RUN useradd -u 1000 -M -s /usr/sbin/nologin fakeswitch
WORKDIR /app
COPY --chmod=0644 inform.py redact.py sshd.py cisco.py cisco_session.py cisco_drift.py fakeswitch.py ./
USER fakeswitch
CMD ["python", "-u", "fakeswitch.py"]

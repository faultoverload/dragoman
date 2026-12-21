# The agent image (README.md). Built by the deployment's compose stack from this folder.
FROM python:3.13.13-slim-trixie
RUN pip install --no-cache-dir cryptography==46.0.3 asyncssh==2.21.0 passlib==1.9.6
RUN useradd -u 1000 -M -s /usr/sbin/nologin fakeswitch
WORKDIR /app
# Every module of the agent; a module left out only shows as an ImportError at start.
COPY --chmod=0644 *.py ./
USER fakeswitch
CMD ["python", "-u", "fakeswitch.py"]

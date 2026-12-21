# Built in the customer's own account by CodeBuild, from this folder.
# Repeatable: the base image is pinned by digest, and every Python package is pinned by
# version and hash (agent/requirements.lock, agent/prowler.lock). To update them, see README.
FROM public.ecr.aws/docker/library/python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 AWS_PAGER=""

# Security updates of the pinned base. This is the only step that can change between builds.
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Prowler gets its own virtual environment so its pinned boto3 does not clash with the agent's.
COPY agent/prowler.lock /tmp/prowler.lock
RUN python -m venv /opt/prowler && /opt/prowler/bin/pip install --require-hashes --no-deps -r /tmp/prowler.lock \
    && ln -s /opt/prowler/bin/prowler /usr/local/bin/prowler

WORKDIR /app
COPY agent/requirements.lock agent/requirements.lock
RUN pip install --require-hashes --no-deps -r agent/requirements.lock
COPY agent/ agent/
COPY prompts/ prompts/
COPY buildspec.yml SOURCE_SHA* ./

RUN useradd --create-home --uid 10001 scanner && mkdir /work && chown scanner /work
USER scanner
ENTRYPOINT ["python", "-m", "agent.main"]

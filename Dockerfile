# Built in the customer's own account by CodeBuild, from this folder.
# The base is the official open-source Python image, pulled from ECR Public at build time.
FROM public.ecr.aws/docker/library/python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 AWS_PAGER=""

RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Prowler gets its own virtual environment so its pinned boto3 does not clash with the agent's.
RUN python -m venv /opt/prowler && /opt/prowler/bin/pip install "prowler>=5,<6" \
    && ln -s /opt/prowler/bin/prowler /usr/local/bin/prowler

WORKDIR /app
COPY agent/requirements.txt agent/requirements.txt
RUN pip install -r agent/requirements.txt
COPY agent/ agent/
COPY prompts/ prompts/
COPY buildspec.yml SOURCE_SHA* ./

RUN useradd --create-home --uid 10001 scanner && mkdir /work && chown scanner /work
USER scanner
ENTRYPOINT ["python", "-m", "agent.main"]

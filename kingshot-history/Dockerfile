FROM harbor.apps.d00s.org/d00s/kingshot-redeemer-worker:history-5f10606-20261219@sha256:aa4940fe7ed5b39f1d9b5921ac027fc55c46b6cfa8b9c9c2f8f617a7d2037add
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y --no-remove upgrade && rm -rf /var/lib/apt/lists/* && python -c "import sqlalchemy, playwright, psycopg2"

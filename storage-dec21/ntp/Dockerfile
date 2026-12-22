FROM docker.io/cturra/ntp@sha256:7224d4e7c7833aabbcb7dd70c46c8a8dcccda365314c6db047b9b10403ace3bc AS upstream
FROM alpine:3.24
RUN apk upgrade --no-cache && apk add --no-cache chrony tzdata && chronyd -v
COPY --from=upstream /opt/startup.sh /opt/startup.sh
EXPOSE 123/udp
CMD ["/opt/startup.sh"]

FROM alpine:3.24
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates postgresql18-client && psql --version
USER 65532:65532

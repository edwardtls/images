FROM golang:1.27.5 AS build
RUN git clone --depth=1 --branch v4.0.2 https://github.com/kubernetes-sigs/nfs-subdir-external-provisioner.git /src
WORKDIR /src
RUN test "$(git rev-parse HEAD)" = fab8b5623e7115adc01728d562e67a92ceca069a
ENV CGO_ENABLED=0 GOMAXPROCS=3 GOFLAGS=-mod=mod
RUN go mod edit -require=golang.org/x/net@v0.65.0 && go mod tidy
RUN go test ./cmd/... && go build -trimpath -o /nfs ./cmd/nfs-subdir-external-provisioner && go version -m /nfs | grep 'golang.org/x/net.*v0.65.0'
FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /nfs /nfs-subdir-external-provisioner
USER 0:0
ENTRYPOINT ["/nfs-subdir-external-provisioner"]

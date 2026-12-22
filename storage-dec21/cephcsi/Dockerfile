FROM quay.io/cephcsi/cephcsi@sha256:55eac6e7afc3e48c545bb4f4686ddd068a9db9528726e1aed2babd85de861544
RUN microdnf --disablerepo='*' --enablerepo=baseos --enablerepo=appstream upgrade -y && microdnf clean all && rpm -q libbrotli && cephcsi --version

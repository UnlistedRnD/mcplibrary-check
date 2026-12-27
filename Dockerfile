# The program alone, for remote servers. It holds no Node and no Python, so it cannot start a local one.
# Build it after `go run ./release <version>`: docker buildx build --platform linux/amd64,linux/arm64 .
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG TARGETOS TARGETARCH
COPY LICENSE dist/THIRD_PARTY_LICENSES /
COPY --chmod=0755 dist/bin/${TARGETOS}_${TARGETARCH} /mcplibrary
WORKDIR /project
ENTRYPOINT ["/mcplibrary"]

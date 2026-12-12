FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /artex-maze .

FROM scratch
COPY --from=build /artex-maze /artex-maze
USER 65534:65534
EXPOSE 8080
ENTRYPOINT ["/artex-maze"]

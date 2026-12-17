FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /push . && mkdir /data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /push /push
# Owned by the user the relay runs as, so an empty volume mounted here starts out writable.
COPY --from=build --chown=nonroot:nonroot /data /data
ENV PUSH_DB=/data/push.db PUSH_ADDR=:8080
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/push"]

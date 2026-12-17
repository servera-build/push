FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /push .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /push /push
ENV PUSH_DB=/data/push.db PUSH_ADDR=:8080
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/push"]

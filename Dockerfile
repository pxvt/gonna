FROM golang:1.27 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /host ./cmd/host && mkdir /empty

FROM gcr.io/distroless/static-debian12:nonroot
# group 1000 can read Render's secret files under /etc/secrets
USER 65532:1000
COPY --from=build /host /host
COPY --from=build --chown=65532:65532 /empty /data
ENV DATA_DIR=/data
EXPOSE 8443
ENTRYPOINT ["/host"]

# Helper image for chaintest mode: key generation, contract deployment, mock Back-end, tests.
FROM golang:1.27 AS build
WORKDIR /src
COPY . .
RUN mkdir /out && export CGO_ENABLED=0 \
 && go build -trimpath -o /out/ ./cmd/keygen ./cmd/chaindeploy ./cmd/mockbackend \
 && go test -c -tags integration -o /out/itest ./tests/integration

FROM gcr.io/distroless/static-debian12
COPY --from=build /out/ /bin/

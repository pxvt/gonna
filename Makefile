VERSION ?= v0.1.0

.PHONY: keys run test build image conformance bindings clients release chaintest chaintest-up chaintest-down

keys:
	go run ./cmd/keygen -out keys

# Lab run; variables come from .env (copy .env.example first).
run:
	set -a && . ./.env && set +a && go run ./cmd/host

# TEST_REDIS_URL=redis://127.0.0.1:6379 also runs the Redis store test.
test:
	go vet ./...
	go test ./... -race

build:
	CGO_ENABLED=0 go build -trimpath -o bin/host ./cmd/host

image:
	docker build -t gonna:$(VERSION) .

conformance:
	python3 -I scripts/gen_conformance_fixture.py

bindings:
	@echo "TODO: fetch abi-$$ABI_VERSION.tgz from trustchain-blockchain and run abigen (Besu adapter not written yet)"; exit 1

clients:
	@echo "TODO: generate the gRPC client from proto/backend.proto (protoc + grpc not wired yet)"; exit 1

release: build
	mkdir -p dist
	cp bin/host schema/evidence-schema-$(VERSION).json schema/metrics.txt dist/

CHAINTEST = docker compose -f deploy/chaintest/compose.yml

# Blockchain test mode. Always starts from a clean chain and clean volumes.
chaintest:
	$(CHAINTEST) --profile test down -v
	$(CHAINTEST) --profile test build
	$(CHAINTEST) --profile test run --rm test; \
	status=$$?; [ $$status = 0 ] || $(CHAINTEST) logs; $(CHAINTEST) --profile test down -v; exit $$status

chaintest-up:
	$(CHAINTEST) --profile test down -v
	$(CHAINTEST) up --build -d

chaintest-down:
	$(CHAINTEST) --profile test down -v

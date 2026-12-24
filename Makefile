.PHONY: build test run docker docker-build docker-run docker-logs mock

IMAGE ?= hengjian-compliance
VERSION ?= 1.2.3

build:
	go build -mod=vendor -o bin/data-assess ./cmd/server
	go build -mod=vendor -o bin/mcp-demo ./cmd/mcp-demo

test:
	go test ./...

run:
	go run ./cmd/server -port 8092 -data ./data -skills ./skills

docker-build:
	docker build -f Dockerfile -t $(IMAGE):$(VERSION) -t $(IMAGE):latest .

docker:
	docker compose up -d --build

docker-run: docker-build
	docker run -d --name hengjian-compliance -p 8092:8092 -v "$$(pwd)/data:/app/data" -e TZ=Asia/Shanghai $(IMAGE):$(VERSION)

docker-logs:
	docker compose logs -f zhijian

mock:
	python3 scripts/mock_llm.py

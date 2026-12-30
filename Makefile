.PHONY: all build clean run test test-race vet release

BIN_DIR=bin
BINARY_DAEMON=$(BIN_DIR)/armcoind
BINARY_MINER=$(BIN_DIR)/armminer
BINARY_SEND=$(BIN_DIR)/armsend
BINARY_WALLET=$(BIN_DIR)/armwallet
BINARY_GUI=$(BIN_DIR)/armgui
BINARY_RECONCILE=$(BIN_DIR)/armreconcile

all: build

build:
	@echo "Building Armaxcoin binaries into $(BIN_DIR)/..."
	@mkdir -p $(BIN_DIR)
	go build -trimpath -ldflags="-s -w -buildid=" -o $(BINARY_DAEMON) .
	go build -trimpath -ldflags="-s -w -buildid=" -o $(BINARY_MINER) ./miner
	go build -trimpath -ldflags="-s -w -buildid=" -o $(BINARY_SEND) ./cli/armsend
	go build -trimpath -ldflags="-s -w -buildid=" -o $(BINARY_WALLET) ./cli/armwallet
	go build -trimpath -ldflags="-s -w -buildid=" -o $(BINARY_GUI) ./gui
	go build -trimpath -ldflags="-s -w -buildid=" -o $(BINARY_RECONCILE) ./cli/armreconcile
	@echo "Binaries built successfully."

run:
	./$(BINARY_DAEMON) -rpcport 19332 -p2pport 19334

test:
	go test -tags testhooks ./...

test-race:
	go test -tags testhooks -race ./...

vet:
	go vet -tags testhooks ./...

clean:
	rm -rf $(BIN_DIR) armcoind armminer armsend armwallet armgui armreconcile *.exe blockchain.db.tmp

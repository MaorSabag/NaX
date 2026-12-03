# Makefile - listener_nonameax_blob extender plugin

DEPLOY_DIR   := ../../../Server/extenders/listener_nonameax_blob
OUT          := $(DEPLOY_DIR)/listener_nonameax_blob.so

.PHONY: all clean

all: $(OUT)

$(OUT): *.go
	go build -buildmode=plugin -o $(OUT) .
	@echo "  DEPLOY  $(OUT)"

clean:
	rm -f $(OUT)

WASI_SDK_PATH ?= /opt/wasi-sdk
CC            := $(WASI_SDK_PATH)/bin/clang
WIT_BINDGEN   ?= wit-bindgen
WIT_DIR       := ../wit
OUT_DIR       := build
GEN_DIR       := gen
TARGET_WASM   := $(OUT_DIR)/cordis_example_wasm_plugin_c.wasm

.PHONY: all bindings clean

all: $(TARGET_WASM)

bindings:
	mkdir -p $(GEN_DIR)
	$(WIT_BINDGEN) c $(WIT_DIR) --world plugin --out-dir $(GEN_DIR)

$(TARGET_WASM): bindings src/plugin.c
	mkdir -p $(OUT_DIR)
	$(CC) --target=wasm32-wasip2 -O2 -mexec-model=reactor \
		-I$(GEN_DIR) \
		src/plugin.c $(GEN_DIR)/plugin.c $(GEN_DIR)/plugin_component_type.o \
		-o $(TARGET_WASM)

clean:
	rm -rf $(OUT_DIR) $(GEN_DIR)

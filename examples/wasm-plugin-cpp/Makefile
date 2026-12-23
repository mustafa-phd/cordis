WASI_SDK_PATH ?= /opt/wasi-sdk
CC            := $(WASI_SDK_PATH)/bin/clang
CXX           := $(WASI_SDK_PATH)/bin/clang++
WIT_BINDGEN   ?= wit-bindgen
WIT_DIR       := ../wit
OUT_DIR       := build
GEN_DIR       := gen
TARGET_WASM   := $(OUT_DIR)/cordis_example_wasm_plugin_cpp.wasm

.PHONY: all bindings clean

all: $(TARGET_WASM)

bindings:
	mkdir -p $(GEN_DIR)
	$(WIT_BINDGEN) c $(WIT_DIR) --world plugin --out-dir $(GEN_DIR)

$(TARGET_WASM): bindings src/plugin.cpp
	mkdir -p $(OUT_DIR)
	$(CC) --target=wasm32-wasip2 -O2 -c -I$(GEN_DIR) $(GEN_DIR)/plugin.c -o $(OUT_DIR)/plugin_wit.o
	$(CXX) --target=wasm32-wasip2 -std=c++20 -O2 -fno-exceptions -mexec-model=reactor \
		-I$(GEN_DIR) \
		src/plugin.cpp $(OUT_DIR)/plugin_wit.o $(GEN_DIR)/plugin_component_type.o \
		-o $(TARGET_WASM)

clean:
	rm -rf $(OUT_DIR) $(GEN_DIR)

use super::catalog::{CANONICAL_CORDIS_PLUGIN_WIT, TemplateFile};

pub(super) const WASM_PLUGIN_GO_FILES: &[TemplateFile] = &[
    TemplateFile {
        path: "wit/cordis-plugin.wit",
        contents: CANONICAL_CORDIS_PLUGIN_WIT,
    },
    TemplateFile {
        path: "cordis.yml",
        contents: r#"# Cordis configuration for {{project_name}} (cordis:plugin@0.1.0, Go / TinyGo WASI Preview 2)
# Build, sign with ML-DSA-65, and run under strict trust verification:
#   tinygo build -target=wasip2 --wit-package ./wit --wit-world plugin -o ./build/{{crate_name}}.wasm .
#   cordis keygen
#   cordis sign-wasm ./build/{{crate_name}}.wasm --key ./cordis.ml-dsa-65.sk
#   cordis verify-wasm ./build/{{crate_name}}.wasm --trust-key ./cordis.ml-dsa-65.pk
#   cordis run --trust-key ./cordis.ml-dsa-65.pk
- id: {{project_name}}
  name: ./build/{{crate_name}}.wasm
  config:
    greeting: Hello
"#,
    },
    TemplateFile {
        path: "go.mod",
        contents: r#"module {{project_name}}

go 1.23

require go.bytecodealliance.org/cm v0.2.2
"#,
    },
    TemplateFile {
        path: "main.go",
        contents: r#"// Minimal Go (TinyGo WASI Preview 2) WebAssembly Component Model plugin for Cordis
// (`cordis:plugin@0.1.0`) using binary `postcard` framing (zero JSON across the WIT boundary).
package main

import (
	"encoding/binary"
	"errors"
	"math"
	"strings"

	"go.bytecodealliance.org/cm"

	"internal/gen/cordis/plugin/events"
	"internal/gen/cordis/plugin/lifecycle"
	"internal/gen/cordis/plugin/service"
)

const pluginName = "{{project_name}}"

var configuredGreeting = "Hello"

// PluginConfig mirrors the host postcard `PluginConfig { greeting: String }`.
type PluginConfig struct {
	Greeting string
}

// PluginRequest mirrors the host postcard `PluginRequest { name: String, count: u32 }`.
type PluginRequest struct {
	Name  string
	Count uint32
}

// PluginResponse mirrors the host postcard `PluginResponse { greeting: String, count: u32, plugin: String }`.
type PluginResponse struct {
	Greeting string
	Count    uint32
	Plugin   string
}

func appendPostcardString(dst []byte, s string) []byte {
	dst = binary.AppendUvarint(dst, uint64(len(s)))
	return append(dst, s...)
}

func readPostcardString(src []byte) (string, []byte, error) {
	n, read := binary.Uvarint(src)
	if read <= 0 || n > uint64(len(src)-read) {
		return "", nil, errors.New("invalid postcard string length")
	}
	start := read
	end := read + int(n)
	return string(src[start:end]), src[end:], nil
}

func decodePluginConfig(data []byte) (PluginConfig, error) {
	greeting, _, err := readPostcardString(data)
	if err != nil {
		return PluginConfig{}, err
	}
	return PluginConfig{Greeting: greeting}, nil
}

func decodePluginRequest(data []byte) (PluginRequest, error) {
	name, rest, err := readPostcardString(data)
	if err != nil {
		return PluginRequest{}, err
	}
	count, read := binary.Uvarint(rest)
	if read <= 0 || count > math.MaxUint32 {
		return PluginRequest{}, errors.New("invalid postcard u32 count")
	}
	return PluginRequest{Name: name, Count: uint32(count)}, nil
}

func encodePluginResponse(resp PluginResponse) []byte {
	out := make([]byte, 0, len(resp.Greeting)+len(resp.Plugin)+16)
	out = appendPostcardString(out, resp.Greeting)
	out = binary.AppendUvarint(out, uint64(resp.Count))
	out = appendPostcardString(out, resp.Plugin)
	return out
}

func init() {
	lifecycle.Exports.Init = func(config cm.List[uint8]) cm.Result[string, cm.List[uint8], string] {
		raw := config.Slice()
		if len(raw) > 0 {
			cfg, err := decodePluginConfig(raw)
			if err != nil {
				return cm.Err[cm.Result[string, cm.List[uint8], string]](err.Error())
			}
			if trimmed := strings.TrimSpace(cfg.Greeting); trimmed != "" {
				configuredGreeting = trimmed
			}
		}
		return cm.OK[cm.Result[string, cm.List[uint8], string]](cm.ToList([]byte(nil)))
	}

	lifecycle.Exports.OnEvent = func(eventName string, payload cm.List[uint8]) cm.Result[string, cm.List[uint8], string] {
		switch eventName {
		case "request":
			req, err := decodePluginRequest(payload.Slice())
			if err != nil {
				return cm.Err[cm.Result[string, cm.List[uint8], string]](err.Error())
			}
			name := strings.TrimSpace(req.Name)
			if name == "" {
				name = "world"
			}
			nextCount := req.Count
			if nextCount < math.MaxUint32 {
				nextCount++
			}
			resp := PluginResponse{
				Greeting: configuredGreeting + ", " + name + "!",
				Count:    nextCount,
				Plugin:   pluginName,
			}
			return cm.OK[cm.Result[string, cm.List[uint8], string]](cm.ToList(encodePluginResponse(resp)))
		case "host_greet":
			return service.Call("greeter", "greet", payload)
		default:
			return cm.OK[cm.Result[string, cm.List[uint8], string]](cm.ToList([]byte(nil)))
		}
	}

	lifecycle.Exports.Dispose = func() cm.Result[string, struct{}, string] {
		encodedName := appendPostcardString(nil, pluginName)
		_ = events.Emit("lifecycle:disposed", cm.ToList(encodedName))
		return cm.OK[cm.Result[string, struct{}, string]](struct{}{})
	}
}

func main() {}
"#,
    },
    TemplateFile {
        path: ".gitignore",
        contents: "/build\n/internal/gen\n*.wasm.sig\n*.sk\n*.pk\n",
    },
    TemplateFile {
        path: "README.md",
        contents: r#"# {{project_name}}

Minimal Go WebAssembly Component Model plugin (`cordis:plugin@0.1.0`) targeting WASI Preview 2 (`wasip2`) via TinyGo with binary `postcard` framing (zero JSON across the WIT boundary).

## Prerequisites

- [TinyGo `>=0.34`](https://tinygo.org/) with `-target=wasip2`
- [`wit-bindgen-go`](https://pkg.go.dev/go.bytecodealliance.org/cmd/wit-bindgen-go)
- `cordis` CLI (`cordis keygen`, `cordis sign-wasm`, `cordis verify-wasm`, `cordis run`)

## Binary `postcard` Contract

All payloads crossing `cordis:plugin@0.1.0` use compact binary `postcard` encoding (never JSON):

- `PluginConfig { greeting: String }`
- `PluginRequest { name: String, count: u32 }`
- `PluginResponse { greeting: String, count: u32, plugin: String }`

## Build, Sign, and Run

```bash
# 1. Generate Go WIT bindings and compile to a WASI Preview 2 component
wit-bindgen-go generate --world plugin --out internal/gen ./wit
mkdir -p build
tinygo build -target=wasip2 --wit-package ./wit --wit-world plugin -o ./build/{{crate_name}}.wasm .

# 2. Generate an ML-DSA-65 signing keypair and sign the .wasm component
cordis keygen
cordis sign-wasm ./build/{{crate_name}}.wasm --key ./cordis.ml-dsa-65.sk
cordis verify-wasm ./build/{{crate_name}}.wasm --trust-key ./cordis.ml-dsa-65.pk

# 3. Run under strict ML-DSA-65 verification
cordis run --trust-key ./cordis.ml-dsa-65.pk
```
"#,
    },
];

// Standalone Go (TinyGo WASI Preview 2) WebAssembly Component Model plugin example
// for Cordis (`cordis:plugin@0.1.0`).
//
// Mirrors `PluginConfig`, `PluginRequest`, and `PluginResponse` from `examples/wasm-plugin`
// using compact binary `postcard` framing (zero JSON across the WIT boundary).
package main

import (
	"encoding/binary"
	"errors"
	"math"
	"strings"

	"go.bytecodealliance.org/cm"

	"cordis-example-wasm-plugin-go/internal/gen/cordis/plugin/events"
	"cordis-example-wasm-plugin-go/internal/gen/cordis/plugin/lifecycle"
	"cordis-example-wasm-plugin-go/internal/gen/cordis/plugin/service"
)

const pluginName = "cordis-example-wasm-plugin-go"

var configuredGreeting = "Hello"

// PluginConfig mirrors `PluginConfig { greeting: String }` in `examples/wasm-plugin`.
type PluginConfig struct {
	Greeting string
}

// PluginRequest mirrors `PluginRequest { name: String, count: u32 }` in `examples/wasm-plugin`.
type PluginRequest struct {
	Name  string
	Count uint32
}

// PluginResponse mirrors `PluginResponse { greeting: String, count: u32, plugin: String }`.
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

// Minimal Go (TinyGo WASI Preview 2) WebAssembly Component Model plugin for Cordis
// (`cordis:plugin@1.0.0`) implementing `guest` (`apply`, `on-event`, `on-call`, `dispose`)
// with binary `postcard` framing over the `host` byte-bus (zero JSON).
package main

import (
	"encoding/binary"
	"errors"
	"math"
	"strings"
	"unicode/utf8"

	"go.bytecodealliance.org/cm"

	"cordis-example-wasm-plugin-go/internal/gen/cordis/plugin/guest"
	"cordis-example-wasm-plugin-go/internal/gen/cordis/plugin/host"
)

const pluginName = "cordis-example-wasm-plugin-go"

var configuredGreeting = "Hello"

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
	if read <= 0 || n > math.MaxUint32 || n > uint64(len(src)-read) {
		return "", nil, errors.New("invalid postcard string length")
	}
	start := read
	end := read + int(n)
	if !utf8.Valid(src[start:end]) {
		return "", nil, errors.New("invalid UTF-8 in postcard string")
	}
	return string(src[start:end]), src[end:], nil
}

func decodePluginRequest(data []byte) (PluginRequest, error) {
	name, rest, err := readPostcardString(data)
	if err != nil {
		return PluginRequest{}, err
	}
	count, read := binary.Uvarint(rest)
	if read <= 0 || read != len(rest) || count > math.MaxUint32 {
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
	guest.Exports.Apply = func(config cm.List[uint8]) cm.Result[string, struct{}, string] {
		configuredGreeting = "Hello"
		raw := config.Slice()
		if len(raw) > 0 {
			greeting, rest, err := readPostcardString(raw)
			if err != nil || len(rest) != 0 {
				return cm.Err[cm.Result[string, struct{}, string]]("invalid postcard PluginConfig payload")
			}
			if trimmed := strings.TrimSpace(greeting); trimmed != "" {
				configuredGreeting = trimmed
			}
		}
		return host.Provide("example")
	}

	guest.Exports.OnEvent = func(_ string, _ cm.List[uint8]) cm.Result[string, struct{}, string] {
		return cm.OK[cm.Result[string, struct{}, string]](struct{}{})
	}

	guest.Exports.OnCall = func(service string, method string, payload cm.List[uint8]) cm.Result[string, cm.List[uint8], string] {
		if service != "example" {
			return cm.Err[cm.Result[string, cm.List[uint8], string]]("unknown service: " + service)
		}
		switch method {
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
			return host.Call("greeter", "greet", payload)
		default:
			return cm.Err[cm.Result[string, cm.List[uint8], string]]("unknown method: " + method)
		}
	}

	guest.Exports.Dispose = func() {
		encodedName := appendPostcardString(nil, pluginName)
		_ = host.Emit("lifecycle:disposed", cm.ToList(encodedName))
	}
}

func main() {}

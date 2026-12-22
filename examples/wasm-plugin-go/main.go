// Minimal Go (TinyGo WASI Preview 2) WebAssembly Component Model plugin for Cordis
// (`cordis:plugin@0.2.0`) reading typed `config-entry` values during `lifecycle.init`
// and using binary `postcard` framing for custom event payloads (zero JSON).
package main

import (
	"encoding/binary"
	"errors"
	"math"
	"strings"

	"go.bytecodealliance.org/cm"

	"cordis-example-wasm-plugin-go/internal/gen/cordis/plugin/events"
	"cordis-example-wasm-plugin-go/internal/gen/cordis/plugin/fs"
	"cordis-example-wasm-plugin-go/internal/gen/cordis/plugin/lifecycle"
	"cordis-example-wasm-plugin-go/internal/gen/cordis/plugin/service"
	"cordis-example-wasm-plugin-go/internal/gen/cordis/plugin/ssr"
	"cordis-example-wasm-plugin-go/internal/gen/cordis/plugin/types"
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
	if read <= 0 || n > uint64(len(src)-read) {
		return "", nil, errors.New("invalid postcard string length")
	}
	start := read
	end := read + int(n)
	return string(src[start:end]), src[end:], nil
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
	lifecycle.Exports.Init = func(config cm.List[types.ConfigEntry]) cm.Result[string, cm.List[uint8], string] {
		configuredGreeting = "Hello"
		for _, entry := range config.Slice() {
			if entry.Key == "greeting" {
				if val := entry.Value.StringVal(); val != nil {
					if trimmed := strings.TrimSpace(*val); trimmed != "" {
						configuredGreeting = trimmed
					}
				}
				break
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

	lifecycle.Exports.OnHTTPRequest = func(
		_ string,
		_ types.HTTPRequestEnvelope,
	) cm.Result[types.HTTPResponseEnvelopeShape, types.HTTPResponseEnvelope, string] {
		return cm.OK[cm.Result[types.HTTPResponseEnvelopeShape, types.HTTPResponseEnvelope, string]](
			types.HTTPResponseEnvelope{
				Status:     404,
				StatusText: "Not Found",
			},
		)
	}

	lifecycle.Exports.OnFsWatch = func(_ string, _ fs.WatchEvent) cm.Result[string, struct{}, string] {
		return cm.OK[cm.Result[string, struct{}, string]](struct{}{})
	}

	lifecycle.Exports.OnSSRHead = func(
		_ string,
		_ ssr.PageInfo,
	) cm.Result[cm.List[ssr.HeadElement], cm.List[ssr.HeadElement], string] {
		return cm.OK[cm.Result[cm.List[ssr.HeadElement], cm.List[ssr.HeadElement], string]](
			cm.ToList([]ssr.HeadElement(nil)),
		)
	}

	lifecycle.Exports.OnSSRSlot = func(
		_ string,
		_ string,
		_ cm.List[types.ConfigEntry],
	) cm.Result[string, string, string] {
		return cm.OK[cm.Result[string, string, string]]("")
	}

	lifecycle.Exports.Dispose = func() cm.Result[string, struct{}, string] {
		encodedName := appendPostcardString(nil, pluginName)
		_ = events.Emit("lifecycle:disposed", cm.ToList(encodedName))
		return cm.OK[cm.Result[string, struct{}, string]](struct{}{})
	}
}

func main() {}

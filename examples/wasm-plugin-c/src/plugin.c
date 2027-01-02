/*
 * Minimal C WebAssembly Component Model plugin for Cordis (`cordis:plugin@1.0.0`).
 *
 * Implements `guest` (`apply`, `on-event`, `on-call`, `dispose`) using compact
 * binary `postcard` framing over the `host` byte-bus — never JSON.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "plugin.h"

#define MAX_TEXT_LEN 256
#define MAX_CONFIG_DECODE_DEPTH 32u
#define PLUGIN_NAME "cordis-example-wasm-plugin-c"

static char g_greeting[MAX_TEXT_LEN] = "Hello";
static size_t g_greeting_len = 5;

static bool is_valid_utf8(const uint8_t *buf, size_t len) {
    size_t i = 0;
    while (i < len) {
        uint8_t b0 = buf[i];
        if (b0 <= 0x7Fu) {
            i += 1;
        } else if (b0 >= 0xC2u && b0 <= 0xDFu) {
            if (i + 1 >= len || (buf[i + 1] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 2;
        } else if (b0 == 0xE0u) {
            if (i + 2 >= len || buf[i + 1] < 0xA0u || buf[i + 1] > 0xBFu ||
                (buf[i + 2] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 3;
        } else if ((b0 >= 0xE1u && b0 <= 0xECu) || (b0 >= 0xEEu && b0 <= 0xEFu)) {
            if (i + 2 >= len || (buf[i + 1] & 0xC0u) != 0x80u ||
                (buf[i + 2] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 3;
        } else if (b0 == 0xEDu) {
            if (i + 2 >= len || buf[i + 1] < 0x80u || buf[i + 1] > 0x9Fu ||
                (buf[i + 2] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 3;
        } else if (b0 == 0xF0u) {
            if (i + 3 >= len || buf[i + 1] < 0x90u || buf[i + 1] > 0xBFu ||
                (buf[i + 2] & 0xC0u) != 0x80u || (buf[i + 3] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 4;
        } else if (b0 >= 0xF1u && b0 <= 0xF3u) {
            if (i + 3 >= len || (buf[i + 1] & 0xC0u) != 0x80u ||
                (buf[i + 2] & 0xC0u) != 0x80u || (buf[i + 3] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 4;
        } else if (b0 == 0xF4u) {
            if (i + 3 >= len || buf[i + 1] < 0x80u || buf[i + 1] > 0x8Fu ||
                (buf[i + 2] & 0xC0u) != 0x80u || (buf[i + 3] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

static bool read_varint_u32(const uint8_t *buf, size_t len, size_t *offset, uint32_t *out) {
    uint32_t result = 0;
    uint32_t shift = 0;
    while (*offset < len && shift < 35) {
        uint8_t byte = buf[(*offset)++];
        if (shift == 28 && byte > 0x0Fu) {
            return false;
        }
        result |= (uint32_t)(byte & 0x7Fu) << shift;
        if ((byte & 0x80u) == 0) {
            *out = result;
            return true;
        }
        shift += 7;
    }
    return false;
}

static bool write_varint_u32(uint8_t *buf, size_t cap, size_t *offset, uint32_t value) {
    do {
        if (*offset >= cap) {
            return false;
        }
        uint8_t byte = (uint8_t)(value & 0x7Fu);
        value >>= 7;
        if (value != 0) {
            byte |= 0x80u;
        }
        buf[(*offset)++] = byte;
    } while (value != 0);
    return true;
}

static bool read_postcard_string(
    const uint8_t *buf,
    size_t len,
    size_t *offset,
    char *out,
    size_t out_cap,
    size_t *out_len
) {
    uint32_t str_len = 0;
    if (!read_varint_u32(buf, len, offset, &str_len)) {
        return false;
    }
    if ((size_t)str_len > len - *offset || (size_t)str_len > out_cap) {
        return false;
    }
    if (!is_valid_utf8(buf + *offset, str_len)) {
        return false;
    }
    if (str_len > 0) {
        memcpy(out, buf + *offset, str_len);
    }
    *out_len = str_len;
    *offset += str_len;
    return true;
}

static bool write_postcard_string(
    uint8_t *buf,
    size_t cap,
    size_t *offset,
    const char *str,
    size_t str_len
) {
    if (str_len > UINT32_MAX) {
        return false;
    }
    if (!write_varint_u32(buf, cap, offset, (uint32_t)str_len)) {
        return false;
    }
    if (str_len > cap - *offset) {
        return false;
    }
    if (str_len > 0) {
        memcpy(buf + *offset, str, str_len);
    }
    *offset += str_len;
    return true;
}

static size_t trim_ascii_slice(
    const uint8_t *src,
    size_t len,
    char *dst,
    size_t dst_cap,
    const char *fallback,
    size_t fallback_len
) {
    size_t start = 0;
    while (start < len && (src[start] == ' ' || src[start] == '\t' ||
                           src[start] == '\r' || src[start] == '\n')) {
        start++;
    }
    while (len > start && (src[len - 1] == ' ' || src[len - 1] == '\t' ||
                           src[len - 1] == '\r' || src[len - 1] == '\n')) {
        len--;
    }
    size_t trimmed_len = len - start;
    if (trimmed_len > dst_cap) {
        trimmed_len = dst_cap;
        while (trimmed_len > 0 && (src[start + trimmed_len] & 0xC0u) == 0x80u) {
            trimmed_len--;
        }
    }
    if (trimmed_len == 0) {
        size_t copy_len = fallback_len < dst_cap ? fallback_len : dst_cap;
        memcpy(dst, fallback, copy_len);
        return copy_len;
    }
    memcpy(dst, src + start, trimmed_len);
    return trimmed_len;
}

static bool skip_varint_u64(const uint8_t *buf, size_t len, size_t *offset) {
    uint32_t shift = 0;
    while (*offset < len && shift < 70) {
        uint8_t byte = buf[(*offset)++];
        if (shift == 63 && byte > 0x01u) {
            return false;
        }
        if ((byte & 0x80u) == 0) {
            return true;
        }
        shift += 7;
    }
    return false;
}

static bool read_postcard_string_slice(
    const uint8_t *buf,
    size_t len,
    size_t *offset,
    const uint8_t **out_ptr,
    size_t *out_len
) {
    uint32_t str_len = 0;
    if (!read_varint_u32(buf, len, offset, &str_len)) {
        return false;
    }
    if ((size_t)str_len > len - *offset) {
        return false;
    }
    if (!is_valid_utf8(buf + *offset, str_len)) {
        return false;
    }
    *out_ptr = buf + *offset;
    *out_len = str_len;
    *offset += str_len;
    return true;
}

static bool skip_wire_config_value(
    const uint8_t *buf,
    size_t len,
    size_t *offset,
    size_t depth,
    const uint8_t **out_str_ptr,
    size_t *out_str_len,
    bool *out_is_str
) {
    if (out_is_str != NULL) {
        *out_is_str = false;
    }
    if (depth > MAX_CONFIG_DECODE_DEPTH) {
        return false;
    }
    uint32_t tag = 0;
    if (!read_varint_u32(buf, len, offset, &tag)) {
        return false;
    }
    switch (tag) {
        case 0:
            return true;
        case 1:
            if (*offset >= len || buf[*offset] > 1u) {
                return false;
            }
            (*offset)++;
            return true;
        case 2:
            return skip_varint_u64(buf, len, offset);
        case 3:
            if (len - *offset < 8u) {
                return false;
            }
            *offset += 8u;
            return true;
        case 4: {
            const uint8_t *ptr = NULL;
            size_t str_len = 0;
            if (!read_postcard_string_slice(buf, len, offset, &ptr, &str_len)) {
                return false;
            }
            if (out_is_str != NULL) {
                *out_str_ptr = ptr;
                *out_str_len = str_len;
                *out_is_str = true;
            }
            return true;
        }
        case 5: {
            uint32_t count = 0;
            if (!read_varint_u32(buf, len, offset, &count) || (size_t)count > len - *offset) {
                return false;
            }
            for (uint32_t i = 0; i < count; ++i) {
                if (!skip_wire_config_value(buf, len, offset, depth + 1u, NULL, NULL, NULL)) {
                    return false;
                }
            }
            return true;
        }
        case 6: {
            uint32_t count = 0;
            if (!read_varint_u32(buf, len, offset, &count) || (size_t)count > (len - *offset) / 2u) {
                return false;
            }
            for (uint32_t i = 0; i < count; ++i) {
                const uint8_t *k_ptr = NULL;
                size_t k_len = 0;
                if (!read_postcard_string_slice(buf, len, offset, &k_ptr, &k_len) ||
                    !skip_wire_config_value(buf, len, offset, depth + 1u, NULL, NULL, NULL)) {
                    return false;
                }
            }
            return true;
        }
        default:
            return false;
    }
}

static bool decode_wire_config_greeting(
    const uint8_t *buf,
    size_t len,
    const uint8_t **out_ptr,
    size_t *out_len,
    bool *out_found
) {
    *out_ptr = NULL;
    *out_len = 0;
    *out_found = false;

    size_t offset = 0;
    uint32_t tag = 0;
    if (!read_varint_u32(buf, len, &offset, &tag) || tag != 6u) {
        return false;
    }
    uint32_t entry_count = 0;
    if (!read_varint_u32(buf, len, &offset, &entry_count) || (size_t)entry_count > (len - offset) / 2u) {
        return false;
    }
    for (uint32_t i = 0; i < entry_count; ++i) {
        const uint8_t *key_ptr = NULL;
        size_t key_len = 0;
        if (!read_postcard_string_slice(buf, len, &offset, &key_ptr, &key_len)) {
            return false;
        }
        const uint8_t *val_ptr = NULL;
        size_t val_len = 0;
        bool is_str = false;
        if (!skip_wire_config_value(buf, len, &offset, 1u, &val_ptr, &val_len, &is_str)) {
            return false;
        }
        if (!*out_found && is_str && key_len == 8u && memcmp(key_ptr, "greeting", 8u) == 0) {
            *out_ptr = val_ptr;
            *out_len = val_len;
            *out_found = true;
        }
    }
    return offset == len;
}

/*
 * Under the Component Model C ABI (wit-bindgen), exported functions take
 * ownership of pointer-bearing arguments and must release them before
 * returning. The host unit-test stub (`STUB_PLUGIN_H`) passes borrowed
 * stack/static buffers and omits `plugin_list_u8_free`.
 */
static void free_owned_list_u8(plugin_list_u8_t *list) {
#ifdef STUB_PLUGIN_H
    (void)list;
#else
    if (list != NULL) {
        plugin_list_u8_free(list);
    }
#endif
}

static void free_owned_string(plugin_string_t *str) {
#ifdef STUB_PLUGIN_H
    (void)str;
#else
    if (str != NULL) {
        plugin_string_free(str);
    }
#endif
}

bool exports_cordis_plugin_guest_apply(plugin_list_u8_t *config, plugin_string_t *err) {
    bool ok = false;
    memcpy(g_greeting, "Hello", 5);
    g_greeting_len = 5;

    if (config->len > 0) {
        const uint8_t *greeting_ptr = NULL;
        size_t greeting_len = 0;
        bool found_greeting = false;
        if (decode_wire_config_greeting(config->ptr, config->len, &greeting_ptr, &greeting_len, &found_greeting)) {
            if (found_greeting) {
                g_greeting_len = trim_ascii_slice(greeting_ptr, greeting_len, g_greeting, sizeof(g_greeting), "Hello", 5);
            }
        } else {
            size_t offset = 0;
            char raw_greeting[MAX_TEXT_LEN];
            size_t raw_greeting_len = 0;
            if (!read_postcard_string(config->ptr, config->len, &offset, raw_greeting, sizeof(raw_greeting), &raw_greeting_len) ||
                offset != config->len) {
                plugin_string_dup(err, "invalid postcard PluginConfig payload");
                goto cleanup;
            }
            g_greeting_len = trim_ascii_slice((const uint8_t *)raw_greeting, raw_greeting_len, g_greeting, sizeof(g_greeting), "Hello", 5);
        }
    }

    {
        plugin_string_t svc;
        plugin_string_set(&svc, "example");
        ok = cordis_plugin_host_provide(&svc, err);
    }

cleanup:
    free_owned_list_u8(config);
    return ok;
}

bool exports_cordis_plugin_guest_on_event(
    plugin_string_t *topic,
    plugin_list_u8_t *payload,
    plugin_string_t *err
) {
    (void)err;
    free_owned_string(topic);
    free_owned_list_u8(payload);
    return true;
}

bool exports_cordis_plugin_guest_on_call(
    plugin_string_t *service,
    plugin_string_t *method,
    plugin_list_u8_t *payload,
    plugin_list_u8_t *ret,
    plugin_string_t *err
) {
    bool ok = false;

    if (service->len != 7 || memcmp(service->ptr, "example", 7) != 0) {
        plugin_string_dup(err, "unknown service");
        goto cleanup;
    }

    if (method->len == 7 && memcmp(method->ptr, "request", 7) == 0) {
        size_t offset = 0;
        char raw_name[MAX_TEXT_LEN];
        size_t raw_name_len = 0;
        uint32_t count = 0;
        if (!read_postcard_string(payload->ptr, payload->len, &offset, raw_name, sizeof(raw_name), &raw_name_len) ||
            !read_varint_u32(payload->ptr, payload->len, &offset, &count) ||
            offset != payload->len) {
            plugin_string_dup(err, "invalid postcard PluginRequest payload");
            goto cleanup;
        }

        char clean_name[MAX_TEXT_LEN];
        size_t n_len = trim_ascii_slice((const uint8_t *)raw_name, raw_name_len, clean_name, sizeof(clean_name), "world", 5);

        char greeting_out[MAX_TEXT_LEN * 2 + 4];
        size_t g_len = g_greeting_len;
        size_t formatted_len = g_len + 2 + n_len + 1;
        if (formatted_len > sizeof(greeting_out)) {
            plugin_string_dup(err, "formatted greeting exceeds buffer");
            goto cleanup;
        }
        memcpy(greeting_out, g_greeting, g_len);
        greeting_out[g_len] = ',';
        greeting_out[g_len + 1] = ' ';
        memcpy(greeting_out + g_len + 2, clean_name, n_len);
        greeting_out[g_len + 2 + n_len] = '!';

        uint32_t next_count = (count == UINT32_MAX) ? UINT32_MAX : (count + 1u);

        uint8_t out_buf[1024];
        size_t out_len = 0;
        if (!write_postcard_string(out_buf, sizeof(out_buf), &out_len, greeting_out, formatted_len) ||
            !write_varint_u32(out_buf, sizeof(out_buf), &out_len, next_count) ||
            !write_postcard_string(out_buf, sizeof(out_buf), &out_len, PLUGIN_NAME, sizeof(PLUGIN_NAME) - 1)) {
            plugin_string_dup(err, "failed to encode postcard PluginResponse");
            goto cleanup;
        }

        uint8_t *heap_buf = (uint8_t *)malloc(out_len);
        if (heap_buf == NULL) {
            plugin_string_dup(err, "out of memory");
            goto cleanup;
        }
        memcpy(heap_buf, out_buf, out_len);
        ret->ptr = heap_buf;
        ret->len = out_len;
        ok = true;
        goto cleanup;
    }

    if (method->len == 10 && memcmp(method->ptr, "host_greet", 10) == 0) {
        plugin_string_t svc;
        plugin_string_t target_method;
        plugin_string_set(&svc, "greeter");
        plugin_string_set(&target_method, "greet");
        ok = cordis_plugin_host_call(&svc, &target_method, payload, ret, err);
        goto cleanup;
    }

    plugin_string_dup(err, "unknown method");

cleanup:
    free_owned_string(service);
    free_owned_string(method);
    free_owned_list_u8(payload);
    return ok;
}

void exports_cordis_plugin_guest_dispose(void) {
    uint8_t out_buf[256];
    size_t out_len = 0;
    if (write_postcard_string(out_buf, sizeof(out_buf), &out_len, PLUGIN_NAME, sizeof(PLUGIN_NAME) - 1)) {
        plugin_string_t topic;
        plugin_list_u8_t data = { .ptr = out_buf, .len = out_len };
        uint32_t delivered = 0;
        plugin_string_t err = { 0 };
        plugin_string_set(&topic, "lifecycle:disposed");
        if (!cordis_plugin_host_emit(&topic, &data, &delivered, &err)) {
            plugin_string_free(&err);
        }
    }
}

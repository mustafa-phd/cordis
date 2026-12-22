/*
 * Minimal C WebAssembly Component Model plugin for Cordis (`cordis:plugin@0.2.0`).
 *
 * Reads typed `config-entry` values directly during `lifecycle.init` and uses
 * compact binary `postcard` framing for custom event payloads — never JSON.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "plugin.h"

#define MAX_TEXT_LEN 256
#define PLUGIN_NAME "cordis-example-wasm-plugin-c"

static char g_greeting[MAX_TEXT_LEN] = "Hello";

static bool read_varint_u32(const uint8_t *buf, size_t len, size_t *offset, uint32_t *out) {
    uint32_t result = 0;
    uint32_t shift = 0;
    while (*offset < len && shift < 35) {
        uint8_t byte = buf[(*offset)++];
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
    size_t out_cap
) {
    uint32_t str_len = 0;
    if (!read_varint_u32(buf, len, offset, &str_len)) {
        return false;
    }
    if ((size_t)str_len > len - *offset || (size_t)str_len >= out_cap) {
        return false;
    }
    memcpy(out, buf + *offset, str_len);
    out[str_len] = '\0';
    *offset += str_len;
    return true;
}

static bool write_postcard_string(uint8_t *buf, size_t cap, size_t *offset, const char *str) {
    size_t str_len = strlen(str);
    if (!write_varint_u32(buf, cap, offset, (uint32_t)str_len)) {
        return false;
    }
    if (str_len > cap - *offset) {
        return false;
    }
    memcpy(buf + *offset, str, str_len);
    *offset += str_len;
    return true;
}

static void trim_ascii_slice(const uint8_t *src, size_t len, char *dst, size_t dst_cap, const char *fallback) {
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
    if (trimmed_len == 0) {
        strncpy(dst, fallback, dst_cap - 1);
        dst[dst_cap - 1] = '\0';
        return;
    }
    if (trimmed_len >= dst_cap) {
        trimmed_len = dst_cap - 1;
    }
    memcpy(dst, src + start, trimmed_len);
    dst[trimmed_len] = '\0';
}

bool exports_cordis_plugin_lifecycle_init(
    cordis_plugin_lifecycle_list_config_entry_t *config,
    plugin_list_u8_t *ret,
    plugin_string_t *err
) {
    strncpy(g_greeting, "Hello", sizeof(g_greeting) - 1);
    g_greeting[sizeof(g_greeting) - 1] = '\0';

    for (size_t i = 0; i < config->len; i++) {
        const cordis_plugin_types_config_entry_t *entry = &config->ptr[i];
        if (entry->key.len == 8 && memcmp(entry->key.ptr, "greeting", 8) == 0 &&
            entry->value.tag == CORDIS_PLUGIN_TYPES_CONFIG_VALUE_STRING_VAL) {
            const plugin_string_t *val = &entry->value.val.string_val;
            trim_ascii_slice(val->ptr, val->len, g_greeting, sizeof(g_greeting), "Hello");
            break;
        }
    }

    ret->ptr = NULL;
    ret->len = 0;
    (void)err;
    return true;
}

bool exports_cordis_plugin_lifecycle_on_event(
    plugin_string_t *event_name,
    plugin_list_u8_t *payload,
    plugin_list_u8_t *ret,
    plugin_string_t *err
) {
    if (event_name->len == 7 && memcmp(event_name->ptr, "request", 7) == 0) {
        size_t offset = 0;
        char raw_name[MAX_TEXT_LEN];
        uint32_t count = 0;
        if (!read_postcard_string(payload->ptr, payload->len, &offset, raw_name, sizeof(raw_name)) ||
            !read_varint_u32(payload->ptr, payload->len, &offset, &count)) {
            plugin_string_dup(err, "invalid postcard PluginRequest payload");
            return false;
        }

        char clean_name[MAX_TEXT_LEN];
        trim_ascii_slice((const uint8_t *)raw_name, strlen(raw_name), clean_name, sizeof(clean_name), "world");

        char greeting_out[MAX_TEXT_LEN * 2];
        size_t g_len = strlen(g_greeting);
        size_t n_len = strlen(clean_name);
        if (g_len + 2 + n_len + 1 >= sizeof(greeting_out)) {
            plugin_string_dup(err, "formatted greeting exceeds buffer");
            return false;
        }
        memcpy(greeting_out, g_greeting, g_len);
        greeting_out[g_len] = ',';
        greeting_out[g_len + 1] = ' ';
        memcpy(greeting_out + g_len + 2, clean_name, n_len);
        greeting_out[g_len + 2 + n_len] = '!';
        greeting_out[g_len + 2 + n_len + 1] = '\0';

        uint32_t next_count = (count == UINT32_MAX) ? UINT32_MAX : (count + 1u);

        uint8_t out_buf[1024];
        size_t out_len = 0;
        if (!write_postcard_string(out_buf, sizeof(out_buf), &out_len, greeting_out) ||
            !write_varint_u32(out_buf, sizeof(out_buf), &out_len, next_count) ||
            !write_postcard_string(out_buf, sizeof(out_buf), &out_len, PLUGIN_NAME)) {
            plugin_string_dup(err, "failed to encode postcard PluginResponse");
            return false;
        }

        uint8_t *heap_buf = (uint8_t *)malloc(out_len);
        if (heap_buf == NULL) {
            plugin_string_dup(err, "out of memory");
            return false;
        }
        memcpy(heap_buf, out_buf, out_len);
        ret->ptr = heap_buf;
        ret->len = out_len;
        return true;
    }

    if (event_name->len == 10 && memcmp(event_name->ptr, "host_greet", 10) == 0) {
        plugin_string_t svc;
        plugin_string_t method;
        plugin_string_set(&svc, "greeter");
        plugin_string_set(&method, "greet");
        return cordis_plugin_service_call(&svc, &method, payload, ret, err);
    }

    ret->ptr = NULL;
    ret->len = 0;
    return true;
}

bool exports_cordis_plugin_lifecycle_on_http_request(
    plugin_string_t *event_name,
    cordis_plugin_types_http_request_envelope_t *request,
    cordis_plugin_types_http_response_envelope_t *ret,
    plugin_string_t *err
) {
    (void)event_name;
    (void)request;
    (void)err;
    ret->status = 404;
    plugin_string_dup(&ret->status_text, "Not Found");
    ret->headers.ptr = NULL;
    ret->headers.len = 0;
    ret->body.ptr = NULL;
    ret->body.len = 0;
    return true;
}

bool exports_cordis_plugin_lifecycle_on_fs_watch(
    plugin_string_t *event_name,
    cordis_plugin_fs_watch_event_t *event,
    plugin_string_t *err
) {
    (void)event_name;
    (void)event;
    (void)err;
    return true;
}

bool exports_cordis_plugin_lifecycle_on_ssr_head(
    plugin_string_t *event_name,
    cordis_plugin_ssr_page_info_t *page,
    cordis_plugin_lifecycle_list_head_element_t *ret,
    plugin_string_t *err
) {
    (void)event_name;
    (void)page;
    (void)err;
    ret->ptr = NULL;
    ret->len = 0;
    return true;
}

bool exports_cordis_plugin_lifecycle_on_ssr_slot(
    plugin_string_t *event_name,
    plugin_string_t *slot_name,
    cordis_plugin_lifecycle_list_config_entry_t *props,
    plugin_string_t *ret,
    plugin_string_t *err
) {
    (void)event_name;
    (void)slot_name;
    (void)props;
    (void)err;
    plugin_string_dup(ret, "");
    return true;
}

bool exports_cordis_plugin_lifecycle_dispose(plugin_string_t *err) {
    uint8_t out_buf[256];
    size_t out_len = 0;
    if (write_postcard_string(out_buf, sizeof(out_buf), &out_len, PLUGIN_NAME)) {
        plugin_string_t topic;
        plugin_list_u8_t data = { .ptr = out_buf, .len = out_len };
        plugin_string_t emit_err;
        plugin_string_set(&topic, "lifecycle:disposed");
        if (!cordis_plugin_events_emit(&topic, &data, &emit_err)) {
            plugin_string_free(&emit_err);
        }
    }
    (void)err;
    return true;
}

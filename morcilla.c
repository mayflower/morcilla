#ifdef HAVE_CONFIG_H
# include "config.h"
#endif

#include "php.h"
#include "ext/standard/info.h"
#include "ext/standard/base64.h"
#include "main/SAPI.h"
#include "zend_observer.h"
#include "zend_smart_str.h"
#include "php_morcilla.h"

ZEND_DECLARE_MODULE_GLOBALS(morcilla)

typedef struct _morcilla_call_record {
    zend_string *function_name;
    zend_string *class_name;
    zend_string *caller_file;
    uint32_t     caller_line;
    uint32_t     num_args;
    zend_string **arg_summaries;
} morcilla_call_record;

static void morcilla_try_activate(void);
static bool morcilla_function_matches(zend_function *fbc);
static void morcilla_emit_result(void);
static zend_result morcilla_output_handler(void **handler_context, php_output_context *output_context);

/* {{{ INI entries */
PHP_INI_BEGIN()
    STD_PHP_INI_ENTRY("morcilla.key", "", PHP_INI_SYSTEM, OnUpdateString, api_key, zend_morcilla_globals, morcilla_globals)
PHP_INI_END()
/* }}} */

/* {{{ Constant-time key comparison */
static bool morcilla_safe_compare(const char *header_val, size_t header_len)
{
    zend_string *a = zend_string_init(header_val, header_len, 0);
    zend_string *b = zend_string_init(MG(api_key), strlen(MG(api_key)), 0);
    int result = php_safe_bcmp(a, b);
    zend_string_release(a);
    zend_string_release(b);
    return result == 0;
}
/* }}} */

/* {{{ Add a single trimmed, lowercased target to the intercept hash table */
static void morcilla_add_target(const char *start, const char *end)
{
    while (start < end && *start == ' ') start++;
    while (end > start && *(end - 1) == ' ') end--;

    if (end > start) {
        zend_string *target = zend_string_init(start, end - start, 0);
        zend_str_tolower(ZSTR_VAL(target), ZSTR_LEN(target));
        zend_hash_add_empty_element(&MG(intercept_targets), target);
        zend_string_release(target);
    }
}
/* }}} */

/* {{{ Parse comma-separated intercept list into HashTable */
static void morcilla_parse_intercept_list(const char *list)
{
    const char *start = list;
    const char *ptr;

    while ((ptr = strchr(start, ',')) != NULL) {
        morcilla_add_target(start, ptr);
        start = ptr + 1;
    }

    /* last element */
    morcilla_add_target(start, start + strlen(start));
}
/* }}} */

/* {{{ Summarize a zval argument as "type(value)" */
static zend_string *morcilla_summarize_arg(zval *arg)
{
    char buf[MORCILLA_MAX_ARG_LEN + 1];

    switch (Z_TYPE_P(arg)) {
        case IS_NULL:
            return zend_string_init("null", 4, 0);

        case IS_FALSE:
            return zend_string_init("false", 5, 0);

        case IS_TRUE:
            return zend_string_init("true", 4, 0);

        case IS_LONG:
            snprintf(buf, sizeof(buf), "%ld", (long)Z_LVAL_P(arg));
            return zend_string_init(buf, strlen(buf), 0);

        case IS_DOUBLE:
            snprintf(buf, sizeof(buf), "%g", Z_DVAL_P(arg));
            return zend_string_init(buf, strlen(buf), 0);

        case IS_STRING: {
            size_t slen = Z_STRLEN_P(arg);
            if (slen > MORCILLA_MAX_ARG_LEN - 5) {
                /* "\"<truncated>...\"" — also flagged out of band, because a
                 * consumer cannot distinguish our elision marker from a literal
                 * "..." in the argument, and a truncated argument may have
                 * dropped exactly the substring it was looking for. */
                MG(arg_truncated) = true;
                size_t copy_len = MORCILLA_MAX_ARG_LEN - 5;
                buf[0] = '"';
                memcpy(buf + 1, Z_STRVAL_P(arg), copy_len);
                buf[copy_len + 1] = '"';
                buf[copy_len + 2] = '.';
                buf[copy_len + 3] = '.';
                buf[copy_len + 4] = '.';
                buf[copy_len + 5] = '\0';
                return zend_string_init(buf, copy_len + 5, 0);
            } else {
                buf[0] = '"';
                memcpy(buf + 1, Z_STRVAL_P(arg), slen);
                buf[slen + 1] = '"';
                buf[slen + 2] = '\0';
                return zend_string_init(buf, slen + 2, 0);
            }
        }

        case IS_ARRAY:
            snprintf(buf, sizeof(buf), "array(%u)", zend_hash_num_elements(Z_ARRVAL_P(arg)));
            return zend_string_init(buf, strlen(buf), 0);

        case IS_OBJECT: {
            int written = snprintf(buf, sizeof(buf), "object(%s)", ZSTR_VAL(Z_OBJCE_P(arg)->name));
            if (written < 0 || (size_t)written >= sizeof(buf)) {
                MG(arg_truncated) = true;
            }
            buf[sizeof(buf) - 1] = '\0';
            return zend_string_init(buf, strlen(buf), 0);
        }

        case IS_RESOURCE:
            return zend_string_init("resource", 8, 0);

        default:
            return zend_string_init("unknown", 7, 0);
    }
}
/* }}} */

/* {{{ Begin handler: log call record */
static void morcilla_begin_handler(zend_execute_data *execute_data)
{
    /* Lazy activation: read headers on first call */
    if (!MG(checked)) {
        morcilla_try_activate();
    }

    if (!MG(active)) {
        return;
    }

    /* Check if this function is in the intercept list */
    if (!morcilla_function_matches(execute_data->func)) {
        return;
    }

    if (MG(call_count) >= MORCILLA_MAX_CALLS) {
        /* Past this point the report is incomplete, so say so rather than
         * letting it look like the call simply never happened. */
        MG(overflow) = true;
        return;
    }

    /* Grow calls array if needed */
    if (MG(call_count) >= MG(call_capacity)) {
        uint32_t new_cap = MG(call_capacity) ? MG(call_capacity) * 2 : 64;
        if (new_cap > MORCILLA_MAX_CALLS) {
            new_cap = MORCILLA_MAX_CALLS;
        }
        MG(calls) = erealloc(MG(calls), sizeof(morcilla_call_record) * new_cap);
        MG(call_capacity) = new_cap;
    }

    morcilla_call_record *rec = &((morcilla_call_record *)MG(calls))[MG(call_count)];
    memset(rec, 0, sizeof(*rec));

    zend_function *func = execute_data->func;

    /* Function name */
    if (func->common.function_name) {
        rec->function_name = zend_string_copy(func->common.function_name);
    }

    /* Class name */
    if (func->common.scope) {
        rec->class_name = zend_string_copy(func->common.scope->name);
    }

    /* Caller location from prev_execute_data */
    if (execute_data->prev_execute_data &&
        execute_data->prev_execute_data->func &&
        ZEND_USER_CODE(execute_data->prev_execute_data->func->type)) {
        rec->caller_file = zend_string_copy(execute_data->prev_execute_data->func->op_array.filename);
        if (execute_data->prev_execute_data->opline) {
            rec->caller_line = execute_data->prev_execute_data->opline->lineno;
        }
    }

    /* Arguments */
    uint32_t num_args = ZEND_CALL_NUM_ARGS(execute_data);
    rec->num_args = num_args;
    if (num_args > 0) {
        rec->arg_summaries = ecalloc(num_args, sizeof(zend_string *));
        zval *args = ZEND_CALL_ARG(execute_data, 1);
        for (uint32_t i = 0; i < num_args; i++) {
            rec->arg_summaries[i] = morcilla_summarize_arg(&args[i]);
        }
    }

    MG(call_count)++;
}
/* }}} */

/* {{{ Check if function matches intercept targets */
static bool morcilla_function_matches(zend_function *fbc)
{
    if (!fbc->common.function_name) {
        return false;
    }

    char key_buf[512];
    size_t key_len;

    if (fbc->common.scope) {
        key_len = snprintf(key_buf, sizeof(key_buf), "%s::%s",
            ZSTR_VAL(fbc->common.scope->name),
            ZSTR_VAL(fbc->common.function_name));
    } else {
        key_len = snprintf(key_buf, sizeof(key_buf), "%s",
            ZSTR_VAL(fbc->common.function_name));
    }

    if (key_len >= sizeof(key_buf)) {
        key_len = sizeof(key_buf) - 1;
    }

    zend_str_tolower(key_buf, key_len);

    return zend_hash_str_exists(&MG(intercept_targets), key_buf, key_len);
}
/* }}} */

/* {{{ Observer init callback: always install handler when key is configured */
static zend_observer_fcall_handlers morcilla_observer_init(zend_execute_data *execute_data)
{
    /* If no API key configured, never intercept */
    if (!MG(api_key) || MG(api_key)[0] == '\0') {
        return (zend_observer_fcall_handlers){NULL, NULL};
    }

    /* Always install begin handler so we can do per-request matching.
     * Observer init results are cached per-function across requests in
     * persistent SAPIs, so we cannot make per-request decisions here. */
    return (zend_observer_fcall_handlers){morcilla_begin_handler, NULL};
}
/* }}} */

/* {{{ JSON string escaping: append escaped version of src to dst smart_str */
static void morcilla_json_escape_append(smart_str *dst, const char *src, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)src[i];
        switch (c) {
            case '"':  smart_str_appendl(dst, "\\\"", 2); break;
            case '\\': smart_str_appendl(dst, "\\\\", 2); break;
            case '\b': smart_str_appendl(dst, "\\b", 2); break;
            case '\f': smart_str_appendl(dst, "\\f", 2); break;
            case '\n': smart_str_appendl(dst, "\\n", 2); break;
            case '\r': smart_str_appendl(dst, "\\r", 2); break;
            case '\t': smart_str_appendl(dst, "\\t", 2); break;
            default:
                if (c < 0x20) {
                    char esc[7];
                    snprintf(esc, sizeof(esc), "\\u%04x", c);
                    smart_str_appendl(dst, esc, 6);
                } else {
                    smart_str_appendc(dst, c);
                }
                break;
        }
    }
}
/* }}} */

/* {{{ Build JSON array from recorded calls */
static zend_string *morcilla_build_json(void)
{
    smart_str buf = {0};

    smart_str_appendc(&buf, '[');

    for (uint32_t i = 0; i < MG(call_count); i++) {
        morcilla_call_record *rec = &((morcilla_call_record *)MG(calls))[i];

        if (i > 0) {
            smart_str_appendc(&buf, ',');
        }

        smart_str_appendl(&buf, "{\"function\":\"", 13);

        /* function name with optional class prefix */
        if (rec->class_name) {
            morcilla_json_escape_append(&buf, ZSTR_VAL(rec->class_name), ZSTR_LEN(rec->class_name));
            smart_str_appendl(&buf, "::", 2);
        }
        if (rec->function_name) {
            morcilla_json_escape_append(&buf, ZSTR_VAL(rec->function_name), ZSTR_LEN(rec->function_name));
        }

        smart_str_appendl(&buf, "\",\"file\":\"", 10);
        if (rec->caller_file) {
            morcilla_json_escape_append(&buf, ZSTR_VAL(rec->caller_file), ZSTR_LEN(rec->caller_file));
        }

        smart_str_appendl(&buf, "\",\"line\":", 9);
        smart_str_append_long(&buf, rec->caller_line);

        smart_str_appendl(&buf, ",\"args\":[", 9);
        for (uint32_t j = 0; j < rec->num_args; j++) {
            if (j > 0) {
                smart_str_appendc(&buf, ',');
            }
            smart_str_appendc(&buf, '"');
            if (rec->arg_summaries[j]) {
                morcilla_json_escape_append(&buf, ZSTR_VAL(rec->arg_summaries[j]), ZSTR_LEN(rec->arg_summaries[j]));
            }
            smart_str_appendc(&buf, '"');
        }
        smart_str_appendl(&buf, "]}", 2);
    }

    smart_str_appendc(&buf, ']');
    smart_str_0(&buf);

    return buf.s ? buf.s : ZSTR_EMPTY_ALLOC();
}
/* }}} */

/* {{{ Free all call records */
static void morcilla_cleanup_calls(void)
{
    morcilla_call_record *calls = (morcilla_call_record *)MG(calls);

    for (uint32_t i = 0; i < MG(call_count); i++) {
        morcilla_call_record *rec = &calls[i];
        if (rec->function_name) zend_string_release(rec->function_name);
        if (rec->class_name) zend_string_release(rec->class_name);
        if (rec->caller_file) zend_string_release(rec->caller_file);
        if (rec->arg_summaries) {
            for (uint32_t j = 0; j < rec->num_args; j++) {
                if (rec->arg_summaries[j]) {
                    zend_string_release(rec->arg_summaries[j]);
                }
            }
            efree(rec->arg_summaries);
        }
    }
    if (MG(calls)) {
        efree(MG(calls));
        MG(calls) = NULL;
    }
    MG(call_count) = 0;
    MG(call_capacity) = 0;
}
/* }}} */

/* {{{ PHP_GINIT_FUNCTION */
static PHP_GINIT_FUNCTION(morcilla)
{
#if defined(COMPILE_DL_MORCILLA) && defined(ZTS)
    ZEND_TSRMLS_CACHE_UPDATE();
#endif
    memset(morcilla_globals, 0, sizeof(*morcilla_globals));
}
/* }}} */

/* {{{ PHP_MINIT_FUNCTION */
PHP_MINIT_FUNCTION(morcilla)
{
    REGISTER_INI_ENTRIES();
    zend_observer_fcall_register(morcilla_observer_init);
    return SUCCESS;
}
/* }}} */

/* {{{ PHP_MSHUTDOWN_FUNCTION */
PHP_MSHUTDOWN_FUNCTION(morcilla)
{
    UNREGISTER_INI_ENTRIES();
    return SUCCESS;
}
/* }}} */

/* {{{ Helper to read header value from $_SERVER superglobal */
static zend_string *morcilla_get_server_var(const char *name, size_t name_len)
{
    zval *server;

    zend_is_auto_global_str("_SERVER", sizeof("_SERVER") - 1);
    server = zend_hash_str_find(&EG(symbol_table), "_SERVER", sizeof("_SERVER") - 1);
    if (!server || Z_TYPE_P(server) != IS_ARRAY) {
        return NULL;
    }

    zval *val = zend_hash_str_find(Z_ARRVAL_P(server), name, name_len);
    if (!val || Z_TYPE_P(val) != IS_STRING) {
        return NULL;
    }

    return Z_STR_P(val);
}
/* }}} */

/* {{{ Copy a request-supplied token safely into a header value

   The correlation id is echoed back into a response header, so it must not be
   able to inject one. Only printable ASCII survives, and the value is capped. */
static zend_string *morcilla_sanitize_token(const char *value, size_t len)
{
    if (!value || len == 0) {
        return NULL;
    }
    if (len > MORCILLA_MAX_CORRELATION_LEN) {
        len = MORCILLA_MAX_CORRELATION_LEN;
    }

    char buf[MORCILLA_MAX_CORRELATION_LEN + 1];
    size_t out = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)value[i];
        if (c >= 0x20 && c < 0x7F) {
            buf[out++] = (char)c;
        }
    }
    if (out == 0) {
        return NULL;
    }
    return zend_string_init(buf, out, 0);
}
/* }}} */

/* {{{ Start buffering so the result headers can be emitted on final flush */
static void morcilla_start_output_handler(void)
{
    php_output_handler *handler = php_output_handler_create_internal(
        "morcilla", sizeof("morcilla") - 1,
        morcilla_output_handler, 0,
        PHP_OUTPUT_HANDLER_STDFLAGS);
    if (handler) {
        php_output_handler_start(handler);
    }
}
/* }}} */

/* {{{ Common activation: validate key, parse targets, start output handler

   Every outcome after the key header was seen is reported, including the
   failures: a consumer that receives no headers at all cannot tell a rejected
   key from an extension that is not installed. */
static bool morcilla_do_activate(const char *key_val, size_t key_len,
                                 const char *intercept_val,
                                 const char *correlation_val, size_t correlation_len)
{
    MG(correlation) = morcilla_sanitize_token(correlation_val, correlation_len);

    if (!morcilla_safe_compare(key_val, key_len)) {
        MG(status) = MORCILLA_STATUS_AUTH_FAILED;
        morcilla_start_output_handler();
        return false;
    }

    if (intercept_val && intercept_val[0] != '\0') {
        morcilla_parse_intercept_list(intercept_val);
    }

    if (zend_hash_num_elements(&MG(intercept_targets)) > 0) {
        MG(active) = true;
        MG(status) = MORCILLA_STATUS_ACTIVE;
    } else {
        MG(status) = MORCILLA_STATUS_MISSING_INTERCEPT;
    }

    morcilla_start_output_handler();
    return MG(active);
}
/* }}} */

/* {{{ Lazy activation via $_SERVER (for SAPIs without getenv: CLI server) */
static void morcilla_try_activate(void)
{
    MG(checked) = true;

    if (!MG(api_key) || MG(api_key)[0] == '\0') {
        return;
    }

    zend_string *key_val = morcilla_get_server_var(
        MORCILLA_HEADER_KEY, sizeof(MORCILLA_HEADER_KEY) - 1);
    if (!key_val) {
        return;
    }

    zend_string *intercept_val = morcilla_get_server_var(
        MORCILLA_HEADER_INTERCEPT, sizeof(MORCILLA_HEADER_INTERCEPT) - 1);

    zend_string *correlation_val = morcilla_get_server_var(
        MORCILLA_HEADER_CORRELATION, sizeof(MORCILLA_HEADER_CORRELATION) - 1);

    morcilla_do_activate(
        ZSTR_VAL(key_val), ZSTR_LEN(key_val),
        intercept_val ? ZSTR_VAL(intercept_val) : NULL,
        correlation_val ? ZSTR_VAL(correlation_val) : NULL,
        correlation_val ? ZSTR_LEN(correlation_val) : 0);
}
/* }}} */

/* {{{ PHP_RINIT_FUNCTION */
PHP_RINIT_FUNCTION(morcilla)
{
    MG(active) = false;
    MG(checked) = false;
    MG(calls) = NULL;
    MG(call_count) = 0;
    MG(call_capacity) = 0;
    MG(status) = MORCILLA_STATUS_NONE;
    MG(correlation) = NULL;
    MG(overflow) = false;
    MG(arg_truncated) = false;
    MG(result_truncated) = false;
    zend_hash_init(&MG(intercept_targets), 8, NULL, NULL, 0);

    /* No API key configured: nothing to do */
    if (!MG(api_key) || MG(api_key)[0] == '\0') {
        MG(checked) = true;
        return SUCCESS;
    }

    /*
     * Fast path: if this SAPI implements getenv (FPM, CGI, Apache, LiteSpeed),
     * try reading headers now. This avoids per-call overhead in the begin
     * handler for requests that don't carry morcilla headers.
     */
    if (sapi_module.getenv) {
        MG(checked) = true;

        char *key_header = sapi_getenv(
            MORCILLA_HEADER_KEY, sizeof(MORCILLA_HEADER_KEY) - 1);
        if (!key_header) {
            return SUCCESS;
        }

        char *intercept_header = sapi_getenv(
            MORCILLA_HEADER_INTERCEPT, sizeof(MORCILLA_HEADER_INTERCEPT) - 1);

        char *correlation_header = sapi_getenv(
            MORCILLA_HEADER_CORRELATION, sizeof(MORCILLA_HEADER_CORRELATION) - 1);

        morcilla_do_activate(
            key_header, strlen(key_header), intercept_header,
            correlation_header, correlation_header ? strlen(correlation_header) : 0);

        efree(key_header);
        if (intercept_header) {
            efree(intercept_header);
        }
        if (correlation_header) {
            efree(correlation_header);
        }
        return SUCCESS;
    }

    /*
     * Slow path: SAPI has no getenv (CLI dev server, embed, phpdbg).
     * Leave checked=false so the begin handler will read from $_SERVER
     * lazily on the first function call.
     */
    return SUCCESS;
}
/* }}} */

/* {{{ Set a single response header */
static void morcilla_send_header(const char *name, const char *value)
{
    char *header_line;
    size_t header_len = spprintf(&header_line, 0, "%s: %s", name, value);

    sapi_header_line ctr = {0};
    ctr.line = header_line;
    ctr.line_len = header_len;
    sapi_header_op(SAPI_HEADER_REPLACE, &ctr);

    efree(header_line);
}
/* }}} */

/* {{{ Status label for the current request */
static const char *morcilla_status_label(void)
{
    switch (MG(status)) {
        case MORCILLA_STATUS_AUTH_FAILED:
            return "auth_failed";
        case MORCILLA_STATUS_MISSING_INTERCEPT:
            return "missing_intercept";
        case MORCILLA_STATUS_ACTIVE:
            /* Zero hits is an observation, not an absent oracle. */
            return MG(call_count) > 0 ? "active_hits" : "active_no_hits";
        default:
            return NULL;
    }
}
/* }}} */

/* {{{ Emit the intercept report and its metadata headers

   Emitted whenever the request carried a morcilla key, including on failure:
   the consumer has to be able to distinguish "observed nothing" from
   "never observed", and a missing header set cannot express that. */
static void morcilla_emit_result(void)
{
    const char *status = morcilla_status_label();
    if (!status) {
        return;
    }

    if (MG(active)) {
        zend_string *json = morcilla_build_json();
        zend_string *b64 = php_base64_encode_str(json);

        if (ZSTR_LEN(b64) > MORCILLA_MAX_RESULT_B64) {
            /* Emitting it would risk the server dropping the header, which is
             * indistinguishable from having found nothing. Drop it here and
             * say so instead. */
            MG(result_truncated) = true;
        } else {
            morcilla_send_header(MORCILLA_RESULT_HEADER, ZSTR_VAL(b64));
        }

        zend_string_release(b64);
        zend_string_release(json);
    }

    morcilla_send_header(MORCILLA_STATUS_HEADER, status);

    char count_buf[24];
    snprintf(count_buf, sizeof(count_buf), "%u", MG(call_count));
    morcilla_send_header(MORCILLA_CALL_COUNT_HEADER, count_buf);

    morcilla_send_header(MORCILLA_OVERFLOW_HEADER, MG(overflow) ? "true" : "false");
    morcilla_send_header(MORCILLA_ARG_TRUNCATED_HEADER, MG(arg_truncated) ? "true" : "false");
    morcilla_send_header(MORCILLA_RESULT_TRUNCATED_HEADER, MG(result_truncated) ? "true" : "false");

    if (MG(correlation)) {
        morcilla_send_header(MORCILLA_CORRELATION_HEADER, ZSTR_VAL(MG(correlation)));
    }
}
/* }}} */

/* {{{ Output handler callback: emit header on final flush */
static zend_result morcilla_output_handler(void **handler_context, php_output_context *output_context)
{
    if (output_context->op & PHP_OUTPUT_HANDLER_FINAL) {
        morcilla_emit_result();
    }

    /* Pass through: copy input to output unchanged */
    if (output_context->in.used) {
        output_context->out.data = estrndup(output_context->in.data, output_context->in.used);
        output_context->out.used = output_context->in.used;
        output_context->out.free = 1;
    }

    return (zend_result)PHP_OUTPUT_HANDLER_SUCCESS;
}
/* }}} */

/* {{{ PHP_RSHUTDOWN_FUNCTION */
PHP_RSHUTDOWN_FUNCTION(morcilla)
{
    morcilla_cleanup_calls();
    zend_hash_destroy(&MG(intercept_targets));

    if (MG(correlation)) {
        zend_string_release(MG(correlation));
        MG(correlation) = NULL;
    }

    return SUCCESS;
}
/* }}} */

/* {{{ PHP_MINFO_FUNCTION */
PHP_MINFO_FUNCTION(morcilla)
{
    php_info_print_table_start();
    php_info_print_table_row(2, "morcilla support", "enabled");
    php_info_print_table_row(2, "morcilla version", PHP_MORCILLA_VERSION);
    php_info_print_table_row(2, "API key configured", (MG(api_key) && MG(api_key)[0] != '\0') ? "yes" : "no");
    php_info_print_table_end();

    DISPLAY_INI_ENTRIES();
}
/* }}} */

/* {{{ morcilla_module_entry */
zend_module_entry morcilla_module_entry = {
    STANDARD_MODULE_HEADER,
    "morcilla",
    NULL, /* no functions */
    PHP_MINIT(morcilla),
    PHP_MSHUTDOWN(morcilla),
    PHP_RINIT(morcilla),
    PHP_RSHUTDOWN(morcilla),
    PHP_MINFO(morcilla),
    PHP_MORCILLA_VERSION,
    PHP_MODULE_GLOBALS(morcilla),
    PHP_GINIT(morcilla),
    NULL,
    NULL,
    STANDARD_MODULE_PROPERTIES_EX
};
/* }}} */

#ifdef COMPILE_DL_MORCILLA
# ifdef ZTS
ZEND_TSRMLS_CACHE_DEFINE()
# endif
ZEND_GET_MODULE(morcilla)
#endif

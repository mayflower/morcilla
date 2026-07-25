#ifndef PHP_MORCILLA_H
#define PHP_MORCILLA_H

extern zend_module_entry morcilla_module_entry;
#define phpext_morcilla_ptr &morcilla_module_entry

#define PHP_MORCILLA_VERSION "1.0.0"

#define MORCILLA_MAX_CALLS    4096
#define MORCILLA_MAX_ARG_LEN  256

/* Refuse to emit a result header larger than this; a consumer cannot tell a
 * silently dropped oversized header from an absent one, and most HTTP servers
 * cap individual response headers at around 8 KB. */
#define MORCILLA_MAX_RESULT_B64 8192

/* Upper bound for the echoed correlation token. */
#define MORCILLA_MAX_CORRELATION_LEN 128

#define MORCILLA_HEADER_KEY         "HTTP_MORCILLA_KEY"
#define MORCILLA_HEADER_INTERCEPT   "HTTP_MORCILLA_INTERCEPT"
#define MORCILLA_HEADER_CORRELATION "HTTP_MORCILLA_CORRELATION"

#define MORCILLA_RESULT_HEADER           "X-Morcilla-Result"
#define MORCILLA_STATUS_HEADER           "X-Morcilla-Status"
#define MORCILLA_CALL_COUNT_HEADER       "X-Morcilla-Call-Count"
#define MORCILLA_OVERFLOW_HEADER         "X-Morcilla-Overflow"
#define MORCILLA_ARG_TRUNCATED_HEADER    "X-Morcilla-Arg-Truncated"
#define MORCILLA_RESULT_TRUNCATED_HEADER "X-Morcilla-Result-Truncated"
#define MORCILLA_CORRELATION_HEADER      "X-Morcilla-Correlation"

/* Outcome of the per-request handshake. Reported verbatim in X-Morcilla-Status
 * so a consumer can tell "the oracle ran and saw nothing" apart from "the
 * oracle never ran", which are very different pieces of evidence. */
typedef enum {
    MORCILLA_STATUS_NONE = 0,       /* no morcilla key on the request: stay silent */
    MORCILLA_STATUS_AUTH_FAILED,    /* key present but wrong */
    MORCILLA_STATUS_MISSING_INTERCEPT, /* key ok but no usable intercept list */
    MORCILLA_STATUS_ACTIVE          /* observing; hits vs no hits decided at emit */
} morcilla_status;

#if defined(ZTS) && defined(COMPILE_DL_MORCILLA)
ZEND_TSRMLS_CACHE_EXTERN()
#endif

ZEND_BEGIN_MODULE_GLOBALS(morcilla)
    char      *api_key;
    bool       active;
    bool       checked;
    HashTable  intercept_targets;
    void *calls;
    uint32_t   call_count;
    uint32_t   call_capacity;
    uint8_t    status;
    zend_string *correlation;
    bool       overflow;
    bool       arg_truncated;
    bool       result_truncated;
ZEND_END_MODULE_GLOBALS(morcilla)

#define MG(v) ZEND_MODULE_GLOBALS_ACCESSOR(morcilla, v)

#endif /* PHP_MORCILLA_H */

/*
 * Blueblood v0.2.0 C-ABI companion header.
 *
 * Include this header alongside the compiler-generated `blueblood.h`
 * (`blood build blueblood --emit cdylib --emit-header blueblood.h`).
 *
 * Experimental and unaudited — treat as testing-only until independently reviewed.
 *
 * Caller contract:
 *   - Every foreign thread must call `blood_thread_enter()` before its first
 *     `blueblood_*` call and `blood_thread_leave()` before thread exit.
 *   - Do not `dlclose()` `libblueblood` while the process is running (statically
 *     linked AWS-LC registers thread-local destructors).
 *   - Mutable output slices and out-params must be non-NULL and disjoint from
 *     every other argument; `(NULL, 0)` is valid for probing empty/sized slices.
 *   - For `int32_t`-returning status functions, a return value of `0` (`BB_TRAP`)
 *     indicates a Blood runtime trap: inspect `blood_last_trap_code()` /
 *     `blood_last_trap_msg()` immediately on the same thread and do not read
 *     out-parameters from that call. Legacy constructors (`blueblood_key_new`,
 *     `blueblood_auth_new`) also return `0` on ordinary failure, and
 *     `blueblood_crc32` / `blueblood_factorize_p` may legitimately return `0`;
 *     check `blood_last_trap_code() != 0` to distinguish a trap.
 *   - Sized output calls in the key-export, transport, and session APIs return
 *     `BB_E_SMALL_BUF` (`-7`) with the required byte count and zero state
 *     mutation. Legacy `blueblood_auth_new` / `blueblood_auth_step` require at
 *     least `BB_AUTH_REQUEST_CAP` (512) bytes, and `blueblood_dh_modexp`
 *     returns `BB_E_ARG` on short buffers.
 */
#ifndef BLUEBLOOD_ABI_H
#define BLUEBLOOD_ABI_H

#include "blueblood.h"

/* Positive status codes (handle remains healthy) */
#define BB_OK            1   /* Operation committed */
#define BB_RETRY         2   /* blueblood_auth_finish: pass packet to blueblood_auth_step */
#define BB_EMPTY         3   /* Nothing ready (need more bytes, no events/acks, or not in flight) */
#define BB_DRAIN         4   /* transport_feed: RX buffer full after `consumed` bytes; drain frames */

/* Trap sentinel (for int32_t status functions; see caller contract above for legacy u32/u64 returns) */
#define BB_TRAP          0   /* Blood runtime trap; inspect blood_last_trap_code() */

/* Negative error codes */
#define BB_E_ARG        -1   /* Invalid argument, length, alignment, flag, or clock range */
#define BB_E_AUTH       -2   /* Authentication failure (key_id, msg_key, or GCM tag) */
#define BB_E_CRYPTO     -3   /* Crypto or entropy backend failure */
#define BB_E_HANDLE     -4   /* Invalid, wrong-type, or freed handle */
#define BB_E_BUSY       -5   /* Handle busy on another thread */
#define BB_E_SERVER     -6   /* Telegram refused the key exchange */
#define BB_E_SMALL_BUF  -7   /* Output buffer too small; required length written, zero state changed */
#define BB_E_TRANSPORT  -8   /* Peer sent transport status error (-404/-429); transport poisoned */
#define BB_E_PROTOCOL   -9   /* Malformed wire frame, CRC, sequence, TL, envelope, or service message */
#define BB_E_STALE     -10   /* Authentic replay or old-session packet; drop and continue */
#define BB_E_LIMIT     -11   /* Queue/table/sequence limit reached with zero state changed.
                              * On `session_receive`, inspect `session_info`: drain `next_event`
                              * when `pending_events` or queued payload bytes (4096 / 32 MiB cap)
                              * are high, and/or flush `pack_acks` when `pending_acks` is near
                              * 4096, then retry the same packet. */
#define BB_E_NEWER     -12   /* Sealed key blob schema epoch is newer than supported */

/* Transport kinds for `blueblood_transport_new` */
#define BB_TRANSPORT_ABRIDGED      0u
#define BB_TRANSPORT_INTERMEDIATE  1u
#define BB_TRANSPORT_FULL          2u

/* Transport flags for `blueblood_transport_new` */
#define BB_TRANSPORT_FLAG_NONE        0u
#define BB_TRANSPORT_FLAG_OBFUSCATED  1u

/*
 * SessionEventInfo.kind values, populated fields, and `payload` wire layouts
 * (all unused struct fields are zeroed; multi-byte integers in `payload` are
 * little-endian and may be unaligned, so decode with `memcpy`):
 *
 *   BB_EVENT_RESULT       : request_id; payload = raw TL result bytes.
 *   BB_EVENT_RPC_ERROR    : request_id, error_kind (BB_RPC_ERROR_*), code (raw
 *                           server error code), value (parsed seconds or DC,
 *                           else 0); payload = raw UTF-8 message (not NUL-terminated).
 *   BB_EVENT_RESEND       : request_id, code (48 bad_server_salt, 16/17 clock);
 *                           payload empty.
 *   BB_EVENT_BAD_MESSAGE  : request_id, code (e.g. 32/33); payload empty.
 *   BB_EVENT_ACKNOWLEDGED : count; payload = `count` packed LE uint64_t msg IDs
 *                           (`payload_len == count * 8`).
 *   BB_EVENT_NEW_SESSION  : message_id (= first_msg_id), unique_id, salt;
 *                           payload empty.
 *   BB_EVENT_FUTURE_SALTS : request_id, code (= server `now` unix seconds),
 *                           count; payload = `count` packed 16-byte LE records
 *                           `{ int32_t since; int32_t until; int64_t salt; }`
 *                           (`payload_len == count * 16`).
 *   BB_EVENT_PING         : message_id (= server msg_id), ping_id,
 *                           flags (BB_EVENT_HAS_DELAY if ping_delay_disconnect),
 *                           disconnect_delay_s (valid when BB_EVENT_HAS_DELAY set);
 *                           payload empty.
 *   BB_EVENT_PONG         : request_id, ping_id; payload empty.
 *   BB_EVENT_MESSAGE      : message_id (= server msg_id); payload = raw TL body.
 */
#define BB_EVENT_NONE          0u
#define BB_EVENT_RESULT        1u
#define BB_EVENT_RPC_ERROR     2u
#define BB_EVENT_RESEND        3u
#define BB_EVENT_BAD_MESSAGE   4u
#define BB_EVENT_ACKNOWLEDGED  5u
#define BB_EVENT_NEW_SESSION   6u
#define BB_EVENT_FUTURE_SALTS  7u
#define BB_EVENT_PING          8u
#define BB_EVENT_PONG          9u
#define BB_EVENT_MESSAGE       10u

/* SessionEventInfo.error_kind values (valid when kind == BB_EVENT_RPC_ERROR) */
#define BB_RPC_ERROR_NONE                  0u
#define BB_RPC_ERROR_OTHER                 1u
#define BB_RPC_ERROR_FLOOD_WAIT            2u
#define BB_RPC_ERROR_PHONE_MIGRATE         3u
#define BB_RPC_ERROR_FILE_MIGRATE          4u
#define BB_RPC_ERROR_NETWORK_MIGRATE       5u
#define BB_RPC_ERROR_USER_MIGRATE          6u
#define BB_RPC_ERROR_STATS_MIGRATE         7u
#define BB_RPC_ERROR_FLOOD_PREMIUM_WAIT    8u
#define BB_RPC_ERROR_SLOWMODE_WAIT         9u
#define BB_RPC_ERROR_AUTH_KEY_UNREGISTERED 10u

/* SessionEventInfo.flags bits */
#define BB_EVENT_HAS_DELAY  1u

/* Fixed size of sealed AuthKey blobs (`blueblood_key_export` / `blueblood_key_import`) */
#define BB_KEY_BLOB_LEN      292u

/* Minimum `req` buffer size required by `blueblood_auth_new` and `blueblood_auth_step` */
#define BB_AUTH_REQUEST_CAP  512u

#endif /* BLUEBLOOD_ABI_H */

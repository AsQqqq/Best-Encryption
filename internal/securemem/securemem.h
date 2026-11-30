// Native (C++) secure memory and secret-input layer used by the Go code via cgo.
//
// Responsibilities:
//   * allocate page-aligned buffers outside the Go heap, lock them in RAM
//     (mlock / VirtualLock) so they are not swapped to disk, and wipe them
//     reliably before release;
//   * wipe arbitrary memory in a way the compiler cannot optimise away;
//   * disable core dumps / crash dialogs that could leak secrets;
//   * read a secret line from the terminal with echo disabled, directly into
//     a locked buffer. On Windows the console is read as UTF-16 and converted
//     to UTF-8, so non-ASCII seed phrases produce identical bytes on every OS.

#ifndef BEST_ENCRYPTION_SECUREMEM_H
#define BEST_ENCRYPTION_SECUREMEM_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SM_OK 0
#define SM_ERR_ARG -1
#define SM_ERR_IO -2
#define SM_ERR_EOF -3
#define SM_ERR_TOO_LONG -4
#define SM_ERR_ENCODING -5

// Allocates at least `size` zeroed bytes. `*locked` is set to 1 when the
// memory could be locked in RAM. Returns NULL on failure.
void* sm_alloc(size_t size, int* locked);

// Wipes, unlocks and releases memory obtained from sm_alloc. `size` must be
// the same value that was passed to sm_alloc.
void sm_free(void* ptr, size_t size);

// Overwrites `size` bytes at `ptr` with zeros; never optimised away.
void sm_wipe(void* ptr, size_t size);

// Disables core dumps (POSIX) or crash dialogs (Windows). Returns SM_OK on
// success.
int sm_harden_process(void);

// Reads one line from the terminal with echo disabled into `buf` (capacity
// `cap` bytes) as UTF-8, without the trailing newline. When `mask` is
// non-zero a '*' is printed for every typed character and Backspace /
// Ctrl+U editing is supported. On success stores the length in `*out_len`
// and returns SM_OK. On any error `buf` is wiped.
int sm_read_secret(unsigned char* buf, size_t cap, size_t* out_len, int mask);

// Enables ANSI escape sequences (colors, cursor movement) on the console and
// switches console output to UTF-8. No-op on macOS/Linux. Returns 1 when
// ANSI sequences can be used, 0 otherwise.
int sm_enable_vt(void);

// Restores the terminal mode if sm_read_secret was interrupted (e.g. Ctrl+C).
void sm_restore_terminal(void);

#ifdef __cplusplus
}
#endif

#endif  // BEST_ENCRYPTION_SECUREMEM_H

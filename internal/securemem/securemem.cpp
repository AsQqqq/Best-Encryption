#include "securemem.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <vector>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif
#ifndef ENABLE_VIRTUAL_TERMINAL_INPUT
#define ENABLE_VIRTUAL_TERMINAL_INPUT 0x0200
#endif
#else
#include <cerrno>
#include <sys/mman.h>
#include <sys/resource.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace {

std::size_t page_size() {
#if defined(_WIN32)
    SYSTEM_INFO info;
    GetSystemInfo(&info);
    return info.dwPageSize > 0 ? static_cast<std::size_t>(info.dwPageSize) : 4096;
#else
    const long page = sysconf(_SC_PAGESIZE);
    return page > 0 ? static_cast<std::size_t>(page) : 4096;
#endif
}

// Rounds `size` up to a whole number of pages. Returns 0 on overflow.
std::size_t round_to_pages(std::size_t size) {
    const std::size_t page = page_size();
    if (size == 0) {
        size = 1;
    }
    if (size > SIZE_MAX - page) {
        return 0;
    }
    return ((size + page - 1) / page) * page;
}

void secure_wipe(void* ptr, std::size_t size) {
    if (ptr == nullptr || size == 0) {
        return;
    }
#if defined(_WIN32)
    SecureZeroMemory(ptr, size);
#else
    volatile unsigned char* p = static_cast<volatile unsigned char*>(ptr);
    for (std::size_t i = 0; i < size; ++i) {
        p[i] = 0;
    }
    std::atomic_signal_fence(std::memory_order_seq_cst);
#endif
}

// Writes UI feedback (mask characters, erase sequences) to stderr.
void write_feedback(const char* text) {
    const std::size_t len = std::strlen(text);
#if defined(_WIN32)
    HANDLE out = GetStdHandle(STD_ERROR_HANDLE);
    if (out != nullptr && out != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(out, text, static_cast<DWORD>(len), &written, nullptr);
    }
#else
    const ssize_t written = write(STDERR_FILENO, text, len);
    (void)written;
#endif
}

void erase_mask(std::size_t count) {
    for (std::size_t i = 0; i < count; ++i) {
        write_feedback("\b \b");
    }
}

// Terminal state saved while a secret is being read, so it can be restored
// from a signal handler path if the user aborts with Ctrl+C.
std::atomic<bool> g_saved_valid{false};
#if defined(_WIN32)
DWORD g_saved_mode = 0;
#else
struct termios g_saved_termios;
#endif

}  // namespace

extern "C" {

void* sm_alloc(size_t size, int* locked) {
    if (locked != nullptr) {
        *locked = 0;
    }
    const std::size_t total = round_to_pages(size);
    if (total == 0) {
        return nullptr;
    }

#if defined(_WIN32)
    void* ptr = VirtualAlloc(nullptr, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (ptr == nullptr) {
        return nullptr;
    }
    if (VirtualLock(ptr, total) && locked != nullptr) {
        *locked = 1;
    }
#else
    void* ptr = mmap(nullptr, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (ptr == MAP_FAILED) {
        return nullptr;
    }
#if defined(MADV_DONTDUMP)
    madvise(ptr, total, MADV_DONTDUMP);
#endif
#if defined(MADV_NOCORE)
    madvise(ptr, total, MADV_NOCORE);
#endif
    if (mlock(ptr, total) == 0 && locked != nullptr) {
        *locked = 1;
    }
#endif
    return ptr;
}

void sm_free(void* ptr, size_t size) {
    if (ptr == nullptr) {
        return;
    }
    const std::size_t total = round_to_pages(size);
    if (total == 0) {
        return;
    }
    secure_wipe(ptr, total);
#if defined(_WIN32)
    VirtualUnlock(ptr, total);
    VirtualFree(ptr, 0, MEM_RELEASE);
#else
    munlock(ptr, total);
    munmap(ptr, total);
#endif
}

void sm_wipe(void* ptr, size_t size) {
    secure_wipe(ptr, size);
}

int sm_harden_process(void) {
#if defined(_WIN32)
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    return SM_OK;
#else
    struct rlimit limit;
    limit.rlim_cur = 0;
    limit.rlim_max = 0;
    return setrlimit(RLIMIT_CORE, &limit) == 0 ? SM_OK : SM_ERR_IO;
#endif
}

#if defined(_WIN32)

int sm_enable_vt(void) {
    int ok = 1;
    const DWORD handles[] = {STD_OUTPUT_HANDLE, STD_ERROR_HANDLE};
    for (DWORD id : handles) {
        HANDLE h = GetStdHandle(id);
        if (h == nullptr || h == INVALID_HANDLE_VALUE) {
            continue;
        }
        DWORD mode = 0;
        if (!GetConsoleMode(h, &mode)) {
            continue;  // redirected to a file or pipe
        }
        if ((mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) == 0 &&
            !SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING)) {
            ok = 0;  // very old Windows console without ANSI support
        }
    }
    SetConsoleOutputCP(CP_UTF8);
    return ok;
}

int sm_read_secret(unsigned char* buf, size_t cap, size_t* out_len, int mask) {
    if (buf == nullptr || out_len == nullptr || cap == 0) {
        return SM_ERR_ARG;
    }
    *out_len = 0;

    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    if (input == nullptr || input == INVALID_HANDLE_VALUE) {
        return SM_ERR_IO;
    }
    DWORD mode = 0;
    if (!GetConsoleMode(input, &mode)) {
        return SM_ERR_IO;
    }
    g_saved_mode = mode;
    g_saved_valid.store(true);

    DWORD quiet = (mode | ENABLE_PROCESSED_INPUT) &
                  ~static_cast<DWORD>(ENABLE_ECHO_INPUT | ENABLE_VIRTUAL_TERMINAL_INPUT);
    if (mask) {
        quiet &= ~static_cast<DWORD>(ENABLE_LINE_INPUT);
    } else {
        quiet |= ENABLE_LINE_INPUT;
    }
    if (!SetConsoleMode(input, quiet)) {
        g_saved_valid.store(false);
        return SM_ERR_IO;
    }
    // Drop any pasted text that is still waiting in the console buffer so it
    // cannot be mistaken for the secret.
    FlushConsoleInputBuffer(input);

    // Reserve once so the vector never reallocates and leaves stray copies.
    std::vector<wchar_t> wide;
    wide.reserve(cap);
    std::size_t shown = 0;

    int rc = SM_OK;
    for (;;) {
        wchar_t ch = 0;
        DWORD read = 0;
        if (!ReadConsoleW(input, &ch, 1, &read, nullptr)) {
            rc = SM_ERR_IO;
            break;
        }
        if (read == 0) {
            if (wide.empty()) {
                rc = SM_ERR_EOF;
            }
            break;
        }
        if (ch == L'\n') {
            break;
        }
        if (ch == L'\r') {
            if (mask) {
                break;  // character mode: Enter arrives as a bare CR
            }
            continue;  // line mode: CR is followed by LF
        }
        if (ch == 0x1A && wide.empty()) {  // Ctrl+Z on an empty line
            rc = SM_ERR_EOF;
            break;
        }
        if (mask) {
            if (ch == L'\b') {
                if (!wide.empty()) {
                    const wchar_t last = wide.back();
                    wide.back() = 0;
                    wide.pop_back();
                    if (last >= 0xDC00 && last <= 0xDFFF && !wide.empty() &&
                        wide.back() >= 0xD800 && wide.back() <= 0xDBFF) {
                        wide.back() = 0;
                        wide.pop_back();
                    }
                    if (shown > 0) {
                        erase_mask(1);
                        --shown;
                    }
                }
                continue;
            }
            if (ch == 0x15) {  // Ctrl+U: clear the whole line
                secure_wipe(wide.data(), wide.size() * sizeof(wchar_t));
                wide.clear();
                erase_mask(shown);
                shown = 0;
                continue;
            }
            if (ch < 0x20) {
                continue;  // ignore other control characters
            }
        }
        if (wide.size() >= cap) {
            rc = SM_ERR_TOO_LONG;
            continue;  // keep consuming until the end of the line
        }
        wide.push_back(ch);
        if (mask && !(ch >= 0xDC00 && ch <= 0xDFFF)) {
            write_feedback("*");
            ++shown;
        }
    }

    SetConsoleMode(input, mode);
    g_saved_valid.store(false);

    // Echo is off, so the user's Enter was not printed; move to a new line.
    write_feedback("\r\n");

    std::size_t len = 0;
    if (rc == SM_OK && !wide.empty()) {
        const int wideLen = static_cast<int>(wide.size());
        const int need = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), wideLen,
                                             nullptr, 0, nullptr, nullptr);
        if (need <= 0) {
            rc = SM_ERR_ENCODING;
        } else if (static_cast<std::size_t>(need) > cap) {
            rc = SM_ERR_TOO_LONG;
        } else {
            const int written = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), wideLen,
                                                    reinterpret_cast<char*>(buf), need, nullptr, nullptr);
            if (written != need) {
                rc = SM_ERR_ENCODING;
            } else {
                len = static_cast<std::size_t>(written);
            }
        }
    }

    secure_wipe(wide.data(), wide.capacity() * sizeof(wchar_t));

    if (rc != SM_OK) {
        secure_wipe(buf, cap);
        return rc;
    }
    *out_len = len;
    return SM_OK;
}

void sm_restore_terminal(void) {
    if (g_saved_valid.exchange(false)) {
        HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
        if (input != nullptr && input != INVALID_HANDLE_VALUE) {
            SetConsoleMode(input, g_saved_mode);
        }
    }
}

#else  // POSIX (macOS, Linux)

int sm_enable_vt(void) {
    return 1;  // POSIX terminals understand ANSI sequences natively
}

int sm_read_secret(unsigned char* buf, size_t cap, size_t* out_len, int mask) {
    if (buf == nullptr || out_len == nullptr || cap == 0) {
        return SM_ERR_ARG;
    }
    *out_len = 0;

    struct termios original;
    if (tcgetattr(STDIN_FILENO, &original) != 0) {
        return SM_ERR_IO;
    }
    g_saved_termios = original;
    g_saved_valid.store(true);

    struct termios quiet = original;
    quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO | ECHOE | ECHOK | ECHONL);
    quiet.c_lflag |= static_cast<tcflag_t>(ISIG);  // keep Ctrl+C working
    if (mask) {
        // Character mode: we echo '*' ourselves and handle editing keys.
        quiet.c_lflag &= ~static_cast<tcflag_t>(ICANON);
        quiet.c_cc[VMIN] = 1;
        quiet.c_cc[VTIME] = 0;
    } else {
        quiet.c_lflag |= static_cast<tcflag_t>(ICANON | ECHONL);
    }
    // TCSAFLUSH also discards any pasted text still waiting in the input
    // queue so it cannot be mistaken for the secret.
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet) != 0) {
        g_saved_valid.store(false);
        return SM_ERR_IO;
    }

    std::size_t len = 0;
    std::size_t shown = 0;
    int escState = 0;  // 0 = none, 1 = after ESC, 2 = inside CSI sequence
    bool gotAny = false;
    int rc = SM_OK;
    unsigned char ch = 0;
    for (;;) {
        const ssize_t n = read(STDIN_FILENO, &ch, 1);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            rc = SM_ERR_IO;
            break;
        }
        if (n == 0) {
            if (!gotAny) {
                rc = SM_ERR_EOF;
            }
            break;
        }
        gotAny = true;

        if (escState == 1) {
            escState = (ch == '[' || ch == 'O') ? 2 : 0;
            continue;
        }
        if (escState == 2) {
            if (ch >= 0x40 && ch <= 0x7E) {
                escState = 0;  // final byte of an arrow/function key sequence
            }
            continue;
        }

        if (ch == '\n' || (mask && ch == '\r')) {
            break;
        }
        if (ch == '\r') {
            continue;
        }
        if (mask) {
            if (ch == 0x1B) {
                escState = 1;  // ignore arrow keys and other escape sequences
                continue;
            }
            if (ch == 0x7F || ch == 0x08) {  // Backspace removes one UTF-8 character
                bool removed = false;
                while (len > 0) {
                    const unsigned char last = buf[--len];
                    buf[len] = 0;
                    removed = true;
                    if ((last & 0xC0) != 0x80) {
                        break;
                    }
                }
                if (removed && shown > 0) {
                    erase_mask(1);
                    --shown;
                }
                continue;
            }
            if (ch == 0x15) {  // Ctrl+U: clear the whole line
                secure_wipe(buf, len);
                len = 0;
                erase_mask(shown);
                shown = 0;
                continue;
            }
            if (ch == 0x04) {  // Ctrl+D
                if (len == 0) {
                    rc = SM_ERR_EOF;
                    break;
                }
                continue;
            }
            if (ch < 0x20) {
                continue;  // ignore other control characters
            }
        }
        if (len >= cap) {
            rc = SM_ERR_TOO_LONG;
            continue;  // keep consuming until the end of the line
        }
        buf[len++] = ch;
        if (mask && (ch & 0xC0) != 0x80) {
            write_feedback("*");
            ++shown;
        }
    }
    secure_wipe(&ch, sizeof(ch));

    tcsetattr(STDIN_FILENO, TCSANOW, &original);
    g_saved_valid.store(false);
    if (mask) {
        write_feedback("\n");
    }

    if (rc != SM_OK) {
        secure_wipe(buf, cap);
        return rc;
    }
    *out_len = len;
    return SM_OK;
}

void sm_restore_terminal(void) {
    if (g_saved_valid.exchange(false)) {
        tcsetattr(STDIN_FILENO, TCSANOW, &g_saved_termios);
    }
}

#endif

// ---------------------------------------------------------------------------
// Clipboard (Windows only; other systems use pbcopy / wl-copy / xclip)
// ---------------------------------------------------------------------------

#if defined(_WIN32)

namespace {

// Adds a registered clipboard format holding a DWORD 0. Used for the
// documented "CanIncludeInClipboardHistory" and "CanUploadToCloudClipboard"
// flags, which keep secrets out of Win+V history and cloud sync.
void set_clipboard_flag(const wchar_t* name) {
    const UINT format = RegisterClipboardFormatW(name);
    if (format == 0) {
        return;
    }
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, sizeof(DWORD));
    if (mem == nullptr) {
        return;
    }
    DWORD* value = static_cast<DWORD*>(GlobalLock(mem));
    if (value == nullptr) {
        GlobalFree(mem);
        return;
    }
    *value = 0;
    GlobalUnlock(mem);
    if (SetClipboardData(format, mem) == nullptr) {
        GlobalFree(mem);
    }
}

}  // namespace

int sm_clipboard_write(const unsigned char* data, size_t len) {
    if (data == nullptr && len > 0) {
        return SM_ERR_ARG;
    }
    int wideLen = 0;
    if (len > 0) {
        wideLen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, reinterpret_cast<const char*>(data),
                                      static_cast<int>(len), nullptr, 0);
        if (wideLen <= 0) {
            return SM_ERR_ENCODING;
        }
    }

    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, (static_cast<SIZE_T>(wideLen) + 1) * sizeof(wchar_t));
    if (mem == nullptr) {
        return SM_ERR_IO;
    }
    wchar_t* text = static_cast<wchar_t*>(GlobalLock(mem));
    if (text == nullptr) {
        GlobalFree(mem);
        return SM_ERR_IO;
    }
    if (wideLen > 0) {
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, reinterpret_cast<const char*>(data),
                            static_cast<int>(len), text, wideLen);
    }
    text[wideLen] = L'\0';
    GlobalUnlock(mem);

    if (!OpenClipboard(nullptr)) {
        GlobalFree(mem);
        return SM_ERR_IO;
    }
    EmptyClipboard();
    if (SetClipboardData(CF_UNICODETEXT, mem) == nullptr) {
        CloseClipboard();
        GlobalFree(mem);
        return SM_ERR_IO;
    }
    // After SetClipboardData succeeds the system owns `mem`.
    set_clipboard_flag(L"CanIncludeInClipboardHistory");
    set_clipboard_flag(L"CanUploadToCloudClipboard");
    CloseClipboard();
    return SM_OK;
}

int sm_clipboard_clear_if_equal(const unsigned char* data, size_t len) {
    if (data == nullptr && len > 0) {
        return SM_ERR_ARG;
    }
    if (!OpenClipboard(nullptr)) {
        return SM_ERR_IO;
    }
    bool equal = false;
    HANDLE handle = GetClipboardData(CF_UNICODETEXT);
    if (handle != nullptr) {
        const wchar_t* text = static_cast<const wchar_t*>(GlobalLock(handle));
        if (text != nullptr) {
            const int wideLen = static_cast<int>(wcslen(text));
            const int need = wideLen == 0 ? 0
                                          : WideCharToMultiByte(CP_UTF8, 0, text, wideLen, nullptr, 0,
                                                                nullptr, nullptr);
            if (need >= 0 && static_cast<size_t>(need) == len) {
                if (need == 0) {
                    equal = true;
                } else {
                    std::vector<char> current(static_cast<std::size_t>(need));
                    WideCharToMultiByte(CP_UTF8, 0, text, wideLen, current.data(), need, nullptr, nullptr);
                    equal = std::memcmp(current.data(), data, len) == 0;
                    secure_wipe(current.data(), current.size());
                }
            }
            GlobalUnlock(handle);
        }
    }
    if (equal) {
        EmptyClipboard();
    }
    CloseClipboard();
    return equal ? 1 : 0;
}

#else

int sm_clipboard_write(const unsigned char* data, size_t len) {
    (void)data;
    (void)len;
    return SM_ERR_UNSUPPORTED;
}

int sm_clipboard_clear_if_equal(const unsigned char* data, size_t len) {
    (void)data;
    (void)len;
    return SM_ERR_UNSUPPORTED;
}

#endif

}  // extern "C"

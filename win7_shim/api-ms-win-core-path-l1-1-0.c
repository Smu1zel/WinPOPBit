/*
 * Clean-room MIT-licensed implementation of api-ms-win-core-path-l1-1-0.dll
 * for running Python 3.11 (and other PathCch* consumers) on Windows 7 SP1.
 *
 * Copyright (c) 2026 Lynden Lewis
 * Licensed under the MIT License (see LICENSE in repository root).
 *
 * On Windows 8 / 10 / 11, the OS ApiSetSchema redirects imports of
 * api-ms-win-core-path-l1-1-0.dll directly to kernelbase.dll before
 * searching disk, so this DLL is never loaded on modern Windows.
 * On Windows 7 SP1, where the API-set is absent, the loader falls back to
 * this DLL when placed alongside python311.dll / winpopbit.exe.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stddef.h>

#ifndef PATHCCH_MAX_CCH
#define PATHCCH_MAX_CCH 0x8000
#endif

#ifndef PATHCCH_NONE
#define PATHCCH_NONE                            0x00000000
#define PATHCCH_ALLOW_LONG_PATHS                0x00000001
#define PATHCCH_FORCE_ENABLE_LONG_NAME_PROCESS  0x00000002
#define PATHCCH_FORCE_DISABLE_LONG_NAME_PROCESS 0x00000004
#define PATHCCH_DO_NOT_NORMALIZE_SEGMENTS       0x00000008
#define PATHCCH_ENSURE_IS_EXTENDED_LENGTH_PATH  0x00000010
#define PATHCCH_ENSURE_TRAILING_SLASH           0x00000020
#endif

#ifndef STRSAFE_E_INSUFFICIENT_BUFFER
#define STRSAFE_E_INSUFFICIENT_BUFFER ((HRESULT)0x8007007AL)
#endif

#define HR_FILENAME_EXCED_RANGE HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE)

/* Forward declarations */
HRESULT WINAPI PathCchCanonicalizeEx(
    PWSTR pszPathOut, size_t cchPathOut, PCWSTR pszPathIn, ULONG dwFlags);
HRESULT WINAPI PathCchCombineEx(
    PWSTR pszPathOut, size_t cchPathOut, PCWSTR pszPathIn, PCWSTR pszMore, ULONG dwFlags);
HRESULT WINAPI PathCchSkipRoot(PCWSTR pszPath, PCWSTR *ppszRootEnd);
HRESULT WINAPI PathCchFindExtension(PCWSTR pszPath, size_t cchPath, PCWSTR *ppszExt);
HRESULT WINAPI PathCchAddBackslashEx(
    PWSTR pszPath, size_t cchPath, PWSTR *ppszEnd, size_t *pcchRemaining);
HRESULT WINAPI PathCchRemoveBackslashEx(
    PWSTR pszPath, size_t cchPath, PWSTR *ppszEnd, size_t *pcchRemaining);
HRESULT WINAPI PathCchRemoveFileSpec(PWSTR pszPath, size_t cchPath);
BOOL WINAPI PathIsUNCEx(PCWSTR pszPath, PCWSTR *ppszServer);

/* ------------------------------------------------------------------------- */
/* Internal helpers (CRT-free so the DLL imports only kernel32.dll)          */
/* ------------------------------------------------------------------------- */

static size_t shim_wcslen(PCWSTR s) {
    size_t n = 0;
    while (s[n] != L'\0') {
        n++;
    }
    return n;
}

static void shim_wmemcpy(PWSTR dst, PCWSTR src, size_t n) {
    for (size_t i = 0; i < n; i++) {
        dst[i] = src[i];
    }
}

static void shim_wmemmove(PWSTR dst, PCWSTR src, size_t n) {
    if (dst == src || n == 0) {
        return;
    }
    if (dst < src) {
        for (size_t i = 0; i < n; i++) {
            dst[i] = src[i];
        }
    } else {
        for (size_t i = n; i > 0; i--) {
            dst[i - 1] = src[i - 1];
        }
    }
}

static BOOL is_ascii_alpha(WCHAR c) {
    return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
}

static WCHAR to_upper_ascii(WCHAR c) {
    return (c >= L'a' && c <= L'z') ? (WCHAR)(c - (L'a' - L'A')) : c;
}

static BOOL wcs_starts_with_i(PCWSTR s, PCWSTR prefix) {
    while (*prefix) {
        if (to_upper_ascii(*s) != to_upper_ascii(*prefix)) {
            return FALSE;
        }
        s++;
        prefix++;
    }
    return TRUE;
}

static BOOL bounded_wcslen(PCWSTR s, size_t max_cch, size_t *out_len) {
    if (!s || max_cch == 0 || max_cch > PATHCCH_MAX_CCH) {
        return FALSE;
    }
    for (size_t i = 0; i < max_cch; i++) {
        if (s[i] == L'\0') {
            *out_len = i;
            return TRUE;
        }
    }
    return FALSE;
}

static BOOL is_extended_prefix(PCWSTR p) {
    return p && p[0] == L'\\' && p[1] == L'\\' && p[2] == L'?' && p[3] == L'\\';
}

static BOOL is_device_prefix(PCWSTR p) {
    return p && p[0] == L'\\' && p[1] == L'\\' && p[2] == L'.' && p[3] == L'\\';
}

static BOOL is_extended_unc(PCWSTR p) {
    return is_extended_prefix(p) && wcs_starts_with_i(p + 4, L"UNC\\");
}

static BOOL is_drive_prefix(PCWSTR p) {
    return p && is_ascii_alpha(p[0]) && p[1] == L':';
}

/*
 * Computes the length of the root prefix of `path`, or 0 if `path` is relative.
 * Sets *out_is_rooted_slash if the root ends with (or represents) a root slash
 * that `..` cannot traverse above.
 */
static size_t measure_root(PCWSTR path, BOOL *out_has_root_slash) {
    if (out_has_root_slash) *out_has_root_slash = FALSE;
    if (!path || !path[0]) return 0;

    /* \\?\UNC\server\share[\] */
    if (is_extended_unc(path)) {
        PCWSTR p = path + 8; /* after \\?\UNC\ */
        while (*p && *p != L'\\') p++;
        if (*p == L'\\') {
            p++;
            while (*p && *p != L'\\') p++;
            if (*p == L'\\') p++;
        }
        if (out_has_root_slash) *out_has_root_slash = TRUE;
        return (size_t)(p - path);
    }

    /* \\?\C:[\] or \\?\Volume{...}[\] or \\.\C:[\] */
    if (is_extended_prefix(path) || is_device_prefix(path)) {
        PCWSTR p = path + 4;
        if (is_drive_prefix(p)) {
            p += 2;
            if (*p == L'\\') {
                p++;
                if (out_has_root_slash) *out_has_root_slash = TRUE;
            }
            return (size_t)(p - path);
        }
        while (*p && *p != L'\\') p++;
        if (*p == L'\\') {
            p++;
            if (out_has_root_slash) *out_has_root_slash = TRUE;
        }
        return (size_t)(p - path);
    }

    /* Standard UNC: \\server[\share[\]] */
    if (path[0] == L'\\' && path[1] == L'\\') {
        PCWSTR p = path + 2;
        while (*p && *p != L'\\') p++;
        if (*p == L'\\') {
            p++;
            while (*p && *p != L'\\') p++;
            if (*p == L'\\') p++;
        }
        if (out_has_root_slash) *out_has_root_slash = TRUE;
        return (size_t)(p - path);
    }

    /* Drive letter: C:\ or C: */
    if (is_drive_prefix(path)) {
        if (path[2] == L'\\') {
            if (out_has_root_slash) *out_has_root_slash = TRUE;
            return 3;
        }
        return 2;
    }

    /* Root-relative single leading backslash: \foo */
    if (path[0] == L'\\') {
        if (out_has_root_slash) *out_has_root_slash = TRUE;
        return 1;
    }

    return 0;
}

static size_t max_allowed_cch(ULONG dwFlags, BOOL has_ext_prefix) {
    if (has_ext_prefix ||
        (dwFlags & (PATHCCH_ALLOW_LONG_PATHS |
                    PATHCCH_FORCE_ENABLE_LONG_NAME_PROCESS |
                    PATHCCH_ENSURE_IS_EXTENDED_LENGTH_PATH))) {
        return PATHCCH_MAX_CCH;
    }
    return MAX_PATH;
}

/* ------------------------------------------------------------------------- */
/* Core exported PathCch* functions                                          */
/* ------------------------------------------------------------------------- */

BOOL WINAPI PathIsUNCEx(PCWSTR pszPath, PCWSTR *ppszServer) {
    if (ppszServer) *ppszServer = NULL;
    if (!pszPath) return FALSE;

    if (is_extended_unc(pszPath)) {
        if (ppszServer) *ppszServer = pszPath + 8;
        return TRUE;
    }
    if (pszPath[0] == L'\\' && pszPath[1] == L'\\' &&
        pszPath[2] != L'?' && pszPath[2] != L'.') {
        if (ppszServer) *ppszServer = pszPath + 2;
        return TRUE;
    }
    return FALSE;
}

HRESULT WINAPI PathCchSkipRoot(PCWSTR pszPath, PCWSTR *ppszRootEnd) {
    if (!ppszRootEnd) return E_INVALIDARG;
    *ppszRootEnd = NULL;
    if (!pszPath || !pszPath[0]) return E_INVALIDARG;

    size_t root_len = measure_root(pszPath, NULL);
    if (root_len == 0) {
        return E_INVALIDARG;
    }
    *ppszRootEnd = pszPath + root_len;
    return S_OK;
}

BOOL WINAPI PathCchIsRoot(PCWSTR pszPath) {
    if (!pszPath || !pszPath[0]) return FALSE;
    size_t root_len = measure_root(pszPath, NULL);
    if (root_len == 0) return FALSE;
    /* A bare drive letter "C:" without trailing backslash is NOT a root */
    if (root_len == 2 && is_drive_prefix(pszPath)) return FALSE;
    return pszPath[root_len] == L'\0';
}

HRESULT WINAPI PathCchFindExtension(
    PCWSTR pszPath, size_t cchPath, PCWSTR *ppszExt)
{
    if (!ppszExt) return E_INVALIDARG;
    *ppszExt = NULL;

    size_t len = 0;
    if (!bounded_wcslen(pszPath, cchPath, &len)) {
        return E_INVALIDARG;
    }

    PCWSTR dot = NULL;
    for (size_t i = 0; i < len; i++) {
        WCHAR c = pszPath[i];
        if (c == L'.') {
            dot = pszPath + i;
        } else if (c == L'\\' || c == L' ') {
            dot = NULL;
        }
    }

    *ppszExt = dot ? dot : (pszPath + len);
    return S_OK;
}

HRESULT WINAPI PathCchAddBackslashEx(
    PWSTR pszPath, size_t cchPath, PWSTR *ppszEnd, size_t *pcchRemaining)
{
    if (ppszEnd) *ppszEnd = NULL;
    if (pcchRemaining) *pcchRemaining = 0;

    size_t len = 0;
    if (!bounded_wcslen(pszPath, cchPath, &len)) {
        return E_INVALIDARG;
    }

    if (len == 0 || pszPath[len - 1] == L'\\') {
        if (ppszEnd) *ppszEnd = pszPath + len;
        if (pcchRemaining) *pcchRemaining = cchPath - len;
        return S_FALSE;
    }

    if (len + 2 > cchPath) {
        return STRSAFE_E_INSUFFICIENT_BUFFER;
    }

    pszPath[len] = L'\\';
    pszPath[len + 1] = L'\0';
    if (ppszEnd) *ppszEnd = pszPath + len + 1;
    if (pcchRemaining) *pcchRemaining = cchPath - (len + 1);
    return S_OK;
}

HRESULT WINAPI PathCchAddBackslash(PWSTR pszPath, size_t cchPath) {
    return PathCchAddBackslashEx(pszPath, cchPath, NULL, NULL);
}

HRESULT WINAPI PathCchRemoveBackslashEx(
    PWSTR pszPath, size_t cchPath, PWSTR *ppszEnd, size_t *pcchRemaining)
{
    if (ppszEnd) *ppszEnd = NULL;
    if (pcchRemaining) *pcchRemaining = 0;

    size_t len = 0;
    if (!bounded_wcslen(pszPath, cchPath, &len)) {
        return E_INVALIDARG;
    }

    if (len == 0 || pszPath[len - 1] != L'\\' || PathCchIsRoot(pszPath)) {
        if (ppszEnd) *ppszEnd = pszPath + len;
        if (pcchRemaining) *pcchRemaining = cchPath - len;
        return S_FALSE;
    }

    pszPath[len - 1] = L'\0';
    if (ppszEnd) *ppszEnd = pszPath + len - 1;
    if (pcchRemaining) *pcchRemaining = cchPath - (len - 1);
    return S_OK;
}

HRESULT WINAPI PathCchRemoveBackslash(PWSTR pszPath, size_t cchPath) {
    return PathCchRemoveBackslashEx(pszPath, cchPath, NULL, NULL);
}

HRESULT WINAPI PathCchRemoveFileSpec(PWSTR pszPath, size_t cchPath) {
    size_t len = 0;
    if (!bounded_wcslen(pszPath, cchPath, &len)) {
        return E_INVALIDARG;
    }
    if (len == 0) return S_FALSE;

    size_t root_len = measure_root(pszPath, NULL);
    size_t orig_len = len;
    /* Find last backslash at or after root_len (a trailing '\' itself is stripped first) */
    size_t cut = root_len;
    for (size_t i = len; i > root_len; i--) {
        if (pszPath[i - 1] == L'\\') {
            cut = i - 1;
            break;
        }
    }

    if (cut < root_len) cut = root_len;
    /* Strip trailing backslash on UNC roots (\\server\share\ -> \\server\share) */
    if (cut == root_len && cut > 2 &&
        pszPath[0] == L'\\' && pszPath[1] == L'\\' &&
        !is_drive_prefix(pszPath + 4) &&
        pszPath[cut - 1] == L'\\') {
        cut--;
    }
    if (cut == orig_len) {
        return S_FALSE;
    }

    pszPath[cut] = L'\0';
    return S_OK;
}

HRESULT WINAPI PathCchStripPrefix(PWSTR pszPath, size_t cchPath) {
    size_t len = 0;
    if (!bounded_wcslen(pszPath, cchPath, &len)) {
        return E_INVALIDARG;
    }
    if (!is_extended_prefix(pszPath)) {
        return S_FALSE;
    }
    if (is_extended_unc(pszPath)) {
        /* \\?\UNC\server\share -> \\server\share */
        size_t rest_len = len - 8;
        pszPath[0] = L'\\';
        pszPath[1] = L'\\';
        shim_wmemmove(pszPath + 2, pszPath + 8, rest_len + 1);
        return S_OK;
    }
    if (is_drive_prefix(pszPath + 4)) {
        /* \\?\C:\... -> C:\... */
        size_t rest_len = len - 4;
        shim_wmemmove(pszPath, pszPath + 4, rest_len + 1);
        return S_OK;
    }
    return S_FALSE;
}

HRESULT WINAPI PathCchStripToRoot(PWSTR pszPath, size_t cchPath) {
    size_t len = 0;
    if (!bounded_wcslen(pszPath, cchPath, &len)) {
        return E_INVALIDARG;
    }
    size_t root_len = measure_root(pszPath, NULL);
    if (root_len == 0) {
        return E_INVALIDARG;
    }
    /* Strip trailing backslash on UNC roots (\\server\share\ -> \\server\share) */
    size_t target = root_len;
    if ((pszPath[0] == L'\\' && pszPath[1] == L'\\' && !is_drive_prefix(pszPath + 4)) &&
        target > 2 && pszPath[target - 1] == L'\\') {
        target--;
    }
    if (target == len) {
        return S_FALSE;
    }
    pszPath[target] = L'\0';
    return S_OK;
}

typedef struct {
    PCWSTR start;
    size_t len;
} PathSeg;

HRESULT WINAPI PathCchCanonicalizeEx(
    PWSTR pszPathOut, size_t cchPathOut, PCWSTR pszPathIn, ULONG dwFlags)
{
    if (!pszPathOut || cchPathOut == 0 || cchPathOut > PATHCCH_MAX_CCH) {
        return E_INVALIDARG;
    }
    if (!pszPathIn) {
        pszPathOut[0] = L'\0';
        return E_INVALIDARG;
    }
    if ((dwFlags & PATHCCH_FORCE_ENABLE_LONG_NAME_PROCESS) &&
        (dwFlags & PATHCCH_FORCE_DISABLE_LONG_NAME_PROCESS)) {
        pszPathOut[0] = L'\0';
        return E_INVALIDARG;
    }

    size_t in_len = shim_wcslen(pszPathIn);
    if (in_len >= PATHCCH_MAX_CCH) {
        pszPathOut[0] = L'\0';
        return HR_FILENAME_EXCED_RANGE;
    }

    if (in_len == 0) {
        if (cchPathOut < 2) {
            pszPathOut[0] = L'\0';
            return STRSAFE_E_INSUFFICIENT_BUFFER;
        }
        pszPathOut[0] = L'\\';
        pszPathOut[1] = L'\0';
        return S_OK;
    }

    BOOL has_root_slash = FALSE;
    size_t root_len = measure_root(pszPathIn, &has_root_slash);
    BOOL has_ext = is_extended_prefix(pszPathIn);
    BOOL normalize_segs = !(dwFlags & PATHCCH_DO_NOT_NORMALIZE_SEGMENTS);

    /* Allocate segment stack on heap (supports paths up to PATHCCH_MAX_CCH) */
    size_t max_segs = (in_len / 2) + 4;
    PathSeg *segs = (PathSeg *)HeapAlloc(GetProcessHeap(), 0, max_segs * sizeof(PathSeg));
    if (!segs) {
        pszPathOut[0] = L'\0';
        return E_OUTOFMEMORY;
    }

    size_t seg_count = 0;
    PCWSTR p = pszPathIn + root_len;
    BOOL trailing_slash = (in_len > root_len && pszPathIn[in_len - 1] == L'\\');

    while (*p) {
        while (*p == L'\\') p++;
        if (!*p) break;
        PCWSTR seg_start = p;
        while (*p && *p != L'\\') p++;
        size_t seg_len = (size_t)(p - seg_start);

        if (seg_len == 1 && seg_start[0] == L'.') {
            continue;
        }
        if (seg_len == 2 && seg_start[0] == L'.' && seg_start[1] == L'.') {
            if (seg_count > 0 &&
                !(segs[seg_count - 1].len == 2 &&
                  segs[seg_count - 1].start[0] == L'.' &&
                  segs[seg_count - 1].start[1] == L'.')) {
                seg_count--;
            } else if (!has_root_slash) {
                segs[seg_count].start = seg_start;
                segs[seg_count].len = 2;
                seg_count++;
            }
            continue;
        }

        if (normalize_segs && !has_ext) {
            /* Trim trailing dots and spaces from normal Win32 path segments */
            while (seg_len > 0 &&
                   (seg_start[seg_len - 1] == L' ' || seg_start[seg_len - 1] == L'.')) {
                seg_len--;
            }
            if (seg_len == 0) {
                continue;
            }
        }

        segs[seg_count].start = seg_start;
        segs[seg_count].len = seg_len;
        seg_count++;
    }

    /* Build result into a temporary buffer so pszPathOut may alias pszPathIn */
    PWSTR tmp = (PWSTR)HeapAlloc(GetProcessHeap(), 0, (PATHCCH_MAX_CCH + 16) * sizeof(WCHAR));
    if (!tmp) {
        HeapFree(GetProcessHeap(), 0, segs);
        pszPathOut[0] = L'\0';
        return E_OUTOFMEMORY;
    }

    size_t pos = 0;
    if (root_len > 0) {
        shim_wmemcpy(tmp, pszPathIn, root_len);
        pos = root_len;
    }

    for (size_t i = 0; i < seg_count; i++) {
        if (pos > 0 && tmp[pos - 1] != L'\\' && !(pos == 2 && is_drive_prefix(tmp))) {
            if (pos + 1 >= PATHCCH_MAX_CCH) goto too_long;
            tmp[pos++] = L'\\';
        }
        if (pos + segs[i].len >= PATHCCH_MAX_CCH) goto too_long;
        shim_wmemcpy(tmp + pos, segs[i].start, segs[i].len);
        pos += segs[i].len;
    }

    if (pos == 0) {
        /* Empty relative result becomes "\" per PathCchCanonicalizeEx spec?
         * Wait: empty relative canonicalization of "." yields "" unless rooted. */
        if (has_root_slash) {
            tmp[pos++] = L'\\';
        }
    } else if ((trailing_slash || (dwFlags & PATHCCH_ENSURE_TRAILING_SLASH)) &&
               tmp[pos - 1] != L'\\') {
        if (pos + 1 >= PATHCCH_MAX_CCH) goto too_long;
        tmp[pos++] = L'\\';
    }
    tmp[pos] = L'\0';

    /* Strip \\?\ prefix for short paths unless PATHCCH_ENSURE_IS_EXTENDED_LENGTH_PATH is set */
    if (has_ext && !(dwFlags & PATHCCH_ENSURE_IS_EXTENDED_LENGTH_PATH)) {
        if (is_extended_unc(tmp) && (pos - 6) < MAX_PATH) {
            tmp[0] = L'\\';
            tmp[1] = L'\\';
            shim_wmemmove(tmp + 2, tmp + 8, (pos - 8) + 1);
            pos -= 6;
            has_ext = FALSE;
        } else if (is_drive_prefix(tmp + 4) && (pos - 4) < MAX_PATH) {
            shim_wmemmove(tmp, tmp + 4, (pos - 4) + 1);
            pos -= 4;
            has_ext = FALSE;
        }
    }

    /* Add \\?\ or \\?\UNC\ prefix when explicitly requested or forced for long paths */
    BOOL need_ext = FALSE;
    if (!has_ext && !is_device_prefix(tmp)) {
        if (dwFlags & PATHCCH_ENSURE_IS_EXTENDED_LENGTH_PATH) {
            need_ext = TRUE;
        } else if (pos >= MAX_PATH &&
                   (dwFlags & PATHCCH_FORCE_DISABLE_LONG_NAME_PROCESS)) {
            need_ext = TRUE;
        }
    }

    if (need_ext) {
        if (tmp[0] == L'\\' && tmp[1] == L'\\') {
            /* \\server\share -> \\?\UNC\server\share (+6 chars) */
            if (pos + 6 >= PATHCCH_MAX_CCH) goto too_long;
            shim_wmemmove(tmp + 8, tmp + 2, pos - 1); /* includes NUL */
            shim_wmemcpy(tmp, L"\\\\?\\UNC\\", 8);
            pos += 6;
            has_ext = TRUE;
        } else if (is_drive_prefix(tmp) && tmp[2] == L'\\') {
            /* C:\... -> \\?\C:\... (+4 chars) */
            if (pos + 4 >= PATHCCH_MAX_CCH) goto too_long;
            shim_wmemmove(tmp + 4, tmp, pos + 1);
            shim_wmemcpy(tmp, L"\\\\?\\", 4);
            pos += 4;
            has_ext = TRUE;
        }
    }

    size_t limit = max_allowed_cch(dwFlags, has_ext);
    if (pos + 1 > limit) {
        goto too_long;
    }
    if (pos + 1 > cchPathOut) {
        HeapFree(GetProcessHeap(), 0, tmp);
        HeapFree(GetProcessHeap(), 0, segs);
        pszPathOut[0] = L'\0';
        return STRSAFE_E_INSUFFICIENT_BUFFER;
    }

    shim_wmemcpy(pszPathOut, tmp, pos + 1);
    HeapFree(GetProcessHeap(), 0, tmp);
    HeapFree(GetProcessHeap(), 0, segs);
    return S_OK;

too_long:
    HeapFree(GetProcessHeap(), 0, tmp);
    HeapFree(GetProcessHeap(), 0, segs);
    pszPathOut[0] = L'\0';
    return HR_FILENAME_EXCED_RANGE;
}

HRESULT WINAPI PathCchCanonicalize(
    PWSTR pszPathOut, size_t cchPathOut, PCWSTR pszPathIn)
{
    return PathCchCanonicalizeEx(pszPathOut, cchPathOut, pszPathIn, PATHCCH_NONE);
}

HRESULT WINAPI PathCchCombineEx(
    PWSTR pszPathOut, size_t cchPathOut,
    PCWSTR pszPathIn, PCWSTR pszMore, ULONG dwFlags)
{
    if (!pszPathOut || cchPathOut == 0 || cchPathOut > PATHCCH_MAX_CCH) {
        return E_INVALIDARG;
    }

    BOOL in_empty = (!pszPathIn || !pszPathIn[0]);
    BOOL more_empty = (!pszMore || !pszMore[0]);

    if (in_empty && more_empty) {
        if (cchPathOut < 2) {
            pszPathOut[0] = L'\0';
            return STRSAFE_E_INSUFFICIENT_BUFFER;
        }
        pszPathOut[0] = L'\\';
        pszPathOut[1] = L'\0';
        return S_OK;
    }
    if (in_empty) {
        return PathCchCanonicalizeEx(pszPathOut, cchPathOut, pszMore, dwFlags);
    }
    if (more_empty) {
        return PathCchCanonicalizeEx(pszPathOut, cchPathOut, pszPathIn, dwFlags);
    }

    /* Inspect whether pszMore is rooted / fully qualified */
    BOOL more_has_slash = FALSE;
    size_t more_root = measure_root(pszMore, &more_has_slash);

    /* Case 1: pszMore is fully qualified (C:\..., \\..., \\?\, \\.\) OR drive-prefixed (C:foo) */
    if (more_root > 1) {
        return PathCchCanonicalizeEx(pszPathOut, cchPathOut, pszMore, dwFlags);
    }

    PWSTR joined = (PWSTR)HeapAlloc(GetProcessHeap(), 0, (PATHCCH_MAX_CCH + 16) * sizeof(WCHAR));
    if (!joined) {
        pszPathOut[0] = L'\0';
        return E_OUTOFMEMORY;
    }

    size_t pos = 0;
    /* Case 3: pszMore starts with a single leading backslash ("\bar") -> combine with root of pszPathIn */
    if (pszMore[0] == L'\\' && pszMore[1] != L'\\') {
        size_t in_root = measure_root(pszPathIn, NULL);
        if (in_root > 0) {
            if (in_root >= PATHCCH_MAX_CCH) goto join_too_long;
            shim_wmemcpy(joined, pszPathIn, in_root);
            pos = in_root;
            if (pos > 0 && joined[pos - 1] == L'\\') {
                pszMore++; /* avoid double backslash */
            }
        }
    } else {
        /* Standard relative join: pszPathIn + '\' + pszMore */
        size_t in_len = shim_wcslen(pszPathIn);
        if (in_len >= PATHCCH_MAX_CCH) goto join_too_long;
        shim_wmemcpy(joined, pszPathIn, in_len);
        pos = in_len;
        if (pos > 0 && joined[pos - 1] != L'\\' && !(pos == 2 && is_drive_prefix(joined))) {
            if (pos + 1 >= PATHCCH_MAX_CCH) goto join_too_long;
            joined[pos++] = L'\\';
        }
    }

    size_t more_len = shim_wcslen(pszMore);
    if (pos + more_len >= PATHCCH_MAX_CCH) goto join_too_long;
    shim_wmemcpy(joined + pos, pszMore, more_len + 1);

    HRESULT hr = PathCchCanonicalizeEx(pszPathOut, cchPathOut, joined, dwFlags);
    HeapFree(GetProcessHeap(), 0, joined);
    return hr;

join_too_long:
    HeapFree(GetProcessHeap(), 0, joined);
    pszPathOut[0] = L'\0';
    return HR_FILENAME_EXCED_RANGE;
}

HRESULT WINAPI PathCchCombine(
    PWSTR pszPathOut, size_t cchPathOut, PCWSTR pszPathIn, PCWSTR pszMore)
{
    return PathCchCombineEx(pszPathOut, cchPathOut, pszPathIn, pszMore, PATHCCH_NONE);
}

HRESULT WINAPI PathCchAppendEx(
    PWSTR pszPath, size_t cchPath, PCWSTR pszMore, ULONG dwFlags)
{
    if (!pszPath || cchPath == 0 || cchPath > PATHCCH_MAX_CCH) {
        return E_INVALIDARG;
    }
    if (pszMore && pszMore[0] == L'\\' && pszMore[1] != L'\\') {
        /* PathCchAppendEx strips a single leading backslash from pszMore */
        pszMore++;
    }
    return PathCchCombineEx(pszPath, cchPath, pszPath, pszMore, dwFlags);
}

HRESULT WINAPI PathCchAppend(PWSTR pszPath, size_t cchPath, PCWSTR pszMore) {
    return PathCchAppendEx(pszPath, cchPath, pszMore, PATHCCH_NONE);
}

HRESULT WINAPI PathCchRemoveExtension(PWSTR pszPath, size_t cchPath) {
    PCWSTR ext = NULL;
    HRESULT hr = PathCchFindExtension(pszPath, cchPath, &ext);
    if (FAILED(hr)) return hr;
    if (!*ext) return S_FALSE;
    pszPath[ext - pszPath] = L'\0';
    return S_OK;
}

HRESULT WINAPI PathCchAddExtension(PWSTR pszPath, size_t cchPath, PCWSTR pszExt) {
    if (!pszExt) return E_INVALIDARG;
    PCWSTR ext = NULL;
    HRESULT hr = PathCchFindExtension(pszPath, cchPath, &ext);
    if (FAILED(hr)) return hr;
    if (*ext) return S_FALSE; /* already has an extension */

    size_t len = (size_t)(ext - pszPath);
    BOOL need_dot = (pszExt[0] != L'.' && pszExt[0] != L'\0');
    size_t ext_len = shim_wcslen(pszExt);
    if (ext_len == 0) return S_FALSE;

    size_t total = len + (need_dot ? 1 : 0) + ext_len;
    if (total + 1 > cchPath) return STRSAFE_E_INSUFFICIENT_BUFFER;

    if (need_dot) pszPath[len++] = L'.';
    shim_wmemcpy(pszPath + len, pszExt, ext_len + 1);
    return S_OK;
}

HRESULT WINAPI PathCchRenameExtension(PWSTR pszPath, size_t cchPath, PCWSTR pszExt) {
    if (!pszExt) return E_INVALIDARG;
    PCWSTR ext = NULL;
    HRESULT hr = PathCchFindExtension(pszPath, cchPath, &ext);
    if (FAILED(hr)) return hr;

    size_t base_len = (size_t)(ext - pszPath);
    BOOL need_dot = (pszExt[0] != L'.' && pszExt[0] != L'\0');
    size_t ext_len = shim_wcslen(pszExt);
    size_t total = base_len + (need_dot ? 1 : 0) + ext_len;
    if (total + 1 > cchPath) return STRSAFE_E_INSUFFICIENT_BUFFER;

    if (need_dot) pszPath[base_len++] = L'.';
    shim_wmemcpy(pszPath + base_len, pszExt, ext_len + 1);
    return S_OK;
}

HRESULT WINAPI PathAllocCanonicalize(
    PCWSTR pszPathIn, ULONG dwFlags, PWSTR *ppszPathOut)
{
    if (!ppszPathOut) return E_INVALIDARG;
    *ppszPathOut = NULL;
    if (!pszPathIn) return E_INVALIDARG;

    PWSTR buf = (PWSTR)LocalAlloc(LMEM_FIXED, PATHCCH_MAX_CCH * sizeof(WCHAR));
    if (!buf) return E_OUTOFMEMORY;

    HRESULT hr = PathCchCanonicalizeEx(buf, PATHCCH_MAX_CCH, pszPathIn, dwFlags);
    if (FAILED(hr)) {
        LocalFree(buf);
        return hr;
    }

    size_t need = shim_wcslen(buf) + 1;
    PWSTR exact = (PWSTR)LocalAlloc(LMEM_FIXED, need * sizeof(WCHAR));
    if (!exact) {
        LocalFree(buf);
        return E_OUTOFMEMORY;
    }
    shim_wmemcpy(exact, buf, need);
    LocalFree(buf);
    *ppszPathOut = exact;
    return S_OK;
}

HRESULT WINAPI PathAllocCombine(
    PCWSTR pszPathIn, PCWSTR pszMore, ULONG dwFlags, PWSTR *ppszPathOut)
{
    if (!ppszPathOut) return E_INVALIDARG;
    *ppszPathOut = NULL;

    PWSTR buf = (PWSTR)LocalAlloc(LMEM_FIXED, PATHCCH_MAX_CCH * sizeof(WCHAR));
    if (!buf) return E_OUTOFMEMORY;

    HRESULT hr = PathCchCombineEx(buf, PATHCCH_MAX_CCH, pszPathIn, pszMore, dwFlags);
    if (FAILED(hr)) {
        LocalFree(buf);
        return hr;
    }

    size_t need = shim_wcslen(buf) + 1;
    PWSTR exact = (PWSTR)LocalAlloc(LMEM_FIXED, need * sizeof(WCHAR));
    if (!exact) {
        LocalFree(buf);
        return E_OUTOFMEMORY;
    }
    shim_wmemcpy(exact, buf, need);
    LocalFree(buf);
    *ppszPathOut = exact;
    return S_OK;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL;
    (void)fdwReason;
    (void)lpvReserved;
    return TRUE;
}

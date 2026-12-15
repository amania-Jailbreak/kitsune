//! errno values and the Mach/BSD error convention.
//!
//! The spec (`11_errno_convention.jsonl`) fixes the *convention*:
//!   - carry flag set on failure, x0 = errno value;
//!   - user stubs then set errno and return -1 (0xffff...ffff).
//! The numeric table comes from `bsd_syscalls_extended.jsonl` (errno_table,
//! range 1..107, ELAST = 107).
//!
//! Licence: MIT OR Apache-2.0.

#![allow(dead_code)]

/// Largest valid errno.
pub const ELAST: i32 = 107;

pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const ESRCH: i32 = 3;
pub const EINTR: i32 = 4;
pub const EIO: i32 = 5;
pub const ENXIO: i32 = 6;
pub const E2BIG: i32 = 7;
pub const ENOEXEC: i32 = 8;
pub const EBADF: i32 = 9;
pub const ECHILD: i32 = 10;
pub const EDEADLK: i32 = 11;
pub const ENOMEM: i32 = 12;
pub const EACCES: i32 = 13;
pub const EFAULT: i32 = 14;
pub const ENOTBLK: i32 = 15;
pub const EBUSY: i32 = 16;
pub const EEXIST: i32 = 17;
pub const EXDEV: i32 = 18;
pub const ENODEV: i32 = 19;
pub const ENOTDIR: i32 = 20;
pub const EISDIR: i32 = 21;
pub const EINVAL: i32 = 22;
pub const ENFILE: i32 = 23;
pub const EMFILE: i32 = 24;
pub const ENOTTY: i32 = 25;
pub const ETXTBSY: i32 = 26;
pub const EFBIG: i32 = 27;
pub const ENOSPC: i32 = 28;
pub const ESPIPE: i32 = 29;
pub const EROFS: i32 = 30;
pub const EMLINK: i32 = 31;
pub const EPIPE: i32 = 32;
pub const EDOM: i32 = 33;
pub const ERANGE: i32 = 34;
pub const EAGAIN: i32 = 35;
pub const EINPROGRESS: i32 = 36;
pub const EALREADY: i32 = 37;
pub const ENOTSOCK: i32 = 38;
pub const EDESTADDRREQ: i32 = 39;
pub const EMSGSIZE: i32 = 40;
pub const EPROTOTYPE: i32 = 41;
pub const ENOPROTOOPT: i32 = 42;
pub const EPROTONOSUPPORT: i32 = 43;
pub const ESOCKTNOSUPPORT: i32 = 44;
pub const ENOTSUP: i32 = 45;
pub const EPFNOSUPPORT: i32 = 46;
pub const EAFNOSUPPORT: i32 = 47;
pub const EADDRINUSE: i32 = 48;
pub const EADDRNOTAVAIL: i32 = 49;
pub const ENETDOWN: i32 = 50;
pub const ENETUNREACH: i32 = 51;
pub const ENETRESET: i32 = 52;
pub const ECONNABORTED: i32 = 53;
pub const ECONNRESET: i32 = 54;
pub const ENOBUFS: i32 = 55;
pub const EISCONN: i32 = 56;
pub const ENOTCONN: i32 = 57;
pub const ESHUTDOWN: i32 = 58;
pub const ETOOMANYREFS: i32 = 59;
pub const ETIMEDOUT: i32 = 60;
pub const ECONNREFUSED: i32 = 61;
pub const ELOOP: i32 = 62;
pub const ENAMETOOLONG: i32 = 63;
pub const EHOSTDOWN: i32 = 64;
pub const EHOSTUNREACH: i32 = 65;
pub const ENOTEMPTY: i32 = 66;
pub const EPROCLIM: i32 = 67;
pub const EUSERS: i32 = 68;
pub const EDQUOT: i32 = 69;
pub const ESTALE: i32 = 70;
pub const EREMOTE: i32 = 71;
pub const EBADRPC: i32 = 72;
pub const ERPCMISMATCH: i32 = 73;
pub const EPROGUNAVAIL: i32 = 74;
pub const EPROGMISMATCH: i32 = 75;
pub const EPROCUNAVAIL: i32 = 76;
pub const ENOLCK: i32 = 77;
pub const ENOSYS: i32 = 78;
pub const EFTYPE: i32 = 79;
pub const EAUTH: i32 = 80;
pub const ENEEDAUTH: i32 = 81;
pub const EPWROFF: i32 = 82;
pub const EDEVERR: i32 = 83;
pub const EOVERFLOW: i32 = 84;
pub const EBADEXEC: i32 = 85;
pub const EBADARCH: i32 = 86;
pub const ESHLIBVERS: i32 = 87;
pub const EBADMACHO: i32 = 88;
pub const ECANCELED: i32 = 89;
pub const EIDRM: i32 = 90;
pub const ENOMSG: i32 = 91;
pub const EILSEQ: i32 = 92;
pub const ENOATTR: i32 = 93;
pub const EBADMSG: i32 = 94;
pub const EMULTIHOP: i32 = 95;
pub const ENODATA: i32 = 96;
pub const ENOLINK: i32 = 97;
pub const ENOSR: i32 = 98;
pub const ENOSTR: i32 = 99;
pub const EPROTO: i32 = 100;
pub const ETIME: i32 = 101;
pub const EOPNOTSUPP: i32 = 102;
pub const ENOPOLICY: i32 = 103;
pub const ENOTRECOVERABLE: i32 = 104;
pub const EOWNERDEAD: i32 = 105;
pub const EQFULL: i32 = 106;
pub const ELAST_VAL: i32 = 107; // ELAST

/// Number of named errno constants in [1..=ELAST].
pub const fn count() -> usize {
    ELAST as usize
}

/// Return true if `e` is a valid errno value.
#[inline]
pub const fn is_valid(e: i32) -> bool {
    e >= 1 && e <= ELAST
}

/// The user-visible error sentinel (-1 / 0xffff...ffff) returned after a BSD
/// syscall failure once the stub sets errno.
pub const ERROR_SENTINEL: u64 = u64::MAX;

/// Map a kernel errno to the value a stub places in `errno` after -1.
#[inline]
pub const fn to_user_errno(e: i32) -> u64 {
    if e < 0 {
        (-e) as u64
    } else {
        e as u64
    }
}

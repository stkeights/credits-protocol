// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! Operating-system cryptographically secure random number generator (`BCryptGenRandom` on
//! Windows, `getrandom(2)` on Linux/Android/FreeBSD/DragonFly/illumos/Solaris, `getentropy(2)` on
//! Apple/OpenBSD/NetBSD, and a cached `/dev/urandom` descriptor on other Unix targets) with zero
//! fallback. On `wasm32`, returns [`CsprngError::UnsupportedTarget`] so hosts can supply
//! `crypto.getRandomValues` (or `wasi:random`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[SAFE-LOCAL]`: Platform OS CSPRNG bindings only; never part of consensus verification or
//!   wire formats, so target support and hardening can evolve locally without forking mainnet.

use core::fmt;
#[cfg(feature = "std")]
use std::io;

/// Freeze-adjacent OS RNG contract (SHOULD S-C7): secrets only from this crate; crypto wipe via
/// the same crate; no weaker fallback if the OS generator fails.
pub const OS_RNG_CONTRACT: &str = "xcr_csprng_only_no_weaker_fallback";

/// Maximum single-call byte length guaranteed by POSIX/BSD/Apple `getentropy(2)`.
const GETENTROPY_MAX_CHUNK: usize = 256;

const _: () = {
    assert!(!OS_RNG_CONTRACT.is_empty());
    assert!(GETENTROPY_MAX_CHUNK == 256);
    assert!(core::mem::size_of::<usize>() >= core::mem::size_of::<u32>());
};

/// Error returned when the operating-system CSPRNG cannot supply entropy.
#[derive(Debug)]
pub enum CsprngError {
    /// The target has no built-in OS CSPRNG wired up (for example `wasm32-unknown-unknown` or
    /// `no_std` builds without the `std` feature, where the host environment must supply
    /// `crypto.getRandomValues`, `wasi:random`, or a caller-provided seed).
    UnsupportedTarget,
    /// The underlying operating-system RNG call failed.
    #[cfg(feature = "std")]
    Os(io::Error),
}

#[cfg(feature = "std")]
impl CsprngError {
    /// Returns the coarse [`io::ErrorKind`] corresponding to this failure.
    #[must_use]
    pub fn kind(&self) -> io::ErrorKind {
        match self {
            Self::UnsupportedTarget => io::ErrorKind::Unsupported,
            Self::Os(err) => err.kind(),
        }
    }
}

impl fmt::Display for CsprngError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedTarget => f.write_str(
                "no operating-system CSPRNG on this target; on wasm32 supply host crypto.getRandomValues",
            ),
            #[cfg(feature = "std")]
            Self::Os(err) => err.fmt(f),
        }
    }
}

impl core::error::Error for CsprngError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::UnsupportedTarget => None,
            #[cfg(feature = "std")]
            Self::Os(err) => Some(err),
        }
    }
}

#[cfg(feature = "std")]
impl From<io::Error> for CsprngError {
    fn from(err: io::Error) -> Self {
        Self::Os(err)
    }
}

#[cfg(feature = "std")]
impl From<CsprngError> for io::Error {
    fn from(err: CsprngError) -> Self {
        match err {
            CsprngError::UnsupportedTarget => {
                io::Error::new(io::ErrorKind::Unsupported, err.to_string())
            }
            CsprngError::Os(inner) => inner,
        }
    }
}

fn fill_bytes_with<F>(buf: &mut [u8], filler: F) -> Result<(), CsprngError>
where
    F: FnOnce(&mut [u8]) -> Result<(), CsprngError>,
{
    if buf.is_empty() {
        return Ok(());
    }
    if let Err(err) = filler(buf) {
        // Defense-in-depth (M-06): scrub any partially written OS RNG bytes before returning Err.
        crate::zeroize::zeroize_bytes(buf);
        return Err(err);
    }
    Ok(())
}

/// Fills `buf` with bytes from the operating system's CSPRNG.
///
/// If the underlying OS call fails partway through a multi-chunk fill, `buf` is zeroized before
/// returning `Err` so no partial/low-entropy key material remains in caller memory.
///
/// On `wasm32`, non-empty calls return `Err(CsprngError::UnsupportedTarget)` without falling
/// back to weak entropy; WASM hosts must supply `crypto.getRandomValues` (or `wasi:random`).
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "std")]
/// # {
/// let mut nonce = [0u8; 24];
/// xcr_csprng::fill_bytes(&mut nonce).expect("OS CSPRNG available");
/// assert_ne!(nonce, [0u8; 24]);
/// # }
/// ```
pub fn fill_bytes(buf: &mut [u8]) -> Result<(), CsprngError> {
    fill_bytes_with(buf, imp::fill)
}

/// Returns 32 bytes from the operating system's CSPRNG.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "std")]
/// # {
/// let seed_a = xcr_csprng::random_32().expect("OS CSPRNG available");
/// let seed_b = xcr_csprng::random_32().expect("OS CSPRNG available");
/// assert_ne!(seed_a, [0u8; 32]);
/// assert_ne!(seed_a, seed_b);
/// # }
/// ```
pub fn random_32() -> Result<[u8; 32], CsprngError> {
    let mut out = [0u8; 32];
    fill_bytes(&mut out)?;
    Ok(out)
}

#[cfg(all(feature = "std", windows))]
#[allow(unsafe_code)]
mod imp {
    use std::io;

    use super::CsprngError;

    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut core::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }

    pub(super) fn fill(buf: &mut [u8]) -> Result<(), CsprngError> {
        for chunk in buf.chunks_mut(u32::MAX as usize) {
            // SAFETY: `chunk` is a valid, writable, exclusively borrowed buffer of exactly
            // `chunk.len()` bytes (bounded by `u32::MAX` above); a null algorithm handle is
            // required when passing `BCRYPT_USE_SYSTEM_PREFERRED_RNG`.
            let status = unsafe {
                BCryptGenRandom(
                    core::ptr::null_mut(),
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status != 0 {
                return Err(CsprngError::Os(io::Error::other(format!(
                    "BCryptGenRandom failed with NTSTATUS {status:#010x}"
                ))));
            }
        }
        Ok(())
    }
}

/// Kernel `getrandom(2)` backend.
///
/// Minimum runtime libc versions (because `getrandom` is linked directly from libc):
/// - Linux: glibc 2.25+ (or musl 1.1.20+)
/// - Android: API level 28+ (Android 9)
#[cfg(all(
    feature = "std",
    any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "illumos",
        target_os = "solaris"
    )
))]
#[allow(unsafe_code)]
mod imp {
    use std::io;

    use super::CsprngError;

    unsafe extern "C" {
        fn getrandom(buf: *mut core::ffi::c_void, buflen: usize, flags: core::ffi::c_uint)
        -> isize;
    }

    pub(super) fn fill(buf: &mut [u8]) -> Result<(), CsprngError> {
        let mut offset = 0usize;
        while offset < buf.len() {
            let rem = &mut buf[offset..];
            // SAFETY: `rem` is a valid, writable, exclusively borrowed slice of `rem.len()` bytes;
            // `flags == 0` requests the kernel urandom CSPRNG (waiting if unseeded at early boot).
            let n = unsafe { getrandom(rem.as_mut_ptr().cast(), rem.len(), 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(CsprngError::Os(err));
            }
            let written = n as usize;
            if written == 0 || written > rem.len() {
                return Err(CsprngError::Os(io::Error::other(format!(
                    "getrandom returned invalid length {written} for {} requested bytes",
                    rem.len()
                ))));
            }
            offset += written;
        }
        Ok(())
    }
}

/// POSIX/BSD/Apple `getentropy(2)` backend (256-byte maximum per call).
///
/// Covers all Apple targets via `target_vendor = "apple"` (macOS 10.12+, iOS 10+, tvOS 10+,
/// watchOS 3+, visionOS 1+), avoiding `/dev/urandom` file descriptor exhaustion and sandbox issues.
#[cfg(all(
    feature = "std",
    any(target_vendor = "apple", target_os = "openbsd", target_os = "netbsd")
))]
#[allow(unsafe_code)]
mod imp {
    use std::io;

    use super::CsprngError;

    unsafe extern "C" {
        fn getentropy(buf: *mut core::ffi::c_void, buflen: usize) -> core::ffi::c_int;
    }

    pub(super) fn fill(buf: &mut [u8]) -> Result<(), CsprngError> {
        for chunk in buf.chunks_mut(super::GETENTROPY_MAX_CHUNK) {
            // SAFETY: `chunk` is a valid, writable, exclusively borrowed slice of at most 256 bytes,
            // which is the POSIX/BSD/Apple maximum accepted by `getentropy(2)`.
            let rc = unsafe { getentropy(chunk.as_mut_ptr().cast(), chunk.len()) };
            if rc != 0 {
                return Err(CsprngError::Os(io::Error::last_os_error()));
            }
        }
        Ok(())
    }
}

/// Remaining Unix fallback backed by a single cached `/dev/urandom` descriptor.
///
/// `std::fs::File::open` sets `O_CLOEXEC` on Unix, and reading through `&File` allows concurrent
/// callers to share the cached descriptor without exhausting `RLIMIT_NOFILE`.
#[cfg(all(
    feature = "std",
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "illumos",
        target_os = "solaris",
        target_vendor = "apple",
        target_os = "openbsd",
        target_os = "netbsd"
    ))
))]
mod imp {
    use std::fs::{self, File};
    use std::io::{self, Read};
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::sync::OnceLock;

    use super::CsprngError;

    static URANDOM: OnceLock<File> = OnceLock::new();

    fn urandom() -> io::Result<&'static File> {
        if let Some(file) = URANDOM.get() {
            return Ok(file);
        }
        let pre = fs::symlink_metadata("/dev/urandom")?;
        if pre.file_type().is_symlink() || !pre.file_type().is_char_device() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "/dev/urandom must be a non-symlink character device",
            ));
        }
        let opened = File::open("/dev/urandom")?;
        let post = opened.metadata()?;
        if !post.file_type().is_char_device() || pre.dev() != post.dev() || pre.ino() != post.ino()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "/dev/urandom changed identity or is not a character device",
            ));
        }
        // If another thread initialized `URANDOM` concurrently, `set` returns `Err(opened)` and
        // immediately closes our duplicate descriptor. Transient open failures are never cached.
        let _ = URANDOM.set(opened);
        URANDOM
            .get()
            .ok_or_else(|| io::Error::other("/dev/urandom cache unexpectedly empty"))
    }

    pub(super) fn fill(buf: &mut [u8]) -> Result<(), CsprngError> {
        let mut file = urandom()?;
        file.read_exact(buf)?;
        Ok(())
    }
}

/// WebAssembly backend without a built-in OS CSPRNG.
///
/// Returning [`CsprngError::UnsupportedTarget`] allows `xcr-protocol` to compile cleanly to
/// `wasm32-unknown-unknown` without issuing weak entropy. WASM hosts must obtain randomness from
/// the host environment's `crypto.getRandomValues` (WebCrypto) or `wasi:random`.
#[cfg(any(
    not(feature = "std"),
    all(target_arch = "wasm32", not(any(windows, unix)))
))]
mod imp {
    use super::CsprngError;

    pub(super) fn fill(_buf: &mut [u8]) -> Result<(), CsprngError> {
        Err(CsprngError::UnsupportedTarget)
    }
}

#[cfg(all(feature = "std", not(any(windows, unix, target_arch = "wasm32"))))]
compile_error!("xcr-csprng: no operating-system CSPRNG is wired up for this target");

#[cfg(test)]
mod tests {
    #[cfg(feature = "std")]
    mod std_tests {
        use super::super::*;

        #[test]
        fn produces_distinct_non_zero_outputs() {
            let a = random_32().expect("os rng");
            let b = random_32().expect("os rng");
            assert_ne!(a, [0u8; 32]);
            assert_ne!(a, b);
        }

        #[test]
        fn fills_large_and_empty_buffers() {
            let mut empty: [u8; 0] = [];
            fill_bytes(&mut empty).expect("empty fill");
            let mut big = vec![0u8; 1 << 16];
            fill_bytes(&mut big).expect("large fill");
            // A 64 KiB all-zero output from a working CSPRNG has probability ~2^-524288.
            assert!(big.iter().any(|&b| b != 0));
        }

        #[test]
        fn concurrent_high_frequency_fills_succeed_without_fd_exhaustion() {
            std::thread::scope(|s| {
                for _ in 0..8 {
                    s.spawn(|| {
                        for _ in 0..256 {
                            let r = random_32().expect("concurrent os rng");
                            assert_ne!(r, [0u8; 32]);
                        }
                    });
                }
            });
        }

        #[test]
        fn csprng_error_reports_kind_and_display() {
            let unsupported = CsprngError::UnsupportedTarget;
            assert_eq!(unsupported.kind(), io::ErrorKind::Unsupported);
            assert!(unsupported.to_string().contains("crypto.getRandomValues"));
            assert!(core::error::Error::source(&unsupported).is_none());

            let io_err: io::Error = unsupported.into();
            assert_eq!(io_err.kind(), io::ErrorKind::Unsupported);

            let wrapped =
                CsprngError::from(io::Error::new(io::ErrorKind::PermissionDenied, "denied"));
            assert_eq!(wrapped.kind(), io::ErrorKind::PermissionDenied);
            assert!(core::error::Error::source(&wrapped).is_some());
        }

        #[test]
        fn partial_fill_error_zeroizes_entire_buffer() {
            let mut buf = [0xAAu8; 512];
            let res = fill_bytes_with(&mut buf, |out| {
                // Simulate a multi-chunk OS RNG fill that wrote chunk 0 and failed on chunk 1.
                for (i, b) in out[..256].iter_mut().enumerate() {
                    *b = (i as u8).wrapping_add(1);
                }
                Err(CsprngError::Os(io::Error::other("simulated chunk 1 error")))
            });
            assert!(res.is_err());
            assert!(
                buf.iter().all(|&b| b == 0),
                "M-06: partial OS RNG bytes must be wiped on error"
            );
        }
    }

    #[cfg(not(feature = "std"))]
    mod no_std_tests {
        use super::super::*;

        #[test]
        fn no_std_fill_bytes_fails_closed_and_wipes_partial_output() {
            let mut empty: [u8; 0] = [];
            assert!(fill_bytes(&mut empty).is_ok());

            let mut buf = [0xAAu8; 64];
            assert!(matches!(
                fill_bytes(&mut buf),
                Err(CsprngError::UnsupportedTarget)
            ));
            assert!(buf.iter().all(|&b| b == 0));
        }
    }
}

//! Durable signing-key files.
//!
//! Loading and initialization are deliberately separate operations. Ordinary
//! loading never creates a key or falls back to an ephemeral identity. Explicit
//! initialization writes a private mode-0600 temporary file without an
//! access-granting ACL beside the destination, makes its contents durable, and
//! installs it atomically without replacing an existing winner.
//!
//! Two encodings exist. The untyped legacy file is exactly 64 hexadecimal
//! characters of an Ed25519 key, read by [`load_existing`] and written by
//! [`init`]. A typed file names its format version and signature scheme and
//! carries the key's handle as a consistency check:
//!
//! ```text
//! triblespace-signing-key-v1:<SCHEME, 32 uppercase hex>:<secret, lowercase hex>:<HANDLE, 64 uppercase hex>
//! ```
//!
//! It is read by [`load_typed`] and written by [`init_typed`] and
//! [`convert_ed25519_in_place`]. The typed loader refuses an untyped file with
//! [`Error::LegacyUntyped`]; no loader infers a scheme from a length.

use std::env;
use std::error::Error as StdError;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;

use crate::id::{Id, RawId};
use crate::signing::{Signer, SigningFailed, SCHEME_ED25519, SCHEME_ML_DSA_44};
use rand::RngCore;
use zeroize::Zeroizing;

#[cfg(unix)]
use std::ffi::CString;
#[cfg(unix)]
use std::mem::MaybeUninit;
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

#[cfg(unix)]
pub mod switch;

#[cfg(target_vendor = "apple")]
mod platform_acl {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::os::fd::AsRawFd;
    use std::path::Path;
    use std::ptr::NonNull;

    use super::{Error, Operation};

    const ACL_TYPE_EXTENDED: libc::c_int = 0x0000_0100;

    unsafe extern "C" {
        fn acl_free(object: *mut c_void) -> libc::c_int;
        fn acl_get_fd_np(fd: libc::c_int, acl_type: libc::c_int) -> *mut c_void;
        fn acl_init(count: libc::c_int) -> *mut c_void;
        fn acl_set_fd_np(fd: libc::c_int, acl: *mut c_void, acl_type: libc::c_int) -> libc::c_int;
    }

    struct Acl(NonNull<c_void>);

    impl Acl {
        fn get(file: &File) -> io::Result<Option<Self>> {
            // SAFETY: `file` owns a live descriptor and the returned ACL, when
            // non-null, is released by `Drop`.
            let raw = unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) };
            let Some(raw) = NonNull::new(raw) else {
                let error = io::Error::last_os_error();
                return match error.raw_os_error() {
                    // Darwin reports ENOENT when no extended ACL exists. A
                    // filesystem that does not support ACLs cannot grant
                    // additional access through one.
                    Some(libc::ENOENT) | Some(libc::EOPNOTSUPP) => Ok(None),
                    _ => Err(error),
                };
            };
            Ok(Some(Self(raw)))
        }

        fn empty() -> io::Result<Self> {
            // SAFETY: `acl_init` returns either null or a newly allocated ACL.
            let raw = unsafe { acl_init(0) };
            NonNull::new(raw)
                .map(Self)
                .ok_or_else(io::Error::last_os_error)
        }

        fn as_ptr(&self) -> *mut c_void {
            self.0.as_ptr()
        }
    }

    impl Drop for Acl {
        fn drop(&mut self) {
            // SAFETY: `self.0` came from an ACL allocation function and has not
            // been released yet.
            let _ = unsafe { acl_free(self.0.as_ptr()) };
        }
    }

    pub(super) fn ensure_private(file: &File, path: &Path) -> Result<(), Error> {
        if Acl::get(file)
            .map_err(|source| Error::io(Operation::InspectAccessControlList, path, source))?
            .is_some()
        {
            return Err(Error::InsecureAccessControlList {
                path: path.to_owned(),
            });
        }
        Ok(())
    }

    pub(super) fn normalize_private(file: &File, path: &Path) -> Result<(), Error> {
        if Acl::get(file)
            .map_err(|source| Error::io(Operation::InspectAccessControlList, path, source))?
            .is_none()
        {
            return Ok(());
        }

        let empty = Acl::empty()
            .map_err(|source| Error::io(Operation::NormalizeAccessControlList, path, source))?;
        // SAFETY: the descriptor is live and `empty` is a valid extended ACL.
        let result = unsafe { acl_set_fd_np(file.as_raw_fd(), empty.as_ptr(), ACL_TYPE_EXTENDED) };
        if result == -1 {
            return Err(Error::io(
                Operation::NormalizeAccessControlList,
                path,
                io::Error::last_os_error(),
            ));
        }
        ensure_private(file, path)
    }
}

#[cfg(target_os = "freebsd")]
mod platform_acl {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::os::fd::AsRawFd;
    use std::path::Path;
    use std::ptr::NonNull;

    use super::{Error, Operation};

    const ACL_TYPE_ACCESS: libc::c_int = 2;
    const ACL_TYPE_NFS4: libc::c_int = 4;

    unsafe extern "C" {
        fn acl_free(object: *mut c_void) -> libc::c_int;
        fn acl_get_fd_np(fd: libc::c_int, acl_type: libc::c_int) -> *mut c_void;
        fn acl_is_trivial_np(acl: *mut c_void, trivial: *mut libc::c_int) -> libc::c_int;
        fn acl_set_fd_np(fd: libc::c_int, acl: *mut c_void, acl_type: libc::c_int) -> libc::c_int;
        fn acl_strip_np(acl: *mut c_void, recalculate_mask: libc::c_int) -> *mut c_void;
    }

    struct Acl {
        raw: NonNull<c_void>,
        acl_type: libc::c_int,
    }

    impl Acl {
        fn get(file: &File) -> io::Result<Option<Self>> {
            // `acl_get_fd` is specified only for POSIX.1e access ACLs even
            // though some FreeBSD libc versions infer NFSv4 via fpathconf.
            // Probe both explicitly so ZFS NFSv4 ACLs cannot disappear behind
            // an implementation detail.
            for acl_type in [ACL_TYPE_NFS4, ACL_TYPE_ACCESS] {
                // SAFETY: `file` owns a live descriptor and the returned ACL,
                // when non-null, is released by `Drop`.
                let raw = unsafe { acl_get_fd_np(file.as_raw_fd(), acl_type) };
                if let Some(raw) = NonNull::new(raw) {
                    return Ok(Some(Self { raw, acl_type }));
                }

                let error = io::Error::last_os_error();
                match error.raw_os_error() {
                    // The object/filesystem does not implement this ACL
                    // dialect. Try the other one before concluding that ACLs
                    // cannot grant access here.
                    Some(libc::EINVAL) | Some(libc::EOPNOTSUPP) => {}
                    _ => return Err(error),
                }
            }
            Ok(None)
        }

        fn is_trivial(&self) -> io::Result<bool> {
            let mut trivial = 0;
            // SAFETY: `self.raw` is a live ACL and `trivial` is writable.
            let result = unsafe { acl_is_trivial_np(self.raw.as_ptr(), &mut trivial) };
            if result == -1 {
                Err(io::Error::last_os_error())
            } else {
                Ok(trivial == 1)
            }
        }

        fn strip(&self) -> io::Result<Self> {
            // SAFETY: `self.raw` is a live ACL. A false `recalculate_mask`
            // produces the minimal three-entry POSIX ACL; NFSv4 ignores it and
            // produces its mode-equivalent trivial ACL.
            let raw = unsafe { acl_strip_np(self.raw.as_ptr(), 0) };
            NonNull::new(raw)
                .map(|raw| Self {
                    raw,
                    acl_type: self.acl_type,
                })
                .ok_or_else(io::Error::last_os_error)
        }

        fn install(&self, file: &File) -> io::Result<()> {
            // SAFETY: `file` owns a live descriptor, `self.raw` is a live ACL,
            // and `self.acl_type` is the type through which it was retrieved.
            let result =
                unsafe { acl_set_fd_np(file.as_raw_fd(), self.raw.as_ptr(), self.acl_type) };
            if result == -1 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
    }

    impl Drop for Acl {
        fn drop(&mut self) {
            // SAFETY: `self.raw` came from an ACL allocation function and has
            // not been released.
            let _ = unsafe { acl_free(self.raw.as_ptr()) };
        }
    }

    pub(super) fn ensure_private(file: &File, path: &Path) -> Result<(), Error> {
        let Some(acl) = Acl::get(file)
            .map_err(|source| Error::io(Operation::InspectAccessControlList, path, source))?
        else {
            return Ok(());
        };
        if !acl
            .is_trivial()
            .map_err(|source| Error::io(Operation::InspectAccessControlList, path, source))?
        {
            return Err(Error::InsecureAccessControlList {
                path: path.to_owned(),
            });
        }
        Ok(())
    }

    pub(super) fn normalize_private(file: &File, path: &Path) -> Result<(), Error> {
        let Some(acl) = Acl::get(file)
            .map_err(|source| Error::io(Operation::InspectAccessControlList, path, source))?
        else {
            return Ok(());
        };
        if acl
            .is_trivial()
            .map_err(|source| Error::io(Operation::InspectAccessControlList, path, source))?
        {
            return Ok(());
        }
        let stripped = acl
            .strip()
            .map_err(|source| Error::io(Operation::NormalizeAccessControlList, path, source))?;
        stripped
            .install(file)
            .map_err(|source| Error::io(Operation::NormalizeAccessControlList, path, source))
    }
}

#[cfg(not(any(target_vendor = "apple", target_os = "freebsd")))]
mod platform_acl {
    use std::fs::File;
    use std::path::Path;

    use super::Error;

    pub(super) fn ensure_private(_file: &File, _path: &Path) -> Result<(), Error> {
        Ok(())
    }

    pub(super) fn normalize_private(_file: &File, _path: &Path) -> Result<(), Error> {
        Ok(())
    }
}

/// Environment variable consulted when no explicit key path is supplied.
pub const KEY_PATH_ENV: &str = "TRIBLESPACE_KEY";

/// Default key-file name beside a pile.
pub const DEFAULT_KEY_FILE_NAME: &str = "self.key";

const ENCODED_SEED_LEN: usize = 64;
const TEMP_NONCE_LEN: usize = 16;
const TEMP_ATTEMPTS: u64 = 128;

/// Filesystem operation associated with an [`Error::Io`] failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    Inspect,
    InspectAccessControlList,
    Open,
    Read,
    CreateTemporary,
    SetPermissions,
    NormalizeAccessControlList,
    WriteTemporary,
    SyncTemporary,
    Install,
    RemoveTemporary,
    OpenParent,
    SyncParent,
    Lock,
    Rename,
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Inspect => "inspect",
            Self::InspectAccessControlList => "inspect access control list of",
            Self::Open => "open",
            Self::Read => "read",
            Self::CreateTemporary => "create temporary file for",
            Self::SetPermissions => "set permissions on temporary file for",
            Self::NormalizeAccessControlList => "normalize access control list of",
            Self::WriteTemporary => "write temporary file for",
            Self::SyncTemporary => "sync temporary file for",
            Self::Install => "install",
            Self::RemoveTemporary => "remove temporary file for",
            Self::OpenParent => "open parent directory of",
            Self::SyncParent => "sync parent directory of",
            Self::Lock => "lock the parent directory of",
            Self::Rename => "rename into",
        };
        f.write_str(label)
    }
}

/// Failure to load or explicitly initialize a durable signing-key file.
///
/// Diagnostics contain paths and error classes, never seed bytes or encoded
/// key contents.
#[derive(Debug)]
pub enum Error {
    /// A filesystem operation failed.
    Io {
        operation: Operation,
        path: PathBuf,
        source: io::Error,
    },
    /// The path names something other than a regular file, including a symlink.
    NotRegularFile { path: PathBuf },
    /// A Unix key file grants any group or world permission.
    InsecurePermissions { path: PathBuf, mode: u32 },
    /// A key file has an access-control list beyond its private mode bits.
    InsecureAccessControlList { path: PathBuf },
    /// The file is not exactly 64 ASCII hexadecimal seed characters.
    InvalidFormat { path: PathBuf },
    /// The destination has no usable final path component.
    InvalidPath { path: PathBuf },
    /// The operating-system random source failed.
    Entropy { source: rand::Error },
    /// All bounded same-directory temporary names already existed.
    TemporaryNameExhausted { path: PathBuf },
    /// A typed key file is not in the one canonical spelling of its format
    /// version.
    InvalidTypedFormat { path: PathBuf },
    /// A typed key file names a format version this build does not know.
    UnsupportedVersion { path: PathBuf },
    /// A typed key file, or a request, names a signature scheme this build
    /// cannot sign with.
    UnsupportedScheme { path: PathBuf, scheme: RawId },
    /// A typed key file's handle field is not the handle of the key it holds.
    HandleMismatch { path: PathBuf },
    /// The typed loader found an untyped legacy key file. It is never loaded
    /// under a guessed scheme; convert it explicitly.
    LegacyUntyped { path: PathBuf },
    /// An existing typed key file holds a key of another scheme than the one
    /// requested.
    SchemeMismatch {
        path: PathBuf,
        expected: RawId,
        found: RawId,
    },
    /// A typed key file holds a key whose handle is not the expected one.
    UnexpectedHandle {
        path: PathBuf,
        expected: [u8; 32],
        found: [u8; 32],
    },
    /// The scheme could not derive a key from the stored secret.
    KeyDerivation { path: PathBuf },
    /// An in-place conversion found a name holding another identity, a typed
    /// key of another scheme, or a typed legacy backup.
    ConversionConflict { path: PathBuf },
}

impl Error {
    fn io(operation: Operation, path: &Path, source: io::Error) -> Self {
        Self::Io {
            operation,
            path: path.to_owned(),
            source,
        }
    }

    fn is_not_found(&self) -> bool {
        matches!(
            self,
            Self::Io {
                source,
                ..
            } if source.kind() == io::ErrorKind::NotFound
        )
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io {
                operation,
                path,
                source,
            } => write!(f, "failed to {operation} {}: {source}", path.display()),
            Self::NotRegularFile { path } => {
                write!(
                    f,
                    "signing-key path {} is not a regular file",
                    path.display()
                )
            }
            Self::InsecurePermissions { path, mode } => write!(
                f,
                "signing-key file {} has group or world permissions ({mode:#05o})",
                path.display()
            ),
            Self::InsecureAccessControlList { path } => write!(
                f,
                "signing-key file {} has a nontrivial access control list",
                path.display()
            ),
            Self::InvalidFormat { path } => write!(
                f,
                "signing-key file {} is not exactly 64 hexadecimal seed characters",
                path.display()
            ),
            Self::InvalidPath { path } => {
                write!(f, "signing-key path {} has no file name", path.display())
            }
            Self::Entropy { source } => {
                write!(f, "failed to generate a signing-key seed: {source}")
            }
            Self::TemporaryNameExhausted { path } => write!(
                f,
                "could not reserve a temporary file beside {}",
                path.display()
            ),
            Self::InvalidTypedFormat { path } => write!(
                f,
                "signing-key file {} is not a canonical typed key file",
                path.display()
            ),
            Self::UnsupportedVersion { path } => write!(
                f,
                "signing-key file {} has a format version this build does not support",
                path.display()
            ),
            Self::UnsupportedScheme { path, scheme } => write!(
                f,
                "signing-key file {} names signature scheme {}, which this build cannot sign with",
                path.display(),
                hex::encode_upper(scheme)
            ),
            Self::HandleMismatch { path } => write!(
                f,
                "signing-key file {} has a handle field that does not match its key",
                path.display()
            ),
            Self::LegacyUntyped { path } => write!(
                f,
                "signing-key file {} is an untyped legacy Ed25519 key; convert it explicitly with `trible pile signing-key convert --scheme ed25519 {}`",
                path.display(),
                path.display()
            ),
            Self::SchemeMismatch {
                path,
                expected,
                found,
            } => write!(
                f,
                "signing-key file {} holds a key of scheme {}, not the requested {}",
                path.display(),
                hex::encode_upper(found),
                hex::encode_upper(expected)
            ),
            Self::UnexpectedHandle {
                path,
                expected,
                found,
            } => write!(
                f,
                "signing-key file {} holds handle {}, expected {}",
                path.display(),
                hex::encode_upper(found),
                hex::encode_upper(expected)
            ),
            Self::KeyDerivation { path } => write!(
                f,
                "could not derive a key from signing-key file {}",
                path.display()
            ),
            Self::ConversionConflict { path } => write!(
                f,
                "signing-key conversion stopped: {} holds another identity, scheme or encoding than the key being converted",
                path.display()
            ),
        }
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Entropy { source } => Some(source),
            Self::NotRegularFile { .. }
            | Self::InsecurePermissions { .. }
            | Self::InsecureAccessControlList { .. }
            | Self::InvalidFormat { .. }
            | Self::InvalidPath { .. }
            | Self::TemporaryNameExhausted { .. }
            | Self::InvalidTypedFormat { .. }
            | Self::UnsupportedVersion { .. }
            | Self::UnsupportedScheme { .. }
            | Self::HandleMismatch { .. }
            | Self::LegacyUntyped { .. }
            | Self::SchemeMismatch { .. }
            | Self::UnexpectedHandle { .. }
            | Self::KeyDerivation { .. }
            | Self::ConversionConflict { .. } => None,
        }
    }
}

/// Resolve a key path without touching the filesystem or canonicalizing it.
///
/// Precedence is an explicit path, then [`KEY_PATH_ENV`], then `self.key` in
/// the pile path's lexical parent. An environment value is interpreted as an
/// OS-native path, so non-UTF-8 paths remain representable on Unix.
pub fn resolve_path(explicit: Option<&Path>, pile: &Path) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_owned();
    }
    if let Some(path) = env::var_os(KEY_PATH_ENV) {
        return PathBuf::from(path);
    }
    pile.parent()
        .unwrap_or_else(|| Path::new(""))
        .join(DEFAULT_KEY_FILE_NAME)
}

/// Load an existing durable Ed25519 signing key.
///
/// The file must itself be a regular file (not a symlink), contain exactly 64
/// ASCII hexadecimal characters with no surrounding whitespace, and grant no
/// access beyond the owner through Unix mode bits or a nontrivial ACL. Missing
/// files are ordinary typed I/O errors; this function never creates or
/// substitutes a key.
pub fn load_existing(path: &Path) -> Result<SigningKey, Error> {
    let (parent_path, file_name) = destination_parts(path)?;
    let parent = ParentDirectory::open(parent_path, path)?;
    parent.load_existing(file_name, path)
}

fn decode_signing_key(mut file: File, path: &Path) -> Result<SigningKey, Error> {
    if check_private_file(&file, path)? != ENCODED_SEED_LEN as u64 {
        return Err(Error::InvalidFormat {
            path: path.to_owned(),
        });
    }

    let mut encoded = Zeroizing::new([0u8; ENCODED_SEED_LEN + 1]);
    let mut length = 0;
    while length < encoded.len() {
        let read = file
            .read(&mut encoded[length..])
            .map_err(|source| Error::io(Operation::Read, path, source))?;
        if read == 0 {
            break;
        }
        length += read;
    }
    if length != ENCODED_SEED_LEN {
        return Err(Error::InvalidFormat {
            path: path.to_owned(),
        });
    }

    let mut seed = Zeroizing::new([0u8; 32]);
    if hex::decode_to_slice(&encoded[..ENCODED_SEED_LEN], &mut seed[..]).is_err() {
        return Err(Error::InvalidFormat {
            path: path.to_owned(),
        });
    }
    let key = SigningKey::from_bytes(&seed);
    Ok(key)
}

/// The file checks shared by every key loader: a regular file, no group or
/// world permission, no nontrivial ACL. Returns the file's length.
fn check_private_file(file: &File, path: &Path) -> Result<u64, Error> {
    let metadata = file
        .metadata()
        .map_err(|source| Error::io(Operation::Inspect, path, source))?;
    if !metadata.file_type().is_file() {
        return Err(Error::NotRegularFile {
            path: path.to_owned(),
        });
    }

    #[cfg(unix)]
    {
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(Error::InsecurePermissions {
                path: path.to_owned(),
                mode,
            });
        }
    }

    platform_acl::ensure_private(file, path)?;
    Ok(metadata.len())
}

/// Explicitly initialize a durable signing-key file, or load its valid winner.
///
/// Initialization never replaces an existing path. A newly generated seed is
/// written to a same-directory mode-0600 temporary file, stripped of an
/// inherited access-granting ACL before the write, and synced before an atomic
/// hard-link installation. Concurrent initializers race only at that no-replace
/// installation point; losers discard their temporary file, sync the parent
/// directory, and strictly load the winner. On Unix, initialization opens the
/// lexical parent once and performs every child operation relative to that
/// stable directory handle, so a concurrent rename or symlink retarget cannot
/// redirect later stages of the transaction.
pub fn init(path: &Path) -> Result<SigningKey, Error> {
    init_with_hook(path, |_| {})
}

fn init_with_hook<F>(path: &Path, before_install: F) -> Result<SigningKey, Error>
where
    F: FnOnce(&OsStr),
{
    let (parent_path, file_name) = destination_parts(path)?;
    let parent = ParentDirectory::open(parent_path, path)?;

    match parent.load_existing(file_name, path) {
        Ok(key) => {
            parent
                .sync()
                .map_err(|source| Error::io(Operation::SyncParent, path, source))?;
            return Ok(key);
        }
        Err(error) if error.is_not_found() => {}
        Err(error) => return Err(error),
    }

    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(&mut seed[..])
        .map_err(|source| Error::Entropy { source })?;
    let mut encoded = Zeroizing::new([0u8; ENCODED_SEED_LEN]);
    encode_hex(&seed, &mut encoded);
    drop(seed);

    let (mut temporary, guard) = create_temporary(path, &parent, file_name)?;
    let write_result = temporary
        .write_all(&encoded[..])
        .map_err(|source| Error::io(Operation::WriteTemporary, path, source));
    drop(encoded);
    if let Err(error) = write_result {
        drop(temporary);
        return cleanup_after_error(error, guard, &parent, path);
    }

    if let Err(source) = temporary.sync_all() {
        drop(temporary);
        return cleanup_after_error(
            Error::io(Operation::SyncTemporary, path, source),
            guard,
            &parent,
            path,
        );
    }
    drop(temporary);

    before_install(guard.name());

    match parent.install(guard.name(), file_name) {
        Ok(()) => {}
        Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {}
        Err(source) => {
            return cleanup_after_error(
                Error::io(Operation::Install, path, source),
                guard,
                &parent,
                path,
            );
        }
    };

    cleanup_temporary(guard, &parent, path)?;

    // Reload through the same parent handle for both the creator and a racing
    // loser. Besides applying the strict loader uniformly, this ensures the
    // returned key is the one actually installed at the stable destination.
    parent.load_existing(file_name, path)
}

/// An opened parent directory used as the stable authority for child names.
///
/// On Unix, every child lookup and mutation is relative to `file`, so replacing
/// or retargeting the lexical parent after this handle is opened cannot redirect
/// any later stage of initialization.
struct ParentDirectory {
    #[cfg(unix)]
    file: File,
    #[cfg(not(unix))]
    path: PathBuf,
}

impl ParentDirectory {
    fn open(parent: &Path, destination: &Path) -> Result<Self, Error> {
        let directory_path = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };

        #[cfg(unix)]
        {
            let mut options = OpenOptions::new();
            options
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC);
            let file = options
                .open(directory_path)
                .map_err(|source| Error::io(Operation::OpenParent, destination, source))?;
            Ok(Self { file })
        }

        #[cfg(not(unix))]
        {
            let metadata = fs::metadata(directory_path)
                .map_err(|source| Error::io(Operation::OpenParent, destination, source))?;
            if !metadata.is_dir() {
                return Err(Error::io(
                    Operation::OpenParent,
                    destination,
                    io::Error::new(
                        io::ErrorKind::NotADirectory,
                        "parent path is not a directory",
                    ),
                ));
            }
            Ok(Self {
                path: directory_path.to_owned(),
            })
        }
    }

    fn load_existing(&self, file_name: &OsStr, destination: &Path) -> Result<SigningKey, Error> {
        self.load_with(file_name, destination, decode_signing_key)
    }

    fn load_with<T>(
        &self,
        file_name: &OsStr,
        destination: &Path,
        decode: fn(File, &Path) -> Result<T, Error>,
    ) -> Result<T, Error> {
        #[cfg(unix)]
        {
            let file_name = unix_name(file_name)
                .map_err(|source| Error::io(Operation::Inspect, destination, source))?;
            let mut status = MaybeUninit::<libc::stat>::uninit();
            // SAFETY: `file_name` is NUL-terminated, `status` points to writable
            // storage, and `self.file` owns a live directory descriptor.
            let result = unsafe {
                libc::fstatat(
                    self.file.as_raw_fd(),
                    file_name.as_ptr(),
                    status.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if result == -1 {
                return Err(Error::io(
                    Operation::Inspect,
                    destination,
                    io::Error::last_os_error(),
                ));
            }
            // SAFETY: a successful `fstatat` initialized `status`.
            let status = unsafe { status.assume_init() };
            if status.st_mode & libc::S_IFMT != libc::S_IFREG {
                return Err(Error::NotRegularFile {
                    path: destination.to_owned(),
                });
            }

            // SAFETY: the arguments remain valid for the duration of the call.
            let descriptor = unsafe {
                libc::openat(
                    self.file.as_raw_fd(),
                    file_name.as_ptr(),
                    libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
                )
            };
            if descriptor == -1 {
                let source = io::Error::last_os_error();
                if source.raw_os_error() == Some(libc::ELOOP) {
                    return Err(Error::NotRegularFile {
                        path: destination.to_owned(),
                    });
                }
                return Err(Error::io(Operation::Open, destination, source));
            }
            // SAFETY: `openat` returned a new owned descriptor.
            let file = unsafe { File::from_raw_fd(descriptor) };
            decode(file, destination)
        }

        #[cfg(not(unix))]
        {
            let path = self.path.join(file_name);
            let metadata = fs::symlink_metadata(&path)
                .map_err(|source| Error::io(Operation::Inspect, destination, source))?;
            if !metadata.file_type().is_file() {
                return Err(Error::NotRegularFile {
                    path: destination.to_owned(),
                });
            }
            let file = OpenOptions::new()
                .read(true)
                .open(path)
                .map_err(|source| Error::io(Operation::Open, destination, source))?;
            decode(file, destination)
        }
    }

    fn create_new(&self, file_name: &OsStr) -> io::Result<File> {
        #[cfg(unix)]
        {
            let file_name = unix_name(file_name)?;
            // SAFETY: the arguments remain valid for the duration of the call.
            let descriptor = unsafe {
                libc::openat(
                    self.file.as_raw_fd(),
                    file_name.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_CLOEXEC
                        | libc::O_NOFOLLOW,
                    0o600,
                )
            };
            if descriptor == -1 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `openat` returned a new owned descriptor.
            Ok(unsafe { File::from_raw_fd(descriptor) })
        }

        #[cfg(not(unix))]
        {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(self.path.join(file_name))
        }
    }

    fn install(&self, temporary_name: &OsStr, destination_name: &OsStr) -> io::Result<()> {
        #[cfg(unix)]
        {
            let temporary_name = unix_name(temporary_name)?;
            let destination_name = unix_name(destination_name)?;
            // SAFETY: both names are NUL-terminated and the directory
            // descriptor stays live across the call.
            let result = unsafe {
                libc::linkat(
                    self.file.as_raw_fd(),
                    temporary_name.as_ptr(),
                    self.file.as_raw_fd(),
                    destination_name.as_ptr(),
                    0,
                )
            };
            if result == -1 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }

        #[cfg(not(unix))]
        {
            fs::hard_link(
                self.path.join(temporary_name),
                self.path.join(destination_name),
            )
        }
    }

    fn remove(&self, file_name: &OsStr) -> io::Result<()> {
        #[cfg(unix)]
        {
            let file_name = unix_name(file_name)?;
            // SAFETY: `file_name` is NUL-terminated and the directory
            // descriptor stays live across the call.
            let result = unsafe { libc::unlinkat(self.file.as_raw_fd(), file_name.as_ptr(), 0) };
            if result == -1 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }

        #[cfg(not(unix))]
        {
            fs::remove_file(self.path.join(file_name))
        }
    }

    /// Take an exclusive `flock` on the directory itself. It is held until
    /// this handle is dropped and covers every conversion in the directory,
    /// not one key file.
    #[cfg(unix)]
    fn lock_exclusive(&self) -> io::Result<()> {
        loop {
            // SAFETY: `self.file` owns a live directory descriptor.
            if unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_EX) } == 0 {
                return Ok(());
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    /// The device and inode a name refers to, without following a symlink,
    /// or `None` when the name does not exist.
    #[cfg(unix)]
    fn file_identity(&self, file_name: &OsStr) -> io::Result<Option<(u64, u64)>> {
        let file_name = unix_name(file_name)?;
        let mut status = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `file_name` is NUL-terminated, `status` points to writable
        // storage, and `self.file` owns a live directory descriptor.
        let result = unsafe {
            libc::fstatat(
                self.file.as_raw_fd(),
                file_name.as_ptr(),
                status.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if result == -1 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(error);
        }
        // SAFETY: a successful `fstatat` initialized `status`.
        let status = unsafe { status.assume_init() };
        #[allow(clippy::unnecessary_cast)]
        Ok(Some((status.st_dev as u64, status.st_ino as u64)))
    }

    /// Open an existing name for appending, without following a symlink.
    #[cfg(unix)]
    fn open_append(&self, file_name: &OsStr) -> io::Result<File> {
        let file_name = unix_name(file_name)?;
        // SAFETY: the arguments remain valid for the duration of the call.
        let descriptor = unsafe {
            libc::openat(
                self.file.as_raw_fd(),
                file_name.as_ptr(),
                libc::O_WRONLY
                    | libc::O_APPEND
                    | libc::O_CLOEXEC
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK,
            )
        };
        if descriptor == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `openat` returned a new owned descriptor.
        Ok(unsafe { File::from_raw_fd(descriptor) })
    }

    /// Atomically replace `to` with `from`.
    #[cfg(unix)]
    fn rename(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        let from = unix_name(from)?;
        let to = unix_name(to)?;
        // SAFETY: both names are NUL-terminated and the directory descriptor
        // stays live across the call.
        let result = unsafe {
            libc::renameat(
                self.file.as_raw_fd(),
                from.as_ptr(),
                self.file.as_raw_fd(),
                to.as_ptr(),
            )
        };
        if result == -1 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn sync(&self) -> io::Result<()> {
        #[cfg(unix)]
        {
            self.file.sync_all()
        }

        #[cfg(not(unix))]
        {
            File::open(&self.path)?.sync_all()
        }
    }
}

#[cfg(unix)]
fn unix_name(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "file name contains NUL"))
}

fn destination_parts(path: &Path) -> Result<(&Path, &OsStr), Error> {
    let Some(file_name) = path.file_name() else {
        return Err(Error::InvalidPath {
            path: path.to_owned(),
        });
    };
    #[cfg(unix)]
    if file_name.as_bytes().contains(&0) {
        return Err(Error::InvalidPath {
            path: path.to_owned(),
        });
    }
    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    Ok((parent, file_name))
}

fn create_temporary<'a>(
    destination: &Path,
    parent: &'a ParentDirectory,
    file_name: &OsStr,
) -> Result<(File, TemporaryGuard<'a>), Error> {
    for _ in 0..TEMP_ATTEMPTS {
        let mut nonce = Zeroizing::new([0u8; TEMP_NONCE_LEN]);
        OsRng
            .try_fill_bytes(&mut nonce[..])
            .map_err(|source| Error::Entropy { source })?;
        let mut temporary_name = OsString::from(".");
        temporary_name.push(file_name);
        temporary_name.push(format!(".tmp.{}.", std::process::id()));
        temporary_name.push(hex::encode(&nonce[..]));

        match parent.create_new(&temporary_name) {
            Ok(file) => {
                let mut guard = TemporaryGuard::new(parent, temporary_name);
                #[cfg(unix)]
                if let Err(error) = prepare_private_temporary(&file, destination) {
                    drop(file);
                    let _ = guard.remove();
                    drop(guard);
                    let _ = parent.sync();
                    return Err(error);
                }
                return Ok((file, guard));
            }
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(Error::io(Operation::CreateTemporary, destination, source));
            }
        }
    }
    Err(Error::TemporaryNameExhausted {
        path: destination.to_owned(),
    })
}

#[cfg(unix)]
fn prepare_private_temporary(file: &File, destination: &Path) -> Result<(), Error> {
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|source| Error::io(Operation::SetPermissions, destination, source))?;
    platform_acl::normalize_private(file, destination)?;
    // FreeBSD installs a mode-equivalent trivial ACL; reapplying 0600 pins that
    // mode after normalization. On Darwin this is harmless and keeps the
    // post-normalization invariant uniform.
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|source| Error::io(Operation::SetPermissions, destination, source))?;
    platform_acl::ensure_private(file, destination)
}

fn cleanup_after_error<T>(
    original: Error,
    guard: TemporaryGuard<'_>,
    parent: &ParentDirectory,
    destination: &Path,
) -> Result<T, Error> {
    match cleanup_temporary(guard, parent, destination) {
        Ok(()) => Err(original),
        Err(cleanup) => Err(cleanup),
    }
}

fn cleanup_temporary(
    mut guard: TemporaryGuard<'_>,
    parent: &ParentDirectory,
    destination: &Path,
) -> Result<(), Error> {
    let removal = guard
        .remove()
        .map_err(|source| Error::io(Operation::RemoveTemporary, destination, source));

    // If the reported removal failed, let Drop retry while the same directory
    // handle is still live. Sync only after that retry so any successful
    // cleanup is itself durable.
    drop(guard);
    let sync = parent
        .sync()
        .map_err(|source| Error::io(Operation::SyncParent, destination, source));

    removal.and(sync)
}

fn encode_hex(seed: &[u8; 32], encoded: &mut [u8; ENCODED_SEED_LEN]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for (index, byte) in seed.iter().copied().enumerate() {
        encoded[index * 2] = DIGITS[usize::from(byte >> 4)];
        encoded[index * 2 + 1] = DIGITS[usize::from(byte & 0x0f)];
    }
}

struct TemporaryGuard<'a> {
    parent: &'a ParentDirectory,
    name: OsString,
    armed: bool,
}

impl<'a> TemporaryGuard<'a> {
    fn new(parent: &'a ParentDirectory, name: OsString) -> Self {
        Self {
            parent,
            name,
            armed: true,
        }
    }

    fn name(&self) -> &OsStr {
        &self.name
    }

    fn remove(&mut self) -> io::Result<()> {
        self.parent.remove(&self.name)?;
        self.armed = false;
        Ok(())
    }
}

impl Drop for TemporaryGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.parent.remove(&self.name);
        }
    }
}

// ---------------------------------------------------------------------------
// Typed key files (format v1)
// ---------------------------------------------------------------------------

/// Leading bytes of every typed key file; the format version follows them.
pub const TYPED_TAG_PREFIX: &str = "triblespace-signing-key-v";

/// Suffix of the legacy name kept by [`convert_ed25519_in_place`].
pub const CONVERT_LEGACY_SUFFIX: &str = ".legacy";

/// Suffix of the temporary typed name used by [`convert_ed25519_in_place`].
pub const CONVERT_TYPED_SUFFIX: &str = ".typed";

const TYPED_V1_VERSION: &[u8] = b"1";
const SCHEME_HEX_LEN: usize = 32;
const SECRET_LEN: usize = 32;
const SECRET_HEX_LEN: usize = 2 * SECRET_LEN;
const HANDLE_LEN: usize = 32;
const HANDLE_HEX_LEN: usize = 2 * HANDLE_LEN;
const TYPED_V1_LEN: usize = TYPED_TAG_PREFIX.len()
    + TYPED_V1_VERSION.len()
    + 1
    + SCHEME_HEX_LEN
    + 1
    + SECRET_HEX_LEN
    + 1
    + HANDLE_HEX_LEN;
/// Files longer than this are refused before they are read.
const MAX_KEY_FILE_LEN: u64 = 4096;

/// Whether this build can sign under `scheme`. Both supported schemes store a
/// 32-byte secret: the RFC 8032 Ed25519 private key, or the FIPS 204 ML-DSA-44
/// seed `ξ`.
fn is_supported_scheme(scheme: &RawId) -> bool {
    *scheme == SCHEME_ED25519.raw() || *scheme == SCHEME_ML_DSA_44.raw()
}

fn signer_from_secret(scheme: &RawId, secret: &[u8; SECRET_LEN]) -> Result<Signer, SigningFailed> {
    if *scheme == SCHEME_ED25519.raw() {
        Ok(Signer::Ed25519(SigningKey::from_bytes(secret)))
    } else if *scheme == SCHEME_ML_DSA_44.raw() {
        Signer::ml_dsa_44_from_seed(secret)
    } else {
        Err(SigningFailed)
    }
}

/// The identity of a signer: the BLAKE3 handle of its
/// [`SigningPublicKey`](crate::signing::SigningPublicKey) blob.
pub fn signer_handle(signer: &Signer) -> [u8; HANDLE_LEN] {
    signer.public_key().get_handle().raw
}

fn is_upper_hex(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'A'..=b'F'))
}

fn is_lower_hex(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn push_upper_hex(out: &mut Vec<u8>, bytes: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    for byte in bytes.iter().copied() {
        out.push(DIGITS[usize::from(byte >> 4)]);
        out.push(DIGITS[usize::from(byte & 0x0f)]);
    }
}

/// The one canonical v1 spelling of a key: the tag, the scheme id in
/// uppercase hex, the secret in lowercase hex and the handle in uppercase hex,
/// joined by `:` with no other bytes.
fn encode_typed_v1(
    scheme: &RawId,
    secret: &[u8; SECRET_LEN],
    handle: &[u8; HANDLE_LEN],
) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(TYPED_V1_LEN));
    out.extend_from_slice(TYPED_TAG_PREFIX.as_bytes());
    out.extend_from_slice(TYPED_V1_VERSION);
    out.push(b':');
    push_upper_hex(&mut out, scheme);
    out.push(b':');
    let mut secret_hex = Zeroizing::new([0u8; SECRET_HEX_LEN]);
    encode_hex(secret, &mut secret_hex);
    out.extend_from_slice(&secret_hex[..]);
    out.push(b':');
    push_upper_hex(&mut out, handle);
    debug_assert_eq!(out.len(), TYPED_V1_LEN);
    out
}

fn decode_typed(file: File, path: &Path) -> Result<Signer, Error> {
    parse_typed(&read_key_bytes(file, path)?, path)
}

/// A key file's bytes for the typed parser: the shared file checks, then a
/// zeroizing read bounded by [`MAX_KEY_FILE_LEN`].
fn read_key_bytes(file: File, path: &Path) -> Result<Zeroizing<Vec<u8>>, Error> {
    let length = check_private_file(&file, path)?;
    if length > MAX_KEY_FILE_LEN {
        return Err(Error::InvalidTypedFormat {
            path: path.to_owned(),
        });
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(length as usize + 1));
    file.take(MAX_KEY_FILE_LEN + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| Error::io(Operation::Read, path, source))?;
    Ok(bytes)
}

/// [`load_any`]: one read, classified by the validated format. Only what
/// [`parse_typed`] recognises as the exact untyped shape is decoded as a
/// legacy seed, from the same bytes.
fn decode_any(file: File, path: &Path) -> Result<LoadedKey, Error> {
    let bytes = read_key_bytes(file, path)?;
    match parse_typed(&bytes, path) {
        Ok(signer) => Ok(LoadedKey::Typed(signer)),
        Err(Error::LegacyUntyped { .. }) => {
            let mut seed = Zeroizing::new([0u8; 32]);
            hex::decode_to_slice(&bytes[..], &mut seed[..]).map_err(|_| Error::InvalidFormat {
                path: path.to_owned(),
            })?;
            Ok(LoadedKey::Legacy(SigningKey::from_bytes(&seed)))
        }
        Err(error) => Err(error),
    }
}

fn parse_typed(bytes: &[u8], path: &Path) -> Result<Signer, Error> {
    let invalid = || Error::InvalidTypedFormat {
        path: path.to_owned(),
    };

    // An untyped legacy file is recognised by its exact shape, never loaded.
    if bytes.len() == ENCODED_SEED_LEN && bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err(Error::LegacyUntyped {
            path: path.to_owned(),
        });
    }

    let rest = bytes
        .strip_prefix(TYPED_TAG_PREFIX.as_bytes())
        .ok_or_else(invalid)?;
    let version_end = rest
        .iter()
        .position(|&byte| byte == b':')
        .unwrap_or(rest.len());
    let version = &rest[..version_end];
    if version != TYPED_V1_VERSION {
        if !version.is_empty() && version.iter().all(u8::is_ascii_alphanumeric) {
            return Err(Error::UnsupportedVersion {
                path: path.to_owned(),
            });
        }
        return Err(invalid());
    }

    // v1: ":" scheme ":" secret ":" handle
    let fields = &rest[version_end..];
    let scheme_hex = fields
        .strip_prefix(b":")
        .and_then(|fields| fields.get(..SCHEME_HEX_LEN))
        .ok_or_else(invalid)?;
    if !is_upper_hex(scheme_hex) {
        return Err(invalid());
    }
    let mut scheme: RawId = [0; SCHEME_HEX_LEN / 2];
    hex::decode_to_slice(scheme_hex, &mut scheme).map_err(|_| invalid())?;
    if !is_supported_scheme(&scheme) {
        return Err(Error::UnsupportedScheme {
            path: path.to_owned(),
            scheme,
        });
    }

    if bytes.len() != TYPED_V1_LEN {
        return Err(invalid());
    }
    let secret_start = TYPED_TAG_PREFIX.len() + TYPED_V1_VERSION.len() + 1 + SCHEME_HEX_LEN + 1;
    let handle_start = secret_start + SECRET_HEX_LEN + 1;
    if bytes[secret_start - 1] != b':' || bytes[handle_start - 1] != b':' {
        return Err(invalid());
    }
    let secret_hex = &bytes[secret_start..secret_start + SECRET_HEX_LEN];
    let handle_hex = &bytes[handle_start..];
    if !is_lower_hex(secret_hex) || !is_upper_hex(handle_hex) {
        return Err(invalid());
    }
    let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
    hex::decode_to_slice(secret_hex, &mut secret[..]).map_err(|_| invalid())?;
    let mut handle = [0u8; HANDLE_LEN];
    hex::decode_to_slice(handle_hex, &mut handle).map_err(|_| invalid())?;

    let signer = signer_from_secret(&scheme, &secret).map_err(|_| Error::KeyDerivation {
        path: path.to_owned(),
    })?;
    drop(secret);
    if signer_handle(&signer) != handle {
        return Err(Error::HandleMismatch {
            path: path.to_owned(),
        });
    }
    Ok(signer)
}

/// Load an existing typed key file.
///
/// The file checks are those of [`load_existing`]: a regular file, opened
/// without following symlinks, with no group or world permission and no
/// nontrivial ACL. The content must be the one canonical spelling of a known
/// format version and scheme, and its handle field must equal the handle of
/// the key it holds. An untyped legacy file is refused with
/// [`Error::LegacyUntyped`]; no scheme is ever inferred from a length.
pub fn load_typed(path: &Path) -> Result<Signer, Error> {
    let (parent_path, file_name) = destination_parts(path)?;
    let parent = ParentDirectory::open(parent_path, path)?;
    parent.load_with(file_name, path, decode_typed)
}

/// A key file loaded by its validated format ([`load_any`]).
pub enum LoadedKey {
    /// An untyped legacy file: exactly 64 hexadecimal characters of an
    /// Ed25519 seed, what [`load_existing`] reads.
    Legacy(SigningKey),
    /// A typed file of any supported scheme with its handle checked, what
    /// [`load_typed`] reads. That includes a typed Ed25519 file: which typed
    /// schemes an operation accepts is the caller's decision.
    Typed(Signer),
}

/// Load an existing key file of either encoding with one open and one read.
///
/// The file checks are those of [`load_existing`] and [`load_typed`], on the
/// same anchored open. The bytes are classified by the typed parser: a typed
/// file is [`LoadedKey::Typed`], and only the exact untyped shape
/// ([`Error::LegacyUntyped`]) is decoded as [`LoadedKey::Legacy`]. Nothing is
/// inferred from a length alone, and nothing else falls back to legacy.
pub fn load_any(path: &Path) -> Result<LoadedKey, Error> {
    let (parent_path, file_name) = destination_parts(path)?;
    let parent = ParentDirectory::open(parent_path, path)?;
    parent.load_with(file_name, path, decode_any)
}

/// [`load_typed`], refusing a key whose handle is not `expected`.
pub fn load_typed_expecting(path: &Path, expected: &[u8; HANDLE_LEN]) -> Result<Signer, Error> {
    let signer = load_typed(path)?;
    let found = signer_handle(&signer);
    if found != *expected {
        return Err(Error::UnexpectedHandle {
            path: path.to_owned(),
            expected: *expected,
            found,
        });
    }
    Ok(signer)
}

fn expect_scheme(signer: Signer, scheme: Id, path: &Path) -> Result<Signer, Error> {
    if signer.scheme() == scheme {
        Ok(signer)
    } else {
        Err(Error::SchemeMismatch {
            path: path.to_owned(),
            expected: scheme.raw(),
            found: signer.scheme().raw(),
        })
    }
}

/// Explicitly initialize a typed key file of `scheme`, or load its valid
/// winner.
///
/// Durability is that of [`init`]: one parent handle for every child
/// operation, a same-directory `O_EXCL | O_NOFOLLOW` mode-0600 temporary file
/// stripped of an inherited ACL, synced before a no-replace hard-link install,
/// then the temporary name removed and the parent synced. Concurrent
/// initializers race only at the link; a loser loads the winner.
///
/// Unlike [`init`], an existing file is returned only if it is typed and of
/// `scheme`. A legacy file is [`Error::LegacyUntyped`] and a typed file of
/// another scheme is [`Error::SchemeMismatch`]; both are left untouched.
pub fn init_typed(path: &Path, scheme: Id) -> Result<Signer, Error> {
    init_typed_with_hook(path, scheme, |_| {})
}

fn init_typed_with_hook<F>(path: &Path, scheme: Id, before_install: F) -> Result<Signer, Error>
where
    F: FnOnce(&OsStr),
{
    let (parent_path, file_name) = destination_parts(path)?;
    if !is_supported_scheme(&scheme.raw()) {
        return Err(Error::UnsupportedScheme {
            path: path.to_owned(),
            scheme: scheme.raw(),
        });
    }
    let parent = ParentDirectory::open(parent_path, path)?;

    match parent.load_with(file_name, path, decode_typed) {
        Ok(signer) => {
            parent
                .sync()
                .map_err(|source| Error::io(Operation::SyncParent, path, source))?;
            return expect_scheme(signer, scheme, path);
        }
        Err(error) if error.is_not_found() => {}
        Err(error) => return Err(error),
    }

    let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
    OsRng
        .try_fill_bytes(&mut secret[..])
        .map_err(|source| Error::Entropy { source })?;
    let encoded = encode_secret(&scheme.raw(), &secret, path)?;
    drop(secret);

    write_new_file(path, &parent, file_name, &encoded, before_install)?;
    drop(encoded);

    let signer = parent.load_with(file_name, path, decode_typed)?;
    expect_scheme(signer, scheme, path)
}

fn encode_secret(
    scheme: &RawId,
    secret: &[u8; SECRET_LEN],
    path: &Path,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let signer = signer_from_secret(scheme, secret).map_err(|_| Error::KeyDerivation {
        path: path.to_owned(),
    })?;
    Ok(encode_typed_v1(scheme, secret, &signer_handle(&signer)))
}

/// Write `contents` to a new name in `parent` the way [`init`] does: private
/// temporary, sync, no-replace link, remove the temporary, sync the parent.
/// An existing destination is left as it is; the caller reloads it.
fn write_new_file<F>(
    path: &Path,
    parent: &ParentDirectory,
    file_name: &OsStr,
    contents: &[u8],
    before_install: F,
) -> Result<(), Error>
where
    F: FnOnce(&OsStr),
{
    let (mut temporary, guard) = create_temporary(path, parent, file_name)?;
    if let Err(source) = temporary.write_all(contents) {
        drop(temporary);
        return cleanup_after_error(
            Error::io(Operation::WriteTemporary, path, source),
            guard,
            parent,
            path,
        );
    }
    if let Err(source) = temporary.sync_all() {
        drop(temporary);
        return cleanup_after_error(
            Error::io(Operation::SyncTemporary, path, source),
            guard,
            parent,
            path,
        );
    }
    drop(temporary);

    before_install(guard.name());

    match parent.install(guard.name(), file_name) {
        Ok(()) => {}
        Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {}
        Err(source) => {
            return cleanup_after_error(
                Error::io(Operation::Install, path, source),
                guard,
                parent,
                path,
            );
        }
    }
    cleanup_temporary(guard, parent, path)
}

/// What one name holds, read with the private-file checks.
enum Held {
    Absent,
    Legacy(SigningKey),
    Typed(Signer),
}

fn classify(parent: &ParentDirectory, name: &OsStr, path: &Path) -> Result<Held, Error> {
    match parent.load_with(name, path, decode_typed) {
        Ok(signer) => Ok(Held::Typed(signer)),
        Err(error) if error.is_not_found() => Ok(Held::Absent),
        Err(Error::LegacyUntyped { .. }) => parent.load_existing(name, path).map(Held::Legacy),
        Err(error) => Err(error),
    }
}

/// The bytes of a private key file, after the file checks of the loaders.
fn read_private_bytes(mut file: File, path: &Path) -> Result<Zeroizing<Vec<u8>>, Error> {
    let length = check_private_file(&file, path)?;
    if length > MAX_KEY_FILE_LEN {
        return Err(Error::InvalidTypedFormat {
            path: path.to_owned(),
        });
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(length as usize));
    file.read_to_end(&mut bytes)
        .map_err(|source| Error::io(Operation::Read, path, source))?;
    Ok(bytes)
}

/// Convert an Ed25519 key file that stays in use to the typed encoding, in
/// place, keeping its key material and so its identity.
///
/// With P = `path`, L = P + [`CONVERT_LEGACY_SUFFIX`] and
/// T = P + [`CONVERT_TYPED_SUFFIX`]: link P to L (no replace) and sync, write
/// T like [`init_typed`], then atomically rename T over P and sync. P holds the
/// key at every point, so an ordinary [`init`] or [`init_typed`] racing a
/// conversion loads it and never installs another identity. L is P's original
/// file, the same inode, and is left in place. Nothing is ever unlinked.
///
/// Conversions are serialized by an exclusive `flock` on the parent
/// directory, which covers every conversion in that directory. Under it every
/// name is read before the first change: L must be absent or P's own file, T
/// absent or exactly the canonical typed file of P's key (with the private
/// file checks), and T may exist only beside L. Anything else is
/// [`Error::ConversionConflict`] and nothing is changed. A missing P is a
/// not-found error, whatever else exists. Calling this again resumes an
/// interrupted conversion.
///
/// A P that already holds a typed Ed25519 key is a no-op,
/// [`Conversion::AlreadyTyped`], which reports what L holds. Every success
/// syncs the parent before it returns, so a retry after a rename whose sync
/// was lost still makes it durable. The rename replaces P only after P and L
/// are seen to be one file; a process that replaces P by other means in
/// between, outside these locks and links, is not covered.
///
/// After the conversion an old binary can no longer load P, so convert only
/// once the new build is installed. Unix only.
pub fn convert_ed25519_in_place(path: &Path) -> Result<Conversion, Error> {
    match convert_with_hook(path, |_| ControlFlow::Continue(()))? {
        Some(conversion) => Ok(conversion),
        None => unreachable!("an uninterrupted conversion always finishes or fails"),
    }
}

/// A point in an in-place conversion where a test hook runs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    /// PATH.legacy has been linked to the key path's file and synced.
    BackedUp,
    /// PATH.typed has been written and synced.
    Staged,
    /// The parent directory is about to be synced before a success is
    /// reported. A `Break` here stands for a failed sync.
    Syncing,
}

/// What [`convert_ed25519_in_place`] found or did.
pub enum Conversion {
    /// The path held an untyped Ed25519 key. It now holds the typed encoding
    /// of the same key, and PATH.legacy is the original file.
    Converted(Signer),
    /// The path already held a typed Ed25519 key. Nothing was changed.
    AlreadyTyped {
        signer: Signer,
        /// What PATH.legacy holds, as found.
        legacy: LegacyBackup,
    },
}

impl Conversion {
    /// The key the path holds after the call.
    pub fn signer(&self) -> &Signer {
        match self {
            Self::Converted(signer) | Self::AlreadyTyped { signer, .. } => signer,
        }
    }
}

/// What PATH.legacy holds beside an already-typed key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LegacyBackup {
    /// No PATH.legacy.
    Absent,
    /// An untyped Ed25519 key of the same identity. Identity alone does not
    /// show it is the byte-for-byte original or that this call kept it.
    MatchingLegacyKey,
    /// Something else: another identity, a typed file, or no key at all.
    Other,
}

#[cfg(not(unix))]
fn convert_with_hook<F>(path: &Path, _hook: F) -> Result<Option<Conversion>, Error>
where
    F: FnMut(Step) -> ControlFlow<()>,
{
    Err(Error::io(
        Operation::Lock,
        path,
        io::Error::new(
            io::ErrorKind::Unsupported,
            "in-place key conversion is implemented for Unix only",
        ),
    ))
}

#[cfg(unix)]
fn convert_with_hook<F>(path: &Path, mut hook: F) -> Result<Option<Conversion>, Error>
where
    F: FnMut(Step) -> ControlFlow<()>,
{
    let (parent_path, p_name) = destination_parts(path)?;
    let parent = ParentDirectory::open(parent_path, path)?;
    let mut l_name = p_name.to_owned();
    l_name.push(CONVERT_LEGACY_SUFFIX);
    let mut t_name = p_name.to_owned();
    t_name.push(CONVERT_TYPED_SUFFIX);
    let l_path = parent_path.join(&l_name);
    let t_path = parent_path.join(&t_name);
    let conflict = |path: &Path| Error::ConversionConflict {
        path: path.to_owned(),
    };
    let identity = |name: &OsStr, path: &Path| {
        parent
            .file_identity(name)
            .map_err(|source| Error::io(Operation::Inspect, path, source))
    };
    let sync_before_success = |hook: &mut F| {
        if hook(Step::Syncing).is_break() {
            return Err(Error::io(
                Operation::SyncParent,
                path,
                io::Error::other("injected parent sync failure"),
            ));
        }
        parent
            .sync()
            .map_err(|source| Error::io(Operation::SyncParent, path, source))
    };

    // One conversion per directory at a time; held until `parent` drops.
    parent
        .lock_exclusive()
        .map_err(|source| Error::io(Operation::Lock, path, source))?;

    // Read every name before the first change.
    let key = match classify(&parent, p_name, path)? {
        Held::Absent => {
            return Err(Error::io(
                Operation::Inspect,
                path,
                io::Error::from(io::ErrorKind::NotFound),
            ));
        }
        Held::Typed(signer) => {
            if signer.scheme() != SCHEME_ED25519 {
                return Err(conflict(path));
            }
            if identity(&t_name, &t_path)?.is_some() {
                return Err(conflict(&t_path));
            }
            let legacy = match classify(&parent, &l_name, &l_path) {
                Ok(Held::Absent) => LegacyBackup::Absent,
                Ok(Held::Legacy(key))
                    if signer_handle(&Signer::Ed25519(key.clone())) == signer_handle(&signer) =>
                {
                    LegacyBackup::MatchingLegacyKey
                }
                Ok(_) => LegacyBackup::Other,
                Err(error @ Error::Io { .. }) => return Err(error),
                Err(_) => LegacyBackup::Other,
            };
            sync_before_success(&mut hook)?;
            return Ok(Some(Conversion::AlreadyTyped { signer, legacy }));
        }
        Held::Legacy(key) => key,
    };
    let secret = Zeroizing::new(key.to_bytes());
    let staged = encode_secret(&SCHEME_ED25519.raw(), &secret, &t_path)?;
    drop(secret);
    let check_staged = || -> Result<(), Error> {
        let bytes = parent.load_with(&t_name, &t_path, read_private_bytes)?;
        if bytes.as_slice() != staged.as_slice() {
            return Err(conflict(&t_path));
        }
        Ok(())
    };

    let original = identity(p_name, path)?.ok_or_else(|| conflict(path))?;
    let backed_up = match identity(&l_name, &l_path)? {
        None => false,
        Some(found) if found == original => true,
        Some(_) => return Err(conflict(&l_path)),
    };
    let t_present = identity(&t_name, &t_path)?.is_some();
    if t_present {
        if !backed_up {
            return Err(conflict(&t_path));
        }
        check_staged()?;
    }

    if !backed_up {
        match parent.install(p_name, &l_name) {
            Ok(()) => {}
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {
                return Err(conflict(&l_path));
            }
            Err(source) => return Err(Error::io(Operation::Install, &l_path, source)),
        }
        parent
            .sync()
            .map_err(|source| Error::io(Operation::SyncParent, &l_path, source))?;
        if hook(Step::BackedUp).is_break() {
            return Ok(None);
        }
    }
    if !t_present {
        write_new_file(&t_path, &parent, &t_name, &staged, |_| {})?;
        check_staged()?;
        if hook(Step::Staged).is_break() {
            return Ok(None);
        }
    }

    // Replace P only while P and L are still one file.
    if identity(p_name, path)? != Some(original) {
        return Err(conflict(path));
    }
    if identity(&l_name, &l_path)? != Some(original) {
        return Err(conflict(&l_path));
    }
    parent
        .rename(&t_name, p_name)
        .map_err(|source| Error::io(Operation::Rename, path, source))?;
    sync_before_success(&mut hook)?;

    let signer = parent.load_with(p_name, path, decode_typed)?;
    if signer_handle(&signer) != signer_handle(&Signer::Ed25519(key)) {
        return Err(conflict(path));
    }
    Ok(Some(Conversion::Converted(signer)))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::{Arc, Barrier, Mutex};
    use std::thread;

    #[cfg(target_os = "macos")]
    use std::process::Command;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvRestore(Option<OsString>);

    impl Drop for EnvRestore {
        fn drop(&mut self) {
            match self.0.take() {
                Some(value) => env::set_var(KEY_PATH_ENV, value),
                None => env::remove_var(KEY_PATH_ENV),
            }
        }
    }

    fn private_write(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        #[cfg(unix)]
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[cfg(target_os = "macos")]
    fn add_darwin_acl(path: &Path, entry: &str) {
        let status = Command::new("/bin/chmod")
            .arg("+a")
            .arg(entry)
            .arg(path)
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn path_resolution_is_explicit_then_environment_then_lexical_parent() {
        let _lock = ENV_LOCK.lock().unwrap();
        let restore = EnvRestore(env::var_os(KEY_PATH_ENV));
        env::set_var(KEY_PATH_ENV, "from-env.key");

        let pile = Path::new("some/lexical/pile.db");
        assert_eq!(
            resolve_path(Some(Path::new("explicit.key")), pile),
            PathBuf::from("explicit.key")
        );
        assert_eq!(resolve_path(None, pile), PathBuf::from("from-env.key"));

        env::remove_var(KEY_PATH_ENV);
        assert_eq!(
            resolve_path(None, pile),
            PathBuf::from("some/lexical/self.key")
        );
        drop(restore);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_pile_parent_is_not_canonicalized() {
        use std::os::unix::fs::symlink;

        let _lock = ENV_LOCK.lock().unwrap();
        let restore = EnvRestore(env::var_os(KEY_PATH_ENV));
        env::remove_var(KEY_PATH_ENV);
        let directory = tempfile::tempdir().unwrap();
        let real = directory.path().join("real");
        let lexical = directory.path().join("lexical");
        fs::create_dir(&real).unwrap();
        symlink(&real, &lexical).unwrap();

        let pile = lexical.join("data.pile");
        assert_eq!(resolve_path(None, &pile), lexical.join("self.key"));
        drop(restore);
    }

    #[test]
    fn strict_load_accepts_exact_hex_and_rejects_invalid_formats() {
        let directory = tempfile::tempdir().unwrap();
        let valid = directory.path().join("valid.key");
        private_write(
            &valid,
            b"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        );
        assert_eq!(
            load_existing(&valid).unwrap().to_bytes(),
            [
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, 30, 31,
            ]
        );

        for (name, contents) in [
            ("short.key", b"00".as_slice()),
            (
                "newline.key",
                b"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n".as_slice(),
            ),
            (
                "nonhex.key",
                b"g00102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".as_slice(),
            ),
        ] {
            let path = directory.path().join(name);
            private_write(&path, contents);
            assert!(matches!(
                load_existing(&path),
                Err(Error::InvalidFormat { .. })
            ));
        }
    }

    #[test]
    fn strict_load_rejects_non_regular_paths() {
        let directory = tempfile::tempdir().unwrap();
        assert!(matches!(
            load_existing(directory.path()),
            Err(Error::NotRegularFile { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn strict_load_rejects_symlinks_and_group_or_world_permissions() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let key = directory.path().join("key");
        private_write(
            &key,
            b"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        );
        fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(matches!(
            load_existing(&key),
            Err(Error::InsecurePermissions { mode: 0o640, .. })
        ));

        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let link = directory.path().join("link");
        symlink(&key, &link).unwrap();
        assert!(matches!(
            load_existing(&link),
            Err(Error::NotRegularFile { .. })
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn strict_load_rejects_extended_access_control_lists() {
        let directory = tempfile::tempdir().unwrap();
        let key = directory.path().join("key");
        private_write(
            &key,
            b"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        );
        add_darwin_acl(&key, "everyone allow read");

        assert_eq!(
            fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(matches!(
            load_existing(&key),
            Err(Error::InsecureAccessControlList { .. })
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn explicit_init_removes_an_inherited_access_control_list() {
        let directory = tempfile::tempdir().unwrap();
        add_darwin_acl(directory.path(), "everyone allow read,file_inherit");

        // Prove the fixture really gives a mode-0600 child an access-granting
        // ACL. Darwin preserves this inherited entry across chmod(0600).
        let inherited = directory.path().join("inherited");
        private_write(
            &inherited,
            b"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        );
        assert!(matches!(
            load_existing(&inherited),
            Err(Error::InsecureAccessControlList { .. })
        ));
        fs::remove_file(inherited).unwrap();

        let path = directory.path().join("new.key");
        let initialized = init(&path).unwrap();
        assert_eq!(
            load_existing(&path).unwrap().to_bytes(),
            initialized.to_bytes()
        );
    }

    #[cfg(unix)]
    #[test]
    fn explicit_init_creates_mode_0600_and_roundtrips() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("new.key");
        let initialized = init(&path).unwrap();
        let metadata = fs::metadata(&path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(metadata.len(), ENCODED_SEED_LEN as u64);
        assert_eq!(
            load_existing(&path).unwrap().to_bytes(),
            initialized.to_bytes()
        );
        assert_eq!(
            fs::read_dir(directory.path())
                .unwrap()
                .filter_map(Result::ok)
                .count(),
            1
        );
    }

    #[cfg(unix)]
    #[test]
    fn init_keeps_one_parent_when_lexical_symlink_is_retargeted() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let original = directory.path().join("original");
        let redirected = directory.path().join("redirected");
        let lexical = directory.path().join("lexical");
        fs::create_dir(&original).unwrap();
        fs::create_dir(&redirected).unwrap();
        symlink(&original, &lexical).unwrap();

        let lexical_key = lexical.join("retargeted.key");
        let initialized = init_with_hook(&lexical_key, |_| {
            fs::remove_file(&lexical).unwrap();
            symlink(&redirected, &lexical).unwrap();
        })
        .unwrap();

        let original_key = original.join("retargeted.key");
        assert_eq!(
            initialized.to_bytes(),
            load_existing(&original_key).unwrap().to_bytes()
        );
        assert!(!redirected.join("retargeted.key").exists());
        assert!(!lexical_key.exists());

        for parent in [&original, &redirected] {
            assert!(fs::read_dir(parent).unwrap().all(|entry| {
                !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".tmp.")
            }));
        }
    }

    #[test]
    fn init_does_not_clobber_an_existing_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("existing.key");
        let contents = b"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        private_write(&path, contents);
        let before = fs::read(&path).unwrap();

        let key = init(&path).unwrap();
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(key.to_bytes(), load_existing(&path).unwrap().to_bytes());

        private_write(&path, b"invalid");
        assert!(matches!(init(&path), Err(Error::InvalidFormat { .. })));
        assert_eq!(fs::read(&path).unwrap(), b"invalid");
    }

    #[test]
    fn concurrent_initializers_load_one_winner() {
        const THREADS: usize = 8;
        let directory = tempfile::tempdir().unwrap();
        let path = Arc::new(directory.path().join("raced.key"));
        let barrier = Arc::new(Barrier::new(THREADS));
        let mut workers = Vec::new();
        for _ in 0..THREADS {
            let path = Arc::clone(&path);
            let barrier = Arc::clone(&barrier);
            workers.push(thread::spawn(move || {
                barrier.wait();
                init(&path).unwrap().to_bytes()
            }));
        }

        let winners: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();
        assert!(winners.iter().all(|key| key == &winners[0]));
        assert_eq!(load_existing(&path).unwrap().to_bytes(), winners[0]);
        assert_eq!(
            fs::read_dir(directory.path())
                .unwrap()
                .filter_map(Result::ok)
                .count(),
            1
        );
    }

    #[test]
    fn ordinary_load_never_creates_a_missing_key() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("missing.key");
        assert!(matches!(
            load_existing(&path),
            Err(Error::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound
        ));
        assert!(!path.exists());
    }

    // ---- typed key files (design r3 §1, §2.1, §2.5; witnesses W4, W5, W14) ----

    use crate::signing::SCHEME_MAYO_TWO_ROUND3;

    /// The public test seed of the core fixture `keyed_commit_ml_dsa_44.txt`.
    const FIXTURE_SEED: [u8; 32] = [9; 32];
    const FIXTURE: &str = include_str!("signing/keyed_commit_ml_dsa_44.txt");
    /// Design §1.2, written out by hand from the fixture.
    const WORKED_EXAMPLE: &str = "triblespace-signing-key-v1:4F17CEBE3E215C5FF276FBA80CD2EAC2:0909090909090909090909090909090909090909090909090909090909090909:E55608373EF8AF1BDDD9967ED9B2C8059AEBEFBBD3F73D12B64216EF789BF7CE";
    const LEGACY_HEX: &[u8; 64] =
        b"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    fn fixture_field(name: &str) -> String {
        FIXTURE
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
            .unwrap()
            .to_owned()
    }

    fn typed_bytes(scheme: Id, secret: &[u8; 32]) -> Vec<u8> {
        encode_secret(&scheme.raw(), secret, Path::new("test"))
            .unwrap()
            .to_vec()
    }

    fn handle_of(signer: &Signer) -> String {
        hex::encode_upper(signer_handle(signer))
    }

    fn names(directory: &Path) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn worked_example_is_the_one_canonical_spelling_of_the_fixture_key() {
        let encoded = typed_bytes(SCHEME_ML_DSA_44, &FIXTURE_SEED);
        assert_eq!(encoded.len(), 189);
        assert_eq!(std::str::from_utf8(&encoded).unwrap(), WORKED_EXAMPLE);

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("example.key");
        private_write(&path, WORKED_EXAMPLE.as_bytes());
        let signer = load_typed(&path).unwrap();
        assert_eq!(signer.scheme(), SCHEME_ML_DSA_44);
        assert_eq!(handle_of(&signer), fixture_field("key_handle"));
        assert_eq!(
            hex::encode_upper(signer.public_key().bytes.as_ref()),
            fixture_field("key_blob")
        );
    }

    #[cfg(unix)]
    #[test]
    fn typed_init_writes_a_private_canonical_file_for_each_scheme() {
        for (scheme, scheme_hex) in [
            (SCHEME_ED25519, "256722573DE22BDD66058A08559F39FD"),
            (SCHEME_ML_DSA_44, "4F17CEBE3E215C5FF276FBA80CD2EAC2"),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("self.key");
            let signer = init_typed(&path, scheme).unwrap();
            assert_eq!(signer.scheme(), scheme);

            let metadata = fs::metadata(&path).unwrap();
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
            let bytes = fs::read(&path).unwrap();
            assert_eq!(bytes.len(), 189);
            let text = std::str::from_utf8(&bytes).unwrap();
            let fields: Vec<_> = text.split(':').collect();
            assert_eq!(fields.len(), 4);
            assert_eq!(fields[0], "triblespace-signing-key-v1");
            assert_eq!(fields[1], scheme_hex);
            assert!(is_lower_hex(fields[2].as_bytes()) && fields[2].len() == 64);
            assert_eq!(fields[3], handle_of(&signer));

            assert_eq!(handle_of(&load_typed(&path).unwrap()), handle_of(&signer));
            assert_eq!(names(directory.path()), vec!["self.key".to_owned()]);
        }
    }

    #[test]
    fn typed_loader_refuses_an_untyped_legacy_file_and_the_legacy_loader_still_reads_it() {
        let directory = tempfile::tempdir().unwrap();
        for (name, contents) in [
            ("lower.key", LEGACY_HEX.to_vec()),
            ("upper.key", LEGACY_HEX.to_ascii_uppercase()),
        ] {
            let path = directory.path().join(name);
            private_write(&path, &contents);
            assert!(matches!(
                load_typed(&path),
                Err(Error::LegacyUntyped { .. })
            ));
            assert_eq!(load_existing(&path).unwrap().to_bytes()[1], 1);
            assert_eq!(fs::read(&path).unwrap(), contents);
        }
    }

    #[test]
    fn the_legacy_loader_refuses_a_typed_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("typed.key");
        private_write(&path, WORKED_EXAMPLE.as_bytes());
        assert!(matches!(
            load_existing(&path),
            Err(Error::InvalidFormat { .. })
        ));
    }

    #[test]
    fn a_flipped_secret_or_handle_bit_is_a_handle_mismatch() {
        let directory = tempfile::tempdir().unwrap();
        for scheme in [SCHEME_ED25519, SCHEME_ML_DSA_44] {
            let good = typed_bytes(scheme, &FIXTURE_SEED);
            // Byte 60 is the first secret digit ("0" -> "1" flips one seed bit).
            // Byte 188 is the last handle digit.
            for (offset, flipped) in [(60usize, b'1'), (188, b'0')] {
                let mut bytes = good.clone();
                assert_ne!(bytes[offset], flipped);
                bytes[offset] = flipped;
                let path = directory.path().join(format!("flip-{offset}.key"));
                private_write(&path, &bytes);
                assert!(
                    matches!(load_typed(&path), Err(Error::HandleMismatch { .. })),
                    "offset {offset}"
                );
            }
        }
    }

    #[test]
    fn unknown_versions_and_schemes_have_their_own_errors() {
        let directory = tempfile::tempdir().unwrap();
        let body = WORKED_EXAMPLE
            .strip_prefix("triblespace-signing-key-v1")
            .unwrap();
        for version in ["2", "10", "1a"] {
            let path = directory.path().join(format!("v{version}.key"));
            private_write(
                &path,
                format!("triblespace-signing-key-v{version}{body}").as_bytes(),
            );
            assert!(
                matches!(load_typed(&path), Err(Error::UnsupportedVersion { .. })),
                "version {version}"
            );
        }

        for scheme in [SCHEME_MAYO_TWO_ROUND3.raw(), [0xAB; 16]] {
            let text = WORKED_EXAMPLE.replace(
                "4F17CEBE3E215C5FF276FBA80CD2EAC2",
                &hex::encode_upper(scheme),
            );
            let path = directory.path().join("scheme.key");
            private_write(&path, text.as_bytes());
            assert!(matches!(
                load_typed(&path),
                Err(Error::UnsupportedScheme { scheme: found, .. }) if found == scheme
            ));
        }
    }

    #[test]
    fn only_the_canonical_spelling_loads() {
        let directory = tempfile::tempdir().unwrap();
        let scheme = "4F17CEBE3E215C5FF276FBA80CD2EAC2";
        let secret = "09".repeat(32);
        let handle = fixture_field("key_handle");
        let tag = "triblespace-signing-key-v1";
        let cases = [
            format!("{tag}:{}:{secret}:{handle}", scheme.to_lowercase()),
            format!("{tag}:{scheme}:{}:{handle}", "0A".repeat(32)),
            format!("{tag}:{scheme}:{secret}:{}", handle.to_lowercase()),
            format!("{tag}:{scheme}:{secret}:{handle}\n"),
            format!(" {tag}:{scheme}:{secret}:{handle}"),
            format!("{tag}:{scheme}:{secret}:{handle}:"),
            format!("{tag}:{scheme};{secret}:{handle}"),
            format!("{tag}:{scheme}:{secret}:{}", &handle[..63]),
            format!("{tag}:{scheme}:{secret}"),
            format!("{tag}:"),
            "triblespace-signing-key-v:".to_owned(),
            String::new(),
            "x".repeat(5000),
            format!("{tag}:{scheme}:{secret}:{handle}{}", "0".repeat(5000)),
        ];
        for (index, text) in cases.iter().enumerate() {
            let path = directory.path().join(format!("case-{index}.key"));
            private_write(&path, text.as_bytes());
            assert!(
                matches!(load_typed(&path), Err(Error::InvalidTypedFormat { .. })),
                "case {index}"
            );
        }
        // Control: the canonical spelling of the same key loads.
        let path = directory.path().join("canonical.key");
        private_write(&path, WORKED_EXAMPLE.as_bytes());
        assert_eq!(
            signer_handle(&load_typed(&path).unwrap()).to_vec(),
            hex::decode(handle).unwrap()
        );
    }

    #[cfg(unix)]
    #[test]
    fn typed_loader_keeps_the_file_checks() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let key = directory.path().join("key");
        private_write(&key, WORKED_EXAMPLE.as_bytes());
        for mode in [0o640, 0o604] {
            fs::set_permissions(&key, fs::Permissions::from_mode(mode)).unwrap();
            assert!(matches!(
                load_typed(&key),
                Err(Error::InsecurePermissions { mode: found, .. }) if found == mode
            ));
        }
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let link = directory.path().join("link");
        symlink(&key, &link).unwrap();
        assert!(matches!(
            load_typed(&link),
            Err(Error::NotRegularFile { .. })
        ));
        assert!(matches!(
            load_typed(directory.path()),
            Err(Error::NotRegularFile { .. })
        ));

        // The shape checks come after the file checks: a world-readable legacy
        // file is refused for its mode, not reported as legacy.
        let legacy = directory.path().join("legacy");
        private_write(&legacy, LEGACY_HEX);
        fs::set_permissions(&legacy, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            load_typed(&legacy),
            Err(Error::InsecurePermissions { .. })
        ));

        // Control: the same typed file at mode 0600, by its own name, loads.
        load_typed(&key).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn typed_loader_rejects_extended_access_control_lists() {
        let directory = tempfile::tempdir().unwrap();
        let key = directory.path().join("key");
        private_write(&key, WORKED_EXAMPLE.as_bytes());
        add_darwin_acl(&key, "everyone allow read");
        assert!(matches!(
            load_typed(&key),
            Err(Error::InsecureAccessControlList { .. })
        ));
    }

    #[test]
    fn typed_init_returns_only_a_typed_key_of_the_requested_scheme() {
        let directory = tempfile::tempdir().unwrap();

        let typed = directory.path().join("typed.key");
        let first = init_typed(&typed, SCHEME_ML_DSA_44).unwrap();
        let before = fs::read(&typed).unwrap();
        let again = init_typed(&typed, SCHEME_ML_DSA_44).unwrap();
        assert_eq!(handle_of(&again), handle_of(&first));
        assert!(matches!(
            init_typed(&typed, SCHEME_ED25519),
            Err(Error::SchemeMismatch { expected, found, .. })
                if expected == SCHEME_ED25519.raw() && found == SCHEME_ML_DSA_44.raw()
        ));
        assert_eq!(fs::read(&typed).unwrap(), before);

        let legacy = directory.path().join("legacy.key");
        private_write(&legacy, LEGACY_HEX);
        for scheme in [SCHEME_ED25519, SCHEME_ML_DSA_44] {
            assert!(matches!(
                init_typed(&legacy, scheme),
                Err(Error::LegacyUntyped { .. })
            ));
        }
        assert_eq!(fs::read(&legacy).unwrap(), LEGACY_HEX);

        let garbage = directory.path().join("garbage.key");
        private_write(&garbage, b"garbage");
        assert!(matches!(
            init_typed(&garbage, SCHEME_ML_DSA_44),
            Err(Error::InvalidTypedFormat { .. })
        ));
        assert_eq!(fs::read(&garbage).unwrap(), b"garbage");

        let unsupported = directory.path().join("mayo.key");
        assert!(matches!(
            init_typed(&unsupported, SCHEME_MAYO_TWO_ROUND3),
            Err(Error::UnsupportedScheme { .. })
        ));
        assert!(!unsupported.exists());
    }

    #[test]
    fn concurrent_typed_initializers_load_one_winner() {
        const THREADS: usize = 8;
        let directory = tempfile::tempdir().unwrap();
        let path = Arc::new(directory.path().join("raced.key"));
        let barrier = Arc::new(Barrier::new(THREADS));
        let mut workers = Vec::new();
        for _ in 0..THREADS {
            let path = Arc::clone(&path);
            let barrier = Arc::clone(&barrier);
            workers.push(thread::spawn(move || {
                barrier.wait();
                signer_handle(&init_typed(&path, SCHEME_ML_DSA_44).unwrap())
            }));
        }
        let winners: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();
        assert!(winners.iter().all(|handle| handle == &winners[0]));
        assert_eq!(signer_handle(&load_typed(&path).unwrap()), winners[0]);
        assert_eq!(names(directory.path()), vec!["raced.key".to_owned()]);
    }

    #[cfg(unix)]
    #[test]
    fn typed_init_keeps_one_parent_when_lexical_symlink_is_retargeted() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let original = directory.path().join("original");
        let redirected = directory.path().join("redirected");
        let lexical = directory.path().join("lexical");
        fs::create_dir(&original).unwrap();
        fs::create_dir(&redirected).unwrap();
        symlink(&original, &lexical).unwrap();

        let lexical_key = lexical.join("retargeted.key");
        let initialized = init_typed_with_hook(&lexical_key, SCHEME_ML_DSA_44, |_| {
            fs::remove_file(&lexical).unwrap();
            symlink(&redirected, &lexical).unwrap();
        })
        .unwrap();

        assert_eq!(
            signer_handle(&initialized),
            signer_handle(&load_typed(&original.join("retargeted.key")).unwrap())
        );
        assert!(!redirected.join("retargeted.key").exists());
        assert_eq!(names(&original), vec!["retargeted.key".to_owned()]);
        assert!(names(&redirected).is_empty());
    }

    #[test]
    fn an_expected_handle_is_checked() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("self.key");
        let own = signer_handle(&init_typed(&path, SCHEME_ML_DSA_44).unwrap());
        assert_eq!(
            signer_handle(&load_typed_expecting(&path, &own).unwrap()),
            own
        );

        let other_path = directory.path().join("other.key");
        let other = signer_handle(&init_typed(&other_path, SCHEME_ML_DSA_44).unwrap());
        // The old pinned value was an Ed25519 public key, not a typed handle.
        let ed25519_public = SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes();
        for expected in [other, ed25519_public] {
            match load_typed_expecting(&path, &expected) {
                Err(Error::UnexpectedHandle {
                    expected: named,
                    found,
                    ..
                }) => {
                    assert_eq!(named, expected);
                    assert_eq!(found, own);
                }
                Err(error) => panic!("unexpected error {error}"),
                Ok(_) => panic!("a mismatching handle was accepted"),
            }
        }
    }

    const LEGACY_SEED: [u8; 32] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ];

    fn legacy_identity() -> [u8; 32] {
        signer_handle(&Signer::Ed25519(SigningKey::from_bytes(&LEGACY_SEED)))
    }

    /// The names a conversion leaves when it stops after the backup link and
    /// after the typed file is staged.
    const CONVERSION_STATES: [(Step, &[&str]); 2] = [
        (Step::BackedUp, &["self.key", "self.key.legacy"]),
        (
            Step::Staged,
            &["self.key", "self.key.legacy", "self.key.typed"],
        ),
    ];

    fn identity_at(path: &Path) -> Option<[u8; 32]> {
        match load_typed(path) {
            Ok(signer) => {
                assert_eq!(signer.scheme(), SCHEME_ED25519);
                Some(signer_handle(&signer))
            }
            Err(Error::LegacyUntyped { .. }) => Some(signer_handle(&Signer::Ed25519(
                load_existing(path).unwrap(),
            ))),
            Err(error) if error.is_not_found() => None,
            Err(error) => panic!("{}: {error}", path.display()),
        }
    }

    #[cfg(unix)]
    fn inode(path: &Path) -> u64 {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(path).unwrap().ino()
    }

    /// Every name in `directory` with its bytes.
    fn snapshot(directory: &Path) -> Vec<(String, Vec<u8>)> {
        names(directory)
            .into_iter()
            .map(|name| {
                let bytes = fs::read(directory.join(&name)).unwrap();
                (name, bytes)
            })
            .collect()
    }

    /// The finished state: P typed with the original identity, L the original
    /// file (the same inode the key path had before), no T.
    #[cfg(unix)]
    fn assert_converted(directory: &Path, original: &[u8], original_inode: u64) {
        let path = directory.join("self.key");
        let legacy = directory.join("self.key.legacy");
        assert_eq!(
            names(directory),
            vec!["self.key".to_owned(), "self.key.legacy".to_owned()]
        );
        assert_eq!(fs::read(&legacy).unwrap(), original);
        assert_eq!(inode(&legacy), original_inode);
        let signer = load_typed(&path).unwrap();
        assert_eq!(signer.scheme(), SCHEME_ED25519);
        assert_eq!(signer_handle(&signer), legacy_identity());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(unix)]
    #[test]
    fn conversion_resumes_after_each_step_and_keeps_the_original_file() {
        let expected = legacy_identity();
        for original in [LEGACY_HEX.to_vec(), LEGACY_HEX.to_ascii_uppercase()] {
            for stop in 0..=CONVERSION_STATES.len() {
                let directory = tempfile::tempdir().unwrap();
                let path = directory.path().join("self.key");
                private_write(&path, &original);
                let original_inode = inode(&path);

                if stop > 0 {
                    let (stop_at, state) = CONVERSION_STATES[stop - 1];
                    let stopped = convert_with_hook(&path, |step| {
                        if step == stop_at {
                            ControlFlow::Break(())
                        } else {
                            ControlFlow::Continue(())
                        }
                    })
                    .unwrap();
                    assert!(stopped.is_none(), "stop after {stop}");
                    assert_eq!(names(directory.path()), state.to_vec(), "stop after {stop}");
                    for name in state.iter() {
                        assert_eq!(
                            identity_at(&directory.path().join(name)),
                            Some(expected),
                            "{name} after {stop}"
                        );
                    }
                    assert_eq!(fs::read(&path).unwrap(), original, "stop after {stop}");
                }

                let first = convert_ed25519_in_place(&path).unwrap();
                assert!(
                    matches!(first, Conversion::Converted(_)),
                    "stop after {stop}"
                );
                assert_eq!(signer_handle(first.signer()), expected);
                assert_converted(directory.path(), &original, original_inode);

                let again = convert_ed25519_in_place(&path).unwrap();
                assert!(
                    matches!(
                        again,
                        Conversion::AlreadyTyped {
                            legacy: LegacyBackup::MatchingLegacyKey,
                            ..
                        }
                    ),
                    "stop after {stop}"
                );
                assert_eq!(signer_handle(again.signer()), expected);
                assert_converted(directory.path(), &original, original_inode);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_key_path_holds_the_identity_at_every_step() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("self.key");
        private_write(&path, LEGACY_HEX);
        let original_inode = inode(&path);
        let mut checked = 0;
        let conversion = convert_with_hook(&path, |_| {
            assert_eq!(identity_at(&path), Some(legacy_identity()));
            assert!(load_existing(&path).is_ok() || load_typed(&path).is_ok());
            checked += 1;
            ControlFlow::Continue(())
        })
        .unwrap()
        .unwrap();
        assert!(checked >= 2);
        assert!(matches!(conversion, Conversion::Converted(_)));
        assert_converted(directory.path(), LEGACY_HEX, original_inode);
    }

    /// An ordinary initializer at the key path either loads the converted key
    /// or refuses its encoding; it never installs another identity.
    fn check_racing_inits(path: &Path) {
        match init(path) {
            Ok(key) => assert_eq!(
                signer_handle(&Signer::Ed25519(key)),
                legacy_identity(),
                "init returned another identity"
            ),
            Err(Error::InvalidFormat { .. }) => {}
            Err(error) => panic!("init: {error}"),
        }
        match init_typed(path, SCHEME_ED25519) {
            Ok(signer) => assert_eq!(signer_handle(&signer), legacy_identity()),
            Err(Error::LegacyUntyped { .. }) => {}
            Err(error) => panic!("init_typed: {error}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_init_at_any_step_of_a_conversion_never_makes_another_identity() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("self.key");
        private_write(&path, LEGACY_HEX);
        let original_inode = inode(&path);
        let conversion = convert_with_hook(&path, |_| {
            check_racing_inits(&path);
            ControlFlow::Continue(())
        })
        .unwrap()
        .unwrap();
        assert!(matches!(conversion, Conversion::Converted(_)));
        assert_converted(directory.path(), LEGACY_HEX, original_inode);
        check_racing_inits(&path);
        assert_converted(directory.path(), LEGACY_HEX, original_inode);
    }

    #[cfg(unix)]
    #[test]
    fn a_second_conversion_waits_for_the_first() {
        use std::sync::mpsc;
        use std::time::Duration;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("self.key");
        private_write(&path, LEGACY_HEX);
        let original_inode = inode(&path);
        let mut other = None;
        let first = convert_with_hook(&path, |step| {
            if step == Step::BackedUp {
                let path = path.clone();
                let (done, finished) = mpsc::channel();
                other = Some(thread::spawn(move || {
                    let result = convert_ed25519_in_place(&path);
                    let _ = done.send(());
                    result
                }));
                assert!(
                    finished.recv_timeout(Duration::from_millis(500)).is_err(),
                    "a second conversion ran inside the first"
                );
            }
            ControlFlow::Continue(())
        })
        .unwrap()
        .unwrap();
        assert!(matches!(first, Conversion::Converted(_)));
        let second = other.unwrap().join().unwrap().unwrap();
        assert!(matches!(
            second,
            Conversion::AlreadyTyped {
                legacy: LegacyBackup::MatchingLegacyKey,
                ..
            }
        ));
        assert_converted(directory.path(), LEGACY_HEX, original_inode);
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_conversions_and_inits_keep_one_identity() {
        for round in 0..20 {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("self.key");
            private_write(&path, LEGACY_HEX);
            let original_inode = inode(&path);
            let barrier = Arc::new(Barrier::new(6));
            let converters: Vec<_> = (0..4)
                .map(|_| {
                    let path = path.clone();
                    let barrier = Arc::clone(&barrier);
                    thread::spawn(move || {
                        barrier.wait();
                        convert_ed25519_in_place(&path)
                    })
                })
                .collect();
            let initializers: Vec<_> = (0..2)
                .map(|_| {
                    let path = path.clone();
                    let barrier = Arc::clone(&barrier);
                    thread::spawn(move || {
                        barrier.wait();
                        for _ in 0..8 {
                            check_racing_inits(&path);
                        }
                    })
                })
                .collect();
            let mut converted = 0;
            for converter in converters {
                match converter.join().unwrap() {
                    Ok(Conversion::Converted(signer)) => {
                        assert_eq!(signer_handle(&signer), legacy_identity());
                        converted += 1;
                    }
                    Ok(Conversion::AlreadyTyped { signer, legacy }) => {
                        assert_eq!(signer_handle(&signer), legacy_identity());
                        assert_eq!(legacy, LegacyBackup::MatchingLegacyKey, "round {round}");
                    }
                    Err(error) => panic!("round {round}: {error}"),
                }
            }
            for initializer in initializers {
                initializer.join().unwrap();
            }
            assert_eq!(converted, 1, "round {round}");
            assert_converted(directory.path(), LEGACY_HEX, original_inode);
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_already_typed_key_is_a_reported_no_op() {
        let cases: [(Option<Vec<u8>>, LegacyBackup); 4] = [
            (None, LegacyBackup::Absent),
            (Some(LEGACY_HEX.to_vec()), LegacyBackup::MatchingLegacyKey),
            (
                Some(LEGACY_HEX.to_ascii_uppercase()),
                LegacyBackup::MatchingLegacyKey,
            ),
            (Some(b"05".repeat(32)), LegacyBackup::Other),
        ];
        for (index, (legacy, expected)) in cases.into_iter().enumerate() {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("self.key");
            private_write(&path, &typed_bytes(SCHEME_ED25519, &LEGACY_SEED));
            if let Some(bytes) = &legacy {
                private_write(&directory.path().join("self.key.legacy"), bytes);
            }
            let before = snapshot(directory.path());
            match convert_ed25519_in_place(&path) {
                Ok(Conversion::AlreadyTyped { signer, legacy }) => {
                    assert_eq!(signer_handle(&signer), legacy_identity());
                    assert_eq!(legacy, expected, "case {index}");
                }
                Ok(Conversion::Converted(_)) => panic!("case {index}: reported as converted"),
                Err(error) => panic!("case {index}: {error}"),
            }
            assert_eq!(snapshot(directory.path()), before, "case {index}");
        }
    }

    #[cfg(unix)]
    #[derive(Clone, Copy, Debug)]
    enum Refusal {
        NotFound,
        Conflict,
        Insecure,
    }

    #[cfg(unix)]
    #[test]
    fn states_a_conversion_cannot_leave_are_refused_and_left_alone() {
        use Refusal::*;
        let typed_same = typed_bytes(SCHEME_ED25519, &LEGACY_SEED);
        let typed_other = typed_bytes(SCHEME_ED25519, &[5u8; 32]);
        let typed_other_scheme = typed_bytes(SCHEME_ML_DSA_44, &LEGACY_SEED);
        let legacy = LEGACY_HEX.to_vec();
        let p = |bytes: &Vec<u8>| ("self.key", bytes.clone(), 0o600);
        let l = |bytes: &Vec<u8>| ("self.key.legacy", bytes.clone(), 0o600);
        let t = |bytes: &Vec<u8>| ("self.key.typed", bytes.clone(), 0o600);
        // (files by name with mode, whether L is a link to P, the refusal)
        let cases: Vec<(Vec<(&str, Vec<u8>, u32)>, bool, Refusal)> = vec![
            // T alone or L alone: no key to convert, and none is made.
            (vec![t(&typed_same)], false, NotFound),
            (vec![l(&legacy)], false, NotFound),
            (vec![l(&legacy), t(&typed_same)], false, NotFound),
            // L a byte-identical copy, not the key path's own file.
            (vec![p(&legacy), l(&legacy)], false, Conflict),
            // L the same identity in another hex case.
            (
                vec![p(&legacy), l(&LEGACY_HEX.to_ascii_uppercase())],
                false,
                Conflict,
            ),
            // L another identity.
            (vec![p(&legacy), l(&b"05".repeat(32))], false, Conflict),
            // T staged, or a bad T, before any backup: refused before L is made.
            (vec![p(&legacy), t(&typed_same)], false, Conflict),
            (vec![p(&legacy), t(&typed_other)], false, Conflict),
            // T another key, another scheme, or a legacy file, beside the backup.
            (vec![p(&legacy), t(&typed_other)], true, Conflict),
            (vec![p(&legacy), t(&typed_other_scheme)], true, Conflict),
            (vec![p(&legacy), t(&legacy)], true, Conflict),
            // T with the right bytes but readable by others.
            (
                vec![p(&legacy), ("self.key.typed", typed_same.clone(), 0o644)],
                true,
                Insecure,
            ),
            // T left beside an already typed key.
            (vec![p(&typed_same), t(&typed_same)], false, Conflict),
            (
                vec![p(&typed_same), l(&legacy), t(&typed_same)],
                false,
                Conflict,
            ),
            // A typed key of another scheme.
            (vec![p(&typed_other_scheme)], false, Conflict),
        ];
        for (index, (files, linked, refusal)) in cases.into_iter().enumerate() {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("self.key");
            for (name, bytes, mode) in &files {
                let file = directory.path().join(name);
                fs::write(&file, bytes).unwrap();
                fs::set_permissions(&file, fs::Permissions::from_mode(*mode)).unwrap();
            }
            if linked {
                fs::hard_link(&path, directory.path().join("self.key.legacy")).unwrap();
            }
            let before = snapshot(directory.path());
            let result = convert_ed25519_in_place(&path);
            let matched = match (&result, refusal) {
                (Err(error), NotFound) => error.is_not_found(),
                (Err(Error::ConversionConflict { .. }), Conflict) => true,
                (Err(Error::InsecurePermissions { .. }), Insecure) => true,
                _ => false,
            };
            assert!(
                matched,
                "case {index}: expected {refusal:?}, got {:?}",
                result
                    .as_ref()
                    .map(|_| ())
                    .map_err(|error| error.to_string())
            );
            assert_eq!(snapshot(directory.path()), before, "case {index}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn every_success_syncs_the_parent_first() {
        // A rename the parent sync did not make durable looks converted on
        // retry; the retry still syncs before it reports, and a failed sync is
        // an error, not a success.
        for already_typed in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("self.key");
            private_write(&path, LEGACY_HEX);
            if already_typed {
                convert_ed25519_in_place(&path).unwrap();
            }
            let mut synced = false;
            let result = convert_with_hook(&path, |step| {
                if step == Step::Syncing {
                    synced = true;
                }
                ControlFlow::Continue(())
            })
            .unwrap()
            .unwrap();
            assert!(synced, "already typed: {already_typed}");
            assert_eq!(
                matches!(result, Conversion::AlreadyTyped { .. }),
                already_typed
            );

            let failed = convert_with_hook(&path, |step| {
                if step == Step::Syncing {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            });
            assert!(
                matches!(
                    failed,
                    Err(Error::Io {
                        operation: Operation::SyncParent,
                        ..
                    })
                ),
                "already typed: {already_typed}"
            );
        }
    }

    #[test]
    fn load_any_classifies_by_the_validated_format() {
        let directory = tempfile::tempdir().unwrap();
        // Legacy only from the exact 64-hex shape, lower or upper case: the
        // same seed load_existing reads.
        for (name, contents) in [
            ("lower.key", LEGACY_HEX.to_vec()),
            ("upper.key", LEGACY_HEX.to_ascii_uppercase()),
        ] {
            let path = directory.path().join(name);
            private_write(&path, &contents);
            let Ok(LoadedKey::Legacy(key)) = load_any(&path) else {
                panic!("{name} is an untyped legacy file");
            };
            assert_eq!(key.to_bytes(), load_existing(&path).unwrap().to_bytes());
        }
        // Every supported typed scheme comes back typed with its handle
        // checked: a typed Ed25519 file is typed, never legacy.
        for scheme in [SCHEME_ED25519, SCHEME_ML_DSA_44] {
            let good = typed_bytes(scheme, &FIXTURE_SEED);
            let path = directory.path().join(format!("typed-{scheme:X}.key"));
            private_write(&path, &good);
            let Ok(LoadedKey::Typed(signer)) = load_any(&path) else {
                panic!("typed {scheme:X} is typed");
            };
            assert_eq!(signer.scheme(), scheme);
            assert_eq!(handle_of(&signer), handle_of(&load_typed(&path).unwrap()));

            // Byte 188 is the last handle digit.
            let mut flipped = good.clone();
            assert_ne!(flipped[188], b'0');
            flipped[188] = b'0';
            let path = directory.path().join(format!("flipped-{scheme:X}.key"));
            private_write(&path, &flipped);
            assert!(matches!(load_any(&path), Err(Error::HandleMismatch { .. })));
        }
        // Nothing looser than the exact shape is legacy: 64 characters with
        // one non-hex digit, and the 64 digits with a trailing newline.
        let mut nonhex = LEGACY_HEX.to_vec();
        nonhex[0] = b'g';
        let mut newline = LEGACY_HEX.to_vec();
        newline.push(b'\n');
        for (name, contents) in [("nonhex.key", nonhex), ("newline.key", newline)] {
            let path = directory.path().join(name);
            private_write(&path, &contents);
            assert!(
                matches!(load_any(&path), Err(Error::InvalidTypedFormat { .. })),
                "{name}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn load_any_keeps_the_file_checks() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        for (name, contents) in [
            ("legacy", LEGACY_HEX.to_vec()),
            ("typed", WORKED_EXAMPLE.as_bytes().to_vec()),
        ] {
            let key = directory.path().join(name);
            private_write(&key, &contents);
            fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
            assert!(matches!(
                load_any(&key),
                Err(Error::InsecurePermissions { mode: 0o640, .. })
            ));
            fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
            let link = directory.path().join(format!("{name}-link"));
            symlink(&key, &link).unwrap();
            assert!(matches!(load_any(&link), Err(Error::NotRegularFile { .. })));
            // Control: the file itself, by its own name, loads.
            load_any(&key).unwrap();
        }
        assert!(matches!(
            load_any(directory.path()),
            Err(Error::NotRegularFile { .. })
        ));
        assert!(matches!(
            load_any(&directory.path().join("absent")),
            Err(error) if error.is_not_found()
        ));
    }
}

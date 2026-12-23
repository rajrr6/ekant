//! Runs each Firecracker VM under Firecracker's `jailer`.
//!
//! The jailer starts Firecracker in its own folder as its root (a chroot
//! with a fresh mount namespace), as an unprivileged user, with limits on
//! CPU and memory in its own cgroup. If a guest ever broke out of the VM
//! into the Firecracker process, it would find itself as a user that owns
//! nothing, in a folder that holds only its own VM's files.
//!
//! Each VM gets its own user id from a range, so two VMs cannot touch each
//! other's files either. Files every VM reads (the kernel and snapshot
//! templates) belong to root and a shared group, read-only, and are hard
//! linked into each jail. Writable files (the disk copy) belong to the VM's
//! own user.
//!
//! Forks stay fast by working in memory (`/dev/shm`), which a jail cannot
//! see. So each jail gets two folders bind mounted in from there:
//!
//! - `out`, the VM's own private folder, writable by it only, where it
//!   writes a fork's snapshot. Ekant then moves the files to a folder of
//!   their own and hands them to root.
//! - `snap`, read-only, mounted only while a fork copy loads its snapshot.
//!
//! No jail ever sees another VM's `out` folder. Mounts are always undone
//! before a jail's folder is deleted, so a delete never reaches through a
//! mount into the shared memory folder.

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::BackendError;

/// Cgroup that holds one child cgroup per VM.
pub const PARENT_CGROUP: &str = "ekant";
/// Memory a VM may use beyond its guest memory: Firecracker itself and the
/// page cache of its files.
const OVERHEAD_MIB: u64 = 128;
/// Longest path a Unix socket can have, without the trailing NUL.
const MAX_SOCKET_PATH: usize = 107;

#[derive(Debug, Clone)]
pub struct JailerConfig {
    /// The `jailer` binary from the same Firecracker release.
    pub jailer_bin: PathBuf,
    /// First user id for VMs. VM n runs as `uid_start + n`.
    pub uid_start: u32,
    /// How many user ids the range has, which caps how many VMs run at once.
    pub uid_count: u32,
    /// Group every VM runs as. Shared read-only files belong to it.
    pub gid: u32,
    /// Folder the jails are built in. Keep it on the same filesystem as the
    /// work dir so templates can be hard linked instead of copied.
    pub chroot_base: PathBuf,
    /// Put each VM in its own cgroup with CPU and memory limits (cgroup v2).
    pub cgroups: bool,
}

/// State the backend keeps for jailing.
pub struct Jail {
    pub config: JailerConfig,
    /// File name of the Firecracker binary; the jailer names a folder after it.
    exec_name: String,
    uids: Mutex<Uids>,
    /// In-memory folder holding each VM's `out` folder; `None` without `/dev/shm`.
    out_root: Option<PathBuf>,
    /// VMs whose jail has its `out` folder mounted.
    outs: Mutex<HashSet<String>>,
}

#[derive(Default)]
struct Uids {
    by_id: HashMap<String, u32>,
    next: u32,
}

impl Jail {
    pub fn new(config: JailerConfig, firecracker_bin: &Path, out_root: Option<PathBuf>) -> Self {
        let exec_name = firecracker_bin
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "firecracker".into());
        Self {
            config,
            exec_name,
            uids: Mutex::new(Uids::default()),
            out_root,
            outs: Mutex::new(HashSet::new()),
        }
    }

    /// The host folder that is VM `id`'s `out` folder.
    pub fn out_dir(&self, id: &str) -> Option<PathBuf> {
        self.out_root.as_ref().map(|r| r.join(Self::jail_id(id)))
    }

    /// Whether VM `id` can write a fork's snapshot to memory.
    pub fn has_out(&self, id: &str) -> bool {
        self.outs.lock().expect("outs lock").contains(id)
    }

    /// Mounts VM `id`'s private in-memory folder at `out` in its jail.
    /// Call before the jailer starts. Failing leaves forks on disk.
    pub fn mount_out(&self, id: &str, uid: u32) {
        let Some(out) = self.out_dir(id) else {
            return;
        };
        let result = (|| {
            let _ = std::fs::remove_dir_all(&out);
            std::fs::create_dir_all(&out)?;
            std::os::unix::fs::chown(&out, Some(uid), Some(self.config.gid))?;
            std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o700))?;
            let at = self.root(id).join("out");
            std::fs::create_dir_all(&at)?;
            bind_mount(&out, &at, false)
        })();
        match result {
            Ok(()) => {
                self.outs.lock().expect("outs lock").insert(id.to_string());
            }
            Err(e) => tracing::debug!(id, "no in-memory fork folder for this jail, forks go to disk: {e}"),
        }
    }

    /// Mounts snapshot folder `dir` read-only at `snap` in VM `id`'s jail.
    pub fn mount_snap(&self, id: &str, dir: &Path) -> std::io::Result<()> {
        let at = self.root(id).join("snap");
        std::fs::create_dir_all(&at)?;
        bind_mount(dir, &at, true)
    }

    pub fn unmount_snap(&self, id: &str) {
        unmount(&self.root(id).join("snap"));
    }

    /// The jailer's id for a sandbox: short and made of letters, digits and
    /// hyphens only, as the jailer requires, so the socket paths under it
    /// stay within the Unix limit.
    pub fn jail_id(id: &str) -> String {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        id.hash(&mut h);
        format!("ekant-{:016x}", h.finish())
    }

    /// The folder the jailer makes for `id`, holding `root`.
    pub fn jail_dir(&self, id: &str) -> PathBuf {
        self.config.chroot_base.join(&self.exec_name).join(Self::jail_id(id))
    }

    /// The VM's root folder, which Firecracker sees as `/`.
    pub fn root(&self, id: &str) -> PathBuf {
        self.jail_dir(id).join("root")
    }

    /// Where the shared, read-only kernel copy lives.
    pub fn kernel_copy(&self) -> PathBuf {
        self.config.chroot_base.join("vmlinux")
    }

    /// Refuses a chroot base that would make socket paths too long.
    pub fn check_paths(&self) -> Result<(), String> {
        let longest = self
            .root("x")
            .join(format!("vsock.sock_{}", ekant_proto::EGRESS_VSOCK_PORT));
        let len = longest.as_os_str().len();
        if len > MAX_SOCKET_PATH {
            return Err(format!(
                "socket paths under {} would be {len} bytes, over the {MAX_SOCKET_PATH}-byte limit; pick a shorter --jailer-chroot-base",
                self.config.chroot_base.display()
            ));
        }
        Ok(())
    }

    /// Gives `id` a user id of its own.
    pub fn take_uid(&self, id: &str) -> Result<u32, BackendError> {
        let mut u = self.uids.lock().expect("uid lock");
        if let Some(uid) = u.by_id.get(id) {
            return Ok(*uid);
        }
        let used: std::collections::HashSet<u32> = u.by_id.values().copied().collect();
        let count = self.config.uid_count.max(1);
        for step in 0..count {
            let n = (u.next + step) % count;
            let uid = self.config.uid_start + n;
            if !used.contains(&uid) {
                u.next = (n + 1) % count;
                u.by_id.insert(id.to_string(), uid);
                return Ok(uid);
            }
        }
        Err(BackendError::Start(format!(
            "all {count} jailer user ids are in use; raise --jailer-uid-count"
        )))
    }

    pub fn uid(&self, id: &str) -> Option<u32> {
        self.uids.lock().expect("uid lock").by_id.get(id).copied()
    }

    pub fn release_uid(&self, id: &str) {
        self.uids.lock().expect("uid lock").by_id.remove(id);
    }

    /// The jailer command line for `id`; Firecracker's own arguments go after.
    pub fn args(&self, id: &str, firecracker_bin: &Path, uid: u32, cpus: u32, memory_mb: u32) -> Vec<String> {
        let c = &self.config;
        // The jailer takes each value as its own argument, not `--flag=value`.
        let mut a: Vec<String> = Vec::new();
        let mut flag = |name: &str, value: String| {
            a.push(format!("--{name}"));
            a.push(value);
        };
        flag("id", Self::jail_id(id));
        flag("exec-file", firecracker_bin.display().to_string());
        flag("uid", uid.to_string());
        flag("gid", c.gid.to_string());
        flag("chroot-base-dir", c.chroot_base.display().to_string());
        flag("cgroup-version", "2".into());
        if c.cgroups {
            let cpus = u64::from(cpus.max(1));
            let memory = (u64::from(memory_mb.max(128)) + OVERHEAD_MIB) * 1024 * 1024;
            flag("parent-cgroup", PARENT_CGROUP.into());
            flag("cgroup", format!("cpu.max={} 100000", cpus * 100_000));
            flag("cgroup", format!("memory.max={memory}"));
        }
        a.push("--".into());
        a
    }

    /// Makes the jail's root folder, empty, ready for the VM's files.
    pub fn fresh_root(&self, id: &str) -> std::io::Result<PathBuf> {
        if !unmount_under(&self.jail_dir(id)) {
            return Err(std::io::Error::other("a mount in the old jail is still busy"));
        }
        let _ = std::fs::remove_dir_all(self.jail_dir(id));
        let root = self.root(id);
        std::fs::create_dir_all(&root)?;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
        Ok(root)
    }

    /// Hands a file in the jail to the VM's own user, readable and
    /// writable by it only.
    pub fn give(&self, path: &Path, uid: u32) -> std::io::Result<()> {
        std::os::unix::fs::chown(path, Some(uid), Some(self.config.gid))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
    }

    /// Makes a folder of shared snapshot files owned by root and readable by
    /// the VM group only.
    pub fn share_dir(&self, path: &Path) -> std::io::Result<()> {
        std::os::unix::fs::chown(path, Some(0), Some(self.config.gid))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o750))
    }

    /// Makes a file that VMs share owned by root and readable by the VM group only.
    pub fn share(&self, path: &Path) -> std::io::Result<()> {
        std::os::unix::fs::chown(path, Some(0), Some(self.config.gid))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640))
    }

    /// Removes the jail and its cgroup after the VM has exited.
    pub async fn remove(&self, id: &str) {
        let dir = self.jail_dir(id);
        if unmount_under(&dir) {
            let _ = tokio::fs::remove_dir_all(&dir).await;
        } else {
            tracing::warn!(dir = %dir.display(), "a mount in the jail is still busy; leaving its folder");
        }
        if self.outs.lock().expect("outs lock").remove(id)
            && let Some(out) = self.out_dir(id)
        {
            let _ = tokio::fs::remove_dir_all(out).await;
        }
        if self.config.cgroups
            && let Some(base) = cgroup2_mount()
        {
            let cg = base.join(PARENT_CGROUP).join(Self::jail_id(id));
            // The cgroup empties a moment after the process exits.
            for _ in 0..50 {
                match std::fs::remove_dir(&cg) {
                    Ok(()) => break,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                    Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
                }
            }
        }
        self.release_uid(id);
    }

    /// Removes jails and empty cgroups left by an earlier run.
    pub async fn remove_stale(&self) {
        let jails = self.config.chroot_base.join(&self.exec_name);
        if unmount_under(&jails) {
            let _ = tokio::fs::remove_dir_all(&jails).await;
        }
        if let Some(out) = &self.out_root {
            let _ = tokio::fs::remove_dir_all(out).await;
        }
        if self.config.cgroups
            && let Some(base) = cgroup2_mount()
            && let Ok(entries) = std::fs::read_dir(base.join(PARENT_CGROUP))
        {
            for entry in entries.flatten() {
                if entry.path().is_dir() && entry.file_name().to_string_lossy().starts_with("ekant-") {
                    let _ = std::fs::remove_dir(entry.path());
                }
            }
        }
    }
}

/// Bind mounts `from` at `to`, read-only if asked, and not reaching into
/// other mounts below `from`.
fn bind_mount(from: &Path, to: &Path, read_only: bool) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c = |p: &Path| std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(std::io::Error::other);
    let (src, dst) = (c(from)?, c(to)?);
    let flags = libc::MS_BIND | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    // SAFETY: mount(2) with valid NUL-terminated paths and no data.
    if unsafe { libc::mount(src.as_ptr(), dst.as_ptr(), std::ptr::null(), flags, std::ptr::null()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // Bind mounts take their flags only on a remount.
    let mut remount = flags | libc::MS_REMOUNT;
    if read_only {
        remount |= libc::MS_RDONLY;
    }
    // SAFETY: as above, remounting the mount just made.
    if unsafe {
        libc::mount(
            std::ptr::null(),
            dst.as_ptr(),
            std::ptr::null(),
            remount,
            std::ptr::null(),
        )
    } != 0
    {
        let e = std::io::Error::last_os_error();
        unmount(to);
        return Err(e);
    }
    Ok(())
}

/// Detaches the mount at `path`, if there is one.
fn unmount(path: &Path) {
    use std::os::unix::ffi::OsStrExt;
    if let Ok(p) = std::ffi::CString::new(path.as_os_str().as_bytes()) {
        // SAFETY: umount2(2) with a valid path; failure (not mounted) is fine.
        unsafe { libc::umount2(p.as_ptr(), libc::MNT_DETACH) };
    }
}

/// Mount points at or below `dir`, deepest first.
fn mounts_under(dir: &Path) -> Vec<PathBuf> {
    let Ok(text) = std::fs::read_to_string("/proc/self/mounts") else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = text
        .lines()
        .filter_map(|l| l.split_whitespace().nth(1))
        // /proc/mounts writes a space as \040.
        .map(|p| PathBuf::from(p.replace("\\040", " ")))
        .filter(|p| p.starts_with(dir))
        .collect();
    found.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    found
}

/// Undoes every mount at or below `dir`. True when none is left, so the
/// folder can be deleted without reaching into a mounted folder.
pub fn unmount_under(dir: &Path) -> bool {
    for _ in 0..3 {
        let mounts = mounts_under(dir);
        if mounts.is_empty() {
            return true;
        }
        for m in mounts {
            unmount(&m);
        }
    }
    mounts_under(dir).is_empty()
}

/// Where the unified cgroup hierarchy is mounted.
pub fn cgroup2_mount() -> Option<PathBuf> {
    let mounts = std::fs::read_to_string("/proc/mounts").ok()?;
    mounts.lines().find_map(|l| {
        let mut f = l.split_whitespace();
        let (_, path, kind) = (f.next()?, f.next()?, f.next()?);
        (kind == "cgroup2").then(|| PathBuf::from(path))
    })
}

/// Hard links `from` to `to`, or copies it where a link is not possible
/// (another filesystem).
pub async fn link_or_copy(from: &Path, to: &Path) -> std::io::Result<()> {
    let _ = tokio::fs::remove_file(to).await;
    match tokio::fs::hard_link(from, to).await {
        Ok(()) => Ok(()),
        Err(_) => tokio::fs::copy(from, to).await.map(|_| ()),
    }
}

/// Moves `from` to `to`, copying where a rename is not possible.
pub async fn move_file(from: &Path, to: &Path) -> std::io::Result<()> {
    match tokio::fs::rename(from, to).await {
        Ok(()) => Ok(()),
        Err(_) => {
            tokio::fs::copy(from, to).await?;
            tokio::fs::remove_file(from).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jail(count: u32) -> Jail {
        Jail::new(
            JailerConfig {
                jailer_bin: "/usr/bin/jailer".into(),
                uid_start: 900_000,
                uid_count: count,
                gid: 900_000,
                chroot_base: "/var/lib/ekant/jail".into(),
                cgroups: true,
            },
            Path::new("/usr/bin/firecracker"),
            Some("/dev/shm/ekant-test/out".into()),
        )
    }

    #[test]
    fn jail_ids_suit_the_jailer() {
        let a = Jail::jail_id("sb_node-1-0b9e3c9a-4d1f-4b7e-9a51-9a2b3c4d5e6f");
        assert_eq!(a.len(), 22);
        assert!(a.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
        assert_eq!(a, Jail::jail_id("sb_node-1-0b9e3c9a-4d1f-4b7e-9a51-9a2b3c4d5e6f"));
        assert_ne!(a, Jail::jail_id("_template"));
    }

    #[test]
    fn root_is_under_the_exec_name() {
        let j = jail(4);
        let root = j.root("sb_1");
        assert!(
            root.to_string_lossy()
                .starts_with("/var/lib/ekant/jail/firecracker/ekant-")
        );
        assert!(root.ends_with("root"));
        assert!(j.check_paths().is_ok());
    }

    #[test]
    fn out_folders_are_per_vm() {
        let j = jail(4);
        let a = j.out_dir("sb_a").unwrap();
        assert!(a.starts_with("/dev/shm/ekant-test/out"));
        assert_ne!(a, j.out_dir("sb_b").unwrap());
        assert!(!j.has_out("sb_a"));
    }

    #[test]
    fn nothing_is_mounted_under_a_fresh_folder() {
        let dir = tempfile::tempdir().unwrap();
        assert!(mounts_under(dir.path()).is_empty());
        assert!(unmount_under(dir.path()));
    }

    #[test]
    fn long_chroot_base_is_refused() {
        let mut j = jail(4);
        j.config.chroot_base = PathBuf::from(format!("/{}", "a".repeat(80)));
        assert!(j.check_paths().is_err());
    }

    #[test]
    fn each_vm_gets_its_own_uid_until_the_range_runs_out() {
        let j = jail(2);
        let a = j.take_uid("a").unwrap();
        let b = j.take_uid("b").unwrap();
        assert_ne!(a, b);
        assert_eq!(j.take_uid("a").unwrap(), a);
        assert!(j.take_uid("c").is_err());
        j.release_uid("a");
        assert_eq!(j.take_uid("c").unwrap(), a);
    }

    #[test]
    fn args_set_user_chroot_and_limits() {
        let j = jail(4);
        let a = j.args("sb_1", Path::new("/usr/bin/firecracker"), 900_003, 2, 512);
        let pair = |k: &str, v: &str| a.windows(2).any(|w| w[0] == k && w[1] == v);
        assert!(pair("--uid", "900003"));
        assert!(pair("--gid", "900000"));
        assert!(pair("--exec-file", "/usr/bin/firecracker"));
        assert!(pair("--cgroup-version", "2"));
        assert!(pair("--cgroup", "cpu.max=200000 100000"));
        assert!(pair("--cgroup", &format!("memory.max={}", 640u64 * 1024 * 1024)));
        assert!(a.iter().all(|s| !s.starts_with("--") || !s.contains('=')));
        assert_eq!(a.last().unwrap(), "--");
        let mut no_cg = jail(4);
        no_cg.config.cgroups = false;
        assert!(
            !no_cg
                .args("sb_1", Path::new("/f"), 1, 1, 256)
                .iter()
                .any(|s| s == "--cgroup")
        );
    }
}

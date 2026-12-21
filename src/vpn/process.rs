use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};

use anyhow::{Context, Result, bail, ensure};
use uuid::Uuid;

use crate::profiles::VpnProfile;

const MAX_UNIX_SOCKET_PATH_BYTES: usize = 107;
const MANAGEMENT_SOCKET_NAME: &str = "m.sock";

pub struct OpenVpnProcess {
    child: Child,
    socket_path: PathBuf,
    runtime_dir: PathBuf,
}

impl OpenVpnProcess {
    pub fn spawn(openvpn_binary: &Path, profile: &VpnProfile) -> Result<Self> {
        ensure!(
            profile.source_path.is_file(),
            "VPN configuration does not exist: {}",
            profile.source_path.display()
        );

        let (runtime_dir, socket_path) = create_private_runtime_dir()?;

        let socket_path_len = socket_path.as_os_str().as_bytes().len();

        if socket_path_len > MAX_UNIX_SOCKET_PATH_BYTES {
            let _ = fs::remove_dir(&runtime_dir);

            bail!(
                "Management socket path exceeds Linux limit: {} bytes",
                socket_path_len
            );
        }

        // Preserve relative certificate and key references
        // in the original .ovpn configuration.
        let config_dir = profile
            .source_path
            .parent()
            .context("VPN configuration has no parent directory")?;

        let child_result = Command::new(openvpn_binary)
            .arg("--config")
            .arg(&profile.source_path)
            .arg("--management")
            .arg(&socket_path)
            .arg("unix")
            .arg("--management-hold")
            .arg("--management-query-passwords")
            .arg("--management-log-cache")
            .arg("200")
            .arg("--verb")
            .arg("4")
            .arg("--data-ciphers")
            .arg("AES-256-GCM:AES-128-GCM:AES-256-CBC")
            .arg("--auth-retry")
            .arg("interact")
            .arg("--auth-nocache")
            .current_dir(config_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn();

        let child = match child_result {
            Ok(child) => child,

            Err(error) => {
                let _ = fs::remove_dir(&runtime_dir);

                return Err(error).with_context(|| {
                    format!(
                        "Could not start OpenVPN executable '{}'. Is OpenVPN installed?",
                        openvpn_binary.display()
                    )
                });
            }
        };

        Ok(Self {
            child,
            socket_path,
            runtime_dir,
        })
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }

    pub fn kill(&mut self) -> io::Result<()> {
        if self.child.try_wait()?.is_none() {
            self.child.kill()?;
        }

        Ok(())
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        self.child.wait()
    }
}

// --------------------------------------------------
// PRIVATE RUNTIME DIRECTORY
// --------------------------------------------------

fn create_private_runtime_dir() -> Result<(PathBuf, PathBuf)> {
    let session_id = Uuid::new_v4().simple().to_string();

    // Short directory name instead of openrusty-<UUID>.
    let directory_name = format!("or-{session_id}");

    let mut bases: Vec<PathBuf> = Vec::new();

    // Prefer the user's runtime directory.
    if let Some(xdg_runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
        bases.push(PathBuf::from(xdg_runtime));
    }

    // Short, predictable fallback.
    bases.push(PathBuf::from("/tmp"));

    // Additional system temporary directory fallback.
    let system_temp = std::env::temp_dir();

    if !bases.contains(&system_temp) {
        bases.push(system_temp);
    }

    let mut last_error: Option<io::Error> = None;

    for base in bases {
        let runtime_dir = base.join(&directory_name);

        // A short socket filename.
        let socket_path = runtime_dir.join(MANAGEMENT_SOCKET_NAME);

        let path_length = socket_path.as_os_str().as_bytes().len();

        // Try the next base directory if this path is too long.
        if path_length > MAX_UNIX_SOCKET_PATH_BYTES {
            continue;
        }

        // Create the directory with restrictive permissions.
        let mut builder = fs::DirBuilder::new();

        builder.mode(0o700);

        match builder.create(&runtime_dir) {
            Ok(()) => {}

            Err(error) => {
                last_error = Some(error);
                continue;
            }
        }

        // Explicitly enforce permissions.
        if let Err(error) = fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700)) {
            let _ = fs::remove_dir(&runtime_dir);

            last_error = Some(error);
            continue;
        }

        return Ok((runtime_dir, socket_path));
    }

    if let Some(error) = last_error {
        return Err(error).context("Could not create a private OpenVPN runtime directory");
    }

    bail!(
        "Could not create a short management socket path. \
         All available runtime directories exceed the Linux \
         Unix socket pathname limit of 107 bytes."
    )
}

// --------------------------------------------------
// PROCESS CLEANUP
// --------------------------------------------------

impl Drop for OpenVpnProcess {
    fn drop(&mut self) {
        // Never leave an OpenVPN child running after its
        // owning process manager is dropped.
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }

        let _ = fs::remove_file(&self.socket_path);
        let _ = fs::remove_dir(&self.runtime_dir);
    }
}

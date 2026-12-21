use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};

use anyhow::{Context, Result, bail, ensure};
use uuid::Uuid;

use crate::profiles::VpnProfile;

const MAX_UNIX_SOCKET_PATH_BYTES: usize = 107;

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

        let runtime_dir = create_private_runtime_dir()?;
        let socket_path = runtime_dir.join(format!("mgmt-{}.sock", Uuid::new_v4()));
        let socket_path_len = socket_path.as_os_str().as_bytes().len();
        if socket_path_len > MAX_UNIX_SOCKET_PATH_BYTES {
            let _ = fs::remove_dir(&runtime_dir);
            bail!(
                "management socket path is too long: {} bytes",
                socket_path_len
            );
        }

        // OpenVPN resolves relative certificate/key paths relative to its
        // working directory. Starting in the profile directory preserves that
        // behavior for ordinary .ovpn files that reference sibling files.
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
            .arg("3")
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
                        "could not start OpenVPN executable '{}'. Is OpenVPN installed?",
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

fn create_private_runtime_dir() -> Result<PathBuf> {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);

    let runtime_dir = base.join(format!("openrusty-{}", Uuid::new_v4()));
    fs::create_dir(&runtime_dir).with_context(|| {
        format!(
            "could not create runtime directory {}",
            runtime_dir.display()
        )
    })?;

    if let Err(error) = fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700)) {
        let _ = fs::remove_dir(&runtime_dir);
        return Err(error).context("could not restrict runtime directory permissions");
    }

    Ok(runtime_dir)
}

impl Drop for OpenVpnProcess {
    fn drop(&mut self) {
        // Do not leave an OpenVPN child running if its owning manager disappears.
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }

        let _ = fs::remove_file(&self.socket_path);
        let _ = fs::remove_dir(&self.runtime_dir);
    }
}

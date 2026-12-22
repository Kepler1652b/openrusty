use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};

/// Per-profile command-line overrides. The original .ovpn file remains the
/// source of truth for directives we do not model here.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct OpenVpnOptions {
    pub verbosity: u8,
    pub data_ciphers: String,
    pub data_ciphers_fallback: Option<String>,
    pub auth_retry: String,
    pub auth_nocache: bool,
    pub auth_digest: Option<String>,
    pub tls_version_min: Option<String>,
    pub tls_cipher: Option<String>,
    pub tls_ciphersuites: Option<String>,
    pub remote_cert_tls: Option<String>,
    pub connect_timeout: Option<u32>,
    pub connect_retry: Option<u32>,
    pub connect_retry_max: Option<u32>,
    pub resolv_retry: Option<String>,
    pub ping: Option<u32>,
    pub ping_restart: Option<u32>,
    pub persist_key: bool,
    pub persist_tun: bool,
    pub tun_mtu: Option<u16>,
    pub mssfix: Option<u16>,
    pub fragment: Option<u16>,
    pub sndbuf: Option<u32>,
    pub rcvbuf: Option<u32>,
    pub txqueuelen: Option<u32>,
    pub redirect_gateway: bool,
    pub route_nopull: bool,
    pub explicit_exit_notify: Option<u8>,
    pub allow_compression: String,
    pub compression: Option<String>,
    pub http_proxy: Option<ProxyEndpoint>,
    pub socks_proxy: Option<ProxyEndpoint>,
}

impl Default for OpenVpnOptions {
    fn default() -> Self {
        Self {
            verbosity: 4,
            data_ciphers: "AES-256-GCM:AES-128-GCM:AES-256-CBC".to_string(),
            data_ciphers_fallback: None,
            auth_retry: "interact".to_string(),
            auth_nocache: true,
            auth_digest: None,
            tls_version_min: None,
            tls_cipher: None,
            tls_ciphersuites: None,
            remote_cert_tls: None,
            connect_timeout: None,
            connect_retry: None,
            connect_retry_max: None,
            resolv_retry: None,
            ping: None,
            ping_restart: None,
            persist_key: false,
            persist_tun: false,
            tun_mtu: None,
            mssfix: None,
            fragment: None,
            sndbuf: None,
            rcvbuf: None,
            txqueuelen: None,
            redirect_gateway: false,
            route_nopull: false,
            explicit_exit_notify: None,
            allow_compression: "no".to_string(),
            compression: None,
            http_proxy: None,
            socks_proxy: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyEndpoint {
    pub host: String,
    pub port: u16,
}

impl OpenVpnOptions {
    /// Validate values before passing them to OpenVPN. Arguments are passed as
    /// individual argv entries (never through a shell), but validation still
    /// prevents malformed directives and accidental multi-line input.
    pub fn validate(&self) -> Result<()> {
        ensure!(self.verbosity <= 11, "verbosity must be between 0 and 11");
        ensure!(
            !self.data_ciphers.trim().is_empty(),
            "data cipher list cannot be empty"
        );
        for cipher in self.data_ciphers.split(':') {
            ensure!(
                is_identifier(cipher),
                "invalid data cipher identifier: {cipher}"
            );
        }
        if let Some(cipher) = &self.data_ciphers_fallback {
            ensure!(is_identifier(cipher), "invalid fallback cipher");
        }

        ensure!(
            matches!(self.auth_retry.as_str(), "none" | "interact" | "nointeract"),
            "auth-retry must be none, interact, or nointeract"
        );
        ensure!(
            matches!(self.allow_compression.as_str(), "no" | "asym" | "yes"),
            "allow-compression must be no, asym, or yes"
        );
        ensure!(
            self.tls_version_min
                .as_deref()
                .is_none_or(|v| matches!(v, "1.0" | "1.1" | "1.2" | "1.3")),
            "TLS minimum must be 1.0, 1.1, 1.2, or 1.3"
        );

        for value in [
            self.auth_digest.as_deref(),
            self.tls_cipher.as_deref(),
            self.tls_ciphersuites.as_deref(),
            self.remote_cert_tls.as_deref(),
            self.resolv_retry.as_deref(),
            self.compression.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            validate_single_line(value)?;
        }

        if let Some(value) = &self.resolv_retry {
            ensure!(
                value == "infinite" || value.parse::<u32>().is_ok(),
                "resolv-retry must be 'infinite' or a positive number"
            );
        }

        for (name, value) in [
            ("connect-timeout", self.connect_timeout),
            ("connect-retry", self.connect_retry),
            ("connect-retry-max", self.connect_retry_max),
            ("ping", self.ping),
            ("ping-restart", self.ping_restart),
            ("sndbuf", self.sndbuf),
            ("rcvbuf", self.rcvbuf),
            ("txqueuelen", self.txqueuelen),
        ] {
            if let Some(value) = value {
                ensure!(value > 0, "{name} must be greater than zero");
            }
        }

        for (name, value) in [
            ("tun-mtu", self.tun_mtu),
            ("mssfix", self.mssfix),
            ("fragment", self.fragment),
        ] {
            if let Some(value) = value {
                ensure!(value > 0, "{name} must be greater than zero");
            }
        }

        if let Some(proxy) = &self.http_proxy {
            proxy.validate()?;
        }
        if let Some(proxy) = &self.socks_proxy {
            proxy.validate()?;
        }

        Ok(())
    }

    /// Convert supported UI options into OpenVPN argv entries.
    pub fn to_cli_args(&self) -> Result<Vec<String>> {
        self.validate()?;

        let mut args = vec![
            "--verb".to_string(),
            self.verbosity.to_string(),
            "--data-ciphers".to_string(),
            self.data_ciphers.clone(),
            "--auth-retry".to_string(),
            self.auth_retry.clone(),
            "--allow-compression".to_string(),
            self.allow_compression.clone(),
        ];

        if self.auth_nocache {
            args.push("--auth-nocache".to_string());
        }
        push_pair(
            &mut args,
            "--data-ciphers-fallback",
            &self.data_ciphers_fallback,
        );
        push_pair(&mut args, "--auth", &self.auth_digest);
        push_pair(&mut args, "--tls-version-min", &self.tls_version_min);
        push_pair(&mut args, "--tls-cipher", &self.tls_cipher);
        push_pair(&mut args, "--tls-ciphersuites", &self.tls_ciphersuites);
        push_pair(&mut args, "--remote-cert-tls", &self.remote_cert_tls);
        push_pair(
            &mut args,
            "--connect-timeout",
            &self.connect_timeout.map(|v| v.to_string()),
        );
        push_pair(
            &mut args,
            "--connect-retry",
            &self.connect_retry.map(|v| v.to_string()),
        );
        push_pair(
            &mut args,
            "--connect-retry-max",
            &self.connect_retry_max.map(|v| v.to_string()),
        );
        push_pair(&mut args, "--resolv-retry", &self.resolv_retry);
        push_pair(&mut args, "--ping", &self.ping.map(|v| v.to_string()));
        push_pair(
            &mut args,
            "--ping-restart",
            &self.ping_restart.map(|v| v.to_string()),
        );
        push_pair(&mut args, "--tun-mtu", &self.tun_mtu.map(|v| v.to_string()));
        push_pair(&mut args, "--mssfix", &self.mssfix.map(|v| v.to_string()));
        push_pair(
            &mut args,
            "--fragment",
            &self.fragment.map(|v| v.to_string()),
        );
        push_pair(&mut args, "--sndbuf", &self.sndbuf.map(|v| v.to_string()));
        push_pair(&mut args, "--rcvbuf", &self.rcvbuf.map(|v| v.to_string()));
        push_pair(
            &mut args,
            "--txqueuelen",
            &self.txqueuelen.map(|v| v.to_string()),
        );
        push_pair(
            &mut args,
            "--explicit-exit-notify",
            &self.explicit_exit_notify.map(|v| v.to_string()),
        );

        if self.persist_key {
            args.push("--persist-key".to_string());
        }
        if self.persist_tun {
            args.push("--persist-tun".to_string());
        }
        if self.redirect_gateway {
            args.push("--redirect-gateway".to_string());
            args.push("def1".to_string());
        }
        if self.route_nopull {
            args.push("--route-nopull".to_string());
        }
        if let Some(compression) = &self.compression {
            args.push("--compress".to_string());
            args.push(compression.clone());
        }
        if let Some(proxy) = &self.http_proxy {
            args.extend([
                "--http-proxy".to_string(),
                proxy.host.clone(),
                proxy.port.to_string(),
            ]);
        }
        if let Some(proxy) = &self.socks_proxy {
            args.extend([
                "--socks-proxy".to_string(),
                proxy.host.clone(),
                proxy.port.to_string(),
            ]);
        }

        Ok(args)
    }
}

impl ProxyEndpoint {
    pub fn validate(&self) -> Result<()> {
        ensure!(!self.host.trim().is_empty(), "proxy host cannot be empty");
        validate_single_line(&self.host)?;
        ensure!(self.port > 0, "proxy port must be between 1 and 65535");
        Ok(())
    }
}

fn push_pair(args: &mut Vec<String>, option: &str, value: &Option<String>) {
    if let Some(value) = value.as_ref().filter(|value| !value.trim().is_empty()) {
        args.push(option.to_string());
        args.push(value.clone());
    }
}

fn is_identifier(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
}

fn validate_single_line(value: &str) -> Result<()> {
    if value.chars().any(|ch| matches!(ch, '\n' | '\r' | '\0')) {
        bail!("option value cannot contain a newline or NUL character");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_preserve_the_current_connection_arguments() {
        let args = OpenVpnOptions::default().to_cli_args().unwrap();
        assert!(
            args.windows(2)
                .any(|pair| { pair[0] == "--verb" && pair[1] == "4" })
        );
        assert!(args.windows(2).any(|pair| {
            pair[0] == "--data-ciphers" && pair[1] == "AES-256-GCM:AES-128-GCM:AES-256-CBC"
        }));
        assert!(
            args.windows(2)
                .any(|pair| { pair[0] == "--auth-retry" && pair[1] == "interact" })
        );
        assert!(args.contains(&"--auth-nocache".to_string()));
    }

    #[test]
    fn rejects_invalid_cipher_identifiers() {
        let mut options = OpenVpnOptions::default();
        options.data_ciphers = "AES-256-GCM;touch /tmp/bad".to_string();
        assert!(options.to_cli_args().is_err());
    }

    #[test]
    fn emits_network_and_reliability_options() {
        let mut options = OpenVpnOptions::default();
        options.ping = Some(10);
        options.ping_restart = Some(60);
        options.persist_tun = true;
        options.redirect_gateway = true;
        let args = options.to_cli_args().unwrap();
        assert!(
            args.windows(2)
                .any(|pair| pair[0] == "--ping" && pair[1] == "10")
        );
        assert!(args.contains(&"--persist-tun".to_string()));
        assert!(args.contains(&"--redirect-gateway".to_string()));
    }
}

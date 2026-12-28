// Copyright 2025 - Nym Technologies SA <contact@nymtech.net>
// SPDX-License-Identifier: GPL-3.0-only

mod config_manager;
mod entry_exit;
mod legacy;
mod mixnet_traffic;
mod v1;
mod v2;
mod v3;
mod v4;
mod v5;
mod v6;
mod v7;
mod v8;

#[cfg(test)]
mod tests;

pub use config_manager::{VpnServiceConfigManager, install_persisted_front_policy};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fmt,
    path::{Path, PathBuf},
};
use tokio::{
    fs,
    io::{self, AsyncWriteExt},
};

use crate::service::config::{
    entry_exit::v2::{EntryPoint, ExitPoint},
    mixnet_traffic::v5::MixnetTrafficConfig,
};
use std::os::unix::fs::PermissionsExt;

const DEFAULT_DATA_DIR: &str = "/etc/nym/data";
const DEFAULT_LOG_DIR: &str = "/var/log/nym-vpnd";
const DEFAULT_CONFIG_DIR: &str = "/etc/nym";
pub const DEFAULT_CONFIG_FILE_TOML: &str = "nym-vpnd.toml";
pub const DEFAULT_CONFIG_FILE_JSON: &str = "nym-vpnd.json";
pub const DEFAULT_LOG_FILE: &str = "nym-vpnd.log";
pub const DEFAULT_OLD_LOG_FILE: &str = "nym-vpnd.old.log";

pub const DEFAULT_GLOBAL_CONFIG_FILE_TOML: &str = "config.toml";
pub const DEFAULT_GLOBAL_CONFIG_FILE_JSON: &str = "config.json";

//
// NetworkEnvironments
//

#[derive(Debug, Clone)]
pub enum NetworkEnvironments {
    Mainnet,
    Sandbox,
    Canary,
    Evil,
}

impl fmt::Display for NetworkEnvironments {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetworkEnvironments::Mainnet => write!(f, "mainnet"),
            NetworkEnvironments::Sandbox => write!(f, "sandbox"),
            NetworkEnvironments::Canary => write!(f, "canary"),
            NetworkEnvironments::Evil => write!(f, "evil"),
        }
    }
}

impl TryFrom<&str> for NetworkEnvironments {
    type Error = &'static str;

    fn try_from(env: &str) -> Result<Self, Self::Error> {
        match env {
            "mainnet" => Ok(NetworkEnvironments::Mainnet),
            "sandbox" => Ok(NetworkEnvironments::Sandbox),
            "canary" => Ok(NetworkEnvironments::Canary),
            "evil" => Ok(NetworkEnvironments::Evil),
            _ => Err("Invalid network environment"),
        }
    }
}

//
// Gateway pairs
//

/// The WireGuard and the mixnet gateway pair.
pub(super) struct GatewayPairs {
    pub entry_point: nym_vpn_lib_types::EntryPoint,
    pub exit_point: nym_vpn_lib_types::ExitPoint,
    pub mixnet_entry_point: nym_vpn_lib_types::EntryPoint,
    pub mixnet_exit_point: nym_vpn_lib_types::ExitPoint,
}

/// Configs written before the pairs were split per tunnel type held one pair
/// for whichever type `two_hop` selected. It stays with that type. The other
/// type gets a copy, except of a pinned gateway, which may not serve that
/// type: that side starts on Automatic.
pub(super) fn split_shared_pair(
    entry_point: nym_vpn_lib_types::EntryPoint,
    exit_point: nym_vpn_lib_types::ExitPoint,
    two_hop: bool,
) -> GatewayPairs {
    let entry_copy = match entry_point.pinned_gateway() {
        Some(_) => nym_vpn_lib_types::EntryPoint::Random,
        None => entry_point.clone(),
    };
    let exit_copy = match exit_point.pinned_gateway() {
        Some(_) => nym_vpn_lib_types::ExitPoint::Random,
        None => exit_point.clone(),
    };
    if two_hop {
        GatewayPairs {
            entry_point,
            exit_point,
            mixnet_entry_point: entry_copy,
            mixnet_exit_point: exit_copy,
        }
    } else {
        GatewayPairs {
            entry_point: entry_copy,
            exit_point: exit_copy,
            mixnet_entry_point: entry_point,
            mixnet_exit_point: exit_point,
        }
    }
}

//
// External, versioned, representation of the vpn service config file.
//

/// Represents the version of the vpn service config file.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
enum VpnServiceConfigVersion {
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8,
}

impl VpnServiceConfigVersion {
    /// Returns the latest version of the config file.
    pub fn latest() -> Self {
        VpnServiceConfigVersion::V8
    }
}

impl fmt::Display for VpnServiceConfigVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            VpnServiceConfigVersion::V1 => "v1",
            VpnServiceConfigVersion::V2 => "v2",
            VpnServiceConfigVersion::V3 => "v3",
            VpnServiceConfigVersion::V4 => "v4",
            VpnServiceConfigVersion::V5 => "v5",
            VpnServiceConfigVersion::V6 => "v6",
            VpnServiceConfigVersion::V7 => "v7",
            VpnServiceConfigVersion::V8 => "v8",
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "version")]
#[serde(rename_all = "snake_case")]
enum VpnServiceConfigExt {
    V1(v1::VpnServiceConfig),
    V2(v2::VpnServiceConfig),
    V3(v3::VpnServiceConfig),
    V4(v4::VpnServiceConfig),
    V5(v5::VpnServiceConfig),
    V6(v6::VpnServiceConfig),
    V7(v7::VpnServiceConfig),
    V8(v8::VpnServiceConfig),
}

impl VpnServiceConfigExt {
    fn version(&self) -> VpnServiceConfigVersion {
        match self {
            VpnServiceConfigExt::V1(_) => VpnServiceConfigVersion::V1,
            VpnServiceConfigExt::V2(_) => VpnServiceConfigVersion::V2,
            VpnServiceConfigExt::V3(_) => VpnServiceConfigVersion::V3,
            VpnServiceConfigExt::V4(_) => VpnServiceConfigVersion::V4,
            VpnServiceConfigExt::V5(_) => VpnServiceConfigVersion::V5,
            VpnServiceConfigExt::V6(_) => VpnServiceConfigVersion::V6,
            VpnServiceConfigExt::V7(_) => VpnServiceConfigVersion::V7,
            VpnServiceConfigExt::V8(_) => VpnServiceConfigVersion::V8,
        }
    }
}

impl TryFrom<VpnServiceConfigExt> for nym_vpn_lib_types::VpnServiceConfig {
    type Error = ConfigSetupError;

    fn try_from(value: VpnServiceConfigExt) -> Result<Self, Self::Error> {
        match value {
            VpnServiceConfigExt::V1(v1) => nym_vpn_lib_types::VpnServiceConfig::try_from(v1),
            VpnServiceConfigExt::V2(v2) => nym_vpn_lib_types::VpnServiceConfig::try_from(v2),
            VpnServiceConfigExt::V3(v3) => nym_vpn_lib_types::VpnServiceConfig::try_from(v3),
            VpnServiceConfigExt::V4(v4) => nym_vpn_lib_types::VpnServiceConfig::try_from(v4),
            VpnServiceConfigExt::V5(v5) => nym_vpn_lib_types::VpnServiceConfig::try_from(v5),
            VpnServiceConfigExt::V6(v6) => nym_vpn_lib_types::VpnServiceConfig::try_from(v6),
            VpnServiceConfigExt::V7(v7) => nym_vpn_lib_types::VpnServiceConfig::try_from(v7),
            VpnServiceConfigExt::V8(v8) => nym_vpn_lib_types::VpnServiceConfig::try_from(v8),
        }
    }
}

impl TryFrom<&nym_vpn_lib_types::VpnServiceConfig> for VpnServiceConfigExt {
    type Error = ConfigSetupError;

    fn try_from(value: &nym_vpn_lib_types::VpnServiceConfig) -> Result<Self, Self::Error> {
        let entry_point = EntryPoint::try_from(&value.entry_point)?;
        let exit_point = ExitPoint::try_from(&value.exit_point)?;
        let mixnet_entry_point = EntryPoint::try_from(&value.mixnet_entry_point)?;
        let mixnet_exit_point = ExitPoint::try_from(&value.mixnet_exit_point)?;

        let custom_dns = value
            .custom_dns
            .iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>();

        let mixnet_traffic = MixnetTrafficConfig::from(&value.mixnet_traffic);

        let inbound_exemptions = value
            .inbound_exemptions
            .iter()
            .map(|e| v8::InboundExemption {
                proto: match e.proto {
                    nym_vpn_lib_types::InboundExemptionProtocol::Tcp => {
                        v8::InboundExemptionProtocol::Tcp
                    }
                    nym_vpn_lib_types::InboundExemptionProtocol::Udp => {
                        v8::InboundExemptionProtocol::Udp
                    }
                },
                dport: e.dport,
                label: e.label.clone(),
            })
            .collect();

        let v8 = v8::VpnServiceConfig {
            entry_point,
            exit_point,
            allow_lan: value.allow_lan,
            disable_ipv6: value.disable_ipv6,
            enable_two_hop: value.enable_two_hop,
            enable_bridges: value.enable_bridges,
            enable_lewes_protocol: value.enable_lewes_protocol,
            netstack: value.netstack,
            min_gateway_vpn_performance: value.min_gateway_vpn_performance,
            residential_exit: value.residential_exit,
            enable_custom_dns: value.enable_custom_dns,
            custom_dns,
            enable_ad_blocking: value.enable_ad_blocking,
            mixnet_traffic,
            killswitch: value.killswitch,
            legacy_split_tunnel: value.legacy_split_tunnel,
            inbound_exemptions,
            stealth_api: value.stealth_api,
            gateway_independence: v8::GatewayIndependence::from(&value.gateway_independence),
            always_on: value.always_on,
            dual_tunnel: value.dual_tunnel,
            mixnet_through_fast: value.mixnet_through_fast,
            mixnet_entry_point: Some(mixnet_entry_point),
            mixnet_exit_point: Some(mixnet_exit_point),
        };

        Ok(VpnServiceConfigExt::V8(v8))
    }
}

//
// ConfigSetupError
//

#[derive(thiserror::Error, Debug)]
pub enum ConfigSetupError {
    #[error("failed to serialize JSON config file {file}")]
    SerializeJson {
        file: PathBuf,
        #[source]
        error: Box<serde_json::Error>,
    },

    #[error("failed to parse TOML config file {file}")]
    ParseToml {
        file: PathBuf,
        #[source]
        error: Box<toml::de::Error>,
    },

    #[error("failed to parse JSON config file {file}")]
    ParseJson {
        file: PathBuf,
        #[source]
        error: Box<serde_json::Error>,
    },

    #[error("failed to read config file {file}")]
    ReadConfig {
        file: PathBuf,
        #[source]
        error: io::Error,
    },

    #[error("failed to get parent directory of {file}")]
    GetParentDirectory { file: PathBuf },

    #[error("failed to create directory {dir}")]
    CreateDirectory {
        dir: PathBuf,
        #[source]
        error: io::Error,
    },

    #[error("failed to write file {file}")]
    WriteFile {
        file: PathBuf,
        #[source]
        error: io::Error,
    },

    #[error("failed to set permissions for directory {dir}")]
    SetPermissions {
        dir: PathBuf,
        #[source]
        error: io::Error,
    },

    #[error("failed to convert entry point: {0}")]
    EntryPoint(String),

    #[error("failed to convert exit point: {0}")]
    ExitPoint(String),

    #[error("failed to convert IP address")]
    IpAddress {
        #[source]
        error: Box<std::net::AddrParseError>,
    },

    #[error("failed to convert user agent {user_agent}")]
    UserAgent {
        user_agent: String, // Importing UserAgentError seems impossible.
    },
}

fn default_data_dir() -> PathBuf {
    DEFAULT_DATA_DIR.into()
}

pub fn data_dir() -> PathBuf {
    std::env::var("NYM_VPND_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| default_data_dir())
}

fn default_log_dir() -> PathBuf {
    DEFAULT_LOG_DIR.into()
}

pub fn log_dir() -> PathBuf {
    std::env::var("NYM_VPND_LOG_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| default_log_dir())
}

pub fn default_config_dir() -> PathBuf {
    DEFAULT_CONFIG_DIR.into()
}

pub fn config_dir() -> PathBuf {
    std::env::var("NYM_VPND_CONFIG_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| default_config_dir())
}

pub async fn read_toml_config_file<C>(file_path: &Path) -> Result<C, ConfigSetupError>
where
    C: DeserializeOwned,
{
    let file_content =
        fs::read_to_string(file_path)
            .await
            .map_err(|error| ConfigSetupError::ReadConfig {
                file: file_path.to_path_buf(),
                error,
            })?;
    toml::from_str(&file_content).map_err(|error| ConfigSetupError::ParseToml {
        file: file_path.to_path_buf(),
        error: Box::new(error),
    })
}

pub async fn read_json_config_file<C>(file_path: &Path) -> Result<C, ConfigSetupError>
where
    C: DeserializeOwned,
{
    let bytes = tokio::fs::read(file_path)
        .await
        .map_err(|error| ConfigSetupError::ReadConfig {
            file: file_path.to_path_buf(),
            error,
        })?;

    serde_json::from_slice(&bytes).map_err(|error| ConfigSetupError::ParseJson {
        file: file_path.to_path_buf(),
        error: Box::new(error),
    })
}

pub async fn write_json_config_file<C>(file_path: &Path, config: &C) -> Result<(), ConfigSetupError>
where
    C: Serialize,
{
    let json_bytes =
        serde_json::to_vec_pretty(&config).map_err(|error| ConfigSetupError::SerializeJson {
            file: file_path.to_path_buf(),
            error: Box::new(error),
        })?;

    let config_dir = file_path
        .parent()
        .ok_or_else(|| ConfigSetupError::GetParentDirectory {
            file: file_path.to_path_buf(),
        })?;

    fs::create_dir_all(config_dir)
        .await
        .map_err(|error| ConfigSetupError::CreateDirectory {
            dir: config_dir.to_path_buf(),
            error,
        })?;

    // Temp + fsync + rename: a power cut mid-write must never leave a
    // truncated config, which would reset every setting to defaults.
    let tmp_path = file_path.with_extension("json.tmp");

    let mut file = fs::File::create(&tmp_path)
        .await
        .map_err(|error| ConfigSetupError::WriteFile {
            file: tmp_path.clone(),
            error,
        })?;

    file.write_all(&json_bytes)
        .await
        .map_err(|error| ConfigSetupError::WriteFile {
            file: tmp_path.clone(),
            error,
        })?;

    // tokio's File reports write errors on the NEXT operation and sync_all()
    // swallows a pending one; without this flush an ENOSPC write "succeeds".
    file.flush()
        .await
        .map_err(|error| ConfigSetupError::WriteFile {
            file: tmp_path.clone(),
            error,
        })?;

    // Data must reach disk before the rename does, or a power cut still
    // leaves an empty file under the final name.
    file.sync_all()
        .await
        .map_err(|error| ConfigSetupError::WriteFile {
            file: tmp_path.clone(),
            error,
        })?;
    drop(file);

    fs::rename(&tmp_path, file_path)
        .await
        .map_err(|error| ConfigSetupError::WriteFile {
            file: file_path.to_path_buf(),
            error,
        })
}

pub async fn create_data_dir(data_dir: &Path, network_name: &str) -> Result<(), ConfigSetupError> {
    let network_data_dir = data_dir.join(network_name);

    fs::create_dir_all(&network_data_dir)
        .await
        .map_err(|error| ConfigSetupError::CreateDirectory {
            dir: network_data_dir.clone(),
            error,
        })?;

    tracing::debug!(
        "Making sure data dir exists at {}",
        network_data_dir.display()
    );

    for dir_path in [&network_data_dir, data_dir] {
        let permissions = std::fs::Permissions::from_mode(0o700);
        fs::set_permissions(dir_path, permissions)
            .await
            .map_err(|error| ConfigSetupError::SetPermissions {
                dir: dir_path.to_path_buf(),
                error,
            })?;
    }

    Ok(())
}

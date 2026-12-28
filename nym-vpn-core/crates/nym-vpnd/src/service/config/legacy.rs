// Copyright 2025 - Nym Technologies SA <contact@nymtech.net>
// SPDX-License-Identifier: GPL-3.0-only

use crate::service::{
    ConfigSetupError,
    config::{
        entry_exit::legacy::{EntryPoint, ExitPoint},
        split_shared_pair,
    },
};
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct VpnServiceConfig {
    pub(crate) entry_point: EntryPoint,
    pub(crate) exit_point: ExitPoint,
}

impl TryFrom<VpnServiceConfig> for nym_vpn_lib_types::VpnServiceConfig {
    type Error = ConfigSetupError;

    fn try_from(value: VpnServiceConfig) -> Result<Self, Self::Error> {
        let pairs = split_shared_pair(
            value.entry_point.try_into()?,
            value.exit_point.try_into()?,
            nym_vpn_lib_types::VpnServiceConfig::default().enable_two_hop,
        );
        Ok(Self {
            entry_point: pairs.entry_point,
            exit_point: pairs.exit_point,
            mixnet_entry_point: pairs.mixnet_entry_point,
            mixnet_exit_point: pairs.mixnet_exit_point,
            killswitch: false,
            legacy_split_tunnel: false,
            stealth_api: false,
            always_on: false,
            dual_tunnel: false,
            mixnet_through_fast: true,
            gateway_independence: Default::default(),
            ..Default::default()
        })
    }
}

// Copyright 2025 - Nym Technologies SA <contact@nymtech.net>
// SPDX-License-Identifier: GPL-3.0-only

use std::{fmt, net::IpAddr, ops::RangeInclusive, time::Duration};

const LOOP_COVER_DELAY_RANGE: RangeInclusive<u32> = 0..=200;
const AVG_PACKET_DELAY_RANGE: RangeInclusive<u32> = 0..=200;
const MESSAGE_SENDING_DELAY_RANGE: RangeInclusive<u32> = 5..=50;

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

#[cfg(feature = "typescript-bindings")]
use ts_rs::TS;

use crate::{
    EntryPoint, ErrorStateReason, ExitPoint, GatewayIndependence, NymNetworkDetails, NymVpnNetwork,
};

#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(
    feature = "typescript-bindings",
    derive(TS),
    ts(export),
    ts(export_to = "bindings.ts")
)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "typescript-bindings", serde(rename_all = "camelCase"))]
pub struct VpnServiceConfig {
    /// The WireGuard pair: the two-hop tunnel's entry and exit.
    pub entry_point: EntryPoint,
    pub exit_point: ExitPoint,
    /// The mixnet pair, used wherever the mixnet runs: the main tunnel in
    /// mixnet mode and the side tunnel beside two-hop.
    pub mixnet_entry_point: EntryPoint,
    pub mixnet_exit_point: ExitPoint,
    pub allow_lan: bool,
    pub disable_ipv6: bool,
    pub enable_two_hop: bool,
    pub enable_bridges: bool,
    pub enable_lewes_protocol: bool,
    pub netstack: bool,
    pub min_gateway_vpn_performance: Option<u8>,
    pub residential_exit: bool,
    pub enable_custom_dns: bool,
    pub custom_dns: Vec<IpAddr>,
    pub enable_ad_blocking: bool,
    pub mixnet_traffic: MixnetTrafficConfig,
    pub killswitch: bool,
    /// Hand routing to `luci-app-pbr`: the daemon withholds the default route
    /// into the tunnel. Forces the kill-switch off.
    pub legacy_split_tunnel: bool,
    pub inbound_exemptions: Vec<InboundExemption>,
    /// Front every Nym API request through the cover domains instead of only
    /// on retry. API traffic only, so a change needs no reconnect.
    pub stealth_api: bool,
    /// Which relations between the entry and the exit gateway rule a pair out
    /// (same node family, ASN, subnet) and whether to remind the user when the
    /// pair is not independent. Changing a criterion re-selects the gateways.
    pub gateway_independence: GatewayIndependence,
    /// Always On: the daemon connects on start (once a default route exists)
    /// and keeps retrying error states with backoff until told to disconnect.
    /// A policy switch, not a tunnel setting: toggling it never reconnects.
    pub always_on: bool,
    /// Run a mixnet tunnel beside the two-hop tunnel for the traffic carrying
    /// the side-tunnel fwmark (0x14f), which is unreachable whenever no mixnet
    /// tunnel carries it. Toggling it leaves the two-hop tunnel up.
    pub dual_tunnel: bool,
    /// Whether that mixnet tunnel reaches its entry gateway through the
    /// two-hop tunnel, which hides the home address from it, or straight from
    /// the WAN, as in mixnet mode. Toggling it reconnects only that tunnel.
    pub mixnet_through_fast: bool,
}

/// Observed state, not configuration: whether the configured DNS is in force.
/// `User` whenever dnsmasq has a committed `noresolv` (AdGuard Home,
/// https-dns-proxy, stubby); the daemon then leaves its upstreams alone.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(
    feature = "typescript-bindings",
    derive(TS),
    ts(export),
    ts(export_to = "bindings.ts")
)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum DnsUpstreamOwner {
    Vpn,
    /// Configured DNS is **not** applied; the user's own forwards resolve.
    User,
    NotApplicable,
}

impl fmt::Display for DnsUpstreamOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vpn => f.write_str("vpn"),
            Self::User => f.write_str("user"),
            Self::NotApplicable => f.write_str("n/a"),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum InboundExemptionProtocol {
    Tcp,
    Udp,
}

impl fmt::Display for InboundExemptionProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InboundExemptionProtocol::Tcp => "tcp".fmt(f),
            InboundExemptionProtocol::Udp => "udp".fmt(f),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct InboundExemption {
    pub proto: InboundExemptionProtocol,
    pub dport: u16,
    pub label: Option<String>,
}

impl fmt::Display for InboundExemption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.proto, self.dport)?;
        if let Some(label) = &self.label {
            write!(f, " ({label})")?;
        }
        Ok(())
    }
}

impl fmt::Display for VpnServiceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "entry point: {:?}, exit point: {:?}",
            self.entry_point, self.exit_point,
        )?;
        writeln!(
            f,
            "mixnet entry point: {:?}, mixnet exit point: {:?}",
            self.mixnet_entry_point, self.mixnet_exit_point,
        )?;
        writeln!(
            f,
            "allow_lan: {}, disable_ipv6: {}, enable_two_hop: {}, enable_lewes_protocol: {}, netstack: {}",
            self.allow_lan,
            self.disable_ipv6,
            self.enable_two_hop,
            self.enable_lewes_protocol,
            self.netstack
        )?;
        writeln!(
            f,
            "min_gateway_vpn_performance: {:?}",
            self.min_gateway_vpn_performance
        )?;
        writeln!(f, "residential_exit: {}", self.residential_exit)?;
        writeln!(
            f,
            "enable_custom_dns: {}, custom_dns: {}",
            self.enable_custom_dns,
            self.custom_dns
                .iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )?;
        writeln!(f, "enable_ad_blocking: {}", self.enable_ad_blocking)?;
        writeln!(f, "killswitch: {}", self.killswitch)?;
        writeln!(f, "legacy_split_tunnel: {}", self.legacy_split_tunnel)?;
        writeln!(f, "stealth_api: {}", self.stealth_api)?;
        writeln!(f, "gateway_independence: {}", self.gateway_independence)?;
        writeln!(f, "always_on: {}", self.always_on)?;
        writeln!(f, "dual_tunnel: {}", self.dual_tunnel)?;
        writeln!(f, "mixnet_through_fast: {}", self.mixnet_through_fast)?;
        writeln!(f, "mixnet traffic config: {}", self.mixnet_traffic)?;

        Ok(())
    }
}

impl Default for VpnServiceConfig {
    fn default() -> Self {
        Self {
            entry_point: EntryPoint::Country {
                two_letter_iso_country_code: "CH".to_owned(),
            },
            exit_point: ExitPoint::Country {
                two_letter_iso_country_code: "CH".to_owned(),
            },
            // Automatic: the side tunnel then avoids the two-hop pair freely.
            mixnet_entry_point: EntryPoint::Random,
            mixnet_exit_point: ExitPoint::Random,
            allow_lan: true,
            // OpenWrt default: off. Exits without IPv6 egress would leave LAN
            // clients waiting out an IPv6 timeout before every IPv4 fallback.
            disable_ipv6: true,
            enable_two_hop: true,
            enable_bridges: false,
            enable_lewes_protocol: false,
            netstack: false,
            min_gateway_vpn_performance: None,
            residential_exit: false,
            enable_custom_dns: false,
            custom_dns: vec![],
            enable_ad_blocking: false,
            mixnet_traffic: MixnetTrafficConfig::default(),
            killswitch: true,
            legacy_split_tunnel: false,
            inbound_exemptions: Vec::new(),
            stealth_api: false,
            gateway_independence: GatewayIndependence::default(),
            always_on: false,
            dual_tunnel: false,
            mixnet_through_fast: true,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[cfg_attr(
    feature = "typescript-bindings",
    derive(TS),
    ts(export),
    ts(export_to = "bindings.ts")
)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "typescript-bindings", serde(rename_all = "camelCase"))]
pub struct MixnetTrafficConfig {
    pub poisson_parameter_for_loop_cover_stream: Option<u32>,
    pub average_packet_delay: Option<u32>,
    pub message_sending_average_delay: Option<u32>,

    pub disable_poisson_rate: bool,
    pub disable_background_cover_traffic: bool,

    pub min_mixnode_performance: Option<u8>,
    pub min_gateway_mixnet_performance: Option<u8>,
}

impl fmt::Display for MixnetTrafficConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "poisson_parameter_for_loop_cover_stream: {:?}, average_packet_delay: {:?}, message_sending_average_delay: {:?}",
            self.poisson_parameter_for_loop_cover_stream,
            self.average_packet_delay,
            self.message_sending_average_delay,
        )?;
        writeln!(
            f,
            "disable_poisson_rate: {}, disable_background_cover_traffic: {}",
            self.disable_poisson_rate, self.disable_background_cover_traffic
        )?;
        writeln!(
            f,
            "min_mixnode_performance: {:?}, min_gateway_mixnet_performance: {:?}",
            self.min_mixnode_performance, self.min_gateway_mixnet_performance
        )?;
        Ok(())
    }
}

impl MixnetTrafficConfig {
    pub fn validate(&self) -> Result<(), String> {
        if let Some(v) = self.poisson_parameter_for_loop_cover_stream
            && !LOOP_COVER_DELAY_RANGE.contains(&v)
        {
            return Err(format!(
                "poisson_parameter_for_loop_cover_stream must be between {} and {} ms (got {})",
                LOOP_COVER_DELAY_RANGE.start(),
                LOOP_COVER_DELAY_RANGE.end(),
                v
            ));
        }

        if let Some(v) = self.average_packet_delay
            && !AVG_PACKET_DELAY_RANGE.contains(&v)
        {
            return Err(format!(
                "average_packet_delay must be between {} and {} ms (got {})",
                AVG_PACKET_DELAY_RANGE.start(),
                AVG_PACKET_DELAY_RANGE.end(),
                v
            ));
        }

        if let Some(v) = self.message_sending_average_delay
            && !MESSAGE_SENDING_DELAY_RANGE.contains(&v)
        {
            return Err(format!(
                "message_sending_average_delay must be between {} and {} ms (got {})",
                MESSAGE_SENDING_DELAY_RANGE.start(),
                MESSAGE_SENDING_DELAY_RANGE.end(),
                v
            ));
        }

        Ok(())
    }
}

/// A snapshot of the daemon's Always On supervisor, polled by clients.
///
/// `enabled` is the persisted setting; `active` says the daemon currently
/// wants the tunnel up (target state Secured); `paused` that the user
/// disconnected for this session, which suspends the supervisor without
/// touching the setting. While retrying, `attempt` counts the retries of
/// the current error series and `next_retry_in` the time to the next one;
/// `latched_reason` names the terminal error that stopped retries until the
/// configuration, the account state or the user changes something.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct AlwaysOnStatus {
    pub enabled: bool,
    pub active: bool,
    pub paused: bool,
    pub attempt: u32,
    pub next_retry_in: Option<Duration>,
    pub last_error: Option<ErrorStateReason>,
    pub latched_reason: Option<String>,
}

impl fmt::Display for AlwaysOnStatus {
    /// The one-liner `nym-vpnc status` prints after `State:`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.enabled {
            return write!(f, "off");
        }
        if self.paused {
            return write!(f, "paused (disconnected by user)");
        }
        if let Some(reason) = &self.latched_reason {
            return write!(f, "stopped — {reason}");
        }
        if let Some(next) = self.next_retry_in {
            write!(f, "retrying in {} s (attempt {}", next.as_secs(), self.attempt)?;
            if let Some(err) = &self.last_error {
                write!(f, ", last error {err:?}")?;
            }
            return write!(f, ")");
        }
        if !self.active {
            return write!(f, "on");
        }
        write!(f, "active")
    }
}

/// The target tunnel state.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[cfg_attr(
    feature = "typescript-bindings",
    derive(TS),
    ts(export),
    ts(export_to = "bindings.ts")
)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "typescript-bindings", serde(rename_all = "camelCase"))]
pub enum TargetState {
    /// Unsecure the device.
    Unsecured,

    /// Secure the device.
    Secured,
}

impl fmt::Display for TargetState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            TargetState::Unsecured => "Unsecured",
            TargetState::Secured => "Secured",
        };
        write!(f, "{s}")
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(
    feature = "typescript-bindings",
    derive(TS),
    ts(export),
    ts(export_to = "bindings.ts")
)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "typescript-bindings", serde(rename_all = "camelCase"))]
pub struct VpnServiceInfo {
    pub version: String,
    #[cfg_attr(feature = "typescript-bindings", ts(as = "String"))]
    #[cfg_attr(feature = "serde", serde(with = "time::serde::iso8601::option"))]
    pub build_timestamp: Option<OffsetDateTime>,
    pub triple: String,
    pub platform: String,
    pub git_commit: String,
    pub nym_network: NymNetworkDetails,
    pub nym_vpn_network: NymVpnNetwork,
}

impl VpnServiceInfo {
    /// Whether any Nym API URL carries cover domains; Stealth API has nothing
    /// to act on without them.
    pub fn has_api_cover_domains(&self) -> bool {
        let has_front = |api_url: &crate::ApiUrl| {
            api_url
                .front_hosts
                .as_ref()
                .is_some_and(|hosts| !hosts.is_empty())
        };
        self.nym_vpn_network.nym_vpn_api_urls.iter().any(has_front)
            || self
                .nym_network
                .nym_api_urls
                .iter()
                .flatten()
                .any(has_front)
    }
}

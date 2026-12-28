// Copyright 2024 - Nym Technologies SA <contact@nymtech.net>
// SPDX-License-Identifier: GPL-3.0-only

use std::{net::IpAddr, path::PathBuf};

use futures::{StreamExt, stream::BoxStream};
use tokio::{
    sync::{
        broadcast,
        mpsc::{self, UnboundedReceiver, UnboundedSender},
        oneshot,
    },
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;
use tonic::{Request, Response, Status, transport::Server};

use nym_vpn_lib_types::{
    EnableSocks5Request, EntryPoint, ExitPoint, GatewayTestParams, GetDeeplinkParams,
    ListGatewaysOptions, LookupGatewayFilters, TargetState, TunnelEvent,
};

use nym_vpn_proto::proto::{
    self, MixnetTrafficConfig,
    nym_vpn_service_server::{NymVpnService, NymVpnServiceServer},
};

use crate::service::{GatewayTestError, SetNetworkError, Socks5Error, VpnServiceCommand};

pub type Result<T> = std::result::Result<T, tonic::Status>;

pub struct CommandInterface {
    vpn_command_tx: UnboundedSender<VpnServiceCommand>,

    tunnel_event_rx: broadcast::Receiver<TunnelEvent>,
}

impl CommandInterface {
    fn new(
        vpn_command_tx: UnboundedSender<VpnServiceCommand>,
        tunnel_event_rx: broadcast::Receiver<TunnelEvent>,
    ) -> Self {
        Self {
            vpn_command_tx,
            tunnel_event_rx,
        }
    }

    async fn send_and_wait<R, F, O>(&self, command: F, opts: O) -> Result<R>
    where
        F: FnOnce(oneshot::Sender<R>, O) -> VpnServiceCommand,
    {
        let (tx, rx) = oneshot::channel();

        self.vpn_command_tx
            .send(command(tx, opts))
            .map_err(|_| tonic::Status::internal("Command channel is closed"))?;

        rx.await
            .map_err(|_| tonic::Status::internal("Response channel is closed"))
    }
}

#[tonic::async_trait]
impl NymVpnService for CommandInterface {
    async fn info(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::InfoResponse>> {
        let info = self.send_and_wait(VpnServiceCommand::Info, ()).await?;
        let response = proto::InfoResponse::from(info);

        Ok(tonic::Response::new(response))
    }

    async fn get_config(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::GetConfigResponse>> {
        let config = self.send_and_wait(VpnServiceCommand::GetConfig, ()).await?;

        let response = proto::GetConfigResponse {
            config: Some(proto::VpnServiceConfig::from(config)),
        };

        Ok(tonic::Response::new(response))
    }

    async fn set_entry_point(
        &self,
        request: tonic::Request<proto::EntryNode>,
    ) -> Result<tonic::Response<()>> {
        let entry_point = EntryPoint::try_from(request.into_inner())
            .map_err(|e| tonic::Status::invalid_argument(format!("Invalid entry point: {e}")))?;

        self
            .send_and_wait(VpnServiceCommand::SetEntryPoint, entry_point)
            .await
            .map_err(|e| tonic::Status::internal(format!("Failed to set VPN entry point: {e}")))?
            .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn set_exit_point(
        &self,
        request: tonic::Request<proto::ExitNode>,
    ) -> Result<tonic::Response<()>> {
        let exit_point = ExitPoint::try_from(request.into_inner())
            .map_err(|e| tonic::Status::invalid_argument(format!("Invalid exit point: {e}")))?;

        self
            .send_and_wait(VpnServiceCommand::SetExitPoint, exit_point)
            .await
            .map_err(|e| tonic::Status::internal(format!("Failed to set VPN exit point: {e}")))?
            .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn set_mixnet_entry_point(
        &self,
        request: tonic::Request<proto::EntryNode>,
    ) -> Result<tonic::Response<()>> {
        let entry_point = EntryPoint::try_from(request.into_inner())
            .map_err(|e| tonic::Status::invalid_argument(format!("Invalid entry point: {e}")))?;

        self.send_and_wait(VpnServiceCommand::SetMixnetEntryPoint, entry_point)
            .await
            .map_err(|e| tonic::Status::internal(format!("Failed to set mixnet entry point: {e}")))?
            .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn set_mixnet_exit_point(
        &self,
        request: tonic::Request<proto::ExitNode>,
    ) -> Result<tonic::Response<()>> {
        let exit_point = ExitPoint::try_from(request.into_inner())
            .map_err(|e| tonic::Status::invalid_argument(format!("Invalid exit point: {e}")))?;

        self.send_and_wait(VpnServiceCommand::SetMixnetExitPoint, exit_point)
            .await
            .map_err(|e| tonic::Status::internal(format!("Failed to set mixnet exit point: {e}")))?
            .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn set_disable_ipv6(&self, request: tonic::Request<bool>) -> Result<tonic::Response<()>> {
        let disable_ipv6 = request.into_inner();

        self
            .send_and_wait(VpnServiceCommand::SetDisableIPv6, disable_ipv6)
            .await
            .map_err(|e| tonic::Status::internal(format!("Failed to set IPv6 config: {e}")))?
            .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn set_enable_two_hop(
        &self,
        request: tonic::Request<bool>,
    ) -> Result<tonic::Response<()>> {
        let enable_two_hop = request.into_inner();

        self
            .send_and_wait(VpnServiceCommand::SetEnableTwoHop, enable_two_hop)
            .await
            .map_err(|e| tonic::Status::internal(format!("Failed to set two-hop config: {e}")))?
            .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn set_enable_bridges(
        &self,
        request: tonic::Request<bool>,
    ) -> Result<tonic::Response<()>> {
        let enable_bridges = request.into_inner();

        self
            .send_and_wait(VpnServiceCommand::SetEnableBridges, enable_bridges)
            .await
            .map_err(|e| tonic::Status::internal(format!("Failed to set enable bridges: {e}")))?
            .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn set_enable_lewes_protocol(
        &self,
        request: tonic::Request<bool>,
    ) -> Result<tonic::Response<()>> {
        let enable_lewes_protocol = request.into_inner();

        self
            .send_and_wait(
                VpnServiceCommand::SetEnableLewesProtocol,
                enable_lewes_protocol,
            )
            .await
            .map_err(|e| {
                tonic::Status::internal(format!("Failed to set lewes-protocol config: {e}"))
            })?
            .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn set_netstack(&self, request: tonic::Request<bool>) -> Result<tonic::Response<()>> {
        let netstack = request.into_inner();

        self
            .send_and_wait(VpnServiceCommand::SetNetstack, netstack)
            .await
            .map_err(|e| tonic::Status::internal(format!("Failed to set netstack config: {e}")))?
            .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn set_allow_lan(&self, request: tonic::Request<bool>) -> Result<tonic::Response<()>> {
        let allow_lan = request.into_inner();

        self
            .send_and_wait(VpnServiceCommand::SetAllowLan, allow_lan)
            .await
            .map_err(|e| tonic::Status::internal(format!("Failed to set allow lan: {e}")))?
            .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn set_killswitch(&self, request: tonic::Request<bool>) -> Result<tonic::Response<()>> {
        let killswitch = request.into_inner();

        self
            .send_and_wait(VpnServiceCommand::SetKillswitch, killswitch)
            .await
            .map_err(|e| {
                tonic::Status::internal(format!("Failed to set killswitch: {e}"))
            })?
            .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn set_stealth_api(&self, request: tonic::Request<bool>) -> Result<tonic::Response<()>> {
        let stealth_api = request.into_inner();

        self
            .send_and_wait(VpnServiceCommand::SetStealthApi, stealth_api)
            .await
            .map_err(|e| tonic::Status::internal(format!("Failed to set stealth API: {e}")))?
            .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn set_always_on(&self, request: tonic::Request<bool>) -> Result<tonic::Response<()>> {
        let always_on = request.into_inner();

        self
            .send_and_wait(VpnServiceCommand::SetAlwaysOn, always_on)
            .await
            .map_err(|e| tonic::Status::internal(format!("Failed to set always on: {e}")))?
            .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn set_mixnet_through_fast(
        &self,
        request: tonic::Request<bool>,
    ) -> Result<tonic::Response<()>> {
        let mixnet_through_fast = request.into_inner();

        self.send_and_wait(VpnServiceCommand::SetMixnetThroughFast, mixnet_through_fast)
            .await
            .map_err(|e| {
                tonic::Status::internal(format!("Failed to set the mixnet tunnel's route: {e}"))
            })?
            .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn set_dual_tunnel(&self, request: tonic::Request<bool>) -> Result<tonic::Response<()>> {
        let dual_tunnel = request.into_inner();

        self.send_and_wait(VpnServiceCommand::SetDualTunnel, dual_tunnel)
            .await
            .map_err(|e| tonic::Status::internal(format!("Failed to set dual tunnel: {e}")))?
            .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn get_always_on_status(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::AlwaysOnStatus>> {
        let status = self
            .send_and_wait(VpnServiceCommand::GetAlwaysOnStatus, ())
            .await?;
        Ok(tonic::Response::new(status.into()))
    }

    async fn set_legacy_split_tunnel(
        &self,
        request: tonic::Request<bool>,
    ) -> Result<tonic::Response<()>> {
        let legacy_split_tunnel = request.into_inner();

        self
            .send_and_wait(
                VpnServiceCommand::SetLegacySplitTunnel,
                legacy_split_tunnel,
            )
            .await
            .map_err(|e| {
                tonic::Status::internal(format!("Failed to set legacy split tunnel: {e}"))
            })?
            .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn set_enable_gateway_independence(
        &self,
        request: tonic::Request<bool>,
    ) -> Result<tonic::Response<()>> {
        let enabled = request.into_inner();

        self.send_and_wait(VpnServiceCommand::SetEnableGatewayIndependence, enabled)
            .await?
            .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn set_gateway_independence_notifications(
        &self,
        request: tonic::Request<bool>,
    ) -> Result<tonic::Response<()>> {
        let enabled = request.into_inner();

        self.send_and_wait(
            VpnServiceCommand::SetGatewayIndependenceNotifications,
            enabled,
        )
        .await?
        .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn set_inbound_exemptions(
        &self,
        request: tonic::Request<proto::InboundExemptionList>,
    ) -> Result<tonic::Response<()>> {
        let list = request.into_inner();
        let exemptions: Vec<nym_vpn_lib_types::InboundExemption> = list
            .exemptions
            .into_iter()
            .filter_map(|e| {
                let proto = match proto::InboundExemptionProtocol::try_from(e.proto).ok()? {
                    proto::InboundExemptionProtocol::Tcp => {
                        nym_vpn_lib_types::InboundExemptionProtocol::Tcp
                    }
                    proto::InboundExemptionProtocol::Udp => {
                        nym_vpn_lib_types::InboundExemptionProtocol::Udp
                    }
                    proto::InboundExemptionProtocol::Unspecified => return None,
                };
                Some(nym_vpn_lib_types::InboundExemption {
                    proto,
                    dport: e.dport as u16,
                    label: e.label,
                })
            })
            .collect();

        self
            .send_and_wait(VpnServiceCommand::SetInboundExemptions, exemptions)
            .await
            .map_err(|e| {
                tonic::Status::internal(format!("Failed to set inbound exemptions: {e}"))
            })?
            .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn get_inbound_exemptions(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::InboundExemptionList>> {
        let exemptions: Vec<nym_vpn_lib_types::InboundExemption> = self
            .send_and_wait(VpnServiceCommand::GetInboundExemptions, ())
            .await
            .map_err(|e| {
                tonic::Status::internal(format!("Failed to get inbound exemptions: {e}"))
            })?;

        let list = proto::InboundExemptionList {
            exemptions: exemptions
                .into_iter()
                .map(|e| proto::InboundExemption {
                    proto: match e.proto {
                        nym_vpn_lib_types::InboundExemptionProtocol::Tcp => {
                            proto::InboundExemptionProtocol::Tcp as i32
                        }
                        nym_vpn_lib_types::InboundExemptionProtocol::Udp => {
                            proto::InboundExemptionProtocol::Udp as i32
                        }
                    },
                    dport: e.dport as u32,
                    label: e.label,
                })
                .collect(),
        };

        Ok(tonic::Response::new(list))
    }

    async fn set_residential_exit(
        &self,
        request: tonic::Request<bool>,
    ) -> Result<tonic::Response<()>> {
        let residential_exit = request.into_inner();

        self
            .send_and_wait(VpnServiceCommand::SetResidentialExit, residential_exit)
            .await
            .map_err(|e| {
                tonic::Status::internal(format!("Failed to set residential exit only: {e}"))
            })?
            .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn set_enable_custom_dns(
        &self,
        request: tonic::Request<bool>,
    ) -> Result<tonic::Response<()>> {
        let enable_custom_dns = request.into_inner();

        self
            .send_and_wait(VpnServiceCommand::SetEnableCustomDns, enable_custom_dns)
            .await
            .map_err(|e| {
                tonic::Status::internal(format!("Failed to set enable custom DNS: {e}"))
            })?
            .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn set_custom_dns(
        &self,
        request: tonic::Request<proto::IpAddrList>,
    ) -> Result<tonic::Response<()>> {
        let custom_dns: Vec<IpAddr> = request
            .into_inner()
            .try_into()
            .map_err(|e| tonic::Status::invalid_argument(format!("Invalid Custom DNS: {e}")))?;

        self
            .send_and_wait(VpnServiceCommand::SetCustomDns, custom_dns)
            .await
            .map_err(|e| tonic::Status::internal(format!("Failed to set custom DNS: {e}")))?
            .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn set_enable_ad_blocking(
        &self,
        request: tonic::Request<bool>,
    ) -> Result<tonic::Response<()>> {
        let enable = request.into_inner();

        self
            .send_and_wait(VpnServiceCommand::SetEnableAdBlocking, enable)
            .await
            .map_err(|e| {
                tonic::Status::internal(format!("Failed to set enable ad-blocking: {e}"))
            })?
            .map_err(tonic::Status::internal)?;

        Ok(tonic::Response::new(()))
    }

    async fn set_mixnet_traffic_config(
        &self,
        request: Request<MixnetTrafficConfig>,
    ) -> std::result::Result<Response<()>, Status> {
        let mixnet_traffic_config: nym_vpn_lib_types::MixnetTrafficConfig =
            request.into_inner().into();

        self.send_and_wait(
            VpnServiceCommand::SetMixnetTrafficConfig,
            mixnet_traffic_config,
        )
        .await
        .map_err(|e| Status::internal(format!("[set_mixnet_traffic_config] transport error: {e}")))?
        .map_err(|err| {
            Status::invalid_argument(format!(
                "[set_mixnet_traffic_config] validation failed: {err}"
            ))
        })?;

        Ok(Response::new(()))
    }

    async fn set_network(&self, request: tonic::Request<String>) -> Result<tonic::Response<()>> {
        let network = request.into_inner();
        let status = self
            .send_and_wait(VpnServiceCommand::SetNetwork, network)
            .await?;

        status.map_err(|e| match e {
            SetNetworkError::NetworkNotFound(network_name) => {
                tonic::Status::not_found(format!("Network not found: {network_name}"))
            }
            e => tonic::Status::internal(e.to_string()),
        })?;

        Ok(tonic::Response::new(()))
    }

    async fn get_system_messages(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::GetSystemMessagesResponse>> {
        let messages = self
            .send_and_wait(VpnServiceCommand::GetSystemMessages, ())
            .await?;

        let messages = messages
            .into_iter()
            .map(proto::SystemMessage::from)
            .collect::<Vec<_>>();
        let response = proto::GetSystemMessagesResponse { messages };

        Ok(tonic::Response::new(response))
    }

    async fn get_network_compatibility(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::GetNetworkCompatibilityResponse>> {
        let network_compatibility = self
            .send_and_wait(VpnServiceCommand::GetNetworkCompatibility, ())
            .await?
            .map(proto::NetworkCompatibility::from);

        let response = proto::GetNetworkCompatibilityResponse {
            network_compatibility,
        };

        Ok(tonic::Response::new(response))
    }

    async fn get_feature_flags(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::GetFeatureFlagsResponse>> {
        let feature_flags = self
            .send_and_wait(VpnServiceCommand::GetFeatureFlags, ())
            .await?
            .ok_or(tonic::Status::not_found("Feature flags not found"))?;

        Ok(tonic::Response::new(feature_flags.into()))
    }

    async fn get_default_dns(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::IpAddrList>> {
        let dns_ips = self
            .send_and_wait(VpnServiceCommand::GetDefaultDns, ())
            .await?;
        let ipaddr_list = proto::IpAddrList::from(dns_ips);
        Ok(tonic::Response::new(ipaddr_list))
    }

    async fn get_dns_upstream_owner(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::DnsUpstreamOwnerResponse>> {
        let owner = self
            .send_and_wait(VpnServiceCommand::GetDnsUpstreamOwner, ())
            .await?;
        Ok(tonic::Response::new(owner.into()))
    }

    async fn connect_tunnel(
        &self,
        request: tonic::Request<proto::ConnectRequest>,
    ) -> Result<tonic::Response<bool>> {
        let relax_independence = request.into_inner().relax_independence;
        let accepted = self
            .send_and_wait(VpnServiceCommand::ConnectTunnel, relax_independence)
            .await?;

        Ok(tonic::Response::new(accepted))
    }

    async fn reconnect_tunnel(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<bool>> {
        let accepted = self.send_and_wait(VpnServiceCommand::Reconnect, ()).await?;

        Ok(tonic::Response::new(accepted))
    }

    async fn disconnect_tunnel(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<bool>> {
        let accepted = self
            .send_and_wait(VpnServiceCommand::SetTargetState, TargetState::Unsecured)
            .await?;

        Ok(tonic::Response::new(accepted))
    }

    async fn get_tunnel_state(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::TunnelState>> {
        let tunnel_state = self
            .send_and_wait(VpnServiceCommand::GetTunnelState, ())
            .await
            .map(proto::TunnelState::from)?;

        Ok(tonic::Response::new(tunnel_state))
    }

    type ListenToEventsStream = BoxStream<'static, Result<proto::TunnelEvent>>;
    async fn listen_to_events(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<Self::ListenToEventsStream>> {
        let rx = self.tunnel_event_rx.resubscribe();
        let stream = tokio_stream::wrappers::BroadcastStream::new(rx).map(|event| {
            event
                .map(proto::TunnelEvent::from)
                .map_err(|_| tonic::Status::internal("Failed to receive tunnel event"))
        });
        Ok(tonic::Response::new(
            Box::pin(stream) as Self::ListenToEventsStream
        ))
    }

    async fn list_gateways(
        &self,
        request: tonic::Request<proto::ListGatewaysRequest>,
    ) -> Result<tonic::Response<proto::ListGatewaysResponse>> {
        let options = ListGatewaysOptions::try_from(request.into_inner())
            .map_err(|err| tonic::Status::invalid_argument(err.to_string()))?;

        let gateways = self
            .send_and_wait(VpnServiceCommand::ListGateways, options)
            .await?
            .map_err(|err| tonic::Status::internal(format!("Failed to list gateways: {err}")))?;

        let response = proto::ListGatewaysResponse {
            gateways: gateways
                .into_iter()
                .map(proto::GatewayResponse::from)
                .collect(),
        };
        Ok(tonic::Response::new(response))
    }

    async fn test_gateways(
        &self,
        request: tonic::Request<proto::GatewayTestParams>,
    ) -> Result<tonic::Response<proto::GatewayTestReport>> {
        let params = GatewayTestParams::try_from(request.into_inner())
            .map_err(|err| tonic::Status::invalid_argument(err.to_string()))?;

        let report = self
            .send_and_wait(VpnServiceCommand::TestGateways, params)
            .await?
            .map_err(|err| match err {
                GatewayTestError::InvalidGatewayId(_)
                | GatewayTestError::NoTargets
                | GatewayTestError::Params(_) => tonic::Status::invalid_argument(err.chain()),
                GatewayTestError::AlreadyRunning => tonic::Status::resource_exhausted(err.chain()),
                GatewayTestError::Timeout(_) => tonic::Status::deadline_exceeded(err.chain()),
                GatewayTestError::GetGateways { .. } | GatewayTestError::Probe(_) => {
                    tonic::Status::internal(format!("Failed to test gateways: {}", err.chain()))
                }
            })?;

        Ok(tonic::Response::new(proto::GatewayTestReport::from(report)))
    }

    async fn get_tentative_gateways(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::TentativeGateways>> {
        let tentative = self
            .send_and_wait(VpnServiceCommand::GetTentativeGateways, ())
            .await?;
        Ok(tonic::Response::new(proto::TentativeGateways::from(tentative)))
    }

    async fn list_filtered_gateways(
        &self,
        request: tonic::Request<proto::LookupGatewayFilters>,
    ) -> Result<tonic::Response<proto::ListGatewaysResponse>> {
        let filters = LookupGatewayFilters::try_from(request.into_inner())
            .map_err(|err| tonic::Status::invalid_argument(err.to_string()))?;

        let gateways = self
            .send_and_wait(VpnServiceCommand::ListFilteredGateways, filters)
            .await?
            .map_err(|err| {
                tonic::Status::internal(format!("Failed to list filtered gateways: {err}"))
            })?;

        let response = proto::ListGatewaysResponse {
            gateways: gateways
                .into_iter()
                .map(proto::GatewayResponse::from)
                .collect(),
        };
        Ok(tonic::Response::new(response))
    }

    async fn store_account(
        &self,
        request: tonic::Request<proto::StoreAccountRequest>,
    ) -> Result<tonic::Response<proto::AccountCommandResponse>> {
        let store_request = nym_vpn_lib_types::StoreAccountRequest::try_from(request.into_inner())
            .map_err(|err| tonic::Status::invalid_argument(err.to_string()))?;

        let result = self
            .send_and_wait(VpnServiceCommand::StoreAccount, store_request)
            .await?;

        let response = proto::AccountCommandResponse {
            error: result.err().map(proto::AccountCommandError::from),
        };

        Ok(tonic::Response::new(response))
    }

    async fn account_balance(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::AccountBalanceResponse>> {
        let response = self
            .send_and_wait(VpnServiceCommand::DecentralisedBalance, ())
            .await?;

        let response = proto::AccountBalanceResponse::from(response);

        Ok(tonic::Response::new(response))
    }

    async fn decentralised_obtain_ticketbooks(
        &self,
        request: tonic::Request<proto::DecentralisedObtainTicketbooksRequest>,
    ) -> Result<tonic::Response<proto::AccountCommandResponse>> {
        let ticketbook_request =
            nym_vpn_lib_types::DecentralisedObtainTicketbooksRequest::from(request.into_inner());
        let result = self
            .send_and_wait(
                VpnServiceCommand::DecentralisedObtainTicketbooks,
                ticketbook_request,
            )
            .await?;

        let response = proto::AccountCommandResponse {
            error: result.err().map(proto::AccountCommandError::from),
        };

        Ok(tonic::Response::new(response))
    }

    async fn is_account_stored(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<bool>> {
        let is_stored = self
            .send_and_wait(VpnServiceCommand::IsAccountStored, ())
            .await?;

        Ok(tonic::Response::new(is_stored))
    }

    async fn forget_account(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::AccountCommandResponse>> {
        let result = self
            .send_and_wait(VpnServiceCommand::ForgetAccount, ())
            .await?;

        let response = proto::AccountCommandResponse {
            error: result.err().map(proto::AccountCommandError::from),
        };

        Ok(tonic::Response::new(response))
    }

    async fn rotate_keys(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::AccountCommandResponse>> {
        let result = self
            .send_and_wait(VpnServiceCommand::RotateKeys, ())
            .await?;

        let response = proto::AccountCommandResponse {
            error: result.err().map(proto::AccountCommandError::from),
        };

        Ok(tonic::Response::new(response))
    }

    async fn get_account_identity(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::GetAccountIdentityResponse>> {
        let account_identity = self
            .send_and_wait(VpnServiceCommand::GetAccountIdentity, ())
            .await?
            .map_err(|err| {
                tonic::Status::internal(format!("Failed to get account identity: {err}"))
            })?;

        Ok(tonic::Response::new(proto::GetAccountIdentityResponse {
            account_identity,
        }))
    }

    async fn get_account_links(
        &self,
        request: tonic::Request<proto::GetAccountLinksRequest>,
    ) -> Result<tonic::Response<proto::AccountManagement>> {
        let locale = request.into_inner().locale;

        let account_links = self
            .send_and_wait(VpnServiceCommand::GetAccountLinks, locale)
            .await?
            .map_err(|err| {
                tonic::Status::internal(format!("Failed to get account links: {err}"))
            })?;

        Ok(tonic::Response::new(proto::AccountManagement::from(
            account_links,
        )))
    }

    async fn get_account_state(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::AccountControllerState>> {
        let account_controller_state = self
            .send_and_wait(VpnServiceCommand::GetAccountState, ())
            .await
            .map(proto::AccountControllerState::from)?;

        Ok(tonic::Response::new(account_controller_state))
    }

    async fn refresh_account_state(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<()>> {
        self.send_and_wait(VpnServiceCommand::RefreshAccountState, ())
            .await?;

        Ok(tonic::Response::new(()))
    }

    async fn get_account_usage(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::GetAccountUsageResponse>> {
        let account_usage = self
            .send_and_wait(VpnServiceCommand::GetAccountUsage, ())
            .await?
            .map_err(|err| {
                tonic::Status::internal(format!("Failed to get account usage: {err}"))
            })?;

        Ok(tonic::Response::new(proto::GetAccountUsageResponse {
            account_usages: Some(proto::get_account_usage_response::AccountUsages::from(
                account_usage,
            )),
        }))
    }

    async fn reset_device_identity(
        &self,
        request: tonic::Request<proto::ResetDeviceIdentityRequest>,
    ) -> Result<tonic::Response<()>> {
        let seed: Option<[u8; 32]> = request
            .into_inner()
            .seed
            .map(|seed| {
                seed.as_slice()
                    .try_into()
                    .map_err(|_| tonic::Status::invalid_argument("Seed must be 32 bytes long"))
            })
            .transpose()?;

        self.send_and_wait(VpnServiceCommand::ResetDeviceIdentity, seed)
            .await?
            .map_err(|err| {
                tonic::Status::internal(format!("Failed to reset device identity: {err}"))
            })?;

        Ok(tonic::Response::new(()))
    }

    async fn get_device_identity(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::GetDeviceIdentityResponse>> {
        let device_identity = self
            .send_and_wait(VpnServiceCommand::GetDeviceIdentity, ())
            .await?
            .map_err(|err| {
                tonic::Status::internal(format!("Failed to get device identity: {err}"))
            })?;

        Ok(tonic::Response::new(proto::GetDeviceIdentityResponse {
            device_identity,
        }))
    }

    async fn get_devices(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::GetDevicesResponse>> {
        let devices = self
            .send_and_wait(VpnServiceCommand::GetDevices, ())
            .await?
            .map_err(|err| tonic::Status::internal(format!("Failed to get devices: {err}")))?;

        Ok(tonic::Response::new(proto::GetDevicesResponse {
            devices: Some(proto::get_devices_response::Devices::from(devices)),
        }))
    }

    async fn get_active_devices(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::GetDevicesResponse>> {
        let devices = self
            .send_and_wait(VpnServiceCommand::GetActiveDevices, ())
            .await?
            .map_err(|err| {
                tonic::Status::internal(format!("Failed to get active devices: {err}"))
            })?;

        Ok(tonic::Response::new(proto::GetDevicesResponse {
            devices: Some(proto::get_devices_response::Devices::from(devices)),
        }))
    }

    async fn get_available_tickets(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::AvailableTickets>> {
        let available_ticketbooks = self
            .send_and_wait(VpnServiceCommand::GetAvailableTickets, ())
            .await?
            .map_err(|err| {
                tonic::Status::internal(format!("Failed to get available tickets: {err}"))
            })?;

        let available_tickets = nym_vpn_lib_types::AvailableTickets::from(available_ticketbooks);
        let response = proto::AvailableTickets::from(available_tickets);

        Ok(tonic::Response::new(response))
    }

    async fn get_account_summary(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::VpnAccountSummaryResponse>> {
        let account_summary = self
            .send_and_wait(VpnServiceCommand::GetAccountSummary, ())
            .await?
            .map_err(|err| {
                tonic::Status::internal(format!("Failed to get account summary: {err}"))
            })?;

        let response = proto::VpnAccountSummaryResponse {
            account_summary: account_summary.map(proto::VpnAccountSummary::from),
        };

        Ok(tonic::Response::new(response))
    }

    async fn get_deeplink(
        &self,
        request: tonic::Request<proto::GetDeeplinkParams>,
    ) -> Result<tonic::Response<String>> {
        let req = request.into_inner();

        let params: GetDeeplinkParams = req.try_into().map_err(|err| {
            tonic::Status::invalid_argument(format!("Invalid get deeplink request: {err}"))
        })?;

        let url = self
            .send_and_wait(VpnServiceCommand::GetDeeplink, params)
            .await?
            .map_err(|err| tonic::Status::internal(format!("Failed to get deeplink: {err}")))?;

        Ok(tonic::Response::new(url.to_string()))
    }

    async fn deeplink_store_account(
        &self,
        request: tonic::Request<String>,
    ) -> Result<tonic::Response<proto::AccountCommandResponse>> {
        let deeplink_callback_url = request.into_inner();

        let result = self
            .send_and_wait(
                VpnServiceCommand::DeeplinkStoreAccount,
                deeplink_callback_url,
            )
            .await?;

        let response = proto::AccountCommandResponse {
            error: result.err().map(proto::AccountCommandError::from),
        };

        Ok(tonic::Response::new(response))
    }

    async fn get_log_path(
        &self,
        _: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::GetLogPathResponse>> {
        let log_path = self
            .send_and_wait(VpnServiceCommand::GetLogPath, ())
            .await?
            .unwrap_or(crate::logging::default_log_path());

        Ok(tonic::Response::new(log_path.try_into().map_err(
            |err| tonic::Status::internal(format!("Failed to obtain log path: {err}")),
        )?))
    }

    async fn delete_log_file(&self, _request: tonic::Request<()>) -> Result<tonic::Response<()>> {
        self.send_and_wait(VpnServiceCommand::DeleteLogFile, ())
            .await?;

        Ok(tonic::Response::new(()))
    }

    async fn enable_socks5(
        &self,
        request: tonic::Request<proto::EnableSocks5Request>,
    ) -> Result<tonic::Response<()>> {
        let req = request.into_inner();

        let enable_socks5_request: EnableSocks5Request = req.try_into().map_err(|e| {
            tonic::Status::invalid_argument(format!("Invalid Enable SOCKS5 Request: {e}"))
        })?;

        self.send_and_wait(VpnServiceCommand::EnableSocks5, enable_socks5_request)
            .await?
            .map_err(|err| {
                tracing::error!("Failed to enable SOCKS5 proxy: {err}");
                match err {
                    Socks5Error::GatewayNotSupported => tonic::Status::failed_precondition(
                        "Gateway does not support SOCKS5 network requester",
                    ),
                    Socks5Error::InvalidConfig(msg) => tonic::Status::failed_precondition(msg),
                    Socks5Error::LazySocks5Error(_) => {
                        tonic::Status::internal(format!("Failed to enable SOCKS5 proxy: {err}"))
                    }
                    Socks5Error::LookupTimeout(_) => {
                        tonic::Status::deadline_exceeded(err.to_string())
                    }
                }
            })?;

        Ok(tonic::Response::new(()))
    }

    async fn disable_socks5(&self, _: tonic::Request<()>) -> Result<tonic::Response<()>> {
        self.send_and_wait(VpnServiceCommand::DisableSocks5, ())
            .await?
            .map_err(|err| {
                tracing::error!("Failed to disable SOCKS5 proxy: {err}");
                tonic::Status::internal(format!("Failed to disable SOCKS5 proxy: {err}"))
            })?;

        Ok(tonic::Response::new(()))
    }

    async fn get_socks5_status(
        &self,
        _: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::Socks5Status>> {
        let status = self
            .send_and_wait(VpnServiceCommand::GetSocks5Status, ())
            .await?
            .map_err(|err| {
                tracing::debug!("Failed to get SOCKS5 status: {err}");
                tonic::Status::internal(format!("Failed to get SOCKS5 status: {err}"))
            })?;

        let proto_status = proto::Socks5Status::from(status);

        Ok(tonic::Response::new(proto_status))
    }

    async fn get_privy_derivation_message(
        &self,
        _: tonic::Request<()>,
    ) -> Result<tonic::Response<proto::PrivyDerivationMessage>> {
        Ok(tonic::Response::new(proto::PrivyDerivationMessage {
            message: nym_vpn_lib::login::privy::message_to_sign(),
        }))
    }

    async fn run_diagnostic(
        &self,
        request: tonic::Request<proto::DiagnosticRunParams>,
    ) -> Result<tonic::Response<proto::DiagnosticReport>> {
        let req = request.into_inner();
        let report = self
            .send_and_wait(VpnServiceCommand::RunDiagnostic, req.into())
            .await?;

        let proto_report = report.try_into().map_err(|e| {
            tonic::Status::internal(format!("Failed to run diagnostic report: {e}"))
        })?;

        Ok(tonic::Response::new(proto_report))
    }

    async fn register_diagnostic(
        &self,
        request: tonic::Request<proto::DiagnosticRegisterParams>,
    ) -> Result<tonic::Response<proto::RegistrationReport>> {
        let req = request.into_inner();
        let register_params = req.try_into().map_err(|e| {
            tonic::Status::invalid_argument(format!("Invalid Register diagnostic argument: {e}"))
        })?;
        let report = self
            .send_and_wait(VpnServiceCommand::RegisterDiagnostic, register_params)
            .await?;

        let proto_report = report.try_into().map_err(|e| {
            tonic::Status::internal(format!("Failed to run diagnostic report: {e}"))
        })?;

        Ok(tonic::Response::new(proto_report))
    }
}

pub async fn start_command_interface(
    tunnel_event_rx: broadcast::Receiver<TunnelEvent>,
    shutdown_token: CancellationToken,
) -> std::io::Result<(JoinHandle<()>, UnboundedReceiver<VpnServiceCommand>)> {
    tracing::debug!("Starting command interface");

    let socket_path = default_socket_path();
    let (vpn_command_tx, vpn_command_rx) = mpsc::unbounded_channel();

    // Probe the service loop through the same channel the gRPC handlers use;
    // a daemon that accepts connections but never answers exits for procd.
    crate::liveness::spawn(vpn_command_tx.clone(), shutdown_token.child_token());

    // A crashed prior run may have left the socket file behind.
    remove_previous_socket_file(&socket_path).await;
    tracing::info!("Starting socket listener on: {}", socket_path.display());

    let incoming = nym_ipc::server::create_incoming(socket_path.clone())?;

    let server_handle = tokio::spawn(async move {
        let incoming_shutdown_token = shutdown_token.child_token();
        let socket_listener_handle = tokio::spawn(async move {
            let command_interface = CommandInterface::new(vpn_command_tx, tunnel_event_rx);

            let server = Server::builder().add_service(NymVpnServiceServer::new(command_interface));

            match server
                .serve_with_incoming_shutdown(incoming, incoming_shutdown_token.cancelled_owned())
                .await
            {
                Ok(()) => {
                    tracing::info!("Socket listener has finished");
                }
                Err(e) => {
                    tracing::error!("Socket listener exited with error: {}", e);
                }
            }
        });

        if let Err(e) = socket_listener_handle.await {
            tracing::error!("Failed to join on socket listener: {}", e);
        }

        tracing::info!("Command interface exiting");
    });

    Ok((server_handle, vpn_command_rx))
}

async fn remove_previous_socket_file(socket_path: &std::path::Path) {
    match tokio::fs::remove_file(socket_path).await {
        Ok(_) => tracing::info!(
            "Removed previous command interface socket: {}",
            socket_path.display()
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            tracing::error!(
                "Failed to remove previous command interface socket: {:?}",
                err
            );
        }
    }
}

fn default_socket_path() -> PathBuf {
    PathBuf::from("/var/run/nym-vpn.sock")
}

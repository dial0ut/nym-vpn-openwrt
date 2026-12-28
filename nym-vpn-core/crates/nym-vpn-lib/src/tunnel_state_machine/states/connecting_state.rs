// Copyright 2023 - Nym Technologies SA <contact@nymtech.net>
// SPDX-License-Identifier: GPL-3.0-only

use std::net::IpAddr;
use std::net::SocketAddr;
use std::time::Duration;

use futures::{
    FutureExt,
    future::{BoxFuture, Fuse},
};
use nix::sys::socket::{SetSockOpt, sockopt::Mark};
use tokio::{
    net::{TcpSocket, TcpStream},
    sync::mpsc,
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use crate::tunnel_state_machine::Error;
use crate::tunnel_state_machine::gateway_ext::GatewayExt;
use crate::tunnel_state_machine::{
    ErrorStateReason, NextTunnelState, PrivateActionAfterDisconnect, PrivateTunnelState, Result,
    SharedState, TunnelCommand, TunnelInterface, TunnelStateHandler,
    states::{ConnectedState, DisconnectedState, DisconnectingState, ErrorState, OfflineState},
    tunnel::{SelectedGateways, Tombstone},
    tunnel_monitor::{
        TunnelMonitor, TunnelMonitorEvent, TunnelMonitorEventReceiver, TunnelMonitorEventSender,
        TunnelMonitorHandle, TunnelParameters,
    },
};

use nym_common::trace_err_chain;
use nym_dns::DnsConfig;
use nym_firewall::{
    AllowedClients, AllowedEndpoint, AllowedTunnelTraffic, Endpoint, FirewallPolicy,
    TransportProtocol,
};
use nym_gateway_directory::{NodeIdentity, ResolvedConfig};
use nym_vpn_lib_types::TunnelConnectionData;
use nym_vpn_lib_types::{
    AccountControllerErrorStateReason, AccountControllerState, EstablishConnectionData,
    EstablishConnectionState, GatewayLightInfo, TunnelType,
};

/// Initial delay between retry attempts.
const INITIAL_WAIT_DELAY: Duration = Duration::from_secs(2);

/// Wait delay multiplier used for each subsequent retry attempt.
const DELAY_MULTIPLIER: u32 = 2;

/// Max wait delay between retry attempts.
const MAX_WAIT_DELAY: Duration = Duration::from_secs(15);

/// Number of fast retry attempts before switching to exponential backoff.
const FAST_RETRY_ATTEMPTS: u32 = 2;

/// Fast retry delay for network recovery scenarios (first FAST_RETRY_ATTEMPTS).
const NETWORK_RECOVERY_DELAY: Duration = Duration::from_millis(500);

/// Deadline for the API reachability probe used inside the grace window.
const API_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

type ResolveApiAddrsFuture = BoxFuture<'static, Result<ResolvedConfig>>;
type ReconnectDelayFuture = BoxFuture<'static, ()>;

pub struct ConnectingState {
    retry_attempt: u32,
    tunnel_monitor_handle: Option<TunnelMonitorHandle>,
    tunnel_monitor_event_sender: Option<TunnelMonitorEventSender>,
    tunnel_monitor_event_receiver: TunnelMonitorEventReceiver,
    selected_gateways: Option<SelectedGateways>,
    connection_data: Option<EstablishConnectionData>,
    firewall_policy_params: ConnectingPolicyParameters,
    resolve_api_addrs_fut: Fuse<ResolveApiAddrsFuture>,
    reconnect_delay_fut: Fuse<ReconnectDelayFuture>,
    /// A failure of this attempt was forgiven, so the next attempt keeps the
    /// gateways whatever its number.
    final_retry_owed: bool,
}

impl ConnectingState {
    pub async fn enter(
        retry_attempt: u32,
        selected_gateways: Option<SelectedGateways>,
        shared_state: &mut SharedState,
    ) -> (Box<dyn TunnelStateHandler>, PrivateTunnelState) {
        // Disallow networking until firewall exceptions and resolver overrides are configured
        shared_state.disallow_networking().await;

        // A mixnet tunnel comes up with the side tunnel's identity, at its
        // gateways, and it may still be signing off there. A two-hop tunnel
        // uses other gateways.
        if shared_state.tunnel_settings.tunnel_type == TunnelType::Mixnet
            && let Some(side_tunnel) = shared_state.stopping_side_tunnel.take()
        {
            side_tunnel.finished().await;
        }

        if shared_state
            .connectivity_handle
            .connectivity()
            .await
            .is_offline()
        {
            return OfflineState::enter(true, selected_gateways, shared_state).await;
        }

        let firewall_policy_params = {
            let mut bridge_endpoints = Vec::new();
            if shared_state.tunnel_settings.bridges_enabled()
                && let Some(gateways) = &selected_gateways
                && let Some(params) = &gateways.entry_gateway().bridge_params
            {
                bridge_endpoints = params.get_addrs();
            }

            let firewall_policy_params = ConnectingPolicyParameters {
                enable_ipv6: shared_state.tunnel_settings.enable_ipv6,
                allow_lan: shared_state.tunnel_settings.allow_lan,
                wg_entry_endpoint: None,
                bridge_endpoints,
                ws_entry_endpoints: selected_gateways
                    .as_ref()
                    .map(|v| v.entry_gateway().endpoints())
                    .unwrap_or_default(),
                lp_entry_endpoints: selected_gateways
                    .as_ref()
                    .map(|v| v.entry_gateway().lp_endpoints())
                    .unwrap_or_default(),
                // Already admitted while disconnected; when the resolve below
                // returns the same set, its re-apply is a no-op.
                api_endpoints: shared_state.api_endpoints.clone(),
                // Daemon resolvers plus any LAN custom resolver, admitted off-WAN.
                dns_servers: shared_state.tunnel_settings.idle_dns_ips(),
                tunnel_interface: None,
                inbound_exemptions: shared_state.tunnel_settings.inbound_exemptions.clone(),
            };

            if let Err(err) = Self::set_firewall_policy(shared_state, &firewall_policy_params) {
                trace_err_chain!(err, "failed to set firewall policy");
                return ErrorState::enter(ErrorStateReason::SetFirewallPolicy, shared_state).await;
            }
            firewall_policy_params
        };

        let reconnect_delay_fut = if retry_attempt > 0 {
            let wait_delay = wait_delay(retry_attempt);
            tracing::info!("Waiting {}ms before reconnect", wait_delay.as_millis());
            tokio::time::sleep(wait_delay).boxed().fuse()
        } else {
            std::future::ready(()).boxed().fuse()
        };

        let (monitor_event_sender, monitor_event_receiver) = mpsc::unbounded_channel();

        let initial_connection_data =
            selected_gateways
                .as_ref()
                .map(|gateways| EstablishConnectionData {
                    entry_gateway: GatewayLightInfo::from(gateways.entry_gateway().clone()),
                    exit_gateway: GatewayLightInfo::from(gateways.exit_gateway().clone()),
                    tunnel: None,
                });

        let connecting_state = Self {
            tunnel_monitor_handle: None,
            tunnel_monitor_event_sender: Some(monitor_event_sender),
            tunnel_monitor_event_receiver: monitor_event_receiver,
            retry_attempt,
            selected_gateways,
            connection_data: initial_connection_data.clone(),
            resolve_api_addrs_fut: Fuse::terminated(),
            reconnect_delay_fut,
            firewall_policy_params,
            final_retry_owed: false,
        };

        let tunnel_state = connecting_state.make_connecting_tunnel_state(
            shared_state,
            EstablishConnectionState::ResolvingApiAddresses,
        );

        (Box::new(connecting_state), tunnel_state)
    }

    fn set_firewall_policy(
        shared_state: &mut SharedState,
        params: &ConnectingPolicyParameters,
    ) -> Result<()> {
        let policy = params.as_policy();

        // Applied before endpoints are known: the daemon-scoped DNS/NTP
        // hatches let resolution proceed, and a fresh install has no cached
        // Blocked policy to fall back on. The firewall caches the kill-switch
        // flag; sync a runtime toggle.
        shared_state
            .firewall
            .set_killswitch(shared_state.tunnel_settings.killswitch);
        shared_state
            .firewall
            .apply_policy(policy)
            .map_err(Error::SetFirewallPolicy)
    }

    async fn reset_routes(shared_state: &mut SharedState) {
        shared_state.route_handler.remove_routes().await
    }

    /// Whether the currently selected entry gateway is inside its post-drop
    /// grace window and must be retried rather than blamed and re-selected.
    fn grace_retry_pending(&self, shared_state: &SharedState) -> bool {
        self.selected_gateways.as_ref().is_some_and(|gateways| {
            grace_covers(
                gateways.entry_gateway().identity,
                shared_state.entry_gateway_grace,
                Instant::now(),
            )
        })
    }

    async fn reconnect(self, shared_state: &mut SharedState) -> NextTunnelState {
        let next_attempt = self.retry_attempt.saturating_add(1);
        let next_gateways = if keep_gateways(
            next_attempt,
            self.grace_retry_pending(shared_state),
            self.final_retry_owed,
        ) {
            self.selected_gateways
        } else {
            None
        };

        tracing::info!("Reconnecting, attempt {next_attempt}");

        NextTunnelState::NewState(
            ConnectingState::enter(next_attempt, next_gateways, shared_state).await,
        )
    }

    async fn disconnect(
        after_disconnect: PrivateActionAfterDisconnect,
        tunnel_monitor_handle: TunnelMonitorHandle,
        shared_state: &mut SharedState,
    ) -> NextTunnelState {
        Self::reset_routes(shared_state).await;

        NextTunnelState::NewState(
            DisconnectingState::enter(after_disconnect, tunnel_monitor_handle, shared_state).await,
        )
    }

    async fn handle_tunnel_close(tombstone: Tombstone, shared_state: &mut SharedState) {
        shared_state.route_handler.remove_routes().await;

        let _ = tombstone;
    }

    async fn handle_reconnect_delay(
        mut self: Box<Self>,
        shared_state: &mut SharedState,
    ) -> NextTunnelState {
        self.resolve_api_addrs_fut = crate::tunnel_state_machine::resolve_api_endpoints(
            shared_state.nym_config.gateway_config.clone(),
        )
        .fuse();

        NextTunnelState::SameState(self)
    }

    async fn handle_resolved_gateway_config(
        mut self: Box<Self>,
        resolver_result: Result<ResolvedConfig>,
        shared_state: &mut SharedState,
    ) -> NextTunnelState {
        let resolved_gateway_config = match resolver_result {
            Ok(resolved_gateway_config) => {
                tracing::info!("Resolved gateway config: {:?}", resolved_gateway_config);
                resolved_gateway_config
            }
            Err(e) => {
                trace_err_chain!(e, "Failed to resolve gateway config");
                return self.reconnect(shared_state).await;
            }
        };

        shared_state.adopt_resolved_api_endpoints(&resolved_gateway_config);
        self.firewall_policy_params.api_endpoints = shared_state.api_endpoints.clone();
        if let Err(err) = Self::set_firewall_policy(shared_state, &self.firewall_policy_params) {
            trace_err_chain!(err, "failed to set firewall policy");
            return NextTunnelState::NewState(
                ErrorState::enter(ErrorStateReason::SetFirewallPolicy, shared_state).await,
            );
        }

        if resolved_gateway_config.has_resolver_overrides() {
            let resolver_overrides = resolved_gateway_config
                .nym_vpn_api_resolver_overrides
                .clone();

            // Pins the HTTP clients to the IPs the firewall admits.
            if !shared_state
                .set_resolver_overrides(resolver_overrides)
                .await
            {
                return NextTunnelState::NewState(
                    ErrorState::enter(
                        ErrorStateReason::Internal("Failed to set resolver overrides".to_owned()),
                        shared_state,
                    )
                    .await,
                );
            }
        } else {
            tracing::warn!(
                "There are no resolver overrides, which may result in the firewall blocking API requests"
            );
        }

        shared_state.allow_networking().await;

        self.settle_entry_gateway_suspect(shared_state).await;

        Self::force_account_refresh_if_time_desynced(self.retry_attempt, shared_state).await;

        self.start_tunnel_monitor(Some(resolved_gateway_config), shared_state)
            .await
    }

    /// Escape hatch so a disconnect/reconnect can leave the device-time-desynced
    /// account error instead of failing indefinitely.
    async fn force_account_refresh_if_time_desynced(
        retry_attempt: u32,
        shared_state: &SharedState,
    ) {
        if retry_attempt == 0
            && let AccountControllerState::Error(
                AccountControllerErrorStateReason::DeviceTimeDesynced,
            ) = shared_state.account_controller_state.get_state()
        {
            tracing::info!("Forcing account state refresh due to device time being desynced");
            if let Err(err) = shared_state
                .account_command_tx
                .background_refresh_account_state()
                .await
            {
                trace_err_chain!(
                    err,
                    "failed to request background refresh for account state"
                );
            }
        }
    }

    async fn start_tunnel_monitor(
        mut self: Box<Self>,
        resolved_gateway_config: Option<ResolvedConfig>,
        shared_state: &mut SharedState,
    ) -> NextTunnelState {
        let Some(tunnel_monitor_event_sender) = self.tunnel_monitor_event_sender.take() else {
            return NextTunnelState::NewState(
                ErrorState::enter(
                    ErrorStateReason::Internal(
                        "Monitor event sender is not set. This is a logical error.".to_owned(),
                    ),
                    shared_state,
                )
                .await,
            );
        };

        let tunnel_parameters = TunnelParameters {
            nym_config: shared_state.nym_config.clone(),
            resolved_gateway_config,
            tunnel_settings: shared_state.tunnel_settings.clone(),
            tunnel_constants: shared_state.tunnel_constants,
            selected_gateways: self.selected_gateways.clone(),
            user_agent: shared_state.user_agent.clone(),
            blacklisted_entry_gateways: shared_state.blacklisted_entry_gateways.clone(),
            relax_independence: shared_state.relax_independence,
            bandwidth_failures_end_session: shared_state.bandwidth_failure_streak.ends_sessions(),
        };
        let tunnel_monitor_handle = TunnelMonitor::start(
            tunnel_parameters,
            shared_state.account_controller_state.clone(),
            shared_state.account_command_tx.clone(),
            shared_state.gateway_cache_handle.clone(),
            shared_state.topology_service.clone(),
            tunnel_monitor_event_sender,
            shared_state.wg_keys_db.clone(),
            shared_state.route_handler.clone(),
        );

        self.tunnel_monitor_handle = Some(tunnel_monitor_handle);

        NextTunnelState::SameState(self)
    }

    /// The endpoint is admitted with the tunnel interfaces at `InterfaceUp`,
    /// which comes before the devices start; nothing sends to it earlier.
    fn handle_registered_with_gateways(
        &mut self,
        connection_data: Box<EstablishConnectionData>,
        shared_state: &SharedState,
    ) {
        // With bridges on, the bridge endpoints are already admitted instead.
        let wg_entry_endpoint = if let Some(TunnelConnectionData::Wireguard(ref wg)) =
            connection_data.tunnel
            && !shared_state.tunnel_settings.bridges_enabled()
        {
            Some(wg.entry.endpoint)
        } else {
            None
        };
        self.firewall_policy_params.wg_entry_endpoint = wg_entry_endpoint;

        self.connection_data = Some(*connection_data);
    }

    async fn handle_interface_up(
        &mut self,
        tunnel_interface: TunnelInterface,
        connection_data: Box<EstablishConnectionData>,
        shared_state: &mut SharedState,
    ) -> Result<()> {
        self.connection_data = Some(*connection_data);

        self.firewall_policy_params.tunnel_interface = Some(tunnel_interface);
        Self::set_firewall_policy(shared_state, &self.firewall_policy_params)?;

        Ok(())
    }

    async fn handle_selected_gateways(
        &mut self,
        gateways: Box<SelectedGateways>,
        shared_state: &mut SharedState,
    ) -> Result<()> {
        let set_policy_result = {
            if shared_state.tunnel_settings.bridges_enabled()
                && let Some(params) = &gateways.entry_gateway().bridge_params
            {
                self.firewall_policy_params.bridge_endpoints = params.get_addrs()
            }

            self.firewall_policy_params.ws_entry_endpoints = gateways.entry_gateway().endpoints();
            self.firewall_policy_params.lp_entry_endpoints =
                gateways.entry_gateway().lp_endpoints();
            Self::set_firewall_policy(shared_state, &self.firewall_policy_params)
        };
        self.selected_gateways = Some(*gateways);

        set_policy_result
    }

    /// Reaching any API endpoint proves the local network is up. No known
    /// endpoints counts as unreachable, so the grace stands. The probe runs
    /// while the tunnel routes may still be in place, so it carries the
    /// tunnel fwmark to leave via the WAN; the firewall admits it as a
    /// root-owned API connection (not on fw3 without the owner match, where
    /// it fails and the grace stands).
    async fn any_api_endpoint_reachable(shared_state: &SharedState) -> bool {
        let fwmark = shared_state.tunnel_constants.fwmark;
        let probes: Vec<_> = api_probe_targets(
            &shared_state.api_endpoints,
            shared_state.tunnel_settings.enable_ipv6,
        )
        .map(|addr| Box::pin(connect_bypassing_tunnel(addr, fwmark)))
        .collect();
        if probes.is_empty() {
            return false;
        }
        matches!(
            tokio::time::timeout(API_PROBE_TIMEOUT, futures::future::select_ok(probes)).await,
            Ok(Ok(_))
        )
    }

    /// Inside the grace window with the API unreachable the failure is
    /// forgiven. Once the API answers, the grace ends but the same gateway
    /// gets one final retry: this attempt may predate the network's recovery.
    async fn handle_gateway_failure(
        &mut self,
        entry_culpable: bool,
        failure_kind: &str,
        shared_state: &mut SharedState,
    ) {
        let Some(ref selected_gateways) = self.selected_gateways else {
            return;
        };
        let entry_gateway_identifier = selected_gateways.entry_gateway().identity;

        if self.grace_retry_pending(shared_state) {
            if !Self::any_api_endpoint_reachable(shared_state).await {
                tracing::warn!(
                    "Tunnel {failure_kind} via entry gateway {entry_gateway_identifier} \
                     shortly after a working session dropped, and the VPN API is \
                     unreachable too — this is a local network outage; retrying the \
                     same gateway instead of re-selecting"
                );
                // The grace may run out before the tunnel is down.
                self.final_retry_owed = true;
                return;
            }
            shared_state.entry_gateway_grace = None;
            self.final_retry_owed = true;
            tracing::warn!(
                "Tunnel {failure_kind} via entry gateway {entry_gateway_identifier} \
                 while the VPN API is reachable — the network is up, but this \
                 attempt may predate its recovery; giving the gateway one final \
                 retry before blaming it"
            );
            return;
        }

        shared_state.entry_gateway_grace = None;
        if entry_culpable {
            shared_state.blacklist_entry_gateway(entry_gateway_identifier, failure_kind);
        } else {
            tracing::warn!(
                "Repeated {failure_kind} at the exit gateway; re-selecting without blacklisting the entry gateway"
            );
        }
        self.selected_gateways = None;
    }

    /// Runs once the firewall admits the API endpoints. A reachable API rules
    /// out the local network, so an entry gateway whose sessions keep ending
    /// early is blamed and replaced; otherwise it is kept.
    async fn settle_entry_gateway_suspect(&mut self, shared_state: &mut SharedState) {
        let Some(suspect) = shared_state.entry_gateway_suspect.take() else {
            return;
        };
        if self
            .selected_gateways
            .as_ref()
            .is_none_or(|gateways| gateways.entry_gateway().identity != suspect)
        {
            return;
        }
        if !Self::any_api_endpoint_reachable(shared_state).await {
            tracing::warn!(
                "Sessions via entry gateway {suspect} keep ending early, but the VPN API is \
                 unreachable too; keeping the gateway"
            );
            return;
        }
        shared_state.entry_gateway_grace = None;
        shared_state.clear_short_session_strikes();
        shared_state.blacklist_entry_gateway(suspect, "short sessions");
        self.selected_gateways = None;
        self.connection_data = None;
    }

    fn make_connecting_tunnel_state(
        &self,
        shared_state: &SharedState,
        state: EstablishConnectionState,
    ) -> PrivateTunnelState {
        PrivateTunnelState::Connecting {
            retry_attempt: self.retry_attempt,
            state,
            tunnel_type: shared_state.tunnel_settings.tunnel_type,
            connection_data: self.connection_data.clone(),
        }
    }
}

#[async_trait::async_trait]
impl TunnelStateHandler for ConnectingState {
    async fn handle_event(
        mut self: Box<Self>,
        shutdown_token: &CancellationToken,
        command_rx: &'async_trait mut mpsc::UnboundedReceiver<TunnelCommand>,
        shared_state: &'async_trait mut SharedState,
    ) -> NextTunnelState {
        tokio::select! {
            _ = &mut self.reconnect_delay_fut => {
                self.handle_reconnect_delay(shared_state).await
            },
            resolved_gateway_config = &mut self.resolve_api_addrs_fut => {
                self.handle_resolved_gateway_config(resolved_gateway_config, shared_state).await
            }
            Some(monitor_event) = self.tunnel_monitor_event_receiver.recv() => {
                match monitor_event {
                    TunnelMonitorEvent::AwaitingAccountReadiness => {
                        let new_state = self.make_connecting_tunnel_state(shared_state, EstablishConnectionState::AwaitingAccountReadiness);
                        NextTunnelState::NewState((self, new_state))
                    }
                    TunnelMonitorEvent::RefreshingGateways => {
                        let new_state = self.make_connecting_tunnel_state(shared_state, EstablishConnectionState::RefreshingGateways);
                        NextTunnelState::NewState((self, new_state))
                    }
                    TunnelMonitorEvent::RegisteringWithGateways => {
                        let new_state = self.make_connecting_tunnel_state(shared_state, EstablishConnectionState::RegisteringWithGateways);
                        NextTunnelState::NewState((self, new_state))
                    }
                    TunnelMonitorEvent::SelectingGateways => {
                        let new_state = self.make_connecting_tunnel_state(shared_state, EstablishConnectionState::SelectingGateways);
                        NextTunnelState::NewState((self, new_state))
                    }
                    TunnelMonitorEvent::SelectedGateways {
                        gateways, reply_tx
                    } => {
                    let next_state = match self.handle_selected_gateways(gateways, shared_state).await {
                            Ok(()) => {
                                NextTunnelState::SameState(self)
                            }
                            Err(e) => {
                                trace_err_chain!(e, "Failed to set firewall policy");
                                if let Some(tunnel_monitor_handle) = self.tunnel_monitor_handle {
                                    NextTunnelState::NewState(DisconnectingState::enter(
                                        PrivateActionAfterDisconnect::Error(ErrorStateReason::SetFirewallPolicy),
                                        tunnel_monitor_handle,
                                        shared_state
                                    ).await)
                                } else {
                                    NextTunnelState::NewState(ErrorState::enter(ErrorStateReason::SetFirewallPolicy, shared_state).await)
                                }
                            }
                        };
                        _ = reply_tx.send(());
                        next_state
                    }
                    TunnelMonitorEvent::RegisteredWithGateways { connection_data, reply_tx } => {
                        self.handle_registered_with_gateways(connection_data, shared_state);
                        _ = reply_tx.send(());
                        let new_state = self.make_connecting_tunnel_state(shared_state, EstablishConnectionState::ConnectingTunnel);
                        NextTunnelState::NewState((self, new_state))
                    }
                    TunnelMonitorEvent::InterfaceUp {
                        tunnel_interface, connection_data, reply_tx
                    }  => {
                        let next_state = match self.handle_interface_up(tunnel_interface, connection_data, shared_state).await {
                            Ok(()) => {
                                let state = self.make_connecting_tunnel_state(shared_state, EstablishConnectionState::ConnectingTunnel);
                                NextTunnelState::NewState((self, state))
                            },
                            Err(e) => {
                                trace_err_chain!(e, "Failed to set firewall policy");
                                if let Some(tunnel_monitor_handle) = self.tunnel_monitor_handle {
                                    NextTunnelState::NewState(DisconnectingState::enter(
                                        PrivateActionAfterDisconnect::Error(ErrorStateReason::SetFirewallPolicy),
                                        tunnel_monitor_handle,
                                        shared_state
                                    ).await)
                                } else {
                                    NextTunnelState::NewState(ErrorState::enter(ErrorStateReason::SetFirewallPolicy, shared_state).await)
                                }
                            }
                        };
                        _ = reply_tx.send(());
                        next_state
                    }
                    TunnelMonitorEvent::Up { tunnel_interface, connection_data } => {
                        // We have successfully connected, clear any blacklisted entry gateways
                        shared_state.entry_gateway_grace = None;
                        match shared_state.blacklisted_entry_gateways.is_empty() {
                            Ok(is_empty) => if !is_empty {
                                tracing::info!("Clearing blacklisted entry gateways");
                                if let Err(e) = shared_state.blacklisted_entry_gateways.clear() {
                                    tracing::error!("Failed to clear blacklisted entry gateway list: {e}");
                                }
                            }
                            Err(e) => tracing::error!("Failed to read blacklisted entry gateway list: {e}")
                        }

                        NextTunnelState::NewState(ConnectedState::enter(
                            tunnel_interface,
                            *connection_data,
                            self.selected_gateways.expect("selected gateways must be set"),
                            self.tunnel_monitor_handle.expect("monitor handle must be set!"),
                            self.tunnel_monitor_event_receiver,
                            shared_state,
                        ).await)
                    }
                    TunnelMonitorEvent::Down { error_state_reason, reply_tx } => {
                        _ = reply_tx.send(());

                        if let Some(error_state_reason) = error_state_reason {
                            NextTunnelState::NewState(DisconnectingState::enter(
                                PrivateActionAfterDisconnect::Error(error_state_reason),
                                self.tunnel_monitor_handle.expect("monitor handle must be set!"),
                                shared_state
                            ).await)
                        } else {
                            if let Some(tunnel_monitor_handle) = self.tunnel_monitor_handle.take() {
                                let tombstone = tunnel_monitor_handle.wait().await;
                                Self::handle_tunnel_close(tombstone, shared_state).await;
                            }

                            tracing::info!("Tunnel closed");

                            self.reconnect(shared_state).await
                        }
                    }
                    TunnelMonitorEvent::ConnectionFailed => {
                        self.handle_gateway_failure(true, "connection failure", shared_state).await;
                        NextTunnelState::SameState(self)
                    }
                    TunnelMonitorEvent::RegistrationFailed { entry_culpable } => {
                        // An exit rejection must not blacklist the innocent entry
                        // gateway; re-selection still happens so a Random exit moves.
                        self.handle_gateway_failure(entry_culpable, "registration failure", shared_state).await;
                        NextTunnelState::SameState(self)
                    }
                    TunnelMonitorEvent::BandwidthChecks { failure, worked } => {
                        match failure {
                            Some(entry_culpable) => {
                                shared_state.bandwidth_failure_streak.record_failure(worked);
                                if let Some(entry_culpable) = entry_culpable {
                                    self.handle_gateway_failure(entry_culpable, "bandwidth failure", shared_state).await;
                                }
                            }
                            None => shared_state.bandwidth_failure_streak.record_other_end(worked),
                        }
                        NextTunnelState::SameState(self)
                    }
                }
           }
            Some(command) = command_rx.recv() => {
                tracing::debug!("ConnectingState received command: {command:?}");
                match command {
                    TunnelCommand::Connect { relax_independence } => {
                        shared_state.relax_independence = relax_independence;
                        if let Some(tunnel_monitor_handle) = self.tunnel_monitor_handle {
                            Self::disconnect(PrivateActionAfterDisconnect::Reconnect { gateways: None }, tunnel_monitor_handle, shared_state).await
                        } else {
                            NextTunnelState::NewState(ConnectingState::enter(self.retry_attempt, None, shared_state).await)
                        }
                    },
                    TunnelCommand::Disconnect => {
                        if let Some(tunnel_monitor_handle) = self.tunnel_monitor_handle {
                            Self::disconnect(PrivateActionAfterDisconnect::Nothing, tunnel_monitor_handle, shared_state).await
                        } else {
                            Self::reset_routes(shared_state).await;
                            NextTunnelState::NewState(DisconnectedState::enter(None, shared_state).await)
                        }
                    },
                    TunnelCommand::SetTunnelSettings(tunnel_settings) => {
                        let Some(diff) = shared_state.tunnel_settings.diff(&tunnel_settings) else {
                            return NextTunnelState::SameState(self);
                        };

                        // Assign first: set_firewall_policy reads the killswitch flag.
                        shared_state.tunnel_settings = tunnel_settings;

                        // The exempt routing rule is permanent for the tunnel
                        // lifetime; only the firewall side is re-applied.
                        if diff.allow_lan_changed() {
                            self.firewall_policy_params.allow_lan = shared_state.tunnel_settings.allow_lan;
                        }
                        if diff.inbound_exemptions_changed() {
                            self.firewall_policy_params.inbound_exemptions =
                                shared_state.tunnel_settings.inbound_exemptions.clone();
                        }

                        if diff.allow_lan_changed() || diff.inbound_exemptions_changed() || diff.killswitch_changed() {
                            if let Err(e) = Self::set_firewall_policy(shared_state, &self.firewall_policy_params) {
                                trace_err_chain!(e, "failed to set firewall policy");
                                return NextTunnelState::NewState(ErrorState::enter(ErrorStateReason::SetFirewallPolicy, shared_state).await);
                            }
                        }

                        // As in the connected state: a pair picked before a
                        // gateway was pinned for the side tunnel is re-selected.
                        let side_pin_taken = diff.side_gateways_changed()
                            && self.selected_gateways.as_ref().is_some_and(|gateways| {
                                shared_state.tunnel_settings.side_tunnel_pins_taken_by(gateways)
                            });

                        // Not all changes require the tunnel to be reconnected
                        if (diff.only_hot_appliable_changed() || (diff.only_mixnet_performance_options_changed() && shared_state.tunnel_settings.tunnel_type == TunnelType::Wireguard)) && !side_pin_taken {
                            return NextTunnelState::SameState(self);
                        }

                        let next_gateways = if diff.affects_gateway_selection() || side_pin_taken {
                            None
                        } else {
                            self.selected_gateways
                        };

                        if let Some(tunnel_monitor_handle) = self.tunnel_monitor_handle {
                           Self::disconnect(PrivateActionAfterDisconnect::Reconnect { gateways: next_gateways }, tunnel_monitor_handle, shared_state).await
                        } else {
                            NextTunnelState::NewState(ConnectingState::enter(self.retry_attempt, next_gateways, shared_state).await)
                        }
                    }
                }
            }
            Some(connectivity) = shared_state.connectivity_handle.next() => {
                if connectivity.is_offline() {
                    if let Some(tunnel_monitor_handle) = self.tunnel_monitor_handle {
                        Self::disconnect(PrivateActionAfterDisconnect::Offline {
                            reconnect: true,
                            gateways: self.selected_gateways
                        }, tunnel_monitor_handle, shared_state).await
                    } else {
                        NextTunnelState::NewState(OfflineState::enter(true, self.selected_gateways, shared_state).await)
                    }
                } else {
                    NextTunnelState::SameState(self)
                }
            }
            _ = shutdown_token.cancelled() => {
                if let Some(tunnel_monitor_handle) = self.tunnel_monitor_handle {
                    Self::disconnect(PrivateActionAfterDisconnect::Nothing, tunnel_monitor_handle, shared_state).await
                } else {
                    Self::reset_routes(shared_state).await;
                    NextTunnelState::NewState(DisconnectedState::enter(None, shared_state).await)
                }
            }
        }
    }
}

/// Firewall policy configuration when connecting
#[derive(Debug, Clone)]
struct ConnectingPolicyParameters {
    /// Whether IPv6 is enabled
    enable_ipv6: bool,

    /// Whether to allow LAN traffic
    allow_lan: bool,

    /// WireGuard entry endpoint
    wg_entry_endpoint: Option<SocketAddr>,

    /// Bridge endpoints
    bridge_endpoints: Vec<SocketAddr>,

    /// Entry gateway websocket endpoints
    ws_entry_endpoints: Vec<SocketAddr>,

    /// Entry gateway Lewes Protocol control endpoints
    lp_entry_endpoints: Vec<SocketAddr>,

    /// API endpoints
    api_endpoints: Vec<SocketAddr>,

    /// DNS servers
    dns_servers: Vec<IpAddr>,

    /// Tunnel interface
    tunnel_interface: Option<TunnelInterface>,

    /// Inbound services exempted from the tunnel.
    inbound_exemptions: Vec<nym_firewall::InboundExemption>,
}

impl ConnectingPolicyParameters {
    pub fn as_policy(&self) -> FirewallPolicy {
        let mut peer_endpoints = self
            .ws_entry_endpoints
            .iter()
            .filter(|addr| addr.is_ipv4() || (self.enable_ipv6 && addr.is_ipv6()))
            .map(|addr| {
                AllowedEndpoint::new(
                    Endpoint::from_socket_address(*addr, TransportProtocol::Tcp),
                    AllowedClients::Root,
                )
            })
            .collect::<Vec<_>>();

        if let Some(addr) = self.wg_entry_endpoint {
            if addr.is_ipv4() || (self.enable_ipv6 && addr.is_ipv6()) {
                let allow_wg_endpoint = AllowedEndpoint::new(
                    Endpoint::from_socket_address(addr, TransportProtocol::Udp),
                    AllowedClients::Root,
                );

                peer_endpoints.push(allow_wg_endpoint);
            } else {
                tracing::warn!("WireGuard endpoint contains IPv6 address, but IPv6 is disabled!");
            }
        }

        self.bridge_endpoints
            .iter()
            .filter(|addr| addr.is_ipv4() || (self.enable_ipv6 && addr.is_ipv6()))
            .for_each(|addr| {
                let allow_bridge_endpoint = AllowedEndpoint::new(
                    Endpoint::from_socket_address(*addr, TransportProtocol::Udp),
                    AllowedClients::Root,
                );
                peer_endpoints.push(allow_bridge_endpoint);
            });

        let mut allowed_endpoints = self
            .api_endpoints
            .iter()
            .filter(|ip| ip.is_ipv4() || (self.enable_ipv6 && ip.is_ipv6()))
            .map(|addr| {
                AllowedEndpoint::new(
                    Endpoint::from_socket_address(*addr, TransportProtocol::Tcp),
                    AllowedClients::Root,
                )
            })
            .collect::<Vec<_>>();

        // LP control endpoints go in allowed_endpoints, not peer_endpoints: LP
        // registration connects before the tunnel is up (upstream #5516).
        allowed_endpoints.extend(
            self.lp_entry_endpoints
                .iter()
                .filter(|addr| addr.is_ipv4() || (self.enable_ipv6 && addr.is_ipv6()))
                .map(|addr| {
                    AllowedEndpoint::new(
                        Endpoint::from_socket_address(*addr, TransportProtocol::Tcp),
                        AllowedClients::Root,
                    )
                }),
        );

        let tunnel = self
            .tunnel_interface
            .clone()
            .map(nym_firewall::TunnelInterface::from);

        // Non-tunnel DNS only; the override makes the default list irrelevant.
        let dns_config = DnsConfig::from_addresses(&[], &self.dns_servers).resolve(
            &[],
        );

        FirewallPolicy::Connecting {
            peer_endpoints,
            tunnel,
            allow_lan: self.allow_lan,
            dns_config,
            allowed_endpoints,
            // todo: only allow connection towards entry endpoint?
            allowed_entry_tunnel_traffic: AllowedTunnelTraffic::All,
            allowed_exit_tunnel_traffic: AllowedTunnelTraffic::All,
            inbound_exemptions: self.inbound_exemptions.clone(),
        }
    }
}

fn wait_delay(retry_attempt: u32) -> Duration {
    // Fast retries first: the network reports "online" before DNS/routing are ready.
    if retry_attempt <= FAST_RETRY_ATTEMPTS {
        NETWORK_RECOVERY_DELAY
    } else {
        let multiplier = retry_attempt
            .saturating_sub(FAST_RETRY_ATTEMPTS)
            .saturating_mul(DELAY_MULTIPLIER);
        let delay = INITIAL_WAIT_DELAY.saturating_mul(multiplier);
        std::cmp::min(delay, MAX_WAIT_DELAY)
    }
}

/// At most two endpoints, of an address family the tunnel settings allow.
fn api_probe_targets(
    endpoints: &[SocketAddr],
    enable_ipv6: bool,
) -> impl Iterator<Item = SocketAddr> + '_ {
    endpoints
        .iter()
        .filter(move |addr| addr.is_ipv4() || (enable_ipv6 && addr.is_ipv6()))
        .take(2)
        .copied()
}

/// Not bound to a device: the fwmark keeps the main table's choice of
/// uplink, which multi-WAN setups (mwan3) rely on.
async fn connect_bypassing_tunnel(addr: SocketAddr, fwmark: u32) -> std::io::Result<TcpStream> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    Mark.set(&socket, &fwmark)?;
    socket.connect(addr).await
}

/// Whether the post-drop grace still shields `entry` at `now`.
fn grace_covers(entry: NodeIdentity, grace: Option<(NodeIdentity, Instant)>, now: Instant) -> bool {
    matches!(grace, Some((identity, deadline)) if identity == entry && now < deadline)
}

/// Re-select every other attempt, unless the current gateway is still owed
/// a retry: its grace is running, or a failure was just forgiven.
fn keep_gateways(next_attempt: u32, grace_pending: bool, final_retry_owed: bool) -> bool {
    !next_attempt.is_multiple_of(2) || grace_pending || final_retry_owed
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::tunnel_state_machine::GATEWAY_BLAME_GRACE;

    fn identity(base58: &str) -> NodeIdentity {
        NodeIdentity::from_base58_string(base58).expect("valid test identity")
    }

    fn entry() -> NodeIdentity {
        identity("7CWjY3QFoA9dgE535u9bQiXCfzgMZvSpJu842GA1Wn42")
    }

    fn other_entry() -> NodeIdentity {
        identity("2djmrzZ62M8jpzpYb7MMq6QjP15CkbnKHf3ZV3kSCXUE")
    }

    #[test]
    fn keep_gateways_table() {
        // (next_attempt, grace_pending, final_retry_owed, keep)
        let cases = [
            (1, false, false, true),
            (2, false, false, false),
            (3, false, false, true),
            (4, false, false, false),
            (2, true, false, true),
            (2, false, true, true),
            (4, true, true, true),
            (1, false, true, true),
        ];
        for (next_attempt, grace_pending, final_retry_owed, keep) in cases {
            assert_eq!(
                keep_gateways(next_attempt, grace_pending, final_retry_owed),
                keep,
                "attempt {next_attempt}, grace {grace_pending}, final retry {final_retry_owed}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn grace_shields_only_its_gateway_until_the_deadline() {
        let grace = Some((entry(), Instant::now() + GATEWAY_BLAME_GRACE));
        assert!(grace_covers(entry(), grace, Instant::now()));
        assert!(!grace_covers(other_entry(), grace, Instant::now()));
        assert!(!grace_covers(entry(), None, Instant::now()));

        tokio::time::advance(GATEWAY_BLAME_GRACE - Duration::from_secs(1)).await;
        assert!(grace_covers(entry(), grace, Instant::now()));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!grace_covers(entry(), grace, Instant::now()));
    }

    /// A failure forgiven inside the grace whose deadline passes before the
    /// tunnel is down still gets its retry on an even attempt.
    #[tokio::test(start_paused = true)]
    async fn forgiven_failure_keeps_the_gateway_after_the_grace_runs_out() {
        let grace = Some((entry(), Instant::now() + GATEWAY_BLAME_GRACE));
        tokio::time::advance(GATEWAY_BLAME_GRACE + Duration::from_secs(1)).await;
        let grace_pending = grace_covers(entry(), grace, Instant::now());
        assert!(!grace_pending);
        assert!(!keep_gateways(2, grace_pending, false));
        assert!(keep_gateways(2, grace_pending, true));
    }

    #[test]
    fn api_probe_skips_disabled_ipv6_endpoints() {
        let endpoints: Vec<SocketAddr> = [
            "[2001:db8::1]:443",
            "[2001:db8::2]:443",
            "192.0.2.1:443",
            "192.0.2.2:443",
            "192.0.2.3:443",
        ]
        .iter()
        .map(|addr| addr.parse().unwrap())
        .collect();

        let targets: Vec<_> = api_probe_targets(&endpoints, false).collect();
        assert_eq!(targets, endpoints[2..4]);
        let targets: Vec<_> = api_probe_targets(&endpoints, true).collect();
        assert_eq!(targets, endpoints[..2]);
    }

    #[test]
    fn wait_delay_sequence() {
        let retry_attempt_values: Vec<u32> = (0..10).collect();
        let expected_delays: [Duration; 10] = [
            NETWORK_RECOVERY_DELAY,
            NETWORK_RECOVERY_DELAY,
            NETWORK_RECOVERY_DELAY,
            Duration::from_secs(4),
            Duration::from_secs(8),
            Duration::from_secs(12),
            MAX_WAIT_DELAY,
            MAX_WAIT_DELAY,
            MAX_WAIT_DELAY,
            MAX_WAIT_DELAY,
        ];

        let delay_values: Vec<Duration> = retry_attempt_values
            .iter()
            .map(|i| wait_delay(*i))
            .collect();
        assert_eq!(delay_values, expected_delays);
    }
}

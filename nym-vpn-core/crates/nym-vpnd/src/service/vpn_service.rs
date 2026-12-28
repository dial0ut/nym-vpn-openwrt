// Copyright 2024 - Nym Technologies SA <contact@nymtech.net>
// SPDX-License-Identifier: GPL-3.0-only

use futures::{
    FutureExt, StreamExt,
    future::{Fuse, FusedFuture},
    pin_mut,
};
use nym_diagnostic::DiagnosticHandler;
use std::{
    net::IpAddr,
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::{
    sync::{RwLock, broadcast, mpsc, oneshot, watch},
    task::JoinHandle,
    time::{Duration, Instant},
};
use tokio_stream::wrappers::WatchStream;
use tokio_util::sync::CancellationToken;

use super::{
    Socks5Error, Socks5Service, Socks5Status,
    always_on::{self, AlwaysOn},
    config::{NetworkEnvironments, VpnServiceConfigManager},
    error::{
        AccountLinksError, Error, GatewayTestError, ListGatewaysError, Result, SetNetworkError,
    },
    gateway_test::{self, GatewayTestContext, GatewayTestSlot},
    off_loop::OffLoop,
    socks5::Socks5EnableConfig,
    socks5_idle_timeout, socks5_request_timeout,
};
use crate::{config::GlobalConfig, logging::LogFileRemoverHandle};
use nym_common::trace_err_chain;
use nym_gateway_directory::{GatewayFilter, GatewayFilters};
use nym_vpn_account_controller::{
    AccountCommandSender, AccountController, AccountControllerConfig, AccountRefreshMode,
    AccountStateReceiver, AvailableTicketbooks, NyxdClient,
};
use nym_vpn_api_client::api_urls_to_urls;
use nym_vpn_lib::{
    DEFAULT_DNS_SERVERS, GatewayDirectoryError, NodeIdentity, UserAgent, VpnTopologyService,
    gateway_directory::{
        self, BlacklistedGateways, GatewayCache, GatewayCacheHandle, GatewayClient,
    },
    tunnel_state_machine::{
        NymConfig, TunnelCommand, TunnelConstants, TunnelStateMachine, tunnel::select_gateway_pair,
    },
};
use nym_vpn_lib_types::{
    AccountBalanceResponse, AccountCommandError, AccountControllerState, AlwaysOnStatus,
    DecentralisedObtainTicketbooksRequest, DiagnosticRegisterParams,
    DiagnosticReport, DiagnosticRunParams, DnsUpstreamOwner, EnableSocks5Request, EntryPoint,
    ExitPoint, FeatureFlags, Gateway, GatewayTestParams, GatewayTestReport, GetDeeplinkParams,
    ListGatewaysOptions, LogPath, LookupGatewayFilters, MixnetTrafficConfig, NetworkCompatibility,
    NymNetworkDetails, NymVpnDevice, NymVpnNetwork, NymVpnUsage,
    ParsedAccountLinks, RegistrationReport, StoreAccountRequest, SystemMessage, TargetState,
    TentativeGateways, TunnelEvent, TunnelState, VpnAccountSummary, VpnServiceConfig,
    VpnServiceInfo,
};
use nym_vpn_network_config::{
    DiscoveryRefresher, DiscoveryRefresherCommand, DiscoveryRefresherEvent, Network,
};
use nym_vpn_store::types::{StorableAccount, StoredAccountMode};

// Seed used to generate device identity keys
type Seed = [u8; 32];

/// Upper bound on a tentative gateway lookup, so a stalled directory refresh
/// turns into "no gateways available" instead of a hung RPC.
const TENTATIVE_GATEWAYS_TIMEOUT: Duration = Duration::from_secs(5);

/// The registration diagnostic runs on the service loop; capped so it costs
/// the liveness probe one strike at most. Only a backstop: a run cut short
/// leaks its mixnet client, since nym-diagnostic takes no cancel token, so
/// the cap sits above a slow router's normal run (two node-list fetches, a
/// 10 s connect, registration, 10 s of pings).
const REGISTER_DIAGNOSTIC_TIMEOUT: Duration = Duration::from_secs(55);

/// Upper bound on the gateway lookups of a SOCKS5 enable.
const SOCKS5_LOOKUP_TIMEOUT: Duration = Duration::from_secs(30);

type Locale = String;

#[allow(clippy::large_enum_variant)]
#[derive(Debug, strum::Display)]
pub enum VpnServiceCommand {
    Info(oneshot::Sender<VpnServiceInfo>, ()),
    GetConfig(oneshot::Sender<VpnServiceConfig>, ()),
    SetEntryPoint(oneshot::Sender<Result<(), String>>, EntryPoint),
    SetExitPoint(oneshot::Sender<Result<(), String>>, ExitPoint),
    SetMixnetEntryPoint(oneshot::Sender<Result<(), String>>, EntryPoint),
    SetMixnetExitPoint(oneshot::Sender<Result<(), String>>, ExitPoint),
    SetDisableIPv6(oneshot::Sender<Result<(), String>>, bool),
    SetEnableTwoHop(oneshot::Sender<Result<(), String>>, bool),
    SetEnableLewesProtocol(oneshot::Sender<Result<(), String>>, bool),
    SetNetstack(oneshot::Sender<Result<(), String>>, bool),
    SetAllowLan(oneshot::Sender<Result<(), String>>, bool),
    SetKillswitch(oneshot::Sender<Result<(), String>>, bool),
    SetLegacySplitTunnel(oneshot::Sender<Result<(), String>>, bool),
    SetStealthApi(oneshot::Sender<Result<(), String>>, bool),
    SetAlwaysOn(oneshot::Sender<Result<(), String>>, bool),
    SetDualTunnel(oneshot::Sender<Result<(), String>>, bool),
    SetMixnetThroughFast(oneshot::Sender<Result<(), String>>, bool),
    GetAlwaysOnStatus(oneshot::Sender<AlwaysOnStatus>, ()),
    SetEnableGatewayIndependence(oneshot::Sender<Result<(), String>>, bool),
    SetGatewayIndependenceNotifications(oneshot::Sender<Result<(), String>>, bool),
    GetTentativeGateways(oneshot::Sender<TentativeGateways>, ()),
    SetInboundExemptions(
        oneshot::Sender<Result<(), String>>,
        Vec<nym_vpn_lib_types::InboundExemption>,
    ),
    GetInboundExemptions(
        oneshot::Sender<Vec<nym_vpn_lib_types::InboundExemption>>,
        (),
    ),
    SetEnableBridges(oneshot::Sender<Result<(), String>>, bool),
    SetResidentialExit(oneshot::Sender<Result<(), String>>, bool),
    SetEnableCustomDns(oneshot::Sender<Result<(), String>>, bool),
    SetCustomDns(oneshot::Sender<Result<(), String>>, Vec<IpAddr>),
    SetEnableAdBlocking(oneshot::Sender<Result<(), String>>, bool),
    SetMixnetTrafficConfig(oneshot::Sender<Result<(), String>>, MixnetTrafficConfig),
    SetNetwork(oneshot::Sender<Result<(), SetNetworkError>>, String),
    GetSystemMessages(oneshot::Sender<Vec<SystemMessage>>, ()),
    GetNetworkCompatibility(oneshot::Sender<Option<NetworkCompatibility>>, ()),
    GetFeatureFlags(oneshot::Sender<Option<FeatureFlags>>, ()),
    GetDefaultDns(oneshot::Sender<Vec<IpAddr>>, ()),
    GetDnsUpstreamOwner(oneshot::Sender<DnsUpstreamOwner>, ()),
    ListGateways(
        oneshot::Sender<Result<Vec<Gateway>, ListGatewaysError>>,
        ListGatewaysOptions,
    ),
    ListFilteredGateways(
        oneshot::Sender<Result<Vec<Gateway>, ListGatewaysError>>,
        LookupGatewayFilters,
    ),
    EnableSocks5(
        oneshot::Sender<Result<(), Socks5Error>>,
        EnableSocks5Request,
    ),
    DisableSocks5(oneshot::Sender<Result<(), Socks5Error>>, ()),
    GetSocks5Status(oneshot::Sender<Result<Socks5Status, Socks5Error>>, ()),
    SetTargetState(oneshot::Sender<bool>, TargetState),
    /// Connect; the flag relaxes the gateway independence criteria for this
    /// connect session only.
    ConnectTunnel(oneshot::Sender<bool>, bool),
    Reconnect(oneshot::Sender<bool>, ()),
    GetTunnelState(oneshot::Sender<TunnelState>, ()),
    StoreAccount(
        oneshot::Sender<Result<(), AccountCommandError>>,
        StoreAccountRequest,
    ),
    DecentralisedBalance(oneshot::Sender<AccountBalanceResponse>, ()),
    DecentralisedObtainTicketbooks(
        oneshot::Sender<Result<(), AccountCommandError>>,
        DecentralisedObtainTicketbooksRequest,
    ),
    IsAccountStored(oneshot::Sender<bool>, ()),
    ForgetAccount(oneshot::Sender<Result<(), AccountCommandError>>, ()),
    RotateKeys(oneshot::Sender<Result<(), AccountCommandError>>, ()),
    GetAccountIdentity(
        oneshot::Sender<Result<Option<String>, AccountCommandError>>,
        (),
    ),
    GetAccountLinks(
        oneshot::Sender<Result<ParsedAccountLinks, AccountLinksError>>,
        Locale,
    ),
    GetAccountState(oneshot::Sender<AccountControllerState>, ()),
    RefreshAccountState(oneshot::Sender<()>, ()),
    GetAccountUsage(
        oneshot::Sender<Result<Vec<NymVpnUsage>, AccountCommandError>>,
        (),
    ),
    ResetDeviceIdentity(
        oneshot::Sender<Result<(), AccountCommandError>>,
        Option<Seed>,
    ),
    GetDeviceIdentity(
        oneshot::Sender<Result<Option<String>, AccountCommandError>>,
        (),
    ),
    GetDevices(
        oneshot::Sender<Result<Vec<NymVpnDevice>, AccountCommandError>>,
        (),
    ),
    GetActiveDevices(
        oneshot::Sender<Result<Vec<NymVpnDevice>, AccountCommandError>>,
        (),
    ),
    GetAvailableTickets(
        oneshot::Sender<Result<AvailableTicketbooks, AccountCommandError>>,
        (),
    ),
    GetAccountSummary(
        oneshot::Sender<Result<Option<VpnAccountSummary>, AccountCommandError>>,
        (),
    ),
    GetDeeplink(
        oneshot::Sender<Result<String, AccountCommandError>>,
        GetDeeplinkParams,
    ),
    DeeplinkStoreAccount(oneshot::Sender<Result<(), AccountCommandError>>, String),
    GetLogPath(oneshot::Sender<Option<LogPath>>, ()),
    DeleteLogFile(oneshot::Sender<()>, ()),
    RunDiagnostic(oneshot::Sender<DiagnosticReport>, DiagnosticRunParams),
    RegisterDiagnostic(
        oneshot::Sender<RegistrationReport>,
        DiagnosticRegisterParams,
    ),
    TestGateways(
        oneshot::Sender<Result<GatewayTestReport, GatewayTestError>>,
        GatewayTestParams,
    ),
}

/// An environment with no cover domains leaves Stealth API nothing to act
/// on; say so instead of silently going direct.
fn warn_if_no_cover_domains(network: &Network) {
    if !network.has_api_cover_domains() {
        tracing::warn!(
            "Stealth API connect is on but the '{}' environment lists no cover domains for its API URLs; API requests go direct",
            network.nym_network_details().network_name
        );
    }
}

/// What a SOCKS5 enable needs from the service, taken on the loop so the
/// gateway lookups can run in a task.
struct Socks5EnableContext {
    gateway_cache: GatewayCacheHandle,
    tunnel_state: Arc<RwLock<TunnelState>>,
    residential_exit: bool,
    data_dir: PathBuf,
    network_details: nym_sdk::NymNetworkDetails,
}

pub struct NymVpnServiceParameters {
    pub log_path: Option<LogPath>,
    pub network_env: Box<Network>,
    pub user_agent: UserAgent,
}

pub struct NymVpnService {
    network_tx: watch::Sender<Box<Network>>,

    user_agent: UserAgent,

    vpn_command_rx: mpsc::UnboundedReceiver<VpnServiceCommand>,

    log_file_remover_handle: Option<LogFileRemoverHandle>,

    account_command_tx: AccountCommandSender,

    account_state_rx: AccountStateReceiver,

    data_dir: PathBuf,

    log_path: Option<LogPath>,

    tunnel_event_tx: broadcast::Sender<TunnelEvent>,

    target_state: TargetState,

    tunnel_state: Arc<RwLock<TunnelState>>,

    // Throttles tunnel settings changes.
    tunnel_settings_update_timer: Pin<Box<Fuse<tokio::time::Sleep>>>,

    // Always On policy: connect at start, retry error states, re-select after
    // a long Connecting. Pure; this loop feeds it events and owns its timer.
    always_on: AlwaysOn,
    always_on_timer: Pin<Box<Fuse<tokio::time::Sleep>>>,

    // Command channel for state machine
    command_sender: mpsc::UnboundedSender<TunnelCommand>,

    event_receiver: mpsc::UnboundedReceiver<TunnelEvent>,

    state_machine_handle: Option<JoinHandle<()>>,

    account_controller_handle: JoinHandle<()>,

    // Topology service join handle
    topology_service_join_handle: JoinHandle<()>,

    topology_service_handle: nym_vpn_lib::VpnTopologyServiceHandle,

    config_manager: VpnServiceConfigManager,

    gateway_cache_join_handle: JoinHandle<()>,

    // Entry gateways the state machine has given up on for a while. Shared
    // with it so a preview of the probable pair skips them as a connect would.
    blacklisted_entry_gateways: BlacklistedGateways,

    // Whether the current connect session runs with the gateway independence
    // criteria relaxed ("connect anyway"); a reconnect keeps it, a disconnect
    // ends it. The persisted setting is never touched.
    relax_independence: bool,

    // Gateway cache handle
    gateway_cache_handle: GatewayCacheHandle,

    gateway_test_slot: GatewayTestSlot,

    // Slow read-only commands, run in tasks of their own.
    off_loop: OffLoop,

    discovery_refresher_event_rx: mpsc::UnboundedReceiver<DiscoveryRefresherEvent>,

    discovery_refresher_join_handle: JoinHandle<()>,

    // Idle hint only; the tunnel state machine holds its own clone for
    // firewall pause/resume.
    discovery_refresher_command_tx: mpsc::UnboundedSender<DiscoveryRefresherCommand>,

    // Whether the side-services have been told the daemon is idle.
    idle: bool,

    shutdown_token: CancellationToken,

    state_machine_shutdown_token: CancellationToken,

    // Shutdown token used for the account controller and other services that are safe to exit altogether.
    services_shutdown_token: CancellationToken,

    // Lazy SOCKS5 proxy service handle
    socks5_service: Socks5Service,

    // Held by every SOCKS5 enable (lookups included), disable and
    // auto-disable, so they apply in turn.
    socks5_ops: Arc<tokio::sync::Mutex<()>>,

    // Bumped on the loop per SOCKS5 enable, so an auto-disable spares an
    // enable handled after its tunnel event. Usize: 32-bit targets lack
    // AtomicU64 and only equality is compared.
    socks5_enables: Arc<AtomicUsize>,
}

impl NymVpnService {
    pub fn spawn(
        vpn_command_rx: mpsc::UnboundedReceiver<VpnServiceCommand>,
        tunnel_event_tx: broadcast::Sender<TunnelEvent>,
        log_file_remover_handle: Option<LogFileRemoverHandle>,
        parameters: NymVpnServiceParameters,
        shutdown_token: CancellationToken,
    ) -> JoinHandle<()> {
        tracing::trace!("Starting VPN service");
        tokio::spawn(async move {
            let Ok(service) = Box::pin(NymVpnService::new(
                vpn_command_rx,
                tunnel_event_tx,
                log_file_remover_handle,
                parameters,
                shutdown_token,
            ))
            .await
            .inspect_err(|err| {
                trace_err_chain!(err, "Failed to initialize VPN service");
            }) else {
                return;
            };

            tracing::debug!("VPN service initialized successfully");

            match Box::pin(service.run()).await {
                Ok(_) => {
                    tracing::info!("VPN service has successfully exited");
                }
                Err(e) => {
                    tracing::error!("VPN service has exited with error: {e:?}");
                }
            }
        })
    }

    pub async fn new(
        vpn_command_rx: mpsc::UnboundedReceiver<VpnServiceCommand>,
        tunnel_event_tx: broadcast::Sender<TunnelEvent>,
        log_file_remover_handle: Option<LogFileRemoverHandle>,
        parameters: NymVpnServiceParameters,
        shutdown_token: CancellationToken,
    ) -> Result<Self> {
        let network_name = parameters
            .network_env
            .nym_network_details()
            .network_name
            .clone();

        let config_dir = super::config::config_dir();
        let data_dir = super::config::data_dir();
        let network_data_dir = data_dir.join(&network_name);

        let storage = nym_vpn_lib::storage::VpnClientOnDiskStorage::new(network_data_dir.clone());

        super::config::create_data_dir(&data_dir, &network_name)
            .await
            .map_err(Error::ConfigSetup)?;

        // Before any API client exists: loading also installs the persisted
        // fronting policy.
        let config_manager =
            VpnServiceConfigManager::new(&config_dir, Some(tunnel_event_tx.clone())).await?;
        if config_manager.config().stealth_api {
            warn_if_no_cover_domains(&parameters.network_env);
        }

        let state_machine_shutdown_token = CancellationToken::new();
        let services_shutdown_token = CancellationToken::new();

        let routing_params = nym_vpn_lib::tunnel_state_machine::RoutingParameters::default();

        let route_handler = nym_vpn_lib::tunnel_state_machine::RouteHandler::new(
            routing_params,
        )
        .await
        .map_err(nym_vpn_lib::tunnel_state_machine::Error::CreateRouteHandler)
        .map_err(Error::StateMachine)?;

        let tunnel_constants = TunnelConstants::default();
        let connectivity_handle = nym_offline_monitor::spawn_monitor(
            route_handler.inner_handle(),
            Some(tunnel_constants.fwmark),
        )
        .await;

        let account_controller_config = AccountControllerConfig {
            data_dir: network_data_dir.clone(),
            network_env: *parameters.network_env.clone(),
        };

        let network_details = parameters.network_env.nym_network_details();
        let nym_vpn_api_client = nym_vpn_api_client::VpnApiClient::from_network(
            network_details,
            parameters.user_agent.clone(),
            None,
        )
        .await
        .map_err(Error::CreateApiClient)?;

        let nyxd_client = NyxdClient::new(&parameters.network_env);

        let account_controller = AccountController::new(
            nym_vpn_api_client,
            nyxd_client,
            account_controller_config,
            storage,
            connectivity_handle.clone(),
            services_shutdown_token.child_token(),
        )
        .await
        .map_err(Error::CreateAccountController)?;

        let account_command_tx = account_controller.get_command_sender();
        let account_state_rx = account_controller.get_state_receiver();
        let wireguard_keys_db = account_controller.get_wireguard_keys_storage();
        let account_controller_handle = tokio::task::spawn(account_controller.run());

        let tunnel_state = Arc::new(RwLock::new(TunnelState::Disconnected));

        let socks5_service = Socks5Service::new(tunnel_state.clone());

        let (command_sender, command_receiver) = mpsc::unbounded_channel();
        let (event_sender, event_receiver) = mpsc::unbounded_channel();

        let tunnel_settings = config_manager.generate_tunnel_settings();
        let nyxd_url = parameters.network_env.nyxd_url();

        let nym_api_urls = parameters
            .network_env
            .nym_api_urls()
            .ok_or(Error::InvalidEnvironment("empty nym_api_urls"))?;
        let nym_vpn_api_urls = parameters
            .network_env
            .nym_vpn_api_urls()
            .ok_or(Error::InvalidEnvironment("empty nym_api_urls"))?;

        let gateway_config =
            gateway_directory::Config::new(nyxd_url, nym_api_urls.clone(), nym_vpn_api_urls, None)
                .map_err(Error::CreateGatewayClient)?;

        let (network_tx, network_rx) = watch::channel(parameters.network_env.clone());
        let off_loop = OffLoop::new(account_command_tx.clone(), network_tx.subscribe());
        let nym_config = NymConfig {
            config_path: Some(config_dir.clone()),
            data_path: Some(network_data_dir.clone()),
            gateway_config: gateway_config.clone(),
            network_rx,
        };

        let gateway_directory_client =
            GatewayClient::new(gateway_config, parameters.user_agent.clone())
                .await
                .map_err(Error::CreateGatewayClient)?;
        let (gateway_cache_handle, gateway_cache_join_handle) = GatewayCache::spawn(
            gateway_directory_client.clone(),
            connectivity_handle.clone(),
            services_shutdown_token.child_token(),
        );

        let urls = api_urls_to_urls(&nym_api_urls).map_err(Error::ConvertApiUrls)?;

        let (topology_service, topology_service_join_handle) = VpnTopologyService::spawn(
            urls.clone(),
            parameters.user_agent.clone(),
            None,
            services_shutdown_token.child_token(),
        );

        let cloned_topology_service = topology_service.clone();
        tokio::spawn(async move {
            let _ = cloned_topology_service.fetch().await;
        });

        let (discovery_refresher_event_tx, discovery_refresher_event_rx) =
            mpsc::unbounded_channel();
        let (discovery_refresher_command_tx, discovery_refresher_command_rx) =
            mpsc::unbounded_channel();
        let discovery_refresher_join_handle = DiscoveryRefresher::spawn(
            config_dir.clone(),
            parameters.network_env,
            discovery_refresher_command_rx,
            discovery_refresher_event_tx,
            connectivity_handle.clone(),
            services_shutdown_token.child_token(),
        )
        .await
        .map_err(Error::StartDiscoveryRefresh)?;

        let blacklisted_entry_gateways = BlacklistedGateways::new();
        let always_on = AlwaysOn::with_random_jitter(config_manager.config().always_on);

        let state_machine_handle = TunnelStateMachine::spawn(
            command_receiver,
            event_sender,
            nym_config,
            tunnel_settings,
            tunnel_constants,
            account_command_tx.clone(),
            account_state_rx.clone(),
            gateway_cache_handle.clone(),
            topology_service.clone(),
            connectivity_handle,
            discovery_refresher_command_tx.clone(),
            wireguard_keys_db,
            blacklisted_entry_gateways.clone(),
            route_handler,
            parameters.user_agent.clone(),
            state_machine_shutdown_token.child_token(),
        )
        .await
        .map_err(Error::StateMachine)?;

        Ok(Self {
            network_tx,
            user_agent: parameters.user_agent,
            vpn_command_rx,
            tunnel_event_tx,
            log_file_remover_handle,
            account_command_tx,
            account_state_rx,
            data_dir: network_data_dir,
            log_path: parameters.log_path,
            target_state: TargetState::Unsecured,
            tunnel_state,
            tunnel_settings_update_timer: Box::pin(Fuse::terminated()),
            always_on,
            always_on_timer: Box::pin(Fuse::terminated()),
            state_machine_handle: Some(state_machine_handle),
            account_controller_handle,
            topology_service_join_handle,
            topology_service_handle: topology_service,
            config_manager,
            command_sender,
            event_receiver,
            shutdown_token,
            services_shutdown_token,
            state_machine_shutdown_token,
            gateway_cache_handle,
            gateway_cache_join_handle,
            gateway_test_slot: GatewayTestSlot::new(),
            off_loop,
            blacklisted_entry_gateways,
            relax_independence: false,
            discovery_refresher_event_rx,
            discovery_refresher_join_handle,
            discovery_refresher_command_tx,
            idle: false,
            socks5_service,
            socks5_ops: Arc::new(tokio::sync::Mutex::new(())),
            socks5_enables: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub async fn run(mut self) -> anyhow::Result<()> {
        crate::adblocker::restore_if_enabled(self.config_manager.config()).await;

        let mut account_state_rx = WatchStream::new(self.account_state_rx.subscribe()).skip(1);

        // Nothing has asked for the tunnel yet: side-services start on their idle cadence.
        let tunnel_state = self.tunnel_state.read().await.clone();
        self.update_idle_hint(&tunnel_state);

        // Always On: the state machine is up and the offline monitor with it,
        // so a Connect now either starts Connecting or arms Offline{reconnect}
        // to fire the moment a default route appears. Never relaxed: a pinned
        // pair that fails the independence criteria latches with the usual
        // error instead of silently downgrading at boot.
        if self.always_on.enabled() {
            tracing::info!("always-on: connecting at start");
            self.set_target_state(TargetState::Secured, false).await;
        }

        loop {
            tokio::select! {
                Some(command) = self.vpn_command_rx.recv() => {
                    self.handle_service_command_timed(command).await;
                }
                Some(event) = self.event_receiver.recv() => {
                    self.handle_tunnel_event(event).await;
                }
                Some(account_state) = account_state_rx.next() => {
                    self.handle_account_state_change(account_state);
                }
                Some(event) = self.discovery_refresher_event_rx.recv() => {
                    self.handle_discovery_refresher_event(event).await;
                }
                _ = &mut self.tunnel_settings_update_timer => {
                    self.update_tunnel_settings();
                }
                _ = &mut self.always_on_timer => {
                    let action = self.always_on.poll(std::time::Instant::now());
                    self.apply_always_on(action);
                }
                _ = self.shutdown_token.cancelled() => {
                    tracing::info!("Received shutdown signal");
                    break;
                }
            }
        }

        // State machine first, draining its events until it quits.
        self.state_machine_shutdown_token.cancel();

        if let Some(state_machine_handle) = self.state_machine_handle.take() {
            let fused_state_machine_handle = state_machine_handle.fuse();
            pin_mut!(fused_state_machine_handle);

            loop {
                tokio::select! {
                    result = &mut fused_state_machine_handle => {
                        if let Err(e) = result {
                            tracing::error!("Failed to join on state machine handle: {}", e);
                        }
                        self.event_receiver.close();
                    }
                    event = self.event_receiver.recv() => {
                        match event {
                            Some(event) => self.handle_tunnel_event(event).await,
                            None => break,
                        }
                    }
                }
            }
        }

        self.services_shutdown_token.cancel();

        self.socks5_service.shutdown().await;

        if let Err(e) = self.account_controller_handle.await {
            tracing::error!("Failed to join on account controller handle: {e}");
        }

        if let Err(e) = self.gateway_cache_join_handle.await {
            tracing::error!("Failed to join on gateway cache handle: {e}");
        }

        if let Err(e) = self.discovery_refresher_join_handle.await {
            tracing::error!("Failed to join on discovery refresher handle: {e}");
        }

        if let Err(e) = self.topology_service_join_handle.await {
            tracing::error!("Failed to join on topology service handle: {e}");
        }

        tracing::info!("Exiting vpn service run loop");

        Ok(())
    }

    async fn set_target_state(&mut self, new_state: TargetState, relax_independence: bool) -> bool {
        if self.target_state != new_state || self.tunnel_state.read().await.is_error_state() {
            tracing::debug!("Set target state {} => {}", self.target_state, new_state);
            self.target_state = new_state;
            self.relax_independence = relax_independence && new_state == TargetState::Secured;
            if self.relax_independence {
                tracing::info!(
                    "Connecting with the gateway independence criteria relaxed for this session"
                );
            }

            // Before Connect, so the account controller leaves its idle cadence
            // ahead of the tunnel monitor asking for it.
            let tunnel_state = self.tunnel_state.read().await.clone();
            self.update_idle_hint(&tunnel_state);

            // A user connect starts a fresh retry series and clears a latch; a
            // user disconnect pauses the supervisor for the session.
            self.always_on.on_target_state(new_state);
            self.rearm_always_on_timer();

            match new_state {
                TargetState::Secured => {
                    let _ = self
                        .command_sender
                        .send(TunnelCommand::Connect { relax_independence });
                }
                TargetState::Unsecured => {
                    let _ = self.command_sender.send(TunnelCommand::Disconnect);
                }
            }

            true
        } else {
            false
        }
    }

    async fn reconnect_tunnel(&mut self) -> bool {
        match self.target_state {
            TargetState::Secured => {
                // Flush a throttled settings update first, or the reconnect
                // races ahead of it and re-runs with stale settings.
                if !self.tunnel_settings_update_timer.is_terminated() {
                    self.tunnel_settings_update_timer.set(Fuse::terminated());
                    self.update_tunnel_settings();
                }
                let _ = self.command_sender.send(TunnelCommand::Connect {
                    relax_independence: self.relax_independence,
                });
                true
            }
            TargetState::Unsecured => false,
        }
    }

    fn update_tunnel_settings(&self) {
        let tunnel_settings = self.config_manager.generate_tunnel_settings();
        self.command_sender
            .send(TunnelCommand::SetTunnelSettings(tunnel_settings))
            .ok();
    }

    fn update_tunnel_settings_with_throttle(&mut self) {
        match self.target_state {
            TargetState::Secured => {
                let timer = tokio::time::sleep(Duration::from_secs(1)).fuse();
                self.tunnel_settings_update_timer.set(timer);
            }
            TargetState::Unsecured => self.update_tunnel_settings(),
        }
        // The user changed something the tunnel depends on: a latched or
        // backed-off Always On retries at once with the new settings.
        let action = self.always_on.on_config_or_account_changed();
        self.apply_always_on(action);
    }

    /// Carry out a supervisor decision, then re-arm its timer.
    fn apply_always_on(&mut self, action: always_on::Action) {
        match action {
            always_on::Action::Nothing => {}
            always_on::Action::Exit(code) => {
                // Deliberately not the shutdown path: Error/Offline shutdown
                // reset the firewall policy, which would open the router for
                // the seconds until procd respawns us. An abrupt exit leaves
                // the nftables/iptables policy in place and the fresh daemon
                // re-applies Blocked on entry.
                tracing::error!("always-on: exiting with code {code} for procd to restart the daemon");
                std::thread::sleep(Duration::from_millis(200));
                std::process::exit(code);
            }
            always_on::Action::Connect => {
                // Same as reconnect_tunnel(): flush a throttled settings update
                // first so the Connect does not run with stale settings, and
                // keep this session's independence relaxation.
                if !self.tunnel_settings_update_timer.is_terminated() {
                    self.tunnel_settings_update_timer.set(Fuse::terminated());
                    self.update_tunnel_settings();
                }
                let _ = self.command_sender.send(TunnelCommand::Connect {
                    relax_independence: self.relax_independence,
                });
            }
        }
        self.rearm_always_on_timer();
    }

    fn rearm_always_on_timer(&mut self) {
        match self.always_on.next_deadline() {
            Some(deadline) => {
                let deadline = tokio::time::Instant::from_std(deadline);
                self.always_on_timer
                    .set(tokio::time::sleep_until(deadline).fuse());
            }
            None => self.always_on_timer.set(Fuse::terminated()),
        }
    }

    /// Idle (tunnel down, nobody asking for it) drops the account controller
    /// to a slow heartbeat and stops the discovery refresher's hourly check.
    fn update_idle_hint(&mut self, tunnel_state: &TunnelState) {
        let tunnel_down = matches!(
            tunnel_state,
            TunnelState::Disconnected | TunnelState::Error(_) | TunnelState::Offline { .. }
        );
        let idle = tunnel_down && self.target_state == TargetState::Unsecured;
        if self.idle == idle {
            return;
        }
        self.idle = idle;
        tracing::debug!("Daemon idle: {idle}");

        let mode = if idle {
            AccountRefreshMode::Idle
        } else {
            AccountRefreshMode::Active
        };
        if let Err(err) = self.account_command_tx.set_refresh_mode(mode) {
            tracing::error!("Failed to set account refresh mode: {err}");
        }
        self.discovery_refresher_command_tx
            .send(DiscoveryRefresherCommand::SetIdle(idle))
            .ok();
    }

    async fn handle_tunnel_event(&mut self, event: TunnelEvent) {
        if let TunnelEvent::NewState(ref new_state) = event {
            // Waits out a reader rather than dropping the update. Every reader
            // clones the state and releases its guard without awaiting, so the
            // wait is short and cannot deadlock.
            let previous_state =
                std::mem::replace(&mut *self.tunnel_state.write().await, new_state.clone());
            self.update_idle_hint(new_state);

            let action = self
                .always_on
                .on_tunnel_state(new_state, std::time::Instant::now());
            self.apply_always_on(action);

            // Auto-disable SOCKS5 when VPN disconnects. Checked in the task,
            // under the lock: an enable in flight reads as disabled here.
            if matches!(new_state, TunnelState::Disconnected | TunnelState::Error(_)) {
                let socks5_service = self.socks5_service.clone();
                let socks5_ops = self.socks5_ops.clone();
                let socks5_enables = self.socks5_enables.clone();
                let enables_seen = socks5_enables.load(Ordering::SeqCst);
                tokio::spawn(async move {
                    let _op = socks5_ops.lock().await;
                    // An enable asked for after the disconnect may have taken
                    // the lock first; it stands.
                    if socks5_enables.load(Ordering::SeqCst) != enables_seen {
                        return;
                    }
                    // Exact under the lock: only enable and disable write the
                    // state, and both hold it.
                    if !socks5_service.is_enabled() {
                        return;
                    }
                    tracing::info!("VPN disconnected, auto-disabling SOCKS5 proxy");
                    if let Err(e) = socks5_service.disable().await {
                        tracing::error!("Failed to auto-disable SOCKS5 on VPN disconnect: {}", e);
                    }
                });
            }

            // SOCKS5 enabled before the VPN may sit on a different gateway.
            // A Connected repeated for a side-tunnel change is no new connection.
            if matches!(new_state, TunnelState::Connected { .. })
                && !matches!(previous_state, TunnelState::Connected { .. })
                && self.socks5_service.is_enabled()
            {
                tracing::warn!(
                    "VPN connected while SOCKS5 proxy was already active. SOCKS5 may be using a different gateway than VPN, which can cause connection failures. Consider disabling and re-enabling SOCKS5 to use the VPN's gateway."
                );
            }
        }
        if self.tunnel_event_tx.send(event).is_err() {
            tracing::error!("Failed to send tunnel event");
        }
    }

    fn handle_account_state_change(&mut self, account_state: AccountControllerState) {
        // A renewed subscription or a re-registered device lifts an account
        // error the tunnel latched on.
        if account_state == AccountControllerState::ReadyToConnect {
            let action = self.always_on.on_config_or_account_changed();
            self.apply_always_on(action);
        }
        if self
            .tunnel_event_tx
            .send(TunnelEvent::AccountState(account_state))
            .is_err()
        {
            tracing::error!("Failed to send tunnel event");
        }
    }

    async fn handle_discovery_refresher_event(&mut self, event: DiscoveryRefresherEvent) {
        match event {
            DiscoveryRefresherEvent::NewNetwork(new_network) => {
                tracing::info!("Network environment updated");
                let _ = self.network_tx.send_replace(new_network.clone());

                nym_vpn_lib::cache_refresh::update_caches_for_network(
                    &new_network,
                    &self.gateway_cache_handle,
                    &self.topology_service_handle,
                    &self.user_agent,
                )
                .await;
            }
            DiscoveryRefresherEvent::Error(_error) => {
                // todo: handle error?
            }
        }
    }

    async fn handle_service_command_timed(&mut self, command: VpnServiceCommand) {
        let start = Instant::now();
        let command_str = command.to_string();
        self.handle_service_command(command).await;
        let elapsed = start.elapsed();
        if elapsed.as_millis() > 100 {
            tracing::warn!("{command_str} took {} ms to execute", elapsed.as_millis());
        }
    }

    async fn handle_service_command(&mut self, command: VpnServiceCommand) {
        match command {
            VpnServiceCommand::Info(tx, ()) => {
                let result = self.handle_info().await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::GetConfig(tx, ()) => {
                let result = self.handle_get_config().await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::SetEntryPoint(tx, entry_point) => {
                let result = self.handle_set_entry_point(entry_point).await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::SetExitPoint(tx, exit_point) => {
                let result = self.handle_set_exit_point(exit_point).await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::SetMixnetEntryPoint(tx, entry_point) => {
                let result = self.handle_set_mixnet_entry_point(entry_point).await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::SetMixnetExitPoint(tx, exit_point) => {
                let result = self.handle_set_mixnet_exit_point(exit_point).await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::SetDisableIPv6(tx, disable_ipv6) => {
                let result = self.handle_set_disable_ipv6(disable_ipv6).await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::SetEnableTwoHop(tx, enable_two_hop) => {
                let result = self.handle_set_enable_two_hop(enable_two_hop).await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::SetEnableLewesProtocol(tx, enable_lewes_protocol) => {
                let result = self
                    .handle_set_enable_lewes_protocol(enable_lewes_protocol)
                    .await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::SetNetstack(tx, netstack) => {
                let result = self.handle_set_netstack(netstack).await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::SetAllowLan(tx, allow_lan) => {
                let result = self.handle_set_allow_lan(allow_lan).await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::SetKillswitch(tx, killswitch) => {
                let result = self.handle_set_killswitch(killswitch).await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::SetLegacySplitTunnel(tx, legacy_split_tunnel) => {
                let result = self.handle_set_legacy_split_tunnel(legacy_split_tunnel).await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::SetStealthApi(tx, stealth_api) => {
                let result = self.handle_set_stealth_api(stealth_api).await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::SetAlwaysOn(tx, always_on) => {
                let result = self.handle_set_always_on(always_on).await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::SetMixnetThroughFast(tx, mixnet_through_fast) => {
                let result = self
                    .handle_set_mixnet_through_fast(mixnet_through_fast)
                    .await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::SetDualTunnel(tx, dual_tunnel) => {
                let result = self.handle_set_dual_tunnel(dual_tunnel).await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::GetAlwaysOnStatus(tx, ()) => {
                let _ = tx.send(self.always_on.status(std::time::Instant::now()));
            }
            VpnServiceCommand::SetEnableGatewayIndependence(tx, enabled) => {
                let result = self.handle_set_enable_gateway_independence(enabled).await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::SetGatewayIndependenceNotifications(tx, enabled) => {
                let result = self
                    .config_manager
                    .set_gateway_independence_notifications(enabled)
                    .await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::GetTentativeGateways(tx, ()) => {
                self.handle_get_tentative_gateways(tx).await;
            }
            VpnServiceCommand::SetInboundExemptions(tx, exemptions) => {
                let result = self.handle_set_inbound_exemptions(exemptions).await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::GetInboundExemptions(tx, ()) => {
                let _ = tx.send(self.config_manager.inbound_exemptions().to_vec());
            }
            VpnServiceCommand::SetEnableBridges(tx, enable_bridges) => {
                let result = self.handle_set_enable_bridges(enable_bridges).await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::SetResidentialExit(tx, residential_exit) => {
                let result = self.handle_set_residential_exit(residential_exit).await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::SetEnableCustomDns(tx, enable_custom_dns) => {
                let result = self.handle_set_enable_custom_dns(enable_custom_dns).await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::SetCustomDns(tx, custom_dns) => {
                let result = self.handle_set_custom_dns(custom_dns).await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::SetEnableAdBlocking(tx, enable) => {
                let result = self.handle_set_enable_ad_blocking(enable).await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::SetMixnetTrafficConfig(tx, mixnet_traffic_config) => {
                let res = self
                    .handle_set_mixnet_traffic_config(mixnet_traffic_config)
                    .await;
                let _ = tx.send(res);
            }
            VpnServiceCommand::SetNetwork(tx, network) => {
                let result = self.handle_set_network(network).await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::GetSystemMessages(tx, ()) => {
                let result = self.handle_get_system_messages().await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::GetNetworkCompatibility(tx, ()) => {
                let result = self.handle_get_network_compatibility().await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::GetFeatureFlags(tx, ()) => {
                let result = self.handle_get_feature_flags().await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::GetDefaultDns(tx, ()) => {
                let result = self.handle_get_default_dns().await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::GetDnsUpstreamOwner(tx, ()) => {
                let result = self.handle_get_dns_upstream_owner().await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::ListGateways(tx, options) => {
                self.handle_list_gateways(options, tx).await;
            }
            VpnServiceCommand::ListFilteredGateways(tx, filters) => {
                self.handle_list_filtered_gateways(filters, tx).await;
            }
            VpnServiceCommand::SetTargetState(tx, target_state) => {
                let accepted = self.set_target_state(target_state, false).await;
                let _ = tx.send(accepted);
            }
            VpnServiceCommand::ConnectTunnel(tx, relax_independence) => {
                let accepted = self
                    .set_target_state(TargetState::Secured, relax_independence)
                    .await;
                let _ = tx.send(accepted);
            }
            VpnServiceCommand::Reconnect(tx, ()) => {
                let accepted = self.reconnect_tunnel().await;
                let _ = tx.send(accepted);
            }
            VpnServiceCommand::GetTunnelState(tx, ()) => {
                let result = self.handle_get_tunnel_state().await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::StoreAccount(tx, account) => {
                let _ = tx.send(self.handle_store_account(account).await);
            }
            VpnServiceCommand::DecentralisedBalance(tx, ()) => {
                self.off_loop.decentralised_balance(tx);
            }
            VpnServiceCommand::DecentralisedObtainTicketbooks(tx, request) => {
                let _ = tx.send(self.handle_decentralised_obtain_ticketbooks(request).await);
            }
            VpnServiceCommand::IsAccountStored(tx, ()) => {
                self.off_loop.is_account_stored(tx);
            }
            VpnServiceCommand::ForgetAccount(tx, ()) => {
                let _ = tx.send(self.handle_forget_account().await);
            }
            VpnServiceCommand::RotateKeys(tx, ()) => {
                let _ = tx.send(self.handle_rotate_keys().await);
            }
            VpnServiceCommand::GetAccountIdentity(tx, ()) => {
                self.off_loop.account_identity(tx);
            }
            VpnServiceCommand::GetAccountLinks(tx, locale) => {
                self.off_loop.account_links(tx, locale);
            }
            VpnServiceCommand::GetAccountState(tx, ()) => {
                let _ = tx.send(self.handle_get_account_state().await);
            }
            VpnServiceCommand::RefreshAccountState(tx, ()) => {
                self.handle_refresh_account_state().await;
                let _ = tx.send(());
            }
            VpnServiceCommand::GetAccountUsage(tx, ()) => {
                self.off_loop.account_usage(tx);
            }
            VpnServiceCommand::ResetDeviceIdentity(tx, seed) => {
                let _ = tx.send(self.handle_reset_device_identity(seed).await);
            }
            VpnServiceCommand::GetDeviceIdentity(tx, ()) => {
                self.off_loop.device_identity(tx);
            }
            VpnServiceCommand::GetDevices(tx, ()) => {
                self.off_loop.devices(tx);
            }
            VpnServiceCommand::GetActiveDevices(tx, ()) => {
                self.off_loop.active_devices(tx);
            }
            VpnServiceCommand::GetAvailableTickets(tx, ()) => {
                self.off_loop.available_tickets(tx);
            }
            VpnServiceCommand::GetAccountSummary(tx, ()) => {
                self.off_loop.account_summary(tx);
            }
            VpnServiceCommand::GetDeeplink(tx, params) => {
                self.off_loop.deeplink(tx, params);
            }
            VpnServiceCommand::DeeplinkStoreAccount(tx, deeplink_callback_url) => {
                let _ = tx.send(
                    self.handle_deeplink_store_account(deeplink_callback_url)
                        .await,
                );
            }
            VpnServiceCommand::GetLogPath(tx, ()) => {
                let _ = tx.send(self.log_path.clone());
            }
            VpnServiceCommand::DeleteLogFile(tx, ()) => {
                self.handle_delete_log_file().await;
                let _ = tx.send(());
            }
            VpnServiceCommand::EnableSocks5(tx, enable_socks5_request) => {
                self.handle_enable_socks5(enable_socks5_request, tx);
            }
            VpnServiceCommand::DisableSocks5(tx, ()) => {
                self.handle_disable_socks5(tx);
            }
            VpnServiceCommand::GetSocks5Status(tx, ()) => {
                let result = self.handle_get_socks5_status().await;
                let _ = tx.send(result);
            }
            VpnServiceCommand::RunDiagnostic(tx, params) => {
                self.off_loop.run_diagnostic(tx, params);
            }
            VpnServiceCommand::RegisterDiagnostic(tx, params) => {
                // Inline on purpose: while it runs the loop takes no Connect,
                // which would share its data dir.
                let registration = Box::pin(self.handle_register_diagnostic(params));
                let report = tokio::time::timeout(REGISTER_DIAGNOSTIC_TIMEOUT, registration)
                    .await
                    .unwrap_or_else(|_elapsed| {
                        tracing::warn!(
                            "Registration diagnostic did not finish within {}s",
                            REGISTER_DIAGNOSTIC_TIMEOUT.as_secs()
                        );
                        RegistrationReport::from_err("the registration diagnostic timed out")
                    });
                let _ = tx.send(report);
            }
            VpnServiceCommand::TestGateways(tx, params) => {
                self.handle_test_gateways(params, tx).await;
            }
        }
    }

    async fn handle_info(&self) -> VpnServiceInfo {
        let bin_info = nym_bin_common::bin_info_local_vergen!();
        let network_env = self.network_tx.borrow();

        VpnServiceInfo {
            version: bin_info.build_version.to_string(),
            build_timestamp: OffsetDateTime::parse(bin_info.build_timestamp, &Rfc3339).ok(),
            triple: bin_info.cargo_triple.to_string(),
            platform: self.user_agent.platform.clone(),
            git_commit: bin_info.commit_sha.to_string(),
            nym_network: NymNetworkDetails::from(network_env.nym_network.clone()),
            nym_vpn_network: NymVpnNetwork::from(network_env.nym_vpn_network.clone()),
        }
    }

    async fn handle_get_config(&self) -> VpnServiceConfig {
        self.config_manager.config().clone()
    }

    // handle_set_* apply the setting even when persisting fails; the error
    // tells the client it won't survive a restart.

    async fn handle_set_entry_point(&mut self, entry_point: EntryPoint) -> Result<(), String> {
        let result = self.config_manager.set_entry_point(entry_point).await;
        self.update_tunnel_settings_with_throttle();
        result
    }

    async fn handle_set_exit_point(&mut self, exit_point: ExitPoint) -> Result<(), String> {
        let result = self.config_manager.set_exit_point(exit_point).await;
        self.update_tunnel_settings_with_throttle();
        result
    }

    async fn handle_set_mixnet_entry_point(
        &mut self,
        entry_point: EntryPoint,
    ) -> Result<(), String> {
        let result = self
            .config_manager
            .set_mixnet_entry_point(entry_point)
            .await;
        self.update_tunnel_settings_with_throttle();
        result
    }

    async fn handle_set_mixnet_exit_point(&mut self, exit_point: ExitPoint) -> Result<(), String> {
        let result = self.config_manager.set_mixnet_exit_point(exit_point).await;
        self.update_tunnel_settings_with_throttle();
        result
    }

    async fn handle_set_disable_ipv6(&mut self, disable_ipv6: bool) -> Result<(), String> {
        let result = self.config_manager.set_disable_ipv6(disable_ipv6).await;
        self.update_tunnel_settings_with_throttle();
        result
    }

    async fn handle_set_enable_two_hop(&mut self, enable_two_hop: bool) -> Result<(), String> {
        let result = self.config_manager.set_enable_two_hop(enable_two_hop).await;
        self.update_tunnel_settings_with_throttle();
        result
    }

    async fn handle_set_enable_lewes_protocol(
        &mut self,
        enable_lewes_protocol: bool,
    ) -> Result<(), String> {
        let result = self
            .config_manager
            .set_enable_lewes_protocol(enable_lewes_protocol)
            .await;
        self.update_tunnel_settings_with_throttle();
        result
    }

    async fn handle_set_netstack(&mut self, netstack: bool) -> Result<(), String> {
        let result = self.config_manager.set_netstack(netstack).await;
        self.update_tunnel_settings_with_throttle();
        result
    }

    async fn handle_set_allow_lan(&mut self, allow_lan: bool) -> Result<(), String> {
        let result = self.config_manager.set_allow_lan(allow_lan).await;
        self.update_tunnel_settings_with_throttle();
        result
    }

    async fn handle_set_killswitch(&mut self, killswitch: bool) -> Result<(), String> {
        let result = self.config_manager.set_killswitch(killswitch).await;
        self.update_tunnel_settings_with_throttle();
        result
    }

    async fn handle_set_legacy_split_tunnel(
        &mut self,
        legacy_split_tunnel: bool,
    ) -> Result<(), String> {
        let result = self
            .config_manager
            .set_legacy_split_tunnel(legacy_split_tunnel)
            .await;
        self.update_tunnel_settings_with_throttle();
        result
    }

    /// Reconnects the mixnet side tunnel only; the two-hop tunnel stays.
    async fn handle_set_mixnet_through_fast(
        &mut self,
        mixnet_through_fast: bool,
    ) -> Result<(), String> {
        let result = self
            .config_manager
            .set_mixnet_through_fast(mixnet_through_fast)
            .await;
        self.update_tunnel_settings_with_throttle();
        result
    }

    /// Starts or stops the mixnet side tunnel only; the two-hop tunnel stays.
    async fn handle_set_dual_tunnel(&mut self, dual_tunnel: bool) -> Result<(), String> {
        let result = self.config_manager.set_dual_tunnel(dual_tunnel).await;
        self.update_tunnel_settings_with_throttle();
        result
    }

    async fn handle_set_stealth_api(&mut self, stealth_api: bool) -> Result<(), String> {
        // Consulted per request via the shared fronting policy: no settings
        // update, no reconnect.
        if stealth_api {
            warn_if_no_cover_domains(&self.network_tx.borrow());
        }
        self.config_manager.set_stealth_api(stealth_api).await
    }

    async fn handle_set_always_on(&mut self, always_on: bool) -> Result<(), String> {
        // A policy switch for the service loop: persisted, never a reconnect
        // of a running tunnel.
        let was_on = self.config_manager.config().always_on;
        self.config_manager.set_always_on(always_on).await?;
        self.always_on.set_enabled(always_on);
        if always_on && !was_on {
            if self.target_state == TargetState::Unsecured {
                // "Connected whenever the daemon runs" starts now, not at the
                // next boot.
                self.set_target_state(TargetState::Secured, false).await;
            } else {
                // Already wanted up: adopt an error state the machine is
                // sitting in so the retry series starts from it.
                let state = self.tunnel_state.read().await.clone();
                let action = self
                    .always_on
                    .on_tunnel_state(&state, std::time::Instant::now());
                self.apply_always_on(action);
            }
        }
        self.rearm_always_on_timer();
        Ok(())
    }

    async fn handle_set_enable_gateway_independence(
        &mut self,
        enabled: bool,
    ) -> Result<(), String> {
        // The criteria decide which pairs are acceptable, so the state machine
        // gets new settings and re-selects if needed. The reminder switch is
        // persisted only.
        let result = self
            .config_manager
            .set_gateway_independence_enabled(enabled)
            .await;
        self.update_tunnel_settings_with_throttle();
        result
    }

    /// Preview the pair a connect would pick from the live settings and the
    /// state machine's entry blacklist. Identity selection only: no key
    /// material is created and the tunnel is untouched. Bounded so a slow
    /// directory cannot hang the caller; any failure reads as "no gateways".
    async fn handle_get_tentative_gateways(
        &self,
        completion_tx: oneshot::Sender<TentativeGateways>,
    ) {
        let gateway_cache = self.gateway_cache_handle.clone();
        let blacklisted_entry_gateways = self.blacklisted_entry_gateways.clone();
        let tunnel_settings = self.config_manager.generate_tunnel_settings();

        tokio::spawn(async move {
            let criteria = tunnel_settings.gateway_independence;
            let selection = tokio::time::timeout(
                TENTATIVE_GATEWAYS_TIMEOUT,
                select_gateway_pair(
                    &gateway_cache,
                    &blacklisted_entry_gateways,
                    &tunnel_settings,
                    criteria,
                ),
            )
            .await;
            let result = match selection {
                Ok(Ok((entry, exit))) => TentativeGateways::Selected {
                    entry: Box::new(Gateway::from(entry)),
                    exit: Box::new(Gateway::from(exit)),
                },
                Ok(Err(GatewayDirectoryError::NeedsRelaxedIndependenceCriteria { .. })) => {
                    TentativeGateways::NeedsRelaxedIndependenceCriteria
                }
                Ok(Err(err)) => {
                    tracing::info!("No tentative gateway pair: {err}");
                    TentativeGateways::NoGatewaysAvailable
                }
                Err(_) => {
                    tracing::warn!("Tentative gateway selection timed out");
                    TentativeGateways::NoGatewaysAvailable
                }
            };
            completion_tx.send(result).ok();
        });
    }

    async fn handle_set_inbound_exemptions(
        &mut self,
        exemptions: Vec<nym_vpn_lib_types::InboundExemption>,
    ) -> Result<(), String> {
        let result = self.config_manager.set_inbound_exemptions(exemptions).await;
        self.update_tunnel_settings_with_throttle();
        result
    }

    async fn handle_set_enable_bridges(&mut self, enable_bridges: bool) -> Result<(), String> {
        let result = self.config_manager.set_enable_bridges(enable_bridges).await;
        self.update_tunnel_settings_with_throttle();
        result
    }

    async fn handle_set_residential_exit(&mut self, residential_exit: bool) -> Result<(), String> {
        let result = self
            .config_manager
            .set_residential_exit(residential_exit)
            .await;
        self.update_tunnel_settings_with_throttle();
        result
    }

    async fn handle_set_enable_custom_dns(
        &mut self,
        enable_custom_dns: bool,
    ) -> Result<(), String> {
        let result = self
            .config_manager
            .set_enable_custom_dns(enable_custom_dns)
            .await;
        if !matches!(result, Ok(false)) {
            let config = self.config_manager.config();
            // No reconnect for "enabled" with no addresses to use.
            if !enable_custom_dns || !config.custom_dns.is_empty() {
                self.update_tunnel_settings_with_throttle();
            }
        }
        result.map(|_| ())
    }

    async fn handle_set_custom_dns(&mut self, mut custom_dns: Vec<IpAddr>) -> Result<(), String> {
        const MAX_CUSTOM_DNS_SERVERS: usize = 5;

        if custom_dns.len() > MAX_CUSTOM_DNS_SERVERS {
            tracing::warn!("Only the first {MAX_CUSTOM_DNS_SERVERS} DNS servers will be used");
            custom_dns.truncate(MAX_CUSTOM_DNS_SERVERS);
        }

        let result = self.config_manager.set_custom_dns(custom_dns).await;
        if !matches!(result, Ok(false)) {
            let config = self.config_manager.config();
            if config.enable_custom_dns {
                self.update_tunnel_settings_with_throttle();
            }
        }
        result.map(|_| ())
    }

    async fn handle_set_enable_ad_blocking(&mut self, enable: bool) -> Result<(), String> {
        let result = self.config_manager.set_enable_ad_blocking(enable).await;
        // The reply does not wait for the download (up to two minutes) or the
        // dnsmasq restart. The generation is taken here, in click order, so
        // the last click wins however the spawned runs are scheduled.
        let generation = crate::adblocker::note_explicit_toggle();
        tokio::spawn(crate::adblocker::apply_toggle(enable, generation));
        result
    }

    async fn handle_set_mixnet_traffic_config(
        &mut self,
        mixnet_traffic_config: MixnetTrafficConfig,
    ) -> Result<(), String> {
        let res = self
            .config_manager
            .set_mixnet_traffic_config(mixnet_traffic_config)
            .await;

        if res.is_ok() {
            self.update_tunnel_settings_with_throttle();
        }

        res
    }

    async fn handle_set_network(&self, network: String) -> Result<(), SetNetworkError> {
        let mut global_config =
            GlobalConfig::read_from_default_config_dir()
                .await
                .map_err(|source| SetNetworkError::ReadConfig {
                    source: source.into(),
                })?;

        let network_selected = NetworkEnvironments::try_from(network.as_str())
            .map_err(|_err| SetNetworkError::NetworkNotFound(network.to_owned()))?;
        global_config.network_name = network_selected.to_string();

        global_config
            .write_to_default_config_dir()
            .await
            .map_err(|source| SetNetworkError::WriteConfig {
                source: source.into(),
            })?;

        tracing::info!(
            "Network updated to: {} (SERVICE RESTART REQUIRED!)",
            network_selected
        );
        Ok(())
    }

    async fn handle_get_system_messages(&self) -> Vec<SystemMessage> {
        self.network_tx
            .borrow()
            .nym_vpn_network
            .system_messages
            .messages
            .iter()
            .cloned()
            .map(SystemMessage::from)
            .collect()
    }

    async fn handle_get_network_compatibility(&self) -> Option<NetworkCompatibility> {
        self.network_tx
            .borrow()
            .system_configuration
            .as_ref()
            .and_then(|sc| sc.min_supported_app_versions.clone())
            .map(NetworkCompatibility::from)
    }

    async fn handle_get_feature_flags(&self) -> Option<FeatureFlags> {
        self.network_tx
            .borrow()
            .feature_flags
            .clone()
            .map(FeatureFlags::from)
    }

    async fn handle_get_default_dns(&self) -> Vec<IpAddr> {
        DEFAULT_DNS_SERVERS.clone()
    }

    async fn handle_get_dns_upstream_owner(&self) -> DnsUpstreamOwner {
        nym_vpn_lib::dns_upstream_owner()
    }

    async fn handle_list_gateways(
        &self,
        options: ListGatewaysOptions,
        completion_tx: oneshot::Sender<Result<Vec<Gateway>, ListGatewaysError>>,
    ) {
        let gateway_client = self.gateway_cache_handle.clone();

        tokio::spawn(async move {
            // todo: pass options.user_agent with request
            let result = gateway_client
                .lookup_gateways(nym_gateway_directory::GatewayType::from(options.gw_type))
                .await
                .map_err(|source| ListGatewaysError::GetGateways {
                    gw_type: options.gw_type,
                    source,
                })
                .map(|gateways| gateways.into_iter().map(Gateway::from).collect::<Vec<_>>());

            completion_tx.send(result).ok();
        });
    }

    async fn handle_test_gateways(
        &self,
        params: GatewayTestParams,
        completion_tx: oneshot::Sender<Result<GatewayTestReport, GatewayTestError>>,
    ) {
        let Some(permit) = self.gateway_test_slot.try_take() else {
            completion_tx
                .send(Err(GatewayTestError::AlreadyRunning))
                .ok();
            return;
        };
        let config = self.config_manager.config();
        let active = match &*self.tunnel_state.read().await {
            TunnelState::Connected { connection_data } => Some((
                connection_data.entry_gateway.id.clone(),
                connection_data.exit_gateway.id.clone(),
            )),
            _ => None,
        };
        // The pair of the mode in use.
        let (entry_point, exit_point) = if config.enable_two_hop {
            (&config.entry_point, &config.exit_point)
        } else {
            (&config.mixnet_entry_point, &config.mixnet_exit_point)
        };
        let ctx = GatewayTestContext {
            gateway_cache: self.gateway_cache_handle.clone(),
            entry_point: entry_point.clone(),
            exit_point: exit_point.clone(),
            two_hop: config.enable_two_hop,
            active,
        };

        // Spawned to keep the service loop free. Bounded by the deadline and
        // by the caller: tonic drops the gRPC handler's future on client
        // disconnect, the receiver goes with it and `closed()` aborts the run.
        // The permit travels with the task.
        let deadline = gateway_test::deadline(&params);
        tokio::spawn(async move {
            let _permit = permit;
            // `closed()` needs `&mut`; the sender is ours alone from here.
            let mut completion_tx = completion_tx;
            let run = tokio::time::timeout(deadline, gateway_test::run(ctx, params));
            tokio::select! {
                _ = completion_tx.closed() => {
                    tracing::info!("Gateway test cancelled: the caller went away");
                }
                result = run => {
                    let result = result
                        .unwrap_or_else(|_elapsed| Err(GatewayTestError::Timeout(deadline)));
                    if let Err(err) = &result {
                        tracing::warn!("Gateway test failed: {}", err.chain());
                    }
                    completion_tx.send(result).ok();
                }
            }
        });
    }

    async fn handle_list_filtered_gateways(
        &self,
        filters: LookupGatewayFilters,
        completion_tx: oneshot::Sender<Result<Vec<Gateway>, ListGatewaysError>>,
    ) {
        let gateway_client = self.gateway_cache_handle.clone();
        let gw_type = filters.gw_type;

        tokio::spawn(async move {
            let result = gateway_client
                .lookup_filtered_gateways(filters.into())
                .await
                .map_err(|source| ListGatewaysError::GetFilteredGateways { gw_type, source })
                .map(|gateways| gateways.into_iter().map(Gateway::from).collect::<Vec<_>>());

            completion_tx.send(result).ok();
        });
    }

    /// The gateway lookups can take directory round trips, so the enable runs
    /// in a task. `socks5_ops` orders it with disable and the auto-disable: a
    /// disable sent mid-lookup waits, then wins.
    fn handle_enable_socks5(
        &self,
        enable_socks5_request: EnableSocks5Request,
        completion_tx: oneshot::Sender<Result<(), Socks5Error>>,
    ) {
        let ctx = Socks5EnableContext {
            gateway_cache: self.gateway_cache_handle.clone(),
            tunnel_state: self.tunnel_state.clone(),
            residential_exit: self.config_manager.config().residential_exit,
            data_dir: self.data_dir.clone(),
            // Clone at once: watch::Ref is not Send and must not cross an await.
            network_details: self.network_tx.borrow().nym_network_details().clone(),
        };
        let socks5_service = self.socks5_service.clone();
        let socks5_ops = self.socks5_ops.clone();
        self.socks5_enables.fetch_add(1, Ordering::SeqCst);

        tokio::spawn(async move {
            let _op = socks5_ops.lock().await;
            // `closed()` needs `&mut`; the sender is ours alone from here.
            let mut completion_tx = completion_tx;
            // Only the lookups are abandoned: a started enable binds listeners
            // and spawns tasks, and must not stop halfway.
            let lookup = tokio::time::timeout(
                SOCKS5_LOOKUP_TIMEOUT,
                Self::socks5_enable_config(ctx, enable_socks5_request),
            );
            let config = tokio::select! {
                _ = completion_tx.closed() => {
                    tracing::info!("SOCKS5 enable cancelled: the caller went away");
                    return;
                }
                config = lookup => {
                    config.unwrap_or(Err(Socks5Error::LookupTimeout(SOCKS5_LOOKUP_TIMEOUT)))
                }
            };
            let result = match config {
                Ok(config) => socks5_service.enable(config).await,
                Err(err) => Err(err),
            };
            if result.is_ok() {
                tracing::info!("Lazy SOCKS5 proxy service enabled successfully");
                tracing::info!(
                    "Mixnet will initialize on first SOCKS5 connection and shut down after {}s of inactivity",
                    socks5_idle_timeout().as_secs()
                );
            }
            completion_tx.send(result).ok();
        });
    }

    async fn socks5_enable_config(
        ctx: Socks5EnableContext,
        enable_socks5_request: EnableSocks5Request,
    ) -> Result<Socks5EnableConfig, Socks5Error> {
        tracing::info!("Enabling SOCKS5 client: {:?}", enable_socks5_request);

        // All Wg gateways with SOCKS5 probe data, not just MixnetExit.
        let exit_gateways: nym_gateway_directory::GatewayList = ctx
            .gateway_cache
            .lookup_nymnodes_for_socks5()
            .await
            .map_err(|e| {
                Socks5Error::InvalidConfig(format!(
                    "Failed to lookup gateways with SOCKS5 data: {}",
                    e
                ))
            })?;

        let exit_gateways = gateway_directory::GatewayList::new(
            None, // Mixed types (Wg gateways from VPN API)
            exit_gateways
                .into_iter()
                .filter(|gateway| {
                    gateway
                        .last_probe
                        .as_ref()
                        .and_then(|probe| probe.outcome.as_exit.as_ref())
                        .map(|exit_point| exit_point.can_connect)
                        .unwrap_or(false)
                })
                .collect(),
        );

        let exit_point = &enable_socks5_request.exit_point;
        let gateway_identity: NodeIdentity = match exit_point {
            ExitPoint::Address { address } => NodeIdentity::from(*address.gateway().inner()),
            ExitPoint::Gateway { identity } => NodeIdentity::from(*identity.inner()),
            ExitPoint::Random => {
                // Random ignores the VPN's exit gateway on purpose: the Network
                // Requester rotates for anonymity; only the entry stays on the
                // VPN's entry gateway (firewall compatibility).
                tracing::debug!("Selecting random SOCKS5 exit gateway (for rotation/anonymity)");

                let exit_point: nym_gateway_directory::ExitPoint = exit_point.clone().into();

                let exit_filters = if ctx.residential_exit {
                    GatewayFilters::from(&[GatewayFilter::Residential, GatewayFilter::Exit])
                } else {
                    GatewayFilters::default()
                };

                let selected_gateway = exit_gateways
                    .find_best_socks5_gateway(&exit_point, &exit_filters)
                    .map_err(|e| {
                        Socks5Error::InvalidConfig(format!(
                            "Failed to select random SOCKS5 exit gateway: {e}"
                        ))
                    })?;

                tracing::info!(
                    "Selected random SOCKS5 exit gateway: {}, location: {}",
                    selected_gateway.identity(),
                    selected_gateway
                        .two_letter_iso_country_code()
                        .map_or_else(|| "unknown".to_string(), |code| code.to_string()),
                );

                selected_gateway.identity()
            }
            ExitPoint::Country { .. } | ExitPoint::Region { .. } => {
                // While connected, prefer the VPN's own exit gateway (avoids
                // firewall routing issues) if it supports SOCKS5.
                let tunnel_state = ctx.tunnel_state.read().await.clone();

                let selected_identity = if let TunnelState::Connected { connection_data } =
                    tunnel_state
                {
                    let vpn_gateway_id = &connection_data.exit_gateway.id;
                    tracing::info!(
                        "VPN is connected to exit gateway {}, checking if it supports SOCKS5",
                        vpn_gateway_id
                    );

                    match NodeIdentity::from_base58_string(vpn_gateway_id) {
                        Ok(vpn_gateway_identity) => {
                            // Direct lookup: a Wg gateway may also be MixnetExit-capable.
                            let gateway_full = ctx
                                .gateway_cache
                                .lookup_nymnode_by_identity(vpn_gateway_identity)
                                .await
                                .ok();

                            if let Some(gateway_full) = gateway_full {
                                // VPN API socks5 data when present, else nr_address + can_connect.
                                let supports_socks5 = gateway_full
                                    .last_probe
                                    .as_ref()
                                    .and_then(|probe| probe.outcome.as_exit.as_ref())
                                    .and_then(|exit| exit.socks5.as_ref())
                                    .map(|socks5| {
                                        // Some(score) means probed and working.
                                        socks5.score.is_some()
                                    })
                                    .unwrap_or_else(|| {
                                        gateway_full.nr_address.is_some()
                                            && gateway_full
                                                .last_probe
                                                .as_ref()
                                                .and_then(|probe| probe.outcome.as_exit.as_ref())
                                                .map(|exit_point| exit_point.can_connect)
                                                .unwrap_or(false)
                                    });

                                if supports_socks5 {
                                    tracing::info!(
                                        "Using VPN's exit gateway {} for SOCKS5 (same gateway, firewall rules should allow connection)",
                                        vpn_gateway_id
                                    );
                                    Some(vpn_gateway_identity)
                                } else {
                                    tracing::debug!(
                                        "VPN's exit gateway {} does not support SOCKS5 (no nr_address or cannot connect as exit), selecting different gateway",
                                        vpn_gateway_id
                                    );
                                    None
                                }
                            } else {
                                tracing::debug!(
                                    "VPN's exit gateway {} not found in cache, selecting different gateway",
                                    vpn_gateway_id
                                );
                                None
                            }
                        }
                        Err(e) => {
                            tracing::warn!(
                                "Failed to parse VPN's exit gateway identity {}: {}. Selecting new gateway.",
                                vpn_gateway_id,
                                e
                            );
                            None
                        }
                    }
                } else {
                    None
                };

                if let Some(gateway_identity) = selected_identity {
                    gateway_identity
                } else {
                    tracing::debug!("Selecting SOCKS5 exit node for exit point: {exit_point:?}",);

                    let exit_point: nym_gateway_directory::ExitPoint = exit_point.clone().into();

                    let exit_filters = if ctx.residential_exit {
                        GatewayFilters::from(&[GatewayFilter::Residential, GatewayFilter::Exit])
                    } else {
                        GatewayFilters::default()
                    };

                    let selected_gateway = exit_gateways
                        .find_best_socks5_gateway(&exit_point, &exit_filters)
                        .map_err(|e| {
                            Socks5Error::InvalidConfig(format!(
                                "Failed to select SOCKS5 exit gateway: {e}"
                            ))
                        })?;

                    tracing::info!(
                        "Selected SOCKS5 exit gateway: {}, location: {}",
                        selected_gateway.identity(),
                        selected_gateway
                            .two_letter_iso_country_code()
                            .map_or_else(|| "unknown".to_string(), |code| code.to_string()),
                    );

                    selected_gateway.identity()
                }
            }
        };

        // The NR address is only checked, not used: the NR is picked at random.
        let gateway = ctx
            .gateway_cache
            .lookup_nymnode_by_identity(gateway_identity)
            .await
            .map_err(|e| {
                Socks5Error::InvalidConfig(format!(
                    "Failed to lookup gateway {}: {}",
                    gateway_identity, e
                ))
            })?;

        if gateway.nr_address.is_none() {
            return Err(Socks5Error::GatewayNotSupported);
        }

        let request_timeout = socks5_request_timeout();
        let idle_timeout = socks5_idle_timeout();

        // NR rotation only happens while the VPN is connected and no SOCKS5
        // connection is active. Starting from a random NR (None) avoids
        // correlating VPN and SOCKS5 traffic.
        let network_requester_rotation_interval = Some(Duration::from_secs(15 * 60)); // 15 minutes
        let gateway_cache_handle = Some(ctx.gateway_cache.clone());

        // Excluded from the random selection.
        let vpn_exit_gateway_identity = {
            let tunnel_state = ctx.tunnel_state.read().await;
            if let TunnelState::Connected {
                ref connection_data,
            } = *tunnel_state
            {
                Some(connection_data.exit_gateway.id.clone())
            } else {
                None
            }
        };

        let network_details = Some(ctx.network_details);

        tracing::info!(
            "Starting SOCKS5 with random Network Requester selection (excluding VPN exit gateway for privacy)"
        );

        Ok(Socks5EnableConfig {
            data_dir: ctx.data_dir,
            socks5_listen_address: enable_socks5_request.socks5_settings.listen_address,
            http_rpc_proxy_listen_address: enable_socks5_request.http_rpc_settings.listen_address,
            network_requester_address: None, // Start with random selection for privacy
            network_requester_rotation_interval,
            gateway_cache_handle,
            request_timeout,
            idle_timeout,
            network_details,
            vpn_exit_gateway_identity, // Exclude VPN exit gateway during random selection
        })
    }

    /// In a task: it waits behind an enable still looking up its gateway.
    fn handle_disable_socks5(&self, completion_tx: oneshot::Sender<Result<(), Socks5Error>>) {
        let socks5_service = self.socks5_service.clone();
        let socks5_ops = self.socks5_ops.clone();
        tokio::spawn(async move {
            let _op = socks5_ops.lock().await;
            tracing::info!("Disabling lazy SOCKS5 proxy service");
            let result = socks5_service.disable().await;
            if result.is_ok() {
                tracing::info!("Lazy SOCKS5 proxy service disabled successfully");
            }
            completion_tx.send(result).ok();
        });
    }

    async fn handle_get_socks5_status(&self) -> Result<Socks5Status, Socks5Error> {
        self.socks5_service.get_status().await
    }

    async fn handle_get_tunnel_state(&self) -> TunnelState {
        self.tunnel_state.read().await.clone()
    }

    async fn handle_store_account(
        &mut self,
        store_request: StoreAccountRequest,
    ) -> Result<(), AccountCommandError> {
        let mnemonic = nym_vpn_lib::login::parse_account_request(&store_request)
            .map_err(|err| AccountCommandError::InvalidSecret(err.to_string()))?;
        if store_request.centralised() {
            self.account_command_tx
                .store_account(StorableAccount::new(mnemonic, StoredAccountMode::Api))
                .await
        } else {
            self.account_command_tx
                .store_account(StorableAccount::new(
                    mnemonic,
                    StoredAccountMode::Decentralised,
                ))
                .await
        }
    }

    async fn handle_decentralised_obtain_ticketbooks(
        &mut self,
        request: DecentralisedObtainTicketbooksRequest,
    ) -> Result<(), AccountCommandError> {
        let amount = request.amount;
        tracing::info!("received request to attempt to obtain {amount} ticketbooks of each type");

        self.account_command_tx
            .decentralised_obtain_ticketbooks(amount)
            .await
    }

    async fn handle_forget_account(&mut self) -> Result<(), AccountCommandError> {
        // Error is allowed: an account problem (e.g. DeviceTimeDesynced)
        // strands the tunnel there, and forget is the way out.
        if !matches!(
            *self.tunnel_state.read().await,
            TunnelState::Disconnected | TunnelState::Error(_)
        ) {
            return Err(AccountCommandError::internal(
                "Unable to forget account while the tunnel is active; disconnect first",
            ));
        }

        let data_dir = self.data_dir.clone();
        tracing::info!(
            "REMOVING ALL ACCOUNT AND DEVICE DATA IN: {}",
            data_dir.display()
        );

        self.account_command_tx.forget_account().await
    }

    async fn handle_rotate_keys(&mut self) -> Result<(), AccountCommandError> {
        // TODO: temporary, until key rotation can be done while connected
        if *self.tunnel_state.read().await != TunnelState::Disconnected {
            return Err(AccountCommandError::internal(
                "Unable to rotate keys while connected",
            ));
        }

        self.account_command_tx.rotate_keys().await
    }

    async fn handle_get_account_state(&self) -> AccountControllerState {
        self.account_state_rx.get_state()
    }

    async fn handle_refresh_account_state(&self) {
        let _ = self
            .account_command_tx
            .background_refresh_account_state()
            .await;
    }

    async fn handle_reset_device_identity(
        &mut self,
        seed: Option<[u8; 32]>,
    ) -> Result<(), AccountCommandError> {
        if *self.tunnel_state.read().await != TunnelState::Disconnected {
            return Err(AccountCommandError::internal(
                "Unable to reset device identity while connected",
            ));
        }

        self.account_command_tx.reset_device_identity(seed).await?;

        Ok(())
    }

    async fn handle_deeplink_store_account(
        &self,
        deeplink_url: String,
    ) -> Result<(), AccountCommandError> {
        let mnemonic = self
            .account_command_tx
            .derive_deeplink_mnemonic(deeplink_url)
            .await?;

        self.account_command_tx
            .store_account(StorableAccount::new(mnemonic, StoredAccountMode::Api))
            .await
    }

    async fn handle_delete_log_file(&self) {
        if let Some(remove_log_file_handle) = self.log_file_remover_handle.as_ref() {
            remove_log_file_handle.remove_log_file();
        }
    }

    async fn handle_register_diagnostic(
        &self,
        mut params: DiagnosticRegisterParams,
    ) -> RegistrationReport {
        if !(*self.tunnel_state.read().await == TunnelState::Disconnected
            && self.account_state_rx.get_state() == AccountControllerState::ReadyToConnect)
        {
            return RegistrationReport::from_err(
                "Must be disconnected and ready to connect to run registration diagnostic",
            );
        }
        let network = *self.network_tx.borrow().clone();
        if params.storage_path.is_none() {
            params.storage_path = Some(self.data_dir.clone());
        }
        let report = Box::pin(DiagnosticHandler::register(network, params)).await;
        match serde_json::to_string_pretty(&report) {
            Ok(report_log) => tracing::info!("{report_log}"),
            Err(e) => tracing::error!("Error serializing report :{e}"),
        }
        report
    }
}

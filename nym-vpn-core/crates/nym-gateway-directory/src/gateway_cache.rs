// Copyright 2025 - Nym Technologies SA <contact@nymtech.net>
// SPDX-License-Identifier: GPL-3.0-only

use std::{
    collections::HashMap,
    net::IpAddr,
    time::{Duration, Instant},
};

use nym_offline_monitor::ConnectivityHandle;
use nym_sdk::mixnet::NodeIdentity;
use strum::IntoEnumIterator;
use tokio::task::{Id as TaskId, JoinError, JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

use crate::{
    Error, Gateway, GatewayClient, GatewayList, GatewayType, LookupGatewayFilters, NymNode,
    NymNodeList, error::Result,
};

/// The maximum age of the cache before it is considered stale.
const MAX_CACHE_AGE: Duration = Duration::from_secs(5 * 60);

/// A stale list is still served, while a background fetch replaces it, until
/// it reaches this age. A pick from a slightly old list costs at most one
/// reconnect; a blocking fetch costs every connect.
const MAX_STALE_SERVE_AGE: Duration = Duration::from_secs(30 * 60);

/// How often to check for (and re-fetch) stale gateway lists in the
/// background. Without this, a stale list is only refreshed on the next
/// lookup, and past MAX_STALE_SERVE_AGE that makes the caller (e.g. the LuCI
/// gateway picker) block on a full directory fetch — over the tunnel when
/// connected. The check is a no-op while every list is fresh, so the
/// effective refresh rate stays MAX_CACHE_AGE per list type.
const REFRESH_CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// Only lists that were looked up within this window are kept warm by the
/// background check. This makes the standing cost demand-driven: while a UI
/// is in use (its page-load prefetch and picker clicks are lookups) the
/// lists never go stale, and a router nobody is looking at does zero
/// background directory fetches.
const LOOKUP_INTEREST_WINDOW: Duration = Duration::from_secs(30 * 60);

/// How a lookup treats a cached list of a given age.
#[derive(Debug, PartialEq, Eq)]
enum LookupAction {
    UseCached,
    /// Answer from the cache and refresh it in the background.
    ServeStaleAndRefresh,
    /// Too old to serve: fetch before answering.
    FetchInline,
}

impl LookupAction {
    fn for_age(age: Duration) -> Self {
        if age < MAX_CACHE_AGE {
            Self::UseCached
        } else if age < MAX_STALE_SERVE_AGE {
            Self::ServeStaleAndRefresh
        } else {
            Self::FetchInline
        }
    }
}

#[derive(Clone)]
pub struct GatewayCacheHandle {
    tx: tokio::sync::mpsc::UnboundedSender<Command>,
}

impl GatewayCacheHandle {
    fn new(tx: tokio::sync::mpsc::UnboundedSender<Command>) -> Self {
        Self { tx }
    }

    /// Refresh all gateways and countries without blocking until the operation is complete.
    pub async fn refresh_all(&self) -> Result<()> {
        self.tx.send(Command::RefreshAll).map_err(|_| {
            tracing::error!("Gateway cache command channel closed (RefreshAll)");
            Error::Cancelled
        })
    }

    /// Lookup gateways waiting for any pending fetch request or initiating one if needed.
    pub async fn lookup_gateways(&self, gw_type: GatewayType) -> Result<GatewayList> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.tx
            .send(Command::LookupGateways(gw_type, tx))
            .map_err(|_| {
                tracing::error!(
                    "Gateway cache command channel closed (LookupGateways: {:?})",
                    gw_type
                );
                Error::Cancelled
            })?;
        rx.await.map_err(|_| {
            tracing::error!(
                "Gateway cache response channel closed (LookupGateways: {:?})",
                gw_type
            );
            Error::Cancelled
        })?
    }

    pub async fn lookup_filtered_gateways(
        &self,
        filters: LookupGatewayFilters,
    ) -> Result<Vec<Gateway>> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.tx
            .send(Command::LookupFilteredGateways(filters.clone(), tx))
            .map_err(|_| {
                tracing::error!(
                    "Gateway cache command channel closed (LookupFilteredGateways: {:?})",
                    filters.gw_type
                );
                Error::Cancelled
            })?;
        rx.await.map_err(|_| {
            tracing::error!(
                "Gateway cache response channel closed (LookupFilteredGateways: {:?})",
                filters.gw_type
            );
            Error::Cancelled
        })?
    }

    /// Lookup gateway IP address waiting for any pending fetch request or initiating one if needed.
    pub async fn lookup_gateway_ip(&self, gateway_identity: String) -> Result<IpAddr> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let identity_clone = gateway_identity.clone();
        self.tx
            .send(Command::LookupGatewayIp(gateway_identity, tx))
            .map_err(|_| {
                tracing::error!(
                    "Gateway cache command channel closed (LookupGatewayIp: {})",
                    identity_clone
                );
                Error::Cancelled
            })?;
        rx.await.map_err(|_| {
            tracing::error!(
                "Gateway cache response channel closed (LookupGatewayIp: {})",
                identity_clone
            );
            Error::Cancelled
        })?
    }

    pub fn replace_gateway_client(&self, gateway_client: GatewayClient) -> Result<()> {
        self.tx
            .send(Command::ReplaceGatewayClient(Box::new(gateway_client)))
            .map_err(|_| Error::Cancelled)
    }

    /// Clear all cached gateway data. This should be called when the network environment changes.
    pub fn clear_cache(&self) -> Result<()> {
        self.tx
            .send(Command::ClearCache)
            .map_err(|_| Error::Cancelled)
    }

    /// Lookup a NymNode by identity, using cached data if available.
    /// This is specifically for SOCKS5 which needs the nr_address field.
    pub async fn lookup_nymnode_by_identity(&self, identity: NodeIdentity) -> Result<NymNode> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let identity_str = identity.to_string();
        self.tx
            .send(Command::LookupNymNodeByIdentity(identity, tx))
            .map_err(|_| {
                tracing::error!(
                    "Gateway cache command channel closed (LookupNymNodeByIdentity: {})",
                    identity_str
                );
                Error::Cancelled
            })?;
        rx.await.map_err(|_| {
            tracing::error!(
                "Gateway cache response channel closed (LookupNymNodeByIdentity: {})",
                identity_str
            );
            Error::Cancelled
        })?
    }

    /// Lookup all NymNodes with network requester addresses.
    /// This is specifically for SOCKS5 Network Requester rotation.
    pub async fn lookup_all_nymnodes(&self) -> Result<NymNodeList> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.tx.send(Command::LookupAllNymNodes(tx)).map_err(|_| {
            tracing::error!("Gateway cache command channel closed (LookupAllNymNodes)");
            Error::Cancelled
        })?;
        rx.await.map_err(|_| {
            tracing::error!("Gateway cache response channel closed (LookupAllNymNodes)");
            Error::Cancelled
        })?
    }

    /// Lookup NymNodes with SOCKS5 probe data from VPN API
    /// This is specifically for SOCKS5 Network Requester selection and includes:
    /// - Probe data with SOCKS5 scores from VPN API
    /// - Network Requester addresses from node descriptions
    ///
    /// This method is separate from lookup_all_nymnodes() to avoid breaking existing code
    /// that depends on skimmed nodes data and append_performance()
    pub async fn lookup_nymnodes_for_socks5(&self) -> Result<NymNodeList> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.tx
            .send(Command::LookupNymNodesForSocks5(tx))
            .map_err(|_| {
                tracing::error!("Gateway cache command channel closed (LookupNymNodesForSocks5)");
                Error::Cancelled
            })?;
        rx.await.map_err(|_| {
            tracing::error!("Gateway cache response channel closed (LookupNymNodesForSocks5)");
            Error::Cancelled
        })?
    }
}

enum Command {
    RefreshAll,
    LookupGateways(
        GatewayType,
        tokio::sync::oneshot::Sender<Result<GatewayList>>,
    ),
    LookupFilteredGateways(
        LookupGatewayFilters,
        tokio::sync::oneshot::Sender<Result<Vec<Gateway>>>,
    ),
    LookupGatewayIp(
        String, // gateway_identity
        tokio::sync::oneshot::Sender<Result<IpAddr>>,
    ),
    LookupNymNodeByIdentity(NodeIdentity, tokio::sync::oneshot::Sender<Result<NymNode>>),
    LookupAllNymNodes(tokio::sync::oneshot::Sender<Result<NymNodeList>>),
    LookupNymNodesForSocks5(tokio::sync::oneshot::Sender<Result<NymNodeList>>),
    ReplaceGatewayClient(Box<GatewayClient>),
    ClearCache,
}

pub struct GatewayCache {
    // The channel for receiving commands
    command_rx: tokio::sync::mpsc::UnboundedReceiver<Command>,

    // The underlying client that actually does the work
    gateway_client: GatewayClient,

    // The cached gateways and their last updated time
    cached_gateways: HashMap<GatewayType, (GatewayList, Instant)>,

    // When each gateway list was last asked for — drives the background
    // refresh (see LOOKUP_INTEREST_WINDOW)
    lookup_interest: HashMap<GatewayType, Instant>,

    // Background fetches of stale lists. The run loop stores their results,
    // so no command waits on them
    background_refreshes: JoinSet<Result<GatewayList>>,

    // The list type each background fetch is for, keyed by task so a failed
    // task still clears its entry
    refreshing: HashMap<TaskId, GatewayType>,

    // The cached full node list (with nr_address) for SOCKS5
    cached_nymnodes: Option<(NymNodeList, Instant)>,

    // The connectivity handle to check if we are online
    connectivity_handle: ConnectivityHandle,

    /// Whether the initial refresh has been performed
    is_performed_initial_refresh: bool,

    // Shutdown token
    shutdown_token: CancellationToken,
}

impl GatewayCache {
    pub fn spawn(
        gateway_client: GatewayClient,
        connectivity_handle: ConnectivityHandle,
        shutdown_token: CancellationToken,
    ) -> (GatewayCacheHandle, JoinHandle<()>) {
        let (command_tx, command_rx) = tokio::sync::mpsc::unbounded_channel();

        let inner = Self {
            gateway_client,
            connectivity_handle,
            command_rx,
            cached_gateways: HashMap::default(),
            lookup_interest: HashMap::default(),
            background_refreshes: JoinSet::new(),
            refreshing: HashMap::default(),
            cached_nymnodes: None,
            is_performed_initial_refresh: false,
            shutdown_token,
        };
        let join_handle = tokio::spawn(inner.run());
        (GatewayCacheHandle::new(command_tx), join_handle)
    }

    async fn run(mut self) {
        if self.connectivity_handle.connectivity().await.is_online() {
            self.perform_initial_fetch_once().await;
        }

        let mut refresh_interval = tokio::time::interval(REFRESH_CHECK_INTERVAL);
        refresh_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = refresh_interval.tick() => {
                    // Proactively re-fetch stale lists that were recently
                    // looked up, so interactive lookups always hit a warm
                    // cache. Offline-gated, and a no-op while everything is
                    // fresh or nobody has asked lately.
                    self.refresh_recently_used().await;
                }
                Some(joined) = self.background_refreshes.join_next_with_id() => {
                    self.store_background_refresh(joined);
                }
                Some(cmd) = self.command_rx.recv() => {
                    match cmd {
                        Command::RefreshAll => {
                            self.refresh_all().await;
                        }
                        Command::LookupGateways(gw_type, tx) => {
                            tx.send(self.lookup_gateways(gw_type).await).ok();
                        }
                        Command::LookupFilteredGateways(filters, tx) => {
                            let gw_vec = self.lookup_filtered_gateways(filters).await;
                            tx.send(gw_vec).ok();
                        }
                        Command::LookupGatewayIp(gateway_identity, tx) => {
                            tx.send(self.lookup_gateway_ip(&gateway_identity).await).ok();
                        }
                        Command::LookupNymNodeByIdentity(identity, tx) => {
                            tx.send(self.lookup_nymnode_by_identity(&identity).await).ok();
                        }
                        Command::LookupAllNymNodes(tx) => {
                            tx.send(self.refresh_nymnodes().await).ok();
                        }
                        Command::LookupNymNodesForSocks5(tx) => {
                            tx.send(self.refresh_nymnodes_for_socks5().await).ok();
                        }
                        Command::ReplaceGatewayClient(gateway_client) => {
                            self.replace_gateway_client(*gateway_client)
                        }
                        Command::ClearCache => {
                            self.clear_cache();
                        }
                    }
                }
                Some(status) = self.connectivity_handle.next() => {
                    if status.is_online() {
                        self.perform_initial_fetch_once().await;
                    }
                }
                _ = self.shutdown_token.cancelled() => {
                    break;
                }
            }
        }
    }

    async fn perform_initial_fetch_once(&mut self) {
        if !self.is_performed_initial_refresh {
            tracing::debug!("Performing initial gateway refresh");
            self.is_performed_initial_refresh = true;
            self.refresh_all().await;
        }
    }

    fn replace_gateway_client(&mut self, gateway_client: GatewayClient) {
        let old_config = self.gateway_client.get_config();
        let new_config = gateway_client.get_config();

        self.gateway_client = gateway_client;

        // Invalidate cache immediately if gateway performance change
        if new_config.min_gateway_performance() != old_config.min_gateway_performance() {
            self.cached_gateways.clear();
            self.cached_nymnodes = None;
            self.cancel_background_refreshes();
        }
    }

    fn clear_cache(&mut self) {
        tracing::debug!("Clearing gateway cache due to environment change");
        self.cached_gateways.clear();
        self.cached_nymnodes = None;
        self.cancel_background_refreshes();
        // Reset the initial refresh flag so we fetch fresh data
        self.is_performed_initial_refresh = false;
    }

    async fn refresh_all(&mut self) {
        let gw_types = self.get_stale_gateway_list_types();

        if !gw_types.is_empty() {
            tracing::debug!("Refreshing gateways: {:?}", gw_types,);
            self.refresh(gw_types).await;
        }
    }

    fn get_stale_gateway_list_types(&self) -> Vec<GatewayType> {
        GatewayType::iter()
            .filter(|gw_type| !self.is_gateways_current(gw_type))
            .collect()
    }

    async fn refresh_recently_used(&mut self) {
        let gw_types: Vec<GatewayType> = GatewayType::iter()
            .filter(|gw_type| !self.is_gateways_current(gw_type))
            .filter(|gw_type| {
                self.lookup_interest
                    .get(gw_type)
                    .is_some_and(|at| at.elapsed() < LOOKUP_INTEREST_WINDOW)
            })
            .collect();

        if !gw_types.is_empty() {
            tracing::debug!("Background-refreshing recently used gateway lists: {gw_types:?}");
            self.spawn_background_refreshes(&gw_types).await;
        }
    }

    /// Start a background fetch for each of `gw_types` not already being
    /// fetched. Results land via the run loop, so the caller never waits.
    async fn spawn_background_refreshes(&mut self, gw_types: &[GatewayType]) {
        let gw_types: Vec<GatewayType> = gw_types
            .iter()
            .copied()
            .filter(|gw_type| !self.refreshing.values().any(|t| t == gw_type))
            .collect();
        if gw_types.is_empty() {
            return;
        }

        if self.connectivity_handle.connectivity().await.is_offline() {
            tracing::debug!("Not refreshing gateways because we are not connected");
            return;
        }

        for gw_type in gw_types {
            let client = self.gateway_client.clone();
            let task = self
                .background_refreshes
                .spawn(async move { client.lookup_gateways(gw_type).await });
            self.refreshing.insert(task.id(), gw_type);
        }
    }

    fn store_background_refresh(
        &mut self,
        joined: std::result::Result<(TaskId, Result<GatewayList>), JoinError>,
    ) {
        let (task_id, result) = match joined {
            Ok(done) => done,
            Err(err) => {
                self.refreshing.remove(&err.id());
                tracing::error!("Background gateway refresh task failed: {err}");
                return;
            }
        };
        let Some(gw_type) = self.refreshing.remove(&task_id) else {
            return;
        };

        match result {
            Ok(refreshed_gateways) => {
                tracing::debug!("Refreshed gateways for {gw_type:?} in the background");
                self.store_gateways(gw_type, refreshed_gateways);
            }
            Err(err) => {
                tracing::debug!("Failed to refresh gateways for {gw_type:?}: {err}");
            }
        }
    }

    /// Cache a freshly fetched list. The directory serves most gateways in
    /// all three lists, so the new list takes over the copies the cached
    /// lists already hold of every gateway it has unchanged.
    fn store_gateways(&mut self, gw_type: GatewayType, mut gateways: GatewayList) -> &GatewayList {
        gateways.share_gateways_with(self.cached_gateways.values().map(|(list, _)| list));
        self.cached_gateways
            .insert(gw_type, (gateways, Instant::now()));
        &self.cached_gateways[&gw_type].0
    }

    /// Abandon in-flight background fetches, so one made with a replaced
    /// client or environment can't repopulate a cleared cache.
    fn cancel_background_refreshes(&mut self) {
        // Dropping the set aborts its tasks
        self.background_refreshes = JoinSet::new();
        self.refreshing.clear();
    }

    async fn refresh(&mut self, gw_list_types: Vec<GatewayType>) {
        if self.connectivity_handle.connectivity().await.is_offline() {
            tracing::debug!("Not refreshing gateways because we are not connected");
            return;
        }

        tracing::debug!("Refreshing gateway lists: {gw_list_types:?}");

        let mut tasks = JoinSet::new();

        for gw_type in gw_list_types {
            let client = self.gateway_client.clone();
            tasks.spawn(async move {
                let res = client.lookup_gateways(gw_type).await;
                (gw_type, res)
            });
        }

        while let Some(res) = tasks.join_next().await {
            match res {
                Ok((gw_type, r)) => match r {
                    Ok(refreshed_gateways) => {
                        tracing::debug!("Refreshed gateways for {gw_type:?}");
                        self.store_gateways(gw_type, refreshed_gateways);
                    }
                    Err(err) => {
                        tracing::debug!("Failed to refresh gateways for {gw_type:?}: {err}");
                    }
                },
                Err(err) => {
                    tracing::error!("Failed to join on refresh task: {err}");
                }
            }
        }
    }

    fn is_gateways_current(&self, gw_type: &GatewayType) -> bool {
        self.cached_gateways
            .get(gw_type)
            .as_ref()
            .map(|(_, last_updated)| last_updated.elapsed() < MAX_CACHE_AGE)
            .unwrap_or_default()
    }

    async fn refresh_gateways(&mut self, gw_type: GatewayType) -> Result<GatewayList> {
        let Some((gw_list, last_updated)) = self.cached_gateways.get(&gw_type) else {
            return self.fetch_gateways_inline(gw_type).await;
        };

        let age = last_updated.elapsed();
        match LookupAction::for_age(age) {
            LookupAction::UseCached => Ok(gw_list.clone()),
            LookupAction::ServeStaleAndRefresh => {
                let gw_list = gw_list.clone();
                tracing::debug!(
                    "Serving {gw_type:?} gateways aged {age:?}, refreshing in background"
                );
                self.spawn_background_refreshes(&[gw_type]).await;
                Ok(gw_list)
            }
            LookupAction::FetchInline => self.fetch_gateways_inline(gw_type).await,
        }
    }

    /// Fetch a list the caller has to wait for. Timed, since on the connect
    /// path this is the directory's share of the connect time.
    async fn fetch_gateways_inline(&mut self, gw_type: GatewayType) -> Result<GatewayList> {
        if self.connectivity_handle.connectivity().await.is_offline() {
            tracing::warn!("Not refreshing countries because we are not connected");
            return Err(Error::Offline);
        }

        let started = Instant::now();
        let refreshed_gateways = self
            .gateway_client
            .lookup_gateways(gw_type)
            .await
            .inspect_err(|err| {
                tracing::debug!(
                    "Inline fetch of {gw_type:?} gateways failed after {:?}: {err}",
                    started.elapsed()
                );
            })?;
        tracing::info!(
            "Fetched {} {gw_type:?} gateways inline in {:?}",
            refreshed_gateways.len(),
            started.elapsed()
        );

        Ok(self.store_gateways(gw_type, refreshed_gateways).clone())
    }

    async fn lookup_gateways(&mut self, gw_type: GatewayType) -> Result<GatewayList> {
        self.lookup_interest.insert(gw_type, Instant::now());
        let refresh_result = self.refresh_gateways(gw_type).await;

        // Regardless of if we managed to refresh the cache, we return the cached gateways if they
        // exist. They should be the most recent one we can muster
        if let Some((gateways, _)) = self.cached_gateways.get(&gw_type) {
            tracing::debug!(
                "Gateway cache returning {} cached gateways for {:?}",
                gateways.len(),
                gw_type
            );
            Ok(gateways.clone())
        } else {
            tracing::debug!(
                "No cached gateways for {:?}, returning refresh result",
                gw_type
            );
            refresh_result
        }
    }

    async fn lookup_filtered_gateways(
        &mut self,
        filters: LookupGatewayFilters,
    ) -> Result<Vec<Gateway>> {
        let gw_list = self.lookup_gateways(filters.gw_type).await?;
        Ok(gw_list.filter(&filters.filters))
    }

    async fn lookup_gateway_ip(&mut self, gateway_identity: &str) -> Result<IpAddr> {
        // If we have a populated list of gateways, we should always be able to find the IP there.
        if let Ok(identity) = NodeIdentity::from_base58_string(gateway_identity) {
            for (_, (gateways, _)) in self.cached_gateways.iter() {
                if let Some(ip) = gateways
                    .node_with_identity(&identity)
                    .and_then(Gateway::lookup_ip)
                {
                    return Ok(ip);
                }
            }
        } else {
            tracing::warn!("Failed to parse gateway identity: {gateway_identity}");
        }

        // Fallback
        tracing::warn!("Using fallback to lookup gateway IP");
        self.gateway_client
            .lookup_gateway_ip(gateway_identity)
            .await
    }

    async fn refresh_nymnodes(&mut self) -> Result<NymNodeList> {
        if let Some((node_list, last_updated)) = &self.cached_nymnodes
            && last_updated.elapsed() < MAX_CACHE_AGE
        {
            tracing::debug!(
                "Using cached NymNode list (age: {:?}, {} nodes)",
                last_updated.elapsed(),
                node_list.len()
            );
            return Ok(node_list.clone());
        }

        if self.connectivity_handle.connectivity().await.is_offline() {
            tracing::warn!("Not refreshing NymNodes because we are not connected");
            // Return cached nodes if available, even if stale
            if let Some((node_list, _)) = &self.cached_nymnodes {
                tracing::info!("Returning stale cached nodes due to offline status");
                return Ok(node_list.clone());
            }
            return Err(Error::Offline);
        }

        tracing::debug!("Fetching fresh NymNode list from nym-api...");
        let start = std::time::Instant::now();
        let refreshed_nodes = self.gateway_client.lookup_all_nymnodes().await?;
        let fetch_duration = start.elapsed();

        let node_count = refreshed_nodes.len();
        tracing::info!(
            "Fetched {} NymNodes in {:?} (avg: {:?}/node)",
            node_count,
            fetch_duration,
            fetch_duration
                .checked_div(node_count as u32)
                .unwrap_or_default()
        );

        if node_count > 300 {
            tracing::warn!(
                "NymNode directory is big: ({} nodes) - consider filtering.",
                node_count
            );
        }

        self.cached_nymnodes = Some((refreshed_nodes.clone(), Instant::now()));
        Ok(refreshed_nodes)
    }

    async fn refresh_nymnodes_for_socks5(&mut self) -> Result<NymNodeList> {
        // This method uses VPN API directly (not cached) to get fresh SOCKS5 probe data
        // It's separate from refresh_nymnodes() to avoid breaking existing code
        let start = Instant::now();
        let refreshed_nodes = self.gateway_client.lookup_nymnodes_for_socks5().await?;
        let fetch_duration = start.elapsed();

        let node_count = refreshed_nodes.len();
        tracing::info!(
            "Fetched {} NymNodes for SOCKS5 in {:?} (avg: {:?}/node)",
            node_count,
            fetch_duration,
            fetch_duration
                .checked_div(node_count as u32)
                .unwrap_or_default()
        );

        Ok(refreshed_nodes)
    }

    async fn lookup_nymnode_by_identity(&mut self, identity: &NodeIdentity) -> Result<NymNode> {
        let refresh_result = self.refresh_nymnodes().await;

        // Try to find the node in cache first, regardless of refresh result
        if let Some((node_list, _)) = &self.cached_nymnodes
            && let Some(node) = node_list.node_with_identity(identity)
        {
            tracing::debug!(
                "Found NymNode {} in cache (has nr_address: {})",
                identity,
                node.nr_address.is_some()
            );
            return Ok(node.clone());
        }

        // If not in cache and refresh failed, return the error
        refresh_result?;

        // If refresh succeeded but node not found, return error
        Err(Error::RequestedGatewayIdNotFound(
            identity.to_base58_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_action_by_age() {
        let ms = Duration::from_millis(1);
        assert_eq!(
            LookupAction::for_age(Duration::ZERO),
            LookupAction::UseCached
        );
        assert_eq!(
            LookupAction::for_age(MAX_CACHE_AGE - ms),
            LookupAction::UseCached
        );
        assert_eq!(
            LookupAction::for_age(MAX_CACHE_AGE),
            LookupAction::ServeStaleAndRefresh
        );
        assert_eq!(
            LookupAction::for_age(MAX_STALE_SERVE_AGE - ms),
            LookupAction::ServeStaleAndRefresh
        );
        assert_eq!(
            LookupAction::for_age(MAX_STALE_SERVE_AGE),
            LookupAction::FetchInline
        );
        assert_eq!(
            LookupAction::for_age(Duration::from_secs(24 * 60 * 60)),
            LookupAction::FetchInline
        );
    }
}

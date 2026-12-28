// Copyright 2026 - Nym Technologies SA <contact@nymtech.net>
// SPDX-License-Identifier: GPL-3.0-only
//
// ubus rpcd bridge for the OpenWrt LuCI app, speaking the rpcd "script
// plugin" protocol (`list`; `call <method>` with JSON args on stdin). The
// shell plugin at /usr/libexec/rpcd/nym-vpn is a one-line exec of this.
//
// Replies must be JSON on stdout with exit status 0 even when the daemon is
// unreachable: rpcd turns anything else into an opaque ubus error. The gRPC
// client is created per call so methods keep answering while nym-vpnd is
// down (the UI's daemon-restart flow depends on it).

use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use serde_json::{Value, json};

use nym_vpn_lib_types::{
    AccountControllerErrorStateReason, AccountControllerState, AlwaysOnStatus,
    DiagnosticRunParams,
    DnsUpstreamOwner, EntryPoint, ErrorStateReason, ExitPoint, Gateway, GatewayIndependence,
    GatewayType, InboundExemption, InboundExemptionProtocol, ListGatewaysOptions, NodeIdentity,
    SideTunnelState, StoreAccountRequest, TentativeGateways, TunnelConnectionData, TunnelState,
    VpnServiceConfig,
};
use nym_vpn_proto::rpc_client::RpcClient;

use crate::display_helpers::{
    LEWES_PROTOCOL_LINE, LEWES_PROTOCOL_STATE, display_on_off, gateway_independence_summary,
};

/// Matches the daemon's own directory cache interval.
const NAME_CACHE_TTL: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, Clone, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, clap::Subcommand)]
pub enum Command {
    /// Print the ubus method signatures handled by this bridge
    List,

    /// Handle one ubus call: JSON args on stdin, JSON reply on stdout
    Call { method: String },

    /// Re-apply the split-tunnel list; the init script runs this around the
    /// daemon's start
    Sync {
        /// Before the daemon runs: only the firewall and dnsmasq parts
        #[arg(long)]
        offline: bool,
    },
}

impl Args {
    pub async fn execute(self) -> Result<()> {
        match self.command {
            Command::List => {
                println!("{}", method_signatures());
            }
            Command::Call { method } => {
                let args = if method_takes_args(&method) {
                    read_stdin_args()
                } else {
                    json!({})
                };
                let reply = dispatch_bounded(&method, &args).await;
                println!("{}", serde_json::to_string(&reply)?);
            }
            Command::Sync { offline: true } => split_sync_offline(),
            Command::Sync { offline: false } => split_sync_daemon().await,
        }
        Ok(())
    }
}

/// rpcd kills an exec plugin after its `timeout` (30 s by default) and the
/// page then gets an opaque ubus error, so a call to a wedged daemon answers
/// before that with a reply of its own.
const CALL_TIMEOUT: Duration = Duration::from_secs(25);
/// Leaves rpcd time to read the reply before its own timeout.
const RPCD_MARGIN: Duration = Duration::from_secs(2);
/// `error_code` of a reply cut short by the deadline.
const DAEMON_TIMEOUT: &str = "daemon_timeout";

/// A diagnostic runs real DNS, HTTP and gateway probes, so it gets all the
/// time rpcd allows (`rpcd.@rpcd[0].timeout`).
fn call_timeout(method: &str, rpcd_timeout: Option<Duration>) -> Duration {
    match method {
        "diagnostic_run" => rpcd_timeout
            .unwrap_or(Duration::from_secs(30))
            .saturating_sub(RPCD_MARGIN)
            .max(CALL_TIMEOUT),
        _ => CALL_TIMEOUT,
    }
}

fn rpcd_timeout() -> Option<Duration> {
    uci_get("rpcd.@rpcd[0].timeout")?
        .parse()
        .ok()
        .map(Duration::from_secs)
}

/// Only the awaits can be cut: the methods that block (init.d actions, uci,
/// logread) never talk to the daemon over gRPC and finish on their own.
async fn dispatch_bounded(method: &str, args: &Value) -> Value {
    let rpcd = if method == "diagnostic_run" {
        rpcd_timeout()
    } else {
        None
    };
    with_deadline(method, call_timeout(method, rpcd), dispatch(method, args)).await
}

async fn with_deadline(
    method: &str,
    limit: Duration,
    call: impl std::future::Future<Output = Value>,
) -> Value {
    match tokio::time::timeout(limit, call).await {
        Ok(reply) => reply,
        Err(_) => timeout_reply(method, limit),
    }
}

/// The method's own "daemon unreachable" shape where the page reads one (so
/// it shows the service as not responding, the text in its raw_* member),
/// else a plain failure; tagged with `error_code` either way.
fn timeout_reply(method: &str, limit: Duration) -> Value {
    let error = format!(
        "The VPN service did not answer within {} s",
        limit.as_secs()
    );
    let mut reply = match method {
        "status" => unknown_status(error),
        "tunnel_get" => degraded_tunnel_config(error),
        "account_get" => degraded_account(error),
        "init" => {
            let mut out = serde_json::Map::new();
            out.insert("status".into(), unknown_status(error.clone()));
            insert_daemon_unreachable(&mut out, error);
            insert_system_members(&mut out);
            Value::Object(out)
        }
        _ => fail(error),
    };
    reply["error_code"] = json!(DAEMON_TIMEOUT);
    reply
}

/// The `list` answer rpcd sees; the shell plugin just execs this bridge.
fn method_signatures() -> Value {
    json!({
        "init": {},
        "status": {},
        "connect": { "relax_independence": "bool" },
        "disconnect": {},
        "info": {},
        "gateway_get": { "tunnel": "str" },
        "gateway_set": {
            "tunnel": "str", "entry_country": "str", "exit_country": "str", "entry_id": "str",
            "exit_id": "str", "entry_random": "bool", "exit_random": "bool", "residential_exit": "bool"
        },
        "gateway_list_full": { "gateway_type": "str" },
        "gateway_list_countries": { "gateway_type": "str" },
        "gateway_list_by_country": { "gateway_type": "str", "country_code": "str" },
        "tentative_gateways": {},
        "tunnel_get": {},
        "tunnel_set": {
            "ipv6": "str", "two_hop": "str", "killswitch": "str", "legacy_split_tunnel": "str",
            "circumvention": "str", "stealth_api": "str", "gateway_independence": "str",
            "family_reminders": "str", "always_on": "str", "mixnet_through_fast": "str", "loop_cover_delay": "str", "packet_delay": "str",
            "message_delay": "str", "disable_poisson": "str", "disable_cover": "str"
        },
        "account_get": {},
        "account_set": { "mnemonic": "str", "mode": "str" },
        "account_forget": {},
        "account_rotate_keys": {},
        "network_get": {},
        "network_set": { "network": "str" },
        "lan_get": {},
        "lan_set": { "policy": "str" },
        "inbound_list": {},
        "inbound_add": { "proto": "str", "dport": "int", "label": "str" },
        "inbound_del": { "proto": "str", "dport": "int" },
        "dns_get": {},
        "dns_set": { "enabled": "bool", "servers": "str" },
        "ad_block_get": {},
        "ad_block_set": { "enabled": "bool" },
        "diagnostic_run": { "skip_dns": "bool", "skip_http": "bool", "gateway": "str" },
        "split_list": {},
        "split_add": { "type": "str", "mac": "str", "domain": "str", "label": "str", "via": "str" },
        "split_del": { "id": "str" },
        "split_set_enabled": { "id": "str", "enabled": "int" },
        "split_set_via": { "id": "str", "via": "str" },
        "split_status": {},
        "clients_list": {},
        "account_reset": {},
        "daemon_status": {},
        "daemon_restart": {},
        "daemon_start": {},
        "daemon_stop": {},
        "logs_get": { "lines": "int" },
    })
}

/// Only these read stdin: rpcd closes the pipe after the argument object, but
/// other callers may leave it open, and a no-arg method must not block on it.
fn method_takes_args(method: &str) -> bool {
    matches!(
        method,
        "connect"
            | "gateway_get"
            | "gateway_set"
            | "gateway_list_full"
            | "gateway_list_countries"
            | "gateway_list_by_country"
            | "tunnel_set"
            | "account_set"
            | "network_set"
            | "lan_set"
            | "inbound_add"
            | "inbound_del"
            | "dns_set"
            | "ad_block_set"
            | "diagnostic_run"
            | "logs_get"
            | "split_add"
            | "split_del"
            | "split_set_enabled"
            | "split_set_via"
    )
}

fn read_stdin_args() -> Value {
    let mut buf = String::new();
    if std::io::stdin().read_to_string(&mut buf).is_err() {
        return json!({});
    }
    serde_json::from_str(buf.trim()).unwrap_or_else(|_| json!({}))
}

async fn dispatch(method: &str, args: &Value) -> Value {
    match method {
        "status" => status().await,
        "gateway_get" => gateway_get(args).await,
        "gateway_set" => gateway_set(args).await,
        "gateway_list_full" => gateway_list_full(args).await,
        "gateway_list_countries" => gateway_list_countries(args).await,
        "gateway_list_by_country" => gateway_list_by_country(args).await,
        "tentative_gateways" => tentative_gateways().await,
        "connect" => connect(args).await,
        "disconnect" => disconnect().await,
        "info" => info().await,
        "tunnel_get" => tunnel_get().await,
        "tunnel_set" => tunnel_set(args).await,
        "account_get" => account_get().await,
        "account_set" => account_set(args).await,
        "account_forget" => account_forget().await,
        "account_rotate_keys" => account_rotate_keys().await,
        "network_get" => network_get().await,
        "network_set" => network_set(args).await,
        "lan_get" => lan_get().await,
        "lan_set" => lan_set(args).await,
        "inbound_list" => inbound_list().await,
        "inbound_add" => inbound_add(args).await,
        "inbound_del" => inbound_del(args).await,
        "dns_get" => dns_get().await,
        "dns_set" => dns_set(args).await,
        "ad_block_get" => ad_block_get().await,
        "ad_block_set" => ad_block_set(args).await,
        "diagnostic_run" => diagnostic_run(args).await,
        "init" => init_batch().await,
        "split_list" => split_list(),
        "split_status" => split_status().await,
        "split_add" => split_edit(|mixnet_dns| split_add(args, mixnet_dns)).await,
        "split_del" => split_edit(|mixnet_dns| split_del(args, mixnet_dns)).await,
        "split_set_enabled" => split_edit(|mixnet_dns| split_set_enabled(args, mixnet_dns)).await,
        "split_set_via" => split_edit(|mixnet_dns| split_set_via(args, mixnet_dns)).await,
        "clients_list" => clients_list(),
        "daemon_status" => daemon_status(),
        "daemon_start" => daemon_start(),
        "daemon_stop" => daemon_stop(),
        "daemon_restart" => daemon_restart(),
        "account_reset" => account_reset(),
        "logs_get" => logs_get(args),
        other => fail(format!("Unknown method: {other}")),
    }
}

fn ok_msg(message: impl Into<String>) -> Value {
    json!({ "success": true, "message": message.into() })
}

fn fail(error: impl Into<String>) -> Value {
    json!({ "success": false, "error": error.into() })
}

/// "1"/"true"/true/1 — the shapes jshn and LuCI produce for a set boolean arg.
fn arg_flag(args: &Value, key: &str) -> bool {
    match args.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s == "1" || s == "true",
        Some(Value::Number(n)) => n.as_i64() == Some(1),
        _ => false,
    }
}

/// A present-but-false boolean arg ("0"/"false"), distinct from absent.
fn arg_flag_present(args: &Value, key: &str) -> Option<bool> {
    match args.get(key) {
        None | Some(Value::Null) => None,
        _ => Some(arg_flag(args, key)),
    }
}

fn arg_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str).filter(|s| !s.is_empty())
}

/// "on"/"off" toggles, the vocabulary the shell validated with `onoff`.
fn arg_onoff(args: &Value, key: &str) -> Option<bool> {
    match arg_str(args, key) {
        Some("on") => Some(true),
        Some("off") => Some(false),
        _ => None,
    }
}

fn arg_u32(args: &Value, key: &str) -> Option<u32> {
    match args.get(key) {
        Some(Value::Number(n)) => n.as_u64().and_then(|v| u32::try_from(v).ok()),
        Some(Value::String(s)) => s.parse().ok(),
        _ => None,
    }
}

//-------------------------------------------------------------------------------
// Gateway lists
//-------------------------------------------------------------------------------

/// Mirrors the shell's default of `mixnet-exit` for missing/invalid types.
fn parse_gw_type(args: &Value) -> GatewayType {
    match args.get("gateway_type").and_then(Value::as_str) {
        Some("mixnet-entry") => GatewayType::MixnetEntry,
        Some("wg") => GatewayType::Wg,
        _ => GatewayType::MixnetExit,
    }
}

fn gw_type_slug(gw_type: GatewayType) -> &'static str {
    match gw_type {
        GatewayType::MixnetEntry => "mixnet-entry",
        GatewayType::MixnetExit => "mixnet-exit",
        GatewayType::Wg => "wg",
    }
}

async fn fetch_gateways(client: &mut RpcClient, gw_type: GatewayType) -> Result<Vec<Gateway>> {
    Ok(client
        .list_gateways(ListGatewaysOptions {
            gw_type,
            user_agent: None,
        })
        .await?)
}

/// Same string the old table emitted. The frontend ranks by the leading score
/// word only ("High"/"Medium"/"Low"/"Offline"); the load uses the same words.
fn performance_string(gw: &Gateway, gw_type: GatewayType) -> String {
    gw.performance
        .as_ref()
        .map(|p| {
            let score = match gw_type {
                GatewayType::MixnetEntry | GatewayType::MixnetExit => &p.mixnet_score,
                GatewayType::Wg => &p.score,
            };
            format!(
                "{:?} (load: {:?}, uptime: {}%)",
                score,
                p.load,
                (p.uptime_percentage_last_24_hours * 100f32) as u8,
            )
        })
        .unwrap_or_else(|| "N/A".to_owned())
}

fn location_string(gw: &Gateway) -> String {
    gw.location
        .as_ref()
        .map(|l| {
            if l.city == l.region || l.region.contains(&l.city) {
                format!("{} [{}]", l.city, l.two_letter_iso_country_code)
            } else {
                format!("{}, {} [{}]", l.city, l.region, l.two_letter_iso_country_code)
            }
        })
        .unwrap_or_else(|| "N/A".to_owned())
}

fn gateway_json(gw: &Gateway, gw_type: GatewayType) -> Value {
    json!({
        "id": gw.identity_key,
        "name": gw.name,
        "country": gw.location.as_ref().map(|l| l.two_letter_iso_country_code.clone()),
        "city": gw.location.as_ref().map(|l| l.city.clone()),
        "location": location_string(gw),
        "performance": performance_string(gw, gw_type),
        "bridges": gw.bridge_params.is_some(),
        "family": gw.node_family_name,
        // Null for mixnet lists: that registration never uses it, whatever
        // the gateway offers. The UI tags the two-hop exceptions (false).
        "lewes": (gw_type == GatewayType::Wg).then(|| gw.advertises_lewes_protocol()),
    })
}

//-------------------------------------------------------------------------------
// tentative_gateways — the pair a connect would most likely pick
//-------------------------------------------------------------------------------

fn tentative_gateway_json(gw: &Gateway) -> Value {
    json!({
        "id": gw.identity_key,
        "name": gw.name,
        "country": gw.location.as_ref().map(|l| l.two_letter_iso_country_code.clone()),
        "family": gw.node_family_name,
    })
}

/// `status` is "selected", "needs_relaxed" or "none"; entry/exit are present
/// only when selected.
fn tentative_json(tentative: &TentativeGateways) -> Value {
    match tentative {
        TentativeGateways::Selected { entry, exit } => json!({
            "status": "selected",
            "entry": tentative_gateway_json(entry),
            "exit": tentative_gateway_json(exit),
        }),
        TentativeGateways::NeedsRelaxedIndependenceCriteria => json!({ "status": "needs_relaxed" }),
        TentativeGateways::NoGatewaysAvailable => json!({ "status": "none" }),
    }
}

async fn tentative_gateways() -> Value {
    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return json!({ "status": "none", "error": format!("{err:#}") }),
    };
    match client.get_tentative_gateways().await {
        Ok(tentative) => tentative_json(&tentative),
        Err(err) => json!({ "status": "none", "error": format!("{err:#}") }),
    }
}

async fn gateway_list_full(args: &Value) -> Value {
    let gw_type = parse_gw_type(args);
    match connect_and_fetch(gw_type).await {
        Ok(gateways) => json!({
            "gateways": gateways.iter().map(|g| gateway_json(g, gw_type)).collect::<Vec<_>>(),
            "count": gateways.len(),
        }),
        Err(err) => json!({ "gateways": [], "error": format!("{err:#}") }),
    }
}

async fn connect_and_fetch(gw_type: GatewayType) -> Result<Vec<Gateway>> {
    let mut client = RpcClient::new().await?;
    fetch_gateways(&mut client, gw_type).await
}

fn count_countries(gateways: &[Gateway]) -> BTreeMap<String, u64> {
    let mut counts = BTreeMap::new();
    for gw in gateways {
        if let Some(location) = &gw.location {
            *counts
                .entry(location.two_letter_iso_country_code.clone())
                .or_insert(0u64) += 1;
        }
    }
    counts
}

async fn gateway_list_countries(args: &Value) -> Value {
    let gw_type = parse_gw_type(args);
    match connect_and_fetch(gw_type).await {
        Ok(gateways) => {
            let countries = count_countries(&gateways)
                .into_iter()
                .map(|(code, count)| json!({ "code": code, "count": count }))
                .collect::<Vec<_>>();
            json!({ "countries": countries })
        }
        // The frontend shows "Failed to load" on empty + error.
        Err(err) => json!({ "countries": [], "error": format!("{err:#}") }),
    }
}

fn valid_country_code(code: &str) -> bool {
    code.len() == 2 && code.bytes().all(|b| b.is_ascii_uppercase())
}

async fn gateway_list_by_country(args: &Value) -> Value {
    let gw_type = parse_gw_type(args);
    let Some(country) = args.get("country_code").and_then(Value::as_str) else {
        return fail("Country code required");
    };
    if !valid_country_code(country) {
        return fail("Invalid country code");
    }

    match connect_and_fetch(gw_type).await {
        Ok(gateways) => {
            let filtered = gateways
                .iter()
                .filter(|gw| {
                    gw.location
                        .as_ref()
                        .is_some_and(|l| l.two_letter_iso_country_code == country)
                })
                .map(|gw| gateway_json(gw, gw_type))
                .collect::<Vec<_>>();
            json!({ "gateways": filtered })
        }
        Err(err) => json!({ "gateways": [], "error": format!("{err:#}") }),
    }
}

//-------------------------------------------------------------------------------
// Gateway name resolution (status / gateway_get)
//-------------------------------------------------------------------------------

fn name_cache_path(gw_type: GatewayType) -> PathBuf {
    PathBuf::from(format!(
        "/tmp/nym-vpnc-gw-names-{}.json",
        gw_type_slug(gw_type)
    ))
}

type NameMap = BTreeMap<String, (String, String)>;

fn read_name_cache(path: &PathBuf, max_age: Option<Duration>) -> Option<NameMap> {
    if let Some(max_age) = max_age {
        let modified = std::fs::metadata(path).ok()?.modified().ok()?;
        if modified.elapsed().unwrap_or(Duration::MAX) > max_age {
            return None;
        }
    }
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn write_name_cache(path: &PathBuf, map: &NameMap) {
    // Rename so a concurrent status poll never sees a half-written file.
    let Ok(serialized) = serde_json::to_string(map) else {
        return;
    };
    let tmp = path.with_extension("json.new");
    if std::fs::write(&tmp, serialized).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

/// id -> (name, country), cached in /tmp so the 5-second status poll does not
/// pull the full directory each time. Stale cache on daemon failure.
async fn gateway_name_map(client: &mut RpcClient, gw_type: GatewayType) -> Option<NameMap> {
    let path = name_cache_path(gw_type);
    if let Some(map) = read_name_cache(&path, Some(NAME_CACHE_TTL)) {
        return Some(map);
    }
    match fetch_gateways(client, gw_type).await {
        Ok(gateways) => {
            let map: NameMap = gateways
                .into_iter()
                .map(|gw| {
                    let country = gw
                        .location
                        .map(|l| l.two_letter_iso_country_code)
                        .unwrap_or_default();
                    (gw.identity_key, (gw.name, country))
                })
                .collect();
            write_name_cache(&path, &map);
            Some(map)
        }
        Err(_) => read_name_cache(&path, None),
    }
}

//-------------------------------------------------------------------------------
// status
//-------------------------------------------------------------------------------

/// Every degraded shape must carry this: a frontend that cannot tell
/// "unreachable" from a real answer renders "no account configured", which
/// reads as wiped credentials.
fn insert_unavailable(out: &mut serde_json::Map<String, Value>) {
    out.insert("available".into(), json!(false));
    out.insert("daemon_running".into(), json!(initd_running("nym-vpnd")));
    out.insert("daemon_enabled".into(), json!(initd_enabled("nym-vpnd")));
}

fn unknown_status(raw: String) -> Value {
    let mut out = serde_json::Map::new();
    out.insert("state".into(), json!("unknown"));
    out.insert("connected".into(), json!(false));
    out.insert("raw_state".into(), json!(raw));
    insert_unavailable(&mut out);
    Value::Object(out)
}

/// The ident the frontend matches on (e.g. PerformantEntryGatewayUnavailable).
/// Display already equals the variant name for everything except Internal.
fn error_reason_ident(reason: &ErrorStateReason) -> String {
    match reason {
        ErrorStateReason::Internal(_) => "Internal".to_owned(),
        other => other.to_string(),
    }
}

fn insert_account_error(state: AccountControllerState, out: &mut serde_json::Map<String, Value>) {
    let (reason, message): (&str, Option<String>) = match state {
        AccountControllerState::LoggedOut => (
            "logged_out",
            Some("No NymVPN account is configured on this device.".to_owned()),
        ),
        AccountControllerState::Error(err) => match err {
            AccountControllerErrorStateReason::DeviceTimeDesynced => ("device_time_desynced", None),
            AccountControllerErrorStateReason::InactiveSubscription => {
                ("inactive_subscription", None)
            }
            AccountControllerErrorStateReason::MaxDeviceReached => ("max_device_reached", None),
            AccountControllerErrorStateReason::BandwidthExceeded { .. } => {
                ("bandwidth_exceeded", None)
            }
            AccountControllerErrorStateReason::AccountStatusNotActive { status } => {
                ("account_status_not_active", Some(status))
            }
            AccountControllerErrorStateReason::ApiFailure { details, .. }
            | AccountControllerErrorStateReason::Storage { details, .. }
            | AccountControllerErrorStateReason::Internal { details, .. } => {
                ("api_failure", Some(details))
            }
        },
        _ => return,
    };

    out.insert("error_reason".into(), json!(reason));
    if let Some(message) = message {
        out.insert("error_message".into(), json!(message));
    }
}

async fn emit_account_error(client: &mut RpcClient, out: &mut serde_json::Map<String, Value>) {
    if let Ok(state) = client.get_account_state().await {
        insert_account_error(state, out);
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

async fn status() -> Value {
    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return unknown_status(format!("Failed to create RPC client: {err:#}")),
    };
    let state = match client.get_tunnel_state().await {
        Ok(state) => state,
        Err(err) => return unknown_status(format!("{err:#}")),
    };

    let mut out = serde_json::Map::new();

    match state {
        TunnelState::Connected { connection_data } => {
            out.insert("state".into(), json!("connected"));
            out.insert("connected".into(), json!(true));

            let connected_since = connection_data.connected_at.unix_timestamp();
            let elapsed = (now_unix() - connected_since).max(0);
            out.insert("connected_since".into(), json!(connected_since.to_string()));
            out.insert("connected_seconds".into(), json!(elapsed));

            let (mode, entry_ip, exit_ip) = match &connection_data.tunnel {
                TunnelConnectionData::Mixnet(data) => (
                    "mixnet",
                    data.entry_ip.to_string(),
                    data.exit_ip.to_string(),
                ),
                TunnelConnectionData::Wireguard(data) => (
                    "wireguard",
                    data.entry.endpoint.ip().to_string(),
                    data.exit.endpoint.ip().to_string(),
                ),
            };
            out.insert("mode".into(), json!(mode));
            // WireGuard only: mixnet registration never uses the protocol.
            if let TunnelConnectionData::Wireguard(data) = &connection_data.tunnel {
                out.insert("lewes_protocol".into(), json!(data.lewes_protocol));
            }
            out.insert("entry_ip".into(), json!(entry_ip));
            out.insert("exit_ip".into(), json!(exit_ip));

            let entry_id = connection_data.entry_gateway.id.clone();
            let exit_id = connection_data.exit_gateway.id.clone();
            out.insert("entry_id".into(), json!(entry_id));
            out.insert("exit_id".into(), json!(exit_id));

            // List types must match the connection mode: wg/fast gateways are
            // not all present in the mixnet-entry/exit lists.
            let (entry_list, exit_list) = match &connection_data.tunnel {
                TunnelConnectionData::Mixnet(_) => {
                    (GatewayType::MixnetEntry, GatewayType::MixnetExit)
                }
                TunnelConnectionData::Wireguard(_) => (GatewayType::Wg, GatewayType::Wg),
            };
            let entry_map = gateway_name_map(&mut client, entry_list).await;
            let exit_map = if exit_list == entry_list {
                entry_map.clone()
            } else {
                gateway_name_map(&mut client, exit_list).await
            };

            for (side, id, ip, gw_info, map) in [
                (
                    "entry",
                    &entry_id,
                    &entry_ip,
                    &connection_data.entry_gateway,
                    &entry_map,
                ),
                (
                    "exit",
                    &exit_id,
                    &exit_ip,
                    &connection_data.exit_gateway,
                    &exit_map,
                ),
            ] {
                let resolved = map.as_ref().and_then(|m| m.get(id));
                let name = resolved.map(|(name, _)| name.clone()).filter(|n| !n.is_empty());
                let country = gw_info
                    .country_code
                    .clone()
                    .filter(|c| !c.is_empty())
                    .or_else(|| {
                        resolved
                            .map(|(_, country)| country.clone())
                            .filter(|c| !c.is_empty())
                    });

                if let Some(name) = &name {
                    out.insert(format!("{side}_name"), json!(name));
                }
                if let Some(country) = &country {
                    out.insert(format!("{side}_country"), json!(country));
                }
                let display = match &name {
                    Some(name) => name.clone(),
                    None => format!("{ip} [{id}]"),
                };
                out.insert(format!("{side}_gateway"), json!(display));

                // Operator family, straight from the daemon's connection data.
                // Both flat (matching the other per-side keys) and nested.
                let family = gw_info.family_name.clone().filter(|f| !f.is_empty());
                out.insert(format!("{side}_family"), json!(family));
                out.insert(
                    side.to_owned(),
                    json!({
                        "id": id,
                        "name": name,
                        "country": country,
                        "family": family,
                    }),
                );
            }

            if let Some(side_tunnel) = &connection_data.side_tunnel {
                out.insert(
                    "side_tunnel".into(),
                    side_tunnel_json(&mut client, side_tunnel).await,
                );
            }
        }
        TunnelState::Disconnected => {
            out.insert("state".into(), json!("disconnected"));
            out.insert("connected".into(), json!(false));
            emit_account_error(&mut client, &mut out).await;
        }
        state @ TunnelState::Connecting { .. } => {
            out.insert("state".into(), json!("connecting"));
            out.insert("connected".into(), json!(false));
            out.insert("raw_state".into(), json!(format!("State: {state}")));
            emit_account_error(&mut client, &mut out).await;
        }
        TunnelState::Disconnecting { .. } => {
            out.insert("state".into(), json!("disconnecting"));
            out.insert("connected".into(), json!(false));
            emit_account_error(&mut client, &mut out).await;
        }
        TunnelState::Error(reason) => {
            // Tunnel state machine in Error — surfaced as disconnected so the
            // Connect button stays enabled; tunnel_error explains why.
            out.insert("state".into(), json!("disconnected"));
            out.insert("connected".into(), json!(false));
            out.insert(
                "raw_state".into(),
                json!(format!("State: Error state: {reason:?}")),
            );
            out.insert("tunnel_error".into(), json!(error_reason_ident(&reason)));
            emit_account_error(&mut client, &mut out).await;
        }
        state @ TunnelState::Offline { reconnect } => {
            // No default route. With Always On this is a state users see on
            // every WAN drop, so it gets its own name; `reconnect` tells the
            // card "waiting for network" from a plain offline.
            insert_offline(&mut out, reconnect);
            out.insert("raw_state".into(), json!(format!("State: {state}")));
            emit_account_error(&mut client, &mut out).await;
        }
    }

    // The Always On supervisor's view, for the Tunnel Settings status line.
    // Absent when the daemon predates it.
    if let Ok(status) = client.get_always_on_status().await {
        out.insert("always_on".into(), always_on_json(&status));
    }

    Value::Object(out)
}

/// {state: connecting, retry_attempt}, {state: not_independent, violated} or
/// {state: up, connected_seconds, entry, exit}: the dual tunnel's mixnet side.
async fn side_tunnel_json(client: &mut RpcClient, side_tunnel: &SideTunnelState) -> Value {
    match side_tunnel {
        SideTunnelState::Connecting { retry_attempt } => {
            json!({ "state": "connecting", "retry_attempt": retry_attempt })
        }
        SideTunnelState::NotIndependent { violated } => {
            json!({ "state": "not_independent", "violated": violated })
        }
        SideTunnelState::Up(data) => {
            let mut out = serde_json::Map::new();
            out.insert("state".into(), json!("up"));
            let connected_since = data.connected_at.unix_timestamp();
            out.insert(
                "connected_seconds".into(),
                json!((now_unix() - connected_since).max(0)),
            );
            for (side, gw_info, list) in [
                ("entry", &data.entry_gateway, GatewayType::MixnetEntry),
                ("exit", &data.exit_gateway, GatewayType::MixnetExit),
            ] {
                let map = gateway_name_map(client, list).await;
                let resolved = map.as_ref().and_then(|m| m.get(&gw_info.id));
                let name = resolved
                    .map(|(name, _)| name.clone())
                    .filter(|n| !n.is_empty());
                let country = gw_info
                    .country_code
                    .clone()
                    .filter(|c| !c.is_empty())
                    .or_else(|| {
                        resolved
                            .map(|(_, country)| country.clone())
                            .filter(|c| !c.is_empty())
                    });
                out.insert(
                    side.to_owned(),
                    json!({ "id": gw_info.id, "name": name, "country": country }),
                );
            }
            Value::Object(out)
        }
    }
}

fn insert_offline(out: &mut serde_json::Map<String, Value>, reconnect: bool) {
    out.insert("state".into(), json!("offline"));
    out.insert("connected".into(), json!(false));
    out.insert("reconnect".into(), json!(reconnect));
}

/// {enabled, active, paused, attempt, next_retry_secs, last_error, latched}:
/// the supervisor snapshot with error reasons as the idents the frontend's
/// copy tables key on.
fn always_on_json(status: &AlwaysOnStatus) -> Value {
    json!({
        "enabled": status.enabled,
        "active": status.active,
        "paused": status.paused,
        "attempt": status.attempt,
        "next_retry_secs": status.next_retry_in.map(|d| d.as_secs()),
        "last_error": status.last_error.as_ref().map(error_reason_ident),
        "latched": status.latched_reason,
    })
}

//-------------------------------------------------------------------------------
// gateway_get
//-------------------------------------------------------------------------------

/// Display strings the frontend parses: bare id, "Random [XX]", "Random".
fn format_entry_point(point: &EntryPoint) -> String {
    match point {
        EntryPoint::Gateway { identity } => identity.to_base58_string(),
        EntryPoint::Country {
            two_letter_iso_country_code,
        } => format!("Random [{two_letter_iso_country_code}]"),
        EntryPoint::Random => "Random".to_owned(),
        other => format!("{other:?}"),
    }
}

fn format_exit_point(point: &ExitPoint) -> String {
    match point {
        ExitPoint::Gateway { identity } => identity.to_base58_string(),
        ExitPoint::Country {
            two_letter_iso_country_code,
        } => format!("Random [{two_letter_iso_country_code}]"),
        ExitPoint::Random => "Random".to_owned(),
        other => format!("{other:?}"),
    }
}

/// (type, pinned id, country) for one side: gateway/country/random/other.
type PointKind = (&'static str, Option<String>, Option<String>);

fn classify_entry_point(point: &EntryPoint) -> PointKind {
    match point {
        EntryPoint::Gateway { identity } => ("gateway", Some(identity.to_base58_string()), None),
        EntryPoint::Country {
            two_letter_iso_country_code,
        } => ("country", None, Some(two_letter_iso_country_code.clone())),
        EntryPoint::Random => ("random", None, None),
        _ => ("other", None, None),
    }
}

fn classify_exit_point(point: &ExitPoint) -> PointKind {
    match point {
        ExitPoint::Gateway { identity } => ("gateway", Some(identity.to_base58_string()), None),
        ExitPoint::Country {
            two_letter_iso_country_code,
        } => ("country", None, Some(two_letter_iso_country_code.clone())),
        ExitPoint::Random => ("random", None, None),
        _ => ("other", None, None),
    }
}

async fn insert_point_fields(
    client: &mut RpcClient,
    out: &mut serde_json::Map<String, Value>,
    side: &str,
    kind: PointKind,
    list_type: GatewayType,
) {
    let (point_type, id, country) = kind;
    out.insert(format!("{side}_type"), json!(point_type));

    if let Some(id) = id {
        out.insert(format!("{side}_id"), json!(id));
        if let Some(map) = gateway_name_map(client, list_type).await
            && let Some((name, country)) = map.get(&id)
        {
            if !country.is_empty() {
                out.insert(format!("{side}_country"), json!(country));
            }
            if !name.is_empty() {
                out.insert(format!("{side}_name"), json!(name));
            }
        }
    } else if let Some(country) = country {
        out.insert(format!("{side}_country"), json!(country));
    }
}

/// A gateway pair, by the tunnel type it serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PairTunnel {
    Wireguard,
    Mixnet,
}

impl PairTunnel {
    /// `tunnel` is "wg" or "mixnet"; absent, the pair of the current mode.
    /// `Err` for any other value.
    fn from_args(args: &Value, two_hop: impl FnOnce() -> bool) -> Result<Self, String> {
        match arg_str(args, "tunnel") {
            Some("wg") => Ok(Self::Wireguard),
            Some("mixnet") => Ok(Self::Mixnet),
            Some(other) => Err(format!("Unknown tunnel '{other}' (wg or mixnet)")),
            None if two_hop() => Ok(Self::Wireguard),
            None => Ok(Self::Mixnet),
        }
    }

    fn slug(self) -> &'static str {
        match self {
            Self::Wireguard => "wg",
            Self::Mixnet => "mixnet",
        }
    }

    /// The lists the pair's gateways come from: WireGuard picks both roles
    /// from one list.
    fn list_types(self) -> (GatewayType, GatewayType) {
        match self {
            Self::Wireguard => (GatewayType::Wg, GatewayType::Wg),
            Self::Mixnet => (GatewayType::MixnetEntry, GatewayType::MixnetExit),
        }
    }

    fn points(self, config: &VpnServiceConfig) -> (&EntryPoint, &ExitPoint) {
        match self {
            Self::Wireguard => (&config.entry_point, &config.exit_point),
            Self::Mixnet => (&config.mixnet_entry_point, &config.mixnet_exit_point),
        }
    }
}

async fn gateway_get(args: &Value) -> Value {
    let degraded = |err: String| {
        json!({
            "entry_point": "",
            "exit_point": "",
            "residential_exit": "",
            "error": err,
        })
    };

    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return degraded(format!("{err:#}")),
    };
    let config = match client.get_config().await {
        Ok(config) => config,
        Err(err) => return degraded(format!("{err:#}")),
    };
    let tunnel = match PairTunnel::from_args(args, || config.enable_two_hop) {
        Ok(tunnel) => tunnel,
        Err(err) => return degraded(err),
    };
    let (entry_point, exit_point) = tunnel.points(&config);

    let mut out = serde_json::Map::new();
    out.insert("tunnel".into(), json!(tunnel.slug()));
    out.insert("entry_point".into(), json!(format_entry_point(entry_point)));
    out.insert("exit_point".into(), json!(format_exit_point(exit_point)));
    out.insert(
        "residential_exit".into(),
        json!(display_on_off(config.residential_exit)),
    );

    let (entry_list, exit_list) = tunnel.list_types();
    let entry_kind = classify_entry_point(entry_point);
    let exit_kind = classify_exit_point(exit_point);
    insert_point_fields(&mut client, &mut out, "entry", entry_kind, entry_list).await;
    insert_point_fields(&mut client, &mut out, "exit", exit_kind, exit_list).await;

    Value::Object(out)
}

//-------------------------------------------------------------------------------
// Tunnel control + info
//-------------------------------------------------------------------------------

async fn connect(args: &Value) -> Value {
    // "Connect anyway": run this session with the gateway independence
    // criteria relaxed; the persisted setting is untouched.
    let relax_independence = arg_flag(args, "relax_independence");
    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return fail(format!("{err:#}")),
    };
    match client.connect_tunnel(relax_independence).await {
        Ok(_) if relax_independence => {
            ok_msg("Connection initiated with relaxed gateway independence")
        }
        Ok(_) => ok_msg("Connection initiated"),
        Err(err) => fail(format!("{err:#}")),
    }
}

async fn disconnect() -> Value {
    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return fail(format!("{err:#}")),
    };
    match client.disconnect_tunnel().await {
        Ok(_) => ok_msg("Disconnected successfully"),
        Err(err) => fail(format!("{err:#}")),
    }
}

async fn info() -> Value {
    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return json!({ "error": format!("{err:#}") }),
    };
    match client.get_info().await {
        Ok(service_info) => {
            let raw_info = format!(
                "nym-vpnd:\n  version: {}\n  triple: {}\n  platform: {}\n  git_commit: {}\n\nnym_network:\n  network_name: {}",
                service_info.version,
                service_info.triple,
                service_info.platform,
                service_info.git_commit,
                service_info.nym_network.network_name,
            );
            json!({
                "version": service_info.version,
                "network": service_info.nym_network.network_name,
                "raw_info": raw_info,
            })
        }
        Err(err) => json!({ "error": format!("{err:#}") }),
    }
}

//-------------------------------------------------------------------------------
// gateway_set
//-------------------------------------------------------------------------------

/// id takes priority over country; invalid values are silently dropped.
async fn gateway_set(args: &Value) -> Value {
    let entry_point = if let Some(id) = arg_str(args, "entry_id") {
        NodeIdentity::from_base58_string(id)
            .ok()
            .map(|identity| EntryPoint::Gateway { identity })
    } else if let Some(country) = arg_str(args, "entry_country").filter(|c| valid_country_code(c)) {
        Some(EntryPoint::Country {
            two_letter_iso_country_code: country.to_owned(),
        })
    } else if arg_flag(args, "entry_random") {
        Some(EntryPoint::Random)
    } else {
        None
    };

    let exit_point = if let Some(id) = arg_str(args, "exit_id") {
        NodeIdentity::from_base58_string(id)
            .ok()
            .map(|identity| ExitPoint::Gateway { identity })
    } else if let Some(country) = arg_str(args, "exit_country").filter(|c| valid_country_code(c)) {
        Some(ExitPoint::Country {
            two_letter_iso_country_code: country.to_owned(),
        })
    } else if arg_flag(args, "exit_random") {
        Some(ExitPoint::Random)
    } else {
        None
    };

    let residential_exit = arg_onoff(args, "residential_exit");

    if entry_point.is_none() && exit_point.is_none() && residential_exit.is_none() {
        return fail("No gateway parameters specified");
    }

    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return fail(format!("{err:#}")),
    };

    // Only an unnamed pair needs the mode.
    let two_hop = if arg_str(args, "tunnel").is_none() {
        match client.get_config().await {
            Ok(config) => config.enable_two_hop,
            Err(err) => return fail(format!("{err:#}")),
        }
    } else {
        true
    };
    let tunnel = match PairTunnel::from_args(args, || two_hop) {
        Ok(tunnel) => tunnel,
        Err(err) => return fail(err),
    };

    if let Some(entry_point) = entry_point {
        let result = match tunnel {
            PairTunnel::Wireguard => client.set_entry_point(entry_point).await,
            PairTunnel::Mixnet => client.set_mixnet_entry_point(entry_point).await,
        };
        if let Err(err) = result {
            return fail(format!("{err:#}"));
        }
    }
    if let Some(exit_point) = exit_point {
        let result = match tunnel {
            PairTunnel::Wireguard => client.set_exit_point(exit_point).await,
            PairTunnel::Mixnet => client.set_mixnet_exit_point(exit_point).await,
        };
        if let Err(err) = result {
            return fail(format!("{err:#}"));
        }
    }
    if let Some(residential_exit) = residential_exit
        && let Err(err) = client.set_residential_exit(residential_exit).await
    {
        return fail(format!("{err:#}"));
    }

    ok_msg("Gateway configuration updated")
}

//-------------------------------------------------------------------------------
// tunnel_get / tunnel_set
//-------------------------------------------------------------------------------

fn opt_u32_string(value: Option<u32>) -> String {
    value.map(|v| v.to_string()).unwrap_or_default()
}

/// `enabled` is whether any criterion is active; the three criteria and the
/// reminder switch follow individually.
fn gateway_independence_json(gateway_independence: &GatewayIndependence) -> Value {
    json!({
        "enabled": gateway_independence.active(),
        "notifications": gateway_independence.enable_notifications,
        "different_node_family": gateway_independence.different_node_family,
        "different_asn": gateway_independence.different_asn,
        "different_subnet": gateway_independence.different_subnet,
    })
}

/// The core on/off flags shared by tunnel_get and tunnel_set's config echo.
fn tunnel_flags_json(config: &VpnServiceConfig) -> serde_json::Map<String, Value> {
    let mut out = serde_json::Map::new();
    out.insert("ipv6".into(), json!(display_on_off(!config.disable_ipv6)));
    out.insert("two_hop".into(), json!(display_on_off(config.enable_two_hop)));
    out.insert("netstack".into(), json!(display_on_off(config.netstack)));
    out.insert(
        "circumvention_transports".into(),
        json!(display_on_off(config.enable_bridges)),
    );
    out.insert("killswitch".into(), json!(display_on_off(config.killswitch)));
    out.insert(
        "legacy_split_tunnel".into(),
        json!(display_on_off(config.legacy_split_tunnel)),
    );
    out.insert(
        "stealth_api".into(),
        json!(display_on_off(config.stealth_api)),
    );
    out.insert(
        "gateway_independence".into(),
        gateway_independence_json(&config.gateway_independence),
    );
    out.insert("always_on".into(), json!(display_on_off(config.always_on)));
    // Read-only here: split_edit derives it from the split list.
    out.insert(
        "dual_tunnel".into(),
        json!(display_on_off(config.dual_tunnel)),
    );
    out.insert(
        "mixnet_through_fast".into(),
        json!(display_on_off(config.mixnet_through_fast)),
    );
    out
}

fn tunnel_config_json(config: &VpnServiceConfig) -> Value {
    let mut out = tunnel_flags_json(config);
    out.insert("lewes_protocol".into(), json!(LEWES_PROTOCOL_STATE));
    let mt = &config.mixnet_traffic;
    out.insert(
        "loop_cover_delay".into(),
        json!(opt_u32_string(mt.poisson_parameter_for_loop_cover_stream)),
    );
    out.insert(
        "packet_delay".into(),
        json!(opt_u32_string(mt.average_packet_delay)),
    );
    out.insert(
        "message_delay".into(),
        json!(opt_u32_string(mt.message_sending_average_delay)),
    );
    out.insert(
        "disable_poisson".into(),
        json!(mt.disable_poisson_rate.to_string()),
    );
    out.insert(
        "disable_cover".into(),
        json!(mt.disable_background_cover_traffic.to_string()),
    );
    Value::Object(out)
}

fn degraded_tunnel_config(err: String) -> Value {
    json!({
        "ipv6": "", "two_hop": "", "netstack": "", "lewes_protocol": "",
        "circumvention_transports": "", "killswitch": "", "legacy_split_tunnel": "",
        "stealth_api": "", "stealth_api_note": "", "gateway_independence": {},
        "always_on": "", "dual_tunnel": "", "mixnet_through_fast": "", "loop_cover_delay": "", "packet_delay": "",
        "message_delay": "",
        "disable_poisson": "", "disable_cover": "",
        "raw_config": err,
    })
}

async fn tunnel_get() -> Value {
    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return degraded_tunnel_config(format!("{err:#}")),
    };
    let config = match client.get_config().await {
        Ok(config) => config,
        Err(err) => return degraded_tunnel_config(format!("{err:#}")),
    };

    let mut out = match tunnel_config_json(&config) {
        Value::Object(map) => map,
        _ => unreachable!(),
    };

    // Without published cover domains the toggle has nothing to act on.
    let cover_domains = match client.get_info().await {
        Ok(info) => info.has_api_cover_domains(),
        Err(_) => true,
    };
    let stealth_api_note = if cover_domains {
        ""
    } else {
        "no cover domains available"
    };
    out.insert("stealth_api_note".into(), json!(stealth_api_note));

    // `nym-vpnc tunnel get` text, surfaced in diagnostics views only.
    let inbound = if config.inbound_exemptions.is_empty() {
        "none".to_owned()
    } else {
        config
            .inbound_exemptions
            .iter()
            .map(|e| format!("{}/{}", e.proto, e.dport))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let raw_config = format!(
        "IPv6: {}\nTwo-hop: {}\n{}\nNetstack: {}\nCircumvention transports: {}\nKill-switch: {}\nLegacy-split-tunnel: {}\nStealth API connect: {}{}\nGateway independence: {}\nFamily reminders: {}\nAlways on: {}\nDual tunnel: {}\nMixnet through fast mode: {}\nInbound exemptions: {}\nMixnet traffic configuration: {}",
        display_on_off(!config.disable_ipv6),
        display_on_off(config.enable_two_hop),
        LEWES_PROTOCOL_LINE,
        display_on_off(config.netstack),
        display_on_off(config.enable_bridges),
        display_on_off(config.killswitch),
        display_on_off(config.legacy_split_tunnel),
        display_on_off(config.stealth_api),
        if cover_domains {
            ""
        } else {
            " (no cover domains available)"
        },
        gateway_independence_summary(&config.gateway_independence),
        display_on_off(config.gateway_independence.enable_notifications),
        display_on_off(config.always_on),
        display_on_off(config.dual_tunnel),
        display_on_off(config.mixnet_through_fast),
        inbound,
        config.mixnet_traffic,
    );
    out.insert("raw_config".into(), json!(raw_config));

    Value::Object(out)
}

async fn tunnel_set(args: &Value) -> Value {
    let ipv6 = arg_onoff(args, "ipv6");
    let two_hop = arg_onoff(args, "two_hop");
    let killswitch = arg_onoff(args, "killswitch");
    let legacy_split_tunnel = arg_onoff(args, "legacy_split_tunnel");
    let circumvention = arg_onoff(args, "circumvention");
    let stealth_api = arg_onoff(args, "stealth_api");
    let gateway_independence = arg_onoff(args, "gateway_independence");
    let family_reminders = arg_onoff(args, "family_reminders");
    let always_on = arg_onoff(args, "always_on");
    let mixnet_through_fast = arg_onoff(args, "mixnet_through_fast");
    // Numeric ranges mirror the shell (and daemon-side) validation.
    let loop_cover_delay = arg_u32(args, "loop_cover_delay").filter(|v| *v <= 200);
    let packet_delay = arg_u32(args, "packet_delay").filter(|v| *v <= 200);
    let message_delay = arg_u32(args, "message_delay").filter(|v| (5..=50).contains(v));
    let disable_poisson = arg_onoff(args, "disable_poisson");
    let disable_cover = arg_onoff(args, "disable_cover");

    let any_mixnet = loop_cover_delay.is_some()
        || packet_delay.is_some()
        || message_delay.is_some()
        || disable_poisson.is_some()
        || disable_cover.is_some();

    if ipv6.is_none()
        && two_hop.is_none()
        && killswitch.is_none()
        && legacy_split_tunnel.is_none()
        && circumvention.is_none()
        && stealth_api.is_none()
        && gateway_independence.is_none()
        && family_reminders.is_none()
        && always_on.is_none()
        && mixnet_through_fast.is_none()
        && !any_mixnet
    {
        return fail("No tunnel parameters specified");
    }

    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return fail(format!("{err:#}")),
    };

    // killswitch before legacy_split_tunnel, like `nym-vpnc tunnel set`, so the
    // daemon-side mutual exclusion sees the same sequence.
    let result: Result<()> = async {
        if let Some(killswitch) = killswitch {
            client.set_killswitch(killswitch).await?;
        }
        if let Some(legacy_split_tunnel) = legacy_split_tunnel {
            client.set_legacy_split_tunnel(legacy_split_tunnel).await?;
        }
        if let Some(two_hop) = two_hop {
            client.set_enable_two_hop(two_hop).await?;
        }
        if let Some(ipv6) = ipv6 {
            client.set_disable_ipv6(!ipv6).await?;
        }
        if let Some(circumvention) = circumvention {
            client.set_enable_bridges(circumvention).await?;
        }
        if let Some(stealth_api) = stealth_api {
            client.set_stealth_api(stealth_api).await?;
        }
        if let Some(enabled) = gateway_independence {
            client.set_enable_gateway_independence(enabled).await?;
        }
        if let Some(enabled) = family_reminders {
            client.set_gateway_independence_notifications(enabled).await?;
        }
        if let Some(enabled) = always_on {
            client.set_always_on(enabled).await?;
        }
        if let Some(enabled) = mixnet_through_fast {
            client.set_mixnet_through_fast(enabled).await?;
        }
        if any_mixnet {
            let mut config = client.get_config().await?;
            if let Some(v) = loop_cover_delay {
                config.mixnet_traffic.poisson_parameter_for_loop_cover_stream = Some(v);
            }
            if let Some(v) = packet_delay {
                config.mixnet_traffic.average_packet_delay = Some(v);
            }
            if let Some(v) = message_delay {
                config.mixnet_traffic.message_sending_average_delay = Some(v);
            }
            if let Some(v) = disable_poisson {
                config.mixnet_traffic.disable_poisson_rate = v;
            }
            if let Some(v) = disable_cover {
                config.mixnet_traffic.disable_background_cover_traffic = v;
            }
            client.set_mixnet_traffic_config(config.mixnet_traffic).await?;
        }
        Ok(())
    }
    .await;

    match result {
        Ok(()) => {
            let mut out = serde_json::Map::new();
            out.insert("success".into(), json!(true));
            out.insert("message".into(), json!("Tunnel configuration updated"));
            if let Ok(updated) = client.get_config().await {
                out.insert("config".into(), Value::Object(tunnel_flags_json(&updated)));
            }
            Value::Object(out)
        }
        Err(err) => fail(format!("{err:#}")),
    }
}

//-------------------------------------------------------------------------------
// account
//-------------------------------------------------------------------------------

fn degraded_account(err: String) -> Value {
    let mut out = serde_json::Map::new();
    out.insert("identity".into(), json!(""));
    out.insert("state".into(), json!(""));
    out.insert("raw_info".into(), json!(err));
    insert_unavailable(&mut out);
    Value::Object(out)
}

async fn account_get() -> Value {
    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return degraded_account(format!("{err:#}")),
    };
    let identity = match client.get_account_identity().await {
        Ok(identity) => identity.unwrap_or_else(|| "unset".to_owned()),
        Err(err) => return degraded_account(format!("{err:#}")),
    };
    let state = match client.get_account_state().await {
        Ok(state) => format!("{state:?}"),
        Err(err) => return degraded_account(format!("{err:#}")),
    };
    json!({
        "identity": identity,
        "state": state,
        // An empty state here means "no account", not "could not ask".
        "available": true,
        "raw_info": format!("Account identity: {identity}\nAccount state: {state}"),
    })
}

fn valid_mnemonic(mnemonic: &str) -> bool {
    !mnemonic.is_empty()
        && mnemonic
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b' ')
}

async fn account_set(args: &Value) -> Value {
    let Some(mnemonic) = arg_str(args, "mnemonic") else {
        return fail("Mnemonic required");
    };
    if !valid_mnemonic(mnemonic) {
        return fail("Invalid mnemonic format");
    }
    // Anything but "decentralised" is "api".
    let request = if arg_str(args, "mode") == Some("decentralised") {
        StoreAccountRequest::Decentralised {
            mnemonic: mnemonic.to_owned(),
        }
    } else {
        StoreAccountRequest::Vpn {
            mnemonic: mnemonic.to_owned(),
        }
    };

    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return fail(format!("{err:#}")),
    };
    match client.store_account(request).await {
        Ok(response) => match response.error {
            None => ok_msg("Account set successfully"),
            Some(err) => fail(err.to_string()),
        },
        Err(err) => fail(format!("{err:#}")),
    }
}

async fn account_forget() -> Value {
    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return fail(format!("{err:#}")),
    };
    match client.forget_account().await {
        Ok(response) => match response.error {
            None => ok_msg("Account forgotten"),
            Some(err) => fail(err.to_string()),
        },
        Err(err) => fail(format!("{err:#}")),
    }
}

async fn account_rotate_keys() -> Value {
    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return fail(format!("{err:#}")),
    };
    match client.rotate_keys().await {
        Ok(response) => match response.error {
            None => ok_msg("Keys rotated successfully"),
            Some(err) => fail(err.to_string()),
        },
        Err(err) => fail(format!("{err:#}")),
    }
}

//-------------------------------------------------------------------------------
// network / lan / inbound / dns / ad-block
//-------------------------------------------------------------------------------

async fn network_get() -> Value {
    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return json!({ "network": "", "error": format!("{err:#}") }),
    };
    match client.get_info().await {
        Ok(service_info) => json!({ "network": service_info.nym_network.network_name }),
        Err(err) => json!({ "network": "", "error": format!("{err:#}") }),
    }
}

fn valid_network_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

async fn network_set(args: &Value) -> Value {
    let Some(network) = arg_str(args, "network") else {
        return fail("Network name required");
    };
    if !valid_network_name(network) {
        return fail("Invalid network name");
    }
    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return fail(format!("{err:#}")),
    };
    match client.set_network(network.to_owned()).await {
        Ok(_) => ok_msg(format!("Network set to {network}")),
        Err(err) => fail(format!("{err:#}")),
    }
}

async fn lan_get() -> Value {
    // The frontend parses the whole `nym-vpnc lan get` line.
    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return json!({ "policy": format!("{err:#}") }),
    };
    match client.get_config().await {
        Ok(config) => json!({
            "policy": format!(
                "Local network policy: {}",
                if config.allow_lan { "allow" } else { "block" }
            ),
        }),
        Err(err) => json!({ "policy": format!("{err:#}") }),
    }
}

async fn lan_set(args: &Value) -> Value {
    let allow = match arg_str(args, "policy") {
        Some("allow") => true,
        Some("block") => false,
        Some(_) => return fail("Invalid policy (must be allow or block)"),
        None => return fail("Policy required (allow or block)"),
    };
    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return fail(format!("{err:#}")),
    };
    match client.set_allow_lan(allow).await {
        Ok(_) => ok_msg(format!(
            "LAN policy set to {}",
            if allow { "allow" } else { "block" }
        )),
        Err(err) => fail(format!("{err:#}")),
    }
}

fn exemptions_json(exemptions: &[InboundExemption]) -> Vec<Value> {
    exemptions
        .iter()
        .map(|e| {
            let mut obj = serde_json::Map::new();
            obj.insert("proto".into(), json!(e.proto.to_string()));
            obj.insert("dport".into(), json!(e.dport));
            if let Some(label) = &e.label {
                obj.insert("label".into(), json!(label));
            }
            Value::Object(obj)
        })
        .collect()
}

async fn inbound_list() -> Value {
    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(_) => return json!({ "exemptions": [] }),
    };
    match client.get_inbound_exemptions().await {
        Ok(exemptions) => json!({ "exemptions": exemptions_json(&exemptions) }),
        Err(_) => json!({ "exemptions": [] }),
    }
}

fn parse_inbound_args(args: &Value) -> Result<(InboundExemptionProtocol, u16), Value> {
    let proto = match arg_str(args, "proto") {
        Some("tcp") => InboundExemptionProtocol::Tcp,
        Some("udp") => InboundExemptionProtocol::Udp,
        _ => return Err(fail("Invalid protocol (must be tcp or udp)")),
    };
    let dport = args
        .get("dport")
        .and_then(|v| match v {
            Value::Number(n) => n.as_u64(),
            Value::String(s) => s.parse().ok(),
            _ => None,
        })
        .and_then(|v| u16::try_from(v).ok())
        .filter(|v| *v >= 1);
    match dport {
        Some(dport) => Ok((proto, dport)),
        None => Err(fail("Invalid port (must be 1-65535)")),
    }
}

fn valid_label(label: &str) -> bool {
    label.len() <= 64
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" ._/+:()-".contains(&b))
}

async fn inbound_add(args: &Value) -> Value {
    let (proto, dport) = match parse_inbound_args(args) {
        Ok(parsed) => parsed,
        Err(reply) => return reply,
    };
    let label = match arg_str(args, "label") {
        Some(label) if !valid_label(label) => {
            return fail("Invalid label (max 64 chars, safe chars only)");
        }
        other => other.map(str::to_owned),
    };

    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return fail(format!("{err:#}")),
    };
    let mut exemptions = match client.get_inbound_exemptions().await {
        Ok(exemptions) => exemptions,
        Err(err) => return fail(format!("{err:#}")),
    };
    if exemptions.iter().any(|e| e.proto == proto && e.dport == dport) {
        return fail(format!("Exemption {proto}/{dport} already exists"));
    }
    exemptions.push(InboundExemption { proto, dport, label });
    match client.set_inbound_exemptions(exemptions).await {
        Ok(_) => ok_msg(format!("Added {proto}:{dport}")),
        Err(err) => fail(format!("{err:#}")),
    }
}

async fn inbound_del(args: &Value) -> Value {
    let (proto, dport) = match parse_inbound_args(args) {
        Ok(parsed) => parsed,
        Err(reply) => return reply,
    };
    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return fail(format!("{err:#}")),
    };
    let mut exemptions = match client.get_inbound_exemptions().await {
        Ok(exemptions) => exemptions,
        Err(err) => return fail(format!("{err:#}")),
    };
    let before = exemptions.len();
    exemptions.retain(|e| !(e.proto == proto && e.dport == dport));
    if exemptions.len() == before {
        return fail(format!("No matching exemption {proto}/{dport}"));
    }
    match client.set_inbound_exemptions(exemptions).await {
        Ok(_) => ok_msg(format!("Removed {proto}:{dport}")),
        Err(err) => fail(format!("{err:#}")),
    }
}

fn dns_json(config: &VpnServiceConfig) -> Value {
    json!({
        "enabled": config.enable_custom_dns,
        "servers": config
            .custom_dns
            .iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(" "),
    })
}

/// `user_managed` is omitted, not set false, when the daemon cannot answer
/// (too old for the call). Nothing is logged: stdout is the reply channel.
async fn dns_json_with_owner(client: &mut RpcClient, config: &VpnServiceConfig) -> Value {
    let mut out = dns_json(config);
    if let (Some(obj), Ok(owner)) = (out.as_object_mut(), client.get_dns_upstream_owner().await) {
        obj.insert("user_managed".into(), json!(owner == DnsUpstreamOwner::User));
    }
    out
}

async fn dns_get() -> Value {
    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return json!({ "enabled": false, "servers": "", "error": format!("{err:#}") }),
    };
    match client.get_config().await {
        Ok(config) => dns_json_with_owner(&mut client, &config).await,
        Err(err) => json!({ "enabled": false, "servers": "", "error": format!("{err:#}") }),
    }
}

async fn dns_set(args: &Value) -> Value {
    let enabled = arg_flag_present(args, "enabled");
    let servers_arg = args.get("servers").and_then(Value::as_str);

    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return fail(format!("{err:#}")),
    };

    let result: Result<()> = async {
        if let Some(enabled) = enabled {
            client.set_enable_custom_dns(enabled).await?;
        }
        if let Some(servers) = servers_arg {
            // Invalid entries are dropped; an explicitly empty list clears.
            let valid: Vec<std::net::IpAddr> = servers
                .split_whitespace()
                .filter_map(|s| s.parse().ok())
                .collect();
            if !valid.is_empty() {
                client.set_custom_dns(valid).await?;
            } else if servers.trim().is_empty() && enabled.is_some() {
                client.set_custom_dns(vec![]).await?;
            }
        }
        Ok(())
    }
    .await;

    if let Err(err) = result {
        return fail(format!("{err:#}"));
    }
    // The redirect of the mixnet devices' DNS follows the custom servers.
    if split_targets(&split_exclusions()).mixnet.clients.is_empty() {
        return ok_msg("DNS configuration updated");
    }
    let rerendered = split_edit(split_reapply).await;
    if rerendered["success"] == json!(true) {
        ok_msg("DNS configuration updated")
    } else {
        fail(format!(
            "DNS configuration updated, but not the mixnet devices' DNS redirect: {}",
            rerendered["error"].as_str().unwrap_or_default()
        ))
    }
}

async fn ad_block_get() -> Value {
    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return json!({ "enabled": false, "raw": format!("{err:#}") }),
    };
    match client.get_config().await {
        Ok(config) => json!({
            "enabled": config.enable_ad_blocking,
            "raw": format!(
                "Ad-blocking: {}",
                if config.enable_ad_blocking { "enabled" } else { "disabled" }
            ),
        }),
        Err(err) => json!({ "enabled": false, "raw": format!("{err:#}") }),
    }
}

async fn ad_block_set(args: &Value) -> Value {
    let enabled = arg_flag(args, "enabled");
    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return fail(format!("{err:#}")),
    };
    match client.set_enable_ad_blocking(enabled).await {
        Ok(_) => ok_msg(format!(
            "Ad-blocking {}",
            if enabled { "enabled" } else { "disabled" }
        )),
        Err(err) => fail(format!("{err:#}")),
    }
}

//-------------------------------------------------------------------------------
// diagnostic_run
//-------------------------------------------------------------------------------

async fn diagnostic_run(args: &Value) -> Value {
    let gateway = arg_str(args, "gateway")
        .filter(|g| g.bytes().all(|b| b.is_ascii_alphanumeric()))
        .map(str::to_owned);
    let params = DiagnosticRunParams {
        gateway,
        skip_dns: arg_flag(args, "skip_dns"),
        skip_http: arg_flag(args, "skip_http"),
        skip_hybrid_transport: false,
    };

    let mut client = match RpcClient::new().await {
        Ok(client) => client,
        Err(err) => return fail(format!("{err:#}")),
    };
    match client.run_diagnostic(params).await {
        // The report is a JSON string field; the LuCI view parses it itself.
        Ok(report) => match serde_json::to_string_pretty(&report) {
            Ok(text) => json!({ "success": true, "report": text }),
            Err(err) => fail(format!("failed to serialize report: {err}")),
        },
        Err(err) => fail(format!("{err:#}")),
    }
}

//-------------------------------------------------------------------------------
// System reads (uci / init.d / /tmp) — shared by init and their own methods
//-------------------------------------------------------------------------------

fn cmd_stdout(program: &str, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new(program).args(args).output().ok()?;
    Some(String::from_utf8_lossy(&output.stdout).trim_end().to_owned())
}

fn uci_get(key: &str) -> Option<String> {
    cmd_stdout("uci", &["-q", "get", key]).filter(|s| !s.is_empty())
}

fn initd_running(service: &str) -> bool {
    cmd_stdout(&format!("/etc/init.d/{service}"), &["status"])
        .map(|s| s.trim() == "running")
        .unwrap_or(false)
}

/// `enabled` answers through the exit status and prints nothing.
fn initd_enabled(service: &str) -> bool {
    std::process::Command::new(format!("/etc/init.d/{service}"))
        .arg("enabled")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn daemon_status() -> Value {
    let running = initd_running("nym-vpnd");
    json!({
        "status": if running { "running" } else { "stopped" },
        "running": running,
        // Running-but-disabled (a failed upgrade) is invisible until the next reboot.
        "enabled": initd_enabled("nym-vpnd"),
    })
}

/// The base dnsmasq build advertises `no-nftset`, so substring matching on
/// "nftset" is not enough.
fn nftset_supported_in(version_output: &str) -> bool {
    let mut has = false;
    for token in version_output.split_whitespace() {
        match token {
            "no-nftset" => return false,
            "nftset" => has = true,
            _ => {}
        }
    }
    has
}

fn nftset_supported() -> bool {
    cmd_stdout("dnsmasq", &["--version"])
        .map(|out| nftset_supported_in(&out))
        .unwrap_or(false)
}

/// Preserves file order; sections without a `type` are skipped.
fn parse_split_exclusions(uci_show: &str) -> Vec<Value> {
    let mut order: Vec<String> = Vec::new();
    let mut options: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();

    for line in uci_show.lines() {
        let Some(rest) = line.strip_prefix("nym-vpn.") else {
            continue;
        };
        let Some((path, value)) = rest.split_once('=') else {
            continue;
        };
        let value = value.trim_matches('\'').to_owned();
        match path.split_once('.') {
            None => {
                if value == "exclusion" {
                    order.push(path.to_owned());
                }
            }
            Some((sid, opt)) => {
                options
                    .entry(sid.to_owned())
                    .or_default()
                    .insert(opt.to_owned(), value);
            }
        }
    }

    order
        .iter()
        .filter_map(|sid| {
            let opts = options.get(sid)?;
            let section_type = opts.get("type").filter(|t| !t.is_empty())?;
            let mut obj = serde_json::Map::new();
            obj.insert("id".into(), json!(sid));
            obj.insert("type".into(), json!(section_type));
            for key in ["mac", "domain", "label"] {
                if let Some(v) = opts.get(key).filter(|v| !v.is_empty()) {
                    obj.insert(key.into(), json!(v));
                }
            }
            let via = opts.get("via").map(String::as_str);
            obj.insert(
                "via".into(),
                json!(SplitVia::parse(via).map_or(via.unwrap_or_default(), |via| via.as_str())),
            );
            let enabled = opts.get("enabled").map(String::as_str).unwrap_or("1");
            obj.insert("enabled".into(), json!(enabled != "0"));
            Some(Value::Object(obj))
        })
        .collect()
}

fn split_exclusions() -> Vec<Value> {
    cmd_stdout("uci", &["-q", "show", "nym-vpn"])
        .map(|out| parse_split_exclusions(&out))
        .unwrap_or_default()
}

fn split_list() -> Value {
    json!({ "exclusions": split_exclusions() })
}

async fn split_status() -> Value {
    let (killswitch, legacy, dual_tunnel, two_hop) = match RpcClient::new().await {
        Ok(mut client) => match client.get_config().await {
            Ok(config) => (
                display_on_off(config.killswitch).to_owned(),
                display_on_off(config.legacy_split_tunnel).to_owned(),
                display_on_off(config.dual_tunnel).to_owned(),
                display_on_off(config.enable_two_hop).to_owned(),
            ),
            Err(_) => (String::new(), String::new(), String::new(), String::new()),
        },
        Err(_) => (String::new(), String::new(), String::new(), String::new()),
    };
    json!({
        "killswitch": killswitch,
        "legacy_split_tunnel": legacy,
        "dual_tunnel": dual_tunnel,
        "two_hop": two_hop,
        "nftset_supported": nftset_supported(),
    })
}

fn parse_dhcp_leases(leases: &str) -> Vec<Value> {
    leases
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let _ts = fields.next()?;
            let mac = fields.next()?;
            let ip = fields.next().unwrap_or_default();
            let host = fields.next().unwrap_or_default();
            let mut obj = serde_json::Map::new();
            obj.insert("mac".into(), json!(mac));
            obj.insert("ip".into(), json!(ip));
            if !host.is_empty() && host != "*" {
                obj.insert("hostname".into(), json!(host));
            }
            Some(Value::Object(obj))
        })
        .collect()
}

fn clients_list() -> Value {
    let clients = std::fs::read_to_string("/tmp/dhcp.leases")
        .map(|leases| parse_dhcp_leases(&leases))
        .unwrap_or_default();
    json!({ "clients": clients })
}

fn strip_ansi(input: &str) -> String {
    // CSI sequences from tracing's color output; LuCI drops raw 0x1b bytes.
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for f in chars.by_ref() {
                if ('\u{40}'..='\u{7e}').contains(&f) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn logs_get(args: &Value) -> Value {
    let lines = arg_u32(args, "lines").unwrap_or(200).clamp(10, 2000) as usize;

    // logread's `-l N` clips the scan window, not the filtered output, so
    // filter the full buffer with `-e`, then take the last N filtered lines.
    let output = cmd_stdout("logread", &["-e", "nym-vpn"]).unwrap_or_default();
    let filtered: Vec<&str> = output.lines().collect();
    let tail_start = filtered.len().saturating_sub(lines);
    let logs = strip_ansi(&filtered[tail_start..].join("\n"));

    json!({ "success": true, "logs": logs, "lines": lines })
}

//-------------------------------------------------------------------------------
// Split-tunnel exclusions (UCI `exclusion` sections): an nftables table
// marks matching packets with the bypass fwmark 0x14e, which the priority-90
// ip rule routes out the real WAN, or, for `via mixnet`, with 0x14f, which
// the dual tunnel's mixnet side carries and nothing else does. See
// docs/guide/split-tunneling.md and docs/guide/dual-tunnel.md.
//-------------------------------------------------------------------------------

/// A table of our own, not part of `inet fw4`: `fw4 restart` deletes that
/// one, and with it the addresses dnsmasq has put into the domain sets, so a
/// mixnet domain would take the default route until clients resolve it again.
const SPLIT_TABLE: &str = "nym_split";
/// fw4 loads every file here after its own table.
const SPLIT_NFT: &str = "/usr/share/nftables.d/ruleset-post/30-nym-split.nft";
/// The rules' place up to 1.36: inside `inet fw4`.
const SPLIT_NFT_FW4: &str = "/etc/nftables.d/30-nym-split.nft";
const SPLIT_MARK: &str = "0x14e";
const MIXNET_MARK: &str = "0x14f";

/// Where an exclusion's traffic goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SplitVia {
    /// Out the real WAN, past the VPN.
    Wan,
    /// Through the dual tunnel's mixnet side.
    Mixnet,
}

impl SplitVia {
    /// A section without the option predates it: a carve-out.
    fn parse(via: Option<&str>) -> Option<Self> {
        match via {
            None | Some("wan") => Some(Self::Wan),
            Some("mixnet") => Some(Self::Mixnet),
            Some(_) => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Wan => "wan",
            Self::Mixnet => "mixnet",
        }
    }

    fn mark(self) -> &'static str {
        match self {
            Self::Wan => SPLIT_MARK,
            Self::Mixnet => MIXNET_MARK,
        }
    }
}

/// Where router-addressed DNS from mixnet devices goes instead: through
/// the mixnet, like the rest of their traffic, to a public resolver. The
/// configured custom servers when one is public, else Quad9, the daemon's
/// first default. A local resolver (dnscrypt on 127.0.0.1, a LAN Pi-hole)
/// cannot be reached through the mixnet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MixnetDns {
    v4: std::net::Ipv4Addr,
    v6: std::net::Ipv6Addr,
}

impl Default for MixnetDns {
    fn default() -> Self {
        Self {
            v4: std::net::Ipv4Addr::new(9, 9, 9, 9),
            v6: std::net::Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0, 0xfe),
        }
    }
}

impl MixnetDns {
    fn from_config(config: Option<&VpnServiceConfig>) -> Self {
        let mut dns = Self::default();
        let Some(config) = config.filter(|config| config.enable_custom_dns) else {
            return dns;
        };
        let public = || config.custom_dns.iter().filter(|ip| is_public_ip(ip));
        if let Some(std::net::IpAddr::V4(v4)) = public().find(|ip| ip.is_ipv4()) {
            dns.v4 = *v4;
        }
        if let Some(std::net::IpAddr::V6(v6)) = public().find(|ip| ip.is_ipv6()) {
            dns.v6 = *v6;
        }
        dns
    }

    /// What a rendered table redirects to, for a render without the daemon
    /// to ask.
    fn from_rendered(nft: &str) -> Self {
        let target = |verdict: &str| {
            let (_, rest) = nft.split_once(verdict)?;
            rest.split_whitespace().next()
        };
        let default = Self::default();
        Self {
            v4: target("dnat ip to ")
                .and_then(|ip| ip.parse().ok())
                .unwrap_or(default.v4),
            v6: target("dnat ip6 to ")
                .and_then(|ip| ip.parse().ok())
                .unwrap_or(default.v6),
        }
    }
}

fn is_public_ip(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let shared = v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64;
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || shared)
        }
        std::net::IpAddr::V6(v6) => {
            let unique_local = (v6.segments()[0] & 0xfe00) == 0xfc00;
            let link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
            !(v6.is_loopback() || v6.is_unspecified() || unique_local || link_local)
        }
    }
}

/// Where nym-vpnd repoints dnsmasq's `resolvfile` (nym-dns, OpenWrt dnsmasq
/// backend). The daemon stages that with `uci set` and never commits it, so
/// dnsmasq falls back to the stock resolv file on a boot without the daemon.
const NYM_RESOLV_FILE: &str = "/tmp/resolv.conf.d/nym-resolv.conf";

/// The `uci` CLI, behind a trait so the commit sequence can be tested.
trait Uci {
    /// Runs `uci <args>`: stdout on success, the error text otherwise.
    fn run(&mut self, args: &[&str]) -> Result<String, String>;
}

struct SystemUci;

impl Uci for SystemUci {
    fn run(&mut self, args: &[&str]) -> Result<String, String> {
        let output = std::process::Command::new("uci")
            .args(args)
            .output()
            .map_err(|err| format!("uci {}: {err}", args.join(" ")))?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            Err(format!(
                "uci {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    }
}

/// Sections whose staged `resolvfile` is the daemon's repoint, from
/// `uci changes dhcp` lines like `dhcp.cfg01411c.resolvfile='<path>'`.
fn staged_nym_resolvfile_sections(changes: &str) -> Vec<String> {
    let value = format!("'{NYM_RESOLV_FILE}'");
    let mut sections: Vec<String> = Vec::new();
    for line in changes.lines() {
        let Some((key, staged)) = line.trim().split_once('=') else {
            continue;
        };
        let section = key
            .strip_prefix("dhcp.")
            .and_then(|rest| rest.strip_suffix(".resolvfile"));
        if let Some(section) = section.filter(|s| !s.is_empty() && !s.contains('.'))
            && staged == value
            && !sections.iter().any(|s| s == section)
        {
            sections.push(section.to_owned());
        }
    }
    sections
}

/// `uci commit dhcp` without persisting the daemon's staged `resolvfile`
/// repoint: a committed one points dnsmasq at a file that only exists while
/// nym-vpnd runs, so LAN DNS dies on a boot without it. uci cannot commit
/// part of a package, so the repoint is reverted for the commit and staged
/// again afterwards. Keep in step with nym-dns's
/// `commit_dhcp_keeping_repoint`, the daemon's copy; nothing serialises this
/// bridge's dhcp commits against the daemon's.
fn commit_dhcp(uci: &mut impl Uci) -> Result<(), String> {
    let sections = staged_nym_resolvfile_sections(&uci.run(&["changes", "dhcp"])?);
    for section in &sections {
        let _ = uci.run(&["revert", &format!("dhcp.{section}.resolvfile")]);
    }
    // A revert can fail without saying so; commit only once the repoint is
    // really gone from the staged changes.
    let mut result = if sections.is_empty() {
        Ok(())
    } else {
        match uci.run(&["changes", "dhcp"]) {
            Ok(changes) if staged_nym_resolvfile_sections(&changes).is_empty() => Ok(()),
            Ok(_) => Err(
                "resolvfile repoint still staged after revert; dhcp left uncommitted".to_owned(),
            ),
            Err(err) => Err(err),
        }
    };
    if result.is_ok() {
        result = uci.run(&["commit", "dhcp"]).map(drop);
    }
    // Staged again even when the commit failed: the revert may have dropped it.
    for section in &sections {
        let restaged = uci.run(&[
            "set",
            &format!("dhcp.{section}.resolvfile={NYM_RESOLV_FILE}"),
        ]);
        if let Err(err) = restaged
            && result.is_ok()
        {
            result = Err(err);
        }
    }
    result
}

fn initd_run(service: &str, action: &str) {
    let _ = std::process::Command::new(format!("/etc/init.d/{service}"))
        .arg(action)
        .output();
}

/// To syslog, where the LuCI log card (`logread -e nym-vpn`) shows it: rpcd
/// sends a plugin's stderr nowhere.
fn log_warn(message: &str) {
    let _ = std::process::Command::new("logger")
        .args(["-t", "nym-vpn-rpcd", "-p", "daemon.warn", message])
        .output();
}

/// Colon-separated EUI-48, normalised to lowercase.
fn valid_mac(mac: &str) -> Option<String> {
    let parts: Vec<&str> = mac.split(':').collect();
    if parts.len() != 6
        || parts
            .iter()
            .any(|p| p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(mac.to_ascii_lowercase())
}

/// RFC-1035-ish hostname: dotted alphanumeric/hyphen labels, max 253, at
/// least two labels, alpha-only TLD of 2+ chars. Normalised to lowercase.
fn valid_domain(domain: &str) -> Option<String> {
    if domain.is_empty() || domain.len() > 253 {
        return None;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    let (tld, hosts) = labels.split_last()?;
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    for label in hosts {
        let bytes = label.as_bytes();
        if bytes.is_empty()
            || !bytes[0].is_ascii_alphanumeric()
            || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
            || !bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return None;
        }
    }
    Some(domain.to_ascii_lowercase())
}

/// Content-keyed section names: anonymous `cfgXXXX` ids are renumbered by
/// libuci on commit. Domains are md5-hashed to fit UCI's `[A-Za-z0-9_]`;
/// md5sum is shelled out so existing section names survive upgrades.
fn split_section_name(kind: &str, mac: &str, domain: &str) -> Option<String> {
    match kind {
        "client" => Some(format!("cli_{}", mac.replace(':', "").to_ascii_lowercase())),
        "domain" => {
            let mut child = std::process::Command::new("md5sum")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .ok()?;
            use std::io::Write;
            child.stdin.take()?.write_all(domain.as_bytes()).ok()?;
            let output = child.wait_with_output().ok()?;
            let hash = String::from_utf8_lossy(&output.stdout);
            let hex: String = hash.chars().take(16).collect();
            (hex.len() == 16).then(|| format!("dom_{hex}"))
        }
        _ => None,
    }
}

/// A domain route's names: its dhcp `ipset` section and the two nft sets
/// dnsmasq fills with the domain's addresses. One pair of sets per domain, so
/// that dropping a domain leaves the addresses of the others alone, and
/// whichever the route, so that switching it keeps them too.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DomainSets {
    section: String,
    v4: String,
    v6: String,
}

/// The `ipset` sections this bridge owns start with it.
const DOMAIN_PREFIX: &str = "nym_dom_";

impl DomainSets {
    fn new(domain: &str) -> Result<Self, String> {
        let id = split_section_name("domain", "", domain)
            .and_then(|name| name.strip_prefix("dom_").map(str::to_owned))
            .ok_or_else(|| format!("{domain}: no set name (md5sum failed)"))?;
        let section = format!("{DOMAIN_PREFIX}{id}");
        Ok(Self {
            // OpenWrt's dnsmasq init reads the family off the last character.
            v4: format!("{section}_4"),
            v6: format!("{section}_6"),
            section,
        })
    }
}

fn render_split_nft(targets: &SplitTargets, mixnet_dns: MixnetDns) -> Result<String, String> {
    let mut sets = String::new();
    let mut marks = String::new();
    let mut declared: Vec<String> = Vec::new();
    // The last mark set wins: mixnet routes come last, so a device or a
    // domain on both lists stays private.
    for via in [SplitVia::Wan, SplitVia::Mixnet] {
        let routes = targets.of(via);
        let mark = via.mark();
        for mac in &routes.clients {
            marks.push_str(&format!("\t\tether saddr {mac} meta mark set {mark}\n"));
        }
        for domain in &routes.domains {
            let DomainSets { section, v4, v6 } = DomainSets::new(domain)?;
            if !declared.contains(&section) {
                // Plain sets (dnsmasq adds individual host addresses as it
                // resolves).
                sets.push_str(&format!(
                    "\t# {domain}\n\tset {v4} {{\n\t\ttype ipv4_addr\n\t}}\n\tset {v6} \
                     {{\n\t\ttype ipv6_addr\n\t}}\n"
                ));
                declared.push(section);
            }
            marks.push_str(&format!("\t\tip daddr @{v4} meta mark set {mark}\n"));
            marks.push_str(&format!("\t\tip6 daddr @{v6} meta mark set {mark}\n"));
        }
    }

    let mut dns = String::new();
    if !targets.mixnet.clients.is_empty() {
        // Their DNS to the router goes through the mixnet too: the mark set
        // above routes the rewritten packet there.
        let macs = targets.mixnet.clients.join(", ");
        let to_router = "fib daddr type local meta l4proto { tcp, udp } th dport 53";
        for (family, verdict) in [
            ("ipv4", format!("dnat ip to {}", mixnet_dns.v4)),
            ("ipv6", format!("dnat ip6 to {}", mixnet_dns.v6)),
        ] {
            dns.push_str(&format!(
                "\t\tether saddr {{ {macs} }} meta nfproto {family} {to_router} {verdict}\n"
            ));
        }
    }

    // Loading it again replaces the rules and keeps the sets' elements. Both
    // chains are always there, so neither outlives its last rule.
    Ok(format!(
        "# Managed by luci-app-nym-vpn — do not edit by hand.\n\
         # Marks split-tunnel carve-outs with fwmark {SPLIT_MARK} (priority-90\n\
         # ip rule routes them out the real WAN) and mixnet routes with {MIXNET_MARK}\n\
         # (the dual tunnel's mixnet side; unreachable while it is down).\n\
         table inet {SPLIT_TABLE}\n\
         flush table inet {SPLIT_TABLE}\n\
         table inet {SPLIT_TABLE} {{\n\
         {sets}\
         \tchain nym_split {{\n\
         \t\ttype filter hook prerouting priority mangle - 1; policy accept;\n\
         {marks}\
         \t}}\n\
         \tchain nym_mixnet_dns {{\n\
         \t\ttype nat hook prerouting priority dstnat - 1; policy accept;\n\
         {dns}\
         \t}}\n\
         }}\n"
    ))
}

#[derive(Debug, Default, PartialEq, Eq)]
struct SplitRoutes {
    clients: Vec<String>,
    domains: Vec<String>,
}

impl SplitRoutes {
    fn is_empty(&self) -> bool {
        self.clients.is_empty() && self.domains.is_empty()
    }
}

#[derive(Debug, Default)]
struct SplitTargets {
    /// Carve-outs, out the real WAN.
    bypass: SplitRoutes,
    /// Through the dual tunnel's mixnet side.
    mixnet: SplitRoutes,
    /// One line per skipped entry, for the log.
    skipped: Vec<String>,
}

impl SplitTargets {
    fn of(&self, via: SplitVia) -> &SplitRoutes {
        match via {
            SplitVia::Wan => &self.bypass,
            SplitVia::Mixnet => &self.mixnet,
        }
    }

    fn of_mut(&mut self, via: SplitVia) -> &mut SplitRoutes {
        match via {
            SplitVia::Wan => &mut self.bypass,
            SplitVia::Mixnet => &mut self.mixnet,
        }
    }

    fn is_empty(&self) -> bool {
        self.bypass.is_empty() && self.mixnet.is_empty()
    }
}

/// The enabled exclusions' MACs and domains, validated again here and not
/// only in split_add: UCI is writable outside this bridge (`uci set`, a
/// restored backup), the MACs land in an nft file fw4 includes on every
/// load, and the domains in a dnsmasq `--nftset` line.
fn split_targets(exclusions: &[Value]) -> SplitTargets {
    let mut targets = SplitTargets::default();
    for excl in exclusions {
        if excl["enabled"] != json!(true) {
            continue;
        }
        let id = excl["id"].as_str().unwrap_or_default();
        let Some(via) = SplitVia::parse(excl["via"].as_str()) else {
            targets.skipped.push(format!(
                "split exclusion {id}: skipping unknown route {:?}",
                excl["via"]
            ));
            continue;
        };
        match excl["type"].as_str() {
            Some("client") => {
                let raw = excl["mac"].as_str().unwrap_or_default();
                match valid_mac(raw) {
                    Some(mac) => targets.of_mut(via).clients.push(mac),
                    None => targets.skipped.push(format!(
                        "split exclusion {id}: skipping invalid MAC {raw:?}"
                    )),
                }
            }
            Some("domain") => {
                let raw = excl["domain"].as_str().unwrap_or_default();
                match valid_domain(raw) {
                    Some(domain) => targets.of_mut(via).domains.push(domain),
                    None => targets.skipped.push(format!(
                        "split exclusion {id}: skipping invalid domain {raw:?}"
                    )),
                }
            }
            _ => {}
        }
    }
    targets
}

/// Temp file + rename, so a firewall reload never includes a half-written
/// file. The temp name is per process and outside fw4's `*.nft` include glob.
/// A file that already says so is left alone: this runs on every start.
fn write_split_nft(content: &str) -> std::io::Result<()> {
    use std::io::Write;
    if std::fs::read_to_string(SPLIT_NFT).is_ok_and(|current| current == content) {
        return Ok(());
    }
    if let Some(dir) = std::path::Path::new(SPLIT_NFT).parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = format!("{SPLIT_NFT}.{}.tmp", std::process::id());
    let written = std::fs::File::create(&tmp).and_then(|mut file| {
        file.write_all(content.as_bytes())?;
        file.sync_all()
    });
    let result = written.and_then(|()| std::fs::rename(&tmp, SPLIT_NFT));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Ok(false) when there was no such file.
fn remove_file(path: &str) -> Result<bool, String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!("remove {path}: {err}")),
    }
}

const SPLIT_LOCK: &str = "/var/lock/nym-vpn-split.lock";

/// rpcd runs one bridge process per call, so two split edits can overlap:
/// interleaved, they leave a stale nft file or a dual tunnel switched the
/// wrong way, or one's dhcp commit lands in the other's revert/re-stage
/// window and persists the repoint. The flock goes with the process, also
/// when rpcd kills it at its timeout.
fn split_lock() -> Option<std::fs::File> {
    match lock_file(std::path::Path::new(SPLIT_LOCK)) {
        Ok(file) => Some(file),
        Err(err) => {
            // Unserialised, as before, rather than refusing every edit.
            log_warn(&format!("split exclusions: lock {SPLIT_LOCK}: {err}"));
            None
        }
    }
}

/// Runs a split edit under the lock, then switches the daemon's dual tunnel
/// to match the list: on while an enabled entry is routed via the mixnet.
async fn split_edit(edit: impl FnOnce(MixnetDns) -> Value) -> Value {
    let _lock = split_lock();
    let mut client = RpcClient::new().await.ok();
    let config = match client.as_mut() {
        Some(client) => client.get_config().await.ok(),
        None => None,
    };
    let mut reply = edit(MixnetDns::from_config(config.as_ref()));
    if reply["success"] != json!(true) && reply["saved"] != json!(true) {
        return reply;
    }

    let wanted = !split_targets(&split_exclusions()).mixnet.is_empty();
    let switched = match (client.as_mut(), config) {
        (Some(client), Some(config)) if config.dual_tunnel != wanted => client
            .set_dual_tunnel(wanted)
            .await
            .map_err(|err| format!("dual tunnel not switched: {err:#}")),
        (Some(_), Some(_)) => Ok(()),
        // Nothing to switch on; a stale "on" is fixed by the next edit.
        _ if !wanted => Ok(()),
        _ => Err("nym-vpnd is not reachable; the dual tunnel is not switched on".to_owned()),
    };
    if let Err(err) = switched {
        let id = reply["id"].clone();
        reply = split_not_applied(&err);
        if !id.is_null() {
            reply["id"] = id;
        }
    }
    reply
}

/// The `split_edit` that changes nothing in the list.
fn split_reapply(mixnet_dns: MixnetDns) -> Value {
    match regen_split(mixnet_dns) {
        Ok(()) => json!({ "success": true }),
        Err(err) => split_not_applied(&err),
    }
}

/// Before the daemon starts: the table and the dhcp sections can be missing
/// or stale (a reinstall, a restored backup, an update that renders them
/// differently), and a mixnet route without its rule takes the fast tunnel.
fn split_sync_offline() {
    let _lock = split_lock();
    let rendered = std::fs::read_to_string(SPLIT_NFT)
        .or_else(|_| std::fs::read_to_string(SPLIT_NFT_FW4))
        .unwrap_or_default();
    if let Err(err) = regen_split(MixnetDns::from_rendered(&rendered)) {
        log_warn(&format!("split exclusions: {err}"));
    }
}

/// How long the daemon may take to answer after its start.
const SYNC_WAIT: Duration = Duration::from_secs(30);

/// Once the daemon answers: the parts that hang on its settings, the DNS
/// redirect of the mixnet devices and the dual tunnel. Without a mixnet route
/// there are none, and the dual tunnel may be on for hand-made rules.
async fn split_sync_daemon() {
    if split_targets(&split_exclusions()).mixnet.is_empty() {
        return;
    }
    let started = std::time::Instant::now();
    loop {
        if let Ok(mut client) = RpcClient::new().await
            && client.get_config().await.is_ok()
        {
            // Logs its own failure.
            split_edit(split_reapply).await;
            return;
        }
        if started.elapsed() >= SYNC_WAIT {
            log_warn("split exclusions: nym-vpnd does not answer; its settings were not checked");
            return;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Opens `path` and holds an exclusive flock on it until the file is dropped.
fn lock_file(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::fd::AsRawFd;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)?;
    loop {
        // SAFETY: the fd belongs to `file`, which is open for the whole call.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(file);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Idempotent; an empty list tears everything down.
fn regen_split(mixnet_dns: MixnetDns) -> Result<(), String> {
    let targets = split_targets(&split_exclusions());
    for line in &targets.skipped {
        log_warn(line);
    }

    let mut errors: Vec<String> = Vec::new();
    let sections = if nftset_supported() {
        domain_sections(&targets)
    } else {
        Ok(Vec::new())
    };
    let dhcp_changed = match sections.and_then(|wanted| sync_ipsets(&mut SystemUci, &wanted)) {
        Ok(changed) => changed,
        Err(err) => {
            errors.push(err);
            false
        }
    };

    let table = if targets.is_empty() {
        errors.extend(remove_file(SPLIT_NFT).err());
        None
    } else {
        match render_split_nft(&targets, mixnet_dns) {
            Ok(content) => {
                // Loaded all the same: a full flash must not cost the routes.
                let written = write_split_nft(&content);
                errors.extend(written.err().map(|err| format!("write {SPLIT_NFT}: {err}")));
                Some(content)
            }
            Err(err) => {
                // The table in place stays; better than none.
                errors.push(err);
                return Err(errors.join("; "));
            }
        }
    };

    errors.extend(apply_split(&mut SystemApply, table.as_deref(), dhcp_changed).err());
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// The system steps that apply a split edit, behind a trait so their order
/// can be tested.
trait SplitApply {
    /// Loads the rendered table; None deletes it.
    fn load_table(&mut self, content: Option<&str>) -> Result<(), String>;
    /// Drops the rules an earlier version kept inside `inet fw4`, if any.
    fn drop_fw4_rules(&mut self) -> Result<(), String>;
    fn reload_dnsmasq(&mut self) -> Result<(), String>;
    /// Deletes the sets of domains that left the list.
    fn delete_stale_sets(&mut self, content: &str) -> Result<(), String>;
}

struct SystemApply;

impl SplitApply for SystemApply {
    fn load_table(&mut self, content: Option<&str>) -> Result<(), String> {
        match content {
            Some(content) => nft_load(content),
            None => nft_delete(&["table", "inet", SPLIT_TABLE]),
        }
    }

    fn drop_fw4_rules(&mut self) -> Result<(), String> {
        if remove_file(SPLIT_NFT_FW4)? {
            reload_firewall()
        } else {
            Ok(())
        }
    }

    fn reload_dnsmasq(&mut self) -> Result<(), String> {
        initd_run_checked("dnsmasq", "reload")
    }

    fn delete_stale_sets(&mut self, content: &str) -> Result<(), String> {
        let loaded =
            cmd_stdout("nft", &["-t", "list", "table", "inet", SPLIT_TABLE]).unwrap_or_default();
        let wanted = nft_set_names(content);
        let mut errors: Vec<String> = Vec::new();
        for set in nft_set_names(&loaded) {
            if !wanted.contains(&set) {
                errors.extend(nft_delete(&["set", "inet", SPLIT_TABLE, set]).err());
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

/// `nft -f` with the ruleset on stdin: one transaction.
fn nft_load(content: &str) -> Result<(), String> {
    use std::io::Write;
    let what = format!("nft -f (table inet {SPLIT_TABLE})");
    let mut child = std::process::Command::new("nft")
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|err| format!("{what}: {err}"))?;
    // Dropped after the write, which ends nft's input. A failed write shows in
    // nft's own exit status.
    let written = child
        .stdin
        .take()
        .map(|mut stdin| stdin.write_all(content.as_bytes()));
    let output = child
        .wait_with_output()
        .map_err(|err| format!("{what}: {err}"))?;
    if !output.status.success() {
        return Err(command_error(&what, &output));
    }
    match written {
        Some(Err(err)) => Err(format!("{what}: {err}")),
        _ => Ok(()),
    }
}

/// Fine when there is nothing to delete, nft itself included.
fn nft_delete(object: &[&str]) -> Result<(), String> {
    let what = format!("nft delete {}", object.join(" "));
    match std::process::Command::new("nft")
        .arg("delete")
        .args(object)
        .output()
    {
        Ok(output) if output.status.success() => Ok(()),
        Ok(output)
            if String::from_utf8_lossy(&output.stderr).contains("No such file or directory") =>
        {
            Ok(())
        }
        Ok(output) => Err(command_error(&what, &output)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("{what}: {err}")),
    }
}

/// The sets a ruleset text declares.
fn nft_set_names(ruleset: &str) -> Vec<&str> {
    ruleset
        .lines()
        .filter_map(|line| line.trim().strip_prefix("set ")?.strip_suffix(" {"))
        .collect()
}

/// Runs every step even after an earlier one failed: dhcp is already
/// committed, and a later edit compares against committed UCI, so a dnsmasq
/// reload skipped here would never be retried. The errors are combined.
fn apply_split(
    sys: &mut impl SplitApply,
    table: Option<&str>,
    dhcp_changed: bool,
) -> Result<(), String> {
    // The table first: the sets exist before dnsmasq references them, and the
    // old rules mark until the new ones do.
    let mut errors: Vec<String> = sys.load_table(table).err().into_iter().collect();
    errors.extend(sys.drop_fw4_rules().err());
    if dhcp_changed {
        errors.extend(sys.reload_dnsmasq().err());
    }
    if let Some(content) = table {
        errors.extend(sys.delete_stale_sets(content).err());
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// A dhcp `ipset` section: OpenWrt's dnsmasq turns it into an --nftset
/// directive that puts the addresses of `domain` and its subdomains into the
/// sets in `names`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct IpsetSection {
    section: String,
    names: Vec<String>,
    domain: String,
}

/// One section per listed domain. dnsmasq only follows the longest match, so
/// a subdomain fills the sets of its listed parents too: when it leaves the
/// list, the parent's rule already knows its addresses.
fn domain_sections(targets: &SplitTargets) -> Result<Vec<IpsetSection>, String> {
    let mut sections: Vec<IpsetSection> = Vec::new();
    for via in [SplitVia::Wan, SplitVia::Mixnet] {
        let domains = &targets.of(via).domains;
        for domain in domains {
            let mut names = Vec::new();
            for parent in domains {
                if parent == domain || domain.ends_with(&format!(".{parent}")) {
                    let sets = DomainSets::new(parent)?;
                    names.extend([sets.v4, sets.v6]);
                }
            }
            let section = DomainSets::new(domain)?.section;
            match sections.iter_mut().find(|s| s.section == section) {
                // On both lists: one section fills the sets of both.
                Some(existing) => {
                    names.retain(|name| !existing.names.contains(name));
                    existing.names.extend(names);
                }
                None => sections.push(IpsetSection {
                    section,
                    names,
                    domain: domain.clone(),
                }),
            }
        }
    }
    Ok(sections)
}

/// The `ipset` sections in `uci show dhcp` that are ours: one per domain, and
/// the two shared ones of earlier versions. One whose contents are not what
/// this bridge writes comes back without names, and matches nothing.
fn our_ipset_sections(uci_show: &str) -> Vec<IpsetSection> {
    let ours = |section: &str| {
        section.starts_with(DOMAIN_PREFIX)
            || ["nym_split_ipset", "nym_mixnet_ipset"].contains(&section)
    };
    let mut sections: Vec<IpsetSection> = Vec::new();
    let mut foreign_table: Vec<String> = Vec::new();
    for line in uci_show.lines() {
        let Some((path, value)) = line
            .strip_prefix("dhcp.")
            .and_then(|line| line.split_once('='))
        else {
            continue;
        };
        // Lists print as 'a' 'b'.
        let values: Vec<String> = value
            .split_whitespace()
            .map(|v| v.trim_matches('\'').to_owned())
            .collect();
        match path.split_once('.') {
            None if ours(path) => sections.push(IpsetSection {
                section: path.to_owned(),
                names: Vec::new(),
                domain: String::new(),
            }),
            None => {}
            Some((sid, option)) => {
                let Some(section) = sections.iter_mut().find(|s| s.section == sid) else {
                    continue;
                };
                match option {
                    "name" => section.names = values,
                    "domain" => section.domain = values.join(" "),
                    "table" if values != [SPLIT_TABLE] => foreign_table.push(sid.to_owned()),
                    _ => {}
                }
            }
        }
    }
    for section in &mut sections {
        if foreign_table.contains(&section.section) {
            section.names.clear();
        }
    }
    sections
}

/// Brings our dhcp `ipset` sections to `wanted` and says whether that changed
/// anything; sections that already match are left alone.
fn sync_ipsets(uci: &mut impl Uci, wanted: &[IpsetSection]) -> Result<bool, String> {
    let current = match uci.run(&["show", "dhcp"]) {
        Ok(shown) => our_ipset_sections(&shown),
        // An access point without dnsmasq has no dhcp config; device routes
        // need none.
        Err(_) if wanted.is_empty() => return Ok(false),
        Err(err) => return Err(err),
    };
    let stale: Vec<&IpsetSection> = current.iter().filter(|s| !wanted.contains(s)).collect();
    let missing: Vec<&IpsetSection> = wanted.iter().filter(|s| !current.contains(s)).collect();
    if stale.is_empty() && missing.is_empty() {
        return Ok(false);
    }
    let staged = stage_ipsets(uci, &stale, &missing).and_then(|()| commit_dhcp(uci));
    if let Err(err) = staged {
        // Drop what is half-staged so a later dhcp commit cannot pick it up.
        for section in stale.iter().chain(&missing) {
            let _ = uci.run(&["revert", &format!("dhcp.{}", section.section)]);
        }
        return Err(err);
    }
    Ok(true)
}

fn stage_ipsets(
    uci: &mut impl Uci,
    stale: &[&IpsetSection],
    missing: &[&IpsetSection],
) -> Result<(), String> {
    for section in stale {
        uci.run(&["delete", &format!("dhcp.{}", section.section)])?;
    }
    for IpsetSection {
        section,
        names,
        domain,
    } in missing
    {
        let section = format!("dhcp.{section}");
        uci.run(&["set", &format!("{section}=ipset")])?;
        for name in names {
            uci.run(&["add_list", &format!("{section}.name={name}")])?;
        }
        uci.run(&["add_list", &format!("{section}.domain={domain}")])?;
        uci.run(&["set", &format!("{section}.table={SPLIT_TABLE}")])?;
        uci.run(&["set", &format!("{section}.table_family=inet")])?;
    }
    Ok(())
}

/// `what: stderr`, or the exit status when the command printed nothing.
fn command_error(what: &str, output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.trim().is_empty() {
        format!("{what}: {}", output.status)
    } else {
        format!("{what}: {}", stderr.trim())
    }
}

fn initd_run_checked(service: &str, action: &str) -> Result<(), String> {
    let what = format!("/etc/init.d/{service} {action}");
    let output = std::process::Command::new(format!("/etc/init.d/{service}"))
        .arg(action)
        .output()
        .map_err(|err| format!("{what}: {err}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(command_error(&what, &output))
    }
}

/// `fw4 reload`, or the firewall init script where fw4 is missing or failed.
fn reload_firewall() -> Result<(), String> {
    let fw4 = std::process::Command::new("fw4").arg("reload").output();
    if fw4.as_ref().is_ok_and(|output| output.status.success()) {
        return Ok(());
    }
    initd_run_checked("firewall", "reload")
}

/// Runs one exclusion's `uci` edits and commits nym-vpn. A failure drops
/// what was staged for the section, so a later commit cannot pick it up.
fn commit_split_section(
    uci: &mut impl Uci,
    sid: &str,
    edits: &[Vec<String>],
) -> Result<(), String> {
    let result = edits
        .iter()
        .try_for_each(|edit| {
            let args: Vec<&str> = edit.iter().map(String::as_str).collect();
            uci.run(&args).map(drop)
        })
        .and_then(|()| uci.run(&["commit", "nym-vpn"]).map(drop));
    if result.is_err() {
        let _ = uci.run(&["revert", &format!("nym-vpn.{sid}")]);
    }
    result
}

/// The edit is committed but the firewall or dnsmasq did not take it. Not a
/// success, but `saved` tells the page the stored list did change.
fn split_not_applied(err: &str) -> Value {
    log_warn(&format!("split exclusions: {err}"));
    json!({ "success": false, "saved": true, "error": format!("Saved, but not applied: {err}") })
}

fn split_dup_exists(field: &str, value: &str) -> bool {
    split_exclusions()
        .iter()
        .any(|excl| excl[field].as_str() == Some(value))
}

/// `via` as a split method argument; absent is a carve-out.
fn arg_via(args: &Value) -> Result<SplitVia, Value> {
    match args.get("via") {
        None | Some(Value::Null) => Ok(SplitVia::Wan),
        Some(Value::String(via)) => {
            SplitVia::parse(Some(via)).ok_or_else(|| fail("Invalid route (must be wan or mixnet)"))
        }
        Some(_) => Err(fail("Invalid route (must be wan or mixnet)")),
    }
}

fn split_add(args: &Value, mixnet_dns: MixnetDns) -> Value {
    let label = match arg_str(args, "label") {
        Some(label) if !valid_label(label) => {
            return fail("Invalid label (max 64 chars, safe chars only)");
        }
        other => other.map(str::to_owned),
    };
    let via = match arg_via(args) {
        Ok(via) => via,
        Err(reply) => return reply,
    };

    let (kind, mac, domain) = match arg_str(args, "type") {
        Some("client") => {
            let Some(mac) = arg_str(args, "mac").and_then(valid_mac) else {
                return fail("Invalid MAC address");
            };
            if split_dup_exists("mac", &mac) {
                return fail(format!("{mac} is already in the list"));
            }
            ("client", mac, String::new())
        }
        Some("domain") => {
            let Some(domain) = arg_str(args, "domain").and_then(valid_domain) else {
                return fail("Invalid domain");
            };
            if split_dup_exists("domain", &domain) {
                return fail(format!("{domain} is already in the list"));
            }
            ("domain", String::new(), domain)
        }
        _ => return fail("Invalid type (must be client or domain)"),
    };

    // Ensure the package file exists so `uci set` has somewhere to append.
    if !std::path::Path::new("/etc/config/nym-vpn").exists()
        && let Err(err) = std::fs::write("/etc/config/nym-vpn", "")
    {
        return fail(format!(
            "Failed to save exclusion: /etc/config/nym-vpn: {err}"
        ));
    }
    let Some(sid) = split_section_name(kind, &mac, &domain) else {
        return fail("Failed to create exclusion");
    };
    let set = |option: String| vec!["set".to_owned(), option];
    let mut edits = vec![
        set(format!("nym-vpn.{sid}=exclusion")),
        set(format!("nym-vpn.{sid}.type={kind}")),
    ];
    if kind == "client" {
        edits.push(set(format!("nym-vpn.{sid}.mac={mac}")));
    } else {
        edits.push(set(format!("nym-vpn.{sid}.domain={domain}")));
    }
    if let Some(label) = &label {
        edits.push(set(format!("nym-vpn.{sid}.label={label}")));
    }
    edits.push(set(format!("nym-vpn.{sid}.via={}", via.as_str())));
    edits.push(set(format!("nym-vpn.{sid}.enabled=1")));
    if let Err(err) = commit_split_section(&mut SystemUci, &sid, &edits) {
        return fail(format!("Failed to save exclusion: {err}"));
    }

    let mut reply = match regen_split(mixnet_dns) {
        Ok(()) => json!({ "success": true, "message": "Added exclusion" }),
        Err(err) => split_not_applied(&err),
    };
    reply["id"] = json!(sid);
    reply
}

fn valid_section_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn split_section_exists(id: &str) -> bool {
    uci_get(&format!("nym-vpn.{id}")).as_deref() == Some("exclusion")
}

fn split_del(args: &Value, mixnet_dns: MixnetDns) -> Value {
    let Some(id) = arg_str(args, "id").filter(|id| valid_section_id(id)) else {
        return fail("Invalid id");
    };
    if !split_section_exists(id) {
        return fail("No such exclusion");
    }
    let edits = [vec!["delete".to_owned(), format!("nym-vpn.{id}")]];
    if let Err(err) = commit_split_section(&mut SystemUci, id, &edits) {
        return fail(format!("Failed to remove exclusion: {err}"));
    }
    match regen_split(mixnet_dns) {
        Ok(()) => json!({ "success": true, "message": "Removed exclusion" }),
        Err(err) => split_not_applied(&err),
    }
}

fn split_set_enabled(args: &Value, mixnet_dns: MixnetDns) -> Value {
    let Some(id) = arg_str(args, "id").filter(|id| valid_section_id(id)) else {
        return fail("Invalid id");
    };
    let enabled = match args.get("enabled") {
        Some(Value::Number(n)) if n.as_i64() == Some(0) => "0",
        Some(Value::Number(n)) if n.as_i64() == Some(1) => "1",
        Some(Value::String(s)) if s == "0" => "0",
        Some(Value::String(s)) if s == "1" => "1",
        _ => return fail("Invalid enabled flag"),
    };
    if !split_section_exists(id) {
        return fail("No such exclusion");
    }
    let edits = [vec![
        "set".to_owned(),
        format!("nym-vpn.{id}.enabled={enabled}"),
    ]];
    if let Err(err) = commit_split_section(&mut SystemUci, id, &edits) {
        return fail(format!("Failed to update exclusion: {err}"));
    }
    match regen_split(mixnet_dns) {
        Ok(()) => json!({ "success": true }),
        Err(err) => split_not_applied(&err),
    }
}

fn split_set_via(args: &Value, mixnet_dns: MixnetDns) -> Value {
    let Some(id) = arg_str(args, "id").filter(|id| valid_section_id(id)) else {
        return fail("Invalid id");
    };
    let via = match args.get("via") {
        None => return fail("Invalid route (must be wan or mixnet)"),
        Some(_) => match arg_via(args) {
            Ok(via) => via,
            Err(reply) => return reply,
        },
    };
    if !split_section_exists(id) {
        return fail("No such exclusion");
    }
    let edits = [vec![
        "set".to_owned(),
        format!("nym-vpn.{id}.via={}", via.as_str()),
    ]];
    if let Err(err) = commit_split_section(&mut SystemUci, id, &edits) {
        return fail(format!("Failed to update exclusion: {err}"));
    }
    match regen_split(mixnet_dns) {
        Ok(()) => json!({ "success": true }),
        Err(err) => split_not_applied(&err),
    }
}

//-------------------------------------------------------------------------------
// Daemon lifecycle / account hard-reset
//-------------------------------------------------------------------------------

fn sleep_secs(secs: u64) {
    std::thread::sleep(Duration::from_secs(secs));
}

fn daemon_state_json(running_msg: &str, stopped_err: &str) -> Value {
    let enabled = initd_enabled("nym-vpnd");
    if initd_running("nym-vpnd") {
        json!({ "success": true, "message": running_msg, "status": "running", "enabled": enabled })
    } else {
        json!({ "success": false, "error": stopped_err, "status": "stopped", "enabled": enabled })
    }
}

fn daemon_start() -> Value {
    initd_run("nym-vpnd", "start");
    sleep_secs(2);
    daemon_state_json("Daemon started", "Daemon failed to start")
}

fn daemon_stop() -> Value {
    initd_run("nym-vpnd", "stop");
    sleep_secs(1);
    let enabled = initd_enabled("nym-vpnd");
    if initd_running("nym-vpnd") {
        json!({ "success": false, "error": "Daemon failed to stop", "status": "running", "enabled": enabled })
    } else {
        json!({ "success": true, "message": "Daemon stopped", "status": "stopped", "enabled": enabled })
    }
}

/// One init action, not stop/start: only `restart` keeps the kill-switch
/// armed (init script `keep_killswitch`), and the script's own stop hook
/// waits for the old pid before the new daemon is launched.
fn daemon_restart() -> Value {
    initd_run("nym-vpnd", "restart");
    daemon_state_json("Daemon restarted successfully", "Daemon failed to start")
}

/// Hard recovery when `account forget` is rejected because an account error
/// strands the tunnel outside Disconnected. The init script's `reset_account`
/// action stops the daemon, wipes only /etc/nym/data and starts it again
/// without opening the firewall; UCI settings and the global config stay.
fn account_reset() -> Value {
    initd_run("nym-vpnd", "reset_account");
    daemon_state_json(
        "Account state reset; daemon restarted",
        "Account store wiped but daemon failed to restart",
    )
}

//-------------------------------------------------------------------------------
// init — the dashboard's batch bootstrap call
//-------------------------------------------------------------------------------

/// Everything the dashboard needs on load, from one config fetch. Extra
/// members are additive; missing ones break the UI.
async fn init_batch() -> Value {
    let mut out = serde_json::Map::new();

    out.insert("status".into(), status().await);

    match RpcClient::new().await {
        Ok(mut client) => {
            match client.get_info().await {
                Ok(service_info) => {
                    out.insert(
                        "info".into(),
                        json!({
                            "version": service_info.version,
                            "network": service_info.nym_network.network_name,
                        }),
                    );
                    out.insert(
                        "network".into(),
                        json!({ "network": service_info.nym_network.network_name }),
                    );
                }
                Err(_) => {
                    out.insert("info".into(), json!({}));
                    out.insert("network".into(), json!({ "network": "" }));
                }
            }

            match client.get_config().await {
                Ok(config) => {
                    out.insert(
                        "gateway_config".into(),
                        json!({
                            "entry_point": format_entry_point(&config.entry_point),
                            "exit_point": format_exit_point(&config.exit_point),
                            "residential_exit": display_on_off(config.residential_exit),
                        }),
                    );
                    out.insert("tunnel_config".into(), tunnel_config_json(&config));
                    out.insert(
                        "lan".into(),
                        json!({
                            "policy": format!(
                                "Local network policy: {}",
                                if config.allow_lan { "allow" } else { "block" }
                            ),
                        }),
                    );
                    out.insert(
                        "inbound_exemptions".into(),
                        json!(exemptions_json(&config.inbound_exemptions)),
                    );
                    out.insert(
                        "ad_block".into(),
                        json!({ "enabled": config.enable_ad_blocking }),
                    );
                    out.insert("dns".into(), dns_json_with_owner(&mut client, &config).await);
                }
                Err(err) => insert_degraded_config_members(&mut out, format!("{err:#}")),
            }

            // A failed query must not read as "no account" (see insert_unavailable).
            let identity_res = client.get_account_identity().await;
            let state_res = client.get_account_state().await;
            let mut account = serde_json::Map::new();
            account.insert(
                "identity".into(),
                json!(
                    identity_res
                        .as_ref()
                        .ok()
                        .and_then(|id| id.clone())
                        .unwrap_or_else(|| "unset".to_owned())
                ),
            );
            account.insert(
                "state".into(),
                json!(
                    state_res
                        .as_ref()
                        .map(|state| format!("{state:?}"))
                        .unwrap_or_default()
                ),
            );
            if identity_res.is_err() || state_res.is_err() {
                insert_unavailable(&mut account);
            } else {
                account.insert("available".into(), json!(true));
            }
            out.insert("account".into(), Value::Object(account));
        }
        Err(err) => insert_daemon_unreachable(&mut out, format!("{err:#}")),
    }

    insert_system_members(&mut out);
    Value::Object(out)
}

/// The daemon-side members of an init reply the daemon never answered.
fn insert_daemon_unreachable(out: &mut serde_json::Map<String, Value>, err: String) {
    out.insert("info".into(), json!({}));
    out.insert("network".into(), json!({ "network": "" }));
    let mut account = serde_json::Map::new();
    account.insert("identity".into(), json!(""));
    account.insert("state".into(), json!(""));
    insert_unavailable(&mut account);
    out.insert("account".into(), Value::Object(account));
    insert_degraded_config_members(out, err);
}

/// System-side members work regardless of daemon state.
fn insert_system_members(out: &mut serde_json::Map<String, Value>) {
    out.insert("split_exclusions".into(), json!(split_exclusions()));
    out.insert(
        "split_status".into(),
        json!({ "nftset_supported": nftset_supported() }),
    );
    out.insert("clients".into(), clients_list()["clients"].clone());
    out.insert("daemon".into(), daemon_status());
}

fn insert_degraded_config_members(out: &mut serde_json::Map<String, Value>, err: String) {
    out.insert(
        "gateway_config".into(),
        json!({ "entry_point": "", "exit_point": "", "residential_exit": "" }),
    );
    out.insert("tunnel_config".into(), degraded_tunnel_config(err));
    out.insert("lan".into(), json!({ "policy": "" }));
    out.insert("inbound_exemptions".into(), json!([]));
    out.insert("ad_block".into(), json!({ "enabled": false }));
    out.insert("dns".into(), json!({ "enabled": false, "servers": "" }));
}

//-------------------------------------------------------------------------------
// Tests
//-------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pair_is_named_or_follows_the_mode() {
        let named = |tunnel: &str| PairTunnel::from_args(&json!({ "tunnel": tunnel }), || true);
        assert_eq!(named("wg"), Ok(PairTunnel::Wireguard));
        assert_eq!(named("mixnet"), Ok(PairTunnel::Mixnet));
        assert!(named("fast").is_err());

        assert_eq!(
            PairTunnel::from_args(&json!({}), || true),
            Ok(PairTunnel::Wireguard)
        );
        assert_eq!(
            PairTunnel::from_args(&json!({}), || false),
            Ok(PairTunnel::Mixnet)
        );
    }

    #[test]
    fn each_pair_reads_its_own_points_and_lists() {
        let config = VpnServiceConfig {
            mixnet_exit_point: ExitPoint::Country {
                two_letter_iso_country_code: "CH".to_owned(),
            },
            ..VpnServiceConfig::default()
        };
        assert_eq!(PairTunnel::Wireguard.points(&config).1, &config.exit_point);
        assert_eq!(
            PairTunnel::Mixnet.points(&config).1,
            &config.mixnet_exit_point
        );
        assert_eq!(
            PairTunnel::Wireguard.list_types(),
            (GatewayType::Wg, GatewayType::Wg)
        );
        assert_eq!(
            PairTunnel::Mixnet.list_types(),
            (GatewayType::MixnetEntry, GatewayType::MixnetExit)
        );
    }
    use nym_vpn_lib_types::{Location, Performance, Score};

    fn gateway(id: &str, name: &str, country: Option<&str>, score: Score) -> Gateway {
        Gateway {
            identity_key: id.to_owned(),
            name: name.to_owned(),
            description: None,
            location: country.map(|c| Location {
                two_letter_iso_country_code: c.to_owned(),
                latitude: 0.0,
                longitude: 0.0,
                city: "City".to_owned(),
                region: "Region".to_owned(),
                asn: None,
            }),
            last_probe: None,
            mixnet_performance: None,
            bridge_params: None,
            performance: Some(Performance {
                last_updated_utc: String::new(),
                score,
                mixnet_score: score,
                load: Score::Low,
                uptime_percentage_last_24_hours: 0.995,
            }),
            exit_ipv4s: vec![],
            exit_ipv6s: vec![],
            build_version: None,
            lewes_protocol_details: None,
            node_family_name: None,
        }
    }

    #[test]
    fn gateway_rows_carry_the_family() {
        let mut gw = gateway("id1", "gw1", Some("DE"), Score::High);
        assert_eq!(gateway_json(&gw, GatewayType::Wg)["family"], Value::Null);
        gw.node_family_name = Some("Acme".to_owned());
        assert_eq!(gateway_json(&gw, GatewayType::Wg)["family"], json!("Acme"));
    }

    #[test]
    fn tentative_json_shapes() {
        let mut entry = gateway("e", "entry", Some("DE"), Score::High);
        entry.node_family_name = Some("Acme".to_owned());
        let exit = gateway("x", "exit", None, Score::High);
        let selected = tentative_json(&TentativeGateways::Selected {
            entry: Box::new(entry),
            exit: Box::new(exit),
        });
        assert_eq!(selected["status"], json!("selected"));
        assert_eq!(selected["entry"]["id"], json!("e"));
        assert_eq!(selected["entry"]["country"], json!("DE"));
        assert_eq!(selected["entry"]["family"], json!("Acme"));
        assert_eq!(selected["exit"]["country"], Value::Null);
        assert_eq!(selected["exit"]["family"], Value::Null);

        let relaxed = tentative_json(&TentativeGateways::NeedsRelaxedIndependenceCriteria);
        assert_eq!(relaxed, json!({ "status": "needs_relaxed" }));
        let none = tentative_json(&TentativeGateways::NoGatewaysAvailable);
        assert_eq!(none, json!({ "status": "none" }));
    }

    #[test]
    fn gateway_independence_json_reports_enabled_from_criteria() {
        let on = gateway_independence_json(&GatewayIndependence::default());
        assert_eq!(on["enabled"], json!(true));
        assert_eq!(on["notifications"], json!(true));
        let off = gateway_independence_json(&GatewayIndependence::disabled());
        assert_eq!(off["enabled"], json!(false));
        assert_eq!(off["different_asn"], json!(false));
        assert_eq!(off["notifications"], json!(true));
        let flags = tunnel_flags_json(&VpnServiceConfig::default());
        assert_eq!(flags["gateway_independence"]["enabled"], json!(true));
    }

    #[test]
    fn error_reason_ident_names_the_relax_case() {
        assert_eq!(
            error_reason_ident(&ErrorStateReason::NeedsRelaxedIndependenceCriteria),
            "NeedsRelaxedIndependenceCriteria"
        );
    }

    #[test]
    fn performance_string_matches_legacy_table_format() {
        let gw = gateway("id1", "gw1", Some("DE"), Score::High);
        assert_eq!(
            performance_string(&gw, GatewayType::MixnetEntry),
            "High (load: Low, uptime: 99%)"
        );
        assert_eq!(
            performance_string(&gateway("id2", "gw2", None, Score::Medium), GatewayType::Wg),
            "Medium (load: Low, uptime: 99%)"
        );
    }

    #[test]
    fn performance_string_without_data_is_na() {
        let mut gw = gateway("id1", "gw1", Some("DE"), Score::High);
        gw.performance = None;
        assert_eq!(performance_string(&gw, GatewayType::Wg), "N/A");
    }

    #[test]
    fn location_string_merges_duplicate_city_region() {
        let mut gw = gateway("id1", "gw1", Some("DE"), Score::High);
        assert_eq!(location_string(&gw), "City, Region [DE]");
        if let Some(l) = gw.location.as_mut() {
            l.region = "City".to_owned();
        }
        assert_eq!(location_string(&gw), "City [DE]");
        gw.location = None;
        assert_eq!(location_string(&gw), "N/A");
    }

    #[test]
    fn country_counts_skip_gateways_without_location() {
        let gateways = vec![
            gateway("a", "gw-a", Some("DE"), Score::High),
            gateway("b", "gw-b", Some("DE"), Score::Low),
            gateway("c", "gw-c", Some("US"), Score::High),
            gateway("d", "gw-d", None, Score::High),
        ];
        let counts = count_countries(&gateways);
        assert_eq!(counts.get("DE"), Some(&2));
        assert_eq!(counts.get("US"), Some(&1));
        assert_eq!(counts.len(), 2);
    }

    #[test]
    fn country_code_validation() {
        assert!(valid_country_code("DE"));
        assert!(!valid_country_code("de"));
        assert!(!valid_country_code("DEU"));
        assert!(!valid_country_code(""));
        assert!(!valid_country_code("D;"));
    }

    #[test]
    fn error_reason_ident_matches_frontend_keys() {
        assert_eq!(
            error_reason_ident(&ErrorStateReason::PerformantEntryGatewayUnavailable),
            "PerformantEntryGatewayUnavailable"
        );
        assert_eq!(
            error_reason_ident(&ErrorStateReason::Internal("boom".to_owned())),
            "Internal"
        );
    }

    #[test]
    fn account_error_mapping_matches_legacy_reasons() {
        let mut out = serde_json::Map::new();
        insert_account_error(AccountControllerState::LoggedOut, &mut out);
        assert_eq!(out.get("error_reason"), Some(&json!("logged_out")));

        let mut out = serde_json::Map::new();
        insert_account_error(
            AccountControllerState::Error(
                AccountControllerErrorStateReason::AccountStatusNotActive {
                    status: "frozen".to_owned(),
                },
            ),
            &mut out,
        );
        assert_eq!(out.get("error_reason"), Some(&json!("account_status_not_active")));
        assert_eq!(out.get("error_message"), Some(&json!("frozen")));

        let mut out = serde_json::Map::new();
        insert_account_error(AccountControllerState::ReadyToConnect, &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn mac_and_domain_validation() {
        assert_eq!(
            valid_mac("AA:BB:cc:11:22:33").as_deref(),
            Some("aa:bb:cc:11:22:33")
        );
        assert!(valid_mac("aa:bb:cc:11:22").is_none());
        assert!(valid_mac("aa:bb:cc:11:22:3g").is_none());
        assert!(valid_mac("aabbcc112233").is_none());

        assert_eq!(valid_domain("Example.COM").as_deref(), Some("example.com"));
        assert_eq!(
            valid_domain("a-b.sub.example.org").as_deref(),
            Some("a-b.sub.example.org")
        );
        assert!(valid_domain("nodots").is_none());
        assert!(valid_domain("-bad.example.com").is_none());
        assert!(valid_domain("bad-.example.com").is_none());
        assert!(valid_domain("example.c0m").is_none());
        assert!(valid_domain("example.c").is_none());
    }

    fn targets(bypass: SplitRoutes, mixnet: SplitRoutes) -> SplitTargets {
        SplitTargets {
            bypass,
            mixnet,
            skipped: Vec::new(),
        }
    }

    fn routes(clients: &[&str], domains: &[&str]) -> SplitRoutes {
        SplitRoutes {
            clients: strings(clients),
            domains: strings(domains),
        }
    }

    fn render(targets: &SplitTargets) -> String {
        render_split_nft(targets, MixnetDns::default()).unwrap()
    }

    fn marks(rendered: &str) -> Vec<&str> {
        rendered
            .lines()
            .filter(|l| l.contains("meta mark set"))
            .map(str::trim)
            .collect()
    }

    // md5sum of the domain, first 16 hex chars. Needs md5sum on PATH.
    const EXAMPLE_COM: &str = "nym_dom_5ababd603b227803";

    #[test]
    fn split_nft_rendering() {
        let bypass_only = targets(routes(&["aa:bb:cc:dd:ee:ff"], &[]), SplitRoutes::default());
        assert_eq!(
            render(&bypass_only),
            "# Managed by luci-app-nym-vpn — do not edit by hand.\n\
             # Marks split-tunnel carve-outs with fwmark 0x14e (priority-90\n\
             # ip rule routes them out the real WAN) and mixnet routes with 0x14f\n\
             # (the dual tunnel's mixnet side; unreachable while it is down).\n\
             table inet nym_split\n\
             flush table inet nym_split\n\
             table inet nym_split {\n\
             \tchain nym_split {\n\
             \t\ttype filter hook prerouting priority mangle - 1; policy accept;\n\
             \t\tether saddr aa:bb:cc:dd:ee:ff meta mark set 0x14e\n\
             \t}\n\
             \tchain nym_mixnet_dns {\n\
             \t\ttype nat hook prerouting priority dstnat - 1; policy accept;\n\
             \t}\n\
             }\n"
        );

        let with_domains = targets(
            routes(&["aa:bb:cc:dd:ee:ff"], &["example.com"]),
            SplitRoutes::default(),
        );
        let rendered = render(&with_domains);
        assert!(rendered.contains(&format!(
            "\t# example.com\n\tset {EXAMPLE_COM}_4 {{\n\t\ttype ipv4_addr\n\t}}\n"
        )));
        assert_eq!(
            nft_set_names(&rendered),
            vec![format!("{EXAMPLE_COM}_4"), format!("{EXAMPLE_COM}_6")]
        );
        assert_eq!(
            marks(&rendered)[1..],
            [
                format!("ip daddr @{EXAMPLE_COM}_4 meta mark set 0x14e"),
                format!("ip6 daddr @{EXAMPLE_COM}_6 meta mark set 0x14e"),
            ]
        );
        assert!(!rendered.contains("0x14f\n\t"), "no mixnet route, no rule");
    }

    #[test]
    fn every_domain_has_its_own_sets_whatever_its_route() {
        let two = targets(
            SplitRoutes::default(),
            routes(&[], &["example.com", "example.org"]),
        );
        let rendered = render(&two);
        let sets = nft_set_names(&rendered);
        assert_eq!(sets.len(), 4, "{sets:?}");

        // The other one leaves: these stay, under the same names.
        let one = targets(SplitRoutes::default(), routes(&[], &["example.com"]));
        let rendered = render(&one);
        assert_eq!(nft_set_names(&rendered), sets[..2]);

        // Another route, the same sets.
        let bypassed = targets(routes(&[], &["example.com"]), SplitRoutes::default());
        let rendered = render(&bypassed);
        assert_eq!(nft_set_names(&rendered), sets[..2]);

        // On both lists (a hand-edited config): declared once, marked twice,
        // the mixnet last.
        let both = targets(routes(&[], &["example.com"]), routes(&[], &["example.com"]));
        let rendered = render(&both);
        assert_eq!(nft_set_names(&rendered), sets[..2]);
        assert_eq!(marks(&rendered).len(), 4);
        assert!(marks(&rendered)[3].ends_with(MIXNET_MARK));
    }

    #[test]
    fn mixnet_routes_render_last_with_their_own_mark() {
        let both = targets(
            routes(&["aa:bb:cc:dd:ee:01"], &["example.org"]),
            routes(&["aa:bb:cc:dd:ee:02"], &["example.com"]),
        );
        let bypassed = DomainSets::new("example.org").unwrap();
        // The last mark set wins, so the mixnet routes come last.
        assert_eq!(
            marks(&render(&both)),
            vec![
                "ether saddr aa:bb:cc:dd:ee:01 meta mark set 0x14e".to_owned(),
                format!("ip daddr @{} meta mark set 0x14e", bypassed.v4),
                format!("ip6 daddr @{} meta mark set 0x14e", bypassed.v6),
                "ether saddr aa:bb:cc:dd:ee:02 meta mark set 0x14f".to_owned(),
                format!("ip daddr @{EXAMPLE_COM}_4 meta mark set 0x14f"),
                format!("ip6 daddr @{EXAMPLE_COM}_6 meta mark set 0x14f"),
            ]
        );
    }

    #[test]
    fn mixnet_devices_have_their_router_dns_redirected() {
        let devices = targets(
            SplitRoutes::default(),
            routes(&["aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:03"], &[]),
        );
        let rendered = render(&devices);
        let dns_chain = rendered
            .split("chain nym_mixnet_dns {\n")
            .nth(1)
            .expect("a DNS redirect chain");
        assert!(dns_chain.starts_with("\t\ttype nat hook prerouting priority dstnat - 1;"));
        let macs = "ether saddr { aa:bb:cc:dd:ee:02, aa:bb:cc:dd:ee:03 }";
        let match_dns = "fib daddr type local meta l4proto { tcp, udp } th dport 53";
        assert!(dns_chain.contains(&format!(
            "\t{macs} meta nfproto ipv4 {match_dns} dnat ip to 9.9.9.9\n"
        )));
        assert!(dns_chain.contains(&format!(
            "\t{macs} meta nfproto ipv6 {match_dns} dnat ip6 to 2620:fe::fe\n"
        )));

        // Mixnet domains alone resolve through dnsmasq: no redirect.
        let domains = targets(SplitRoutes::default(), routes(&[], &["example.com"]));
        assert!(!render(&domains).contains("dnat"));
    }

    #[test]
    fn a_render_without_the_daemon_keeps_the_dns_redirect() {
        let custom = MixnetDns {
            v4: "1.1.1.1".parse().unwrap(),
            v6: "2606:4700::1111".parse().unwrap(),
        };
        let devices = targets(SplitRoutes::default(), routes(&["aa:bb:cc:dd:ee:02"], &[]));
        let rendered = render_split_nft(&devices, custom).unwrap();
        assert_eq!(MixnetDns::from_rendered(&rendered), custom);

        // Nothing rendered yet, or no redirect in it.
        assert_eq!(MixnetDns::from_rendered(""), MixnetDns::default());
        let domains = targets(SplitRoutes::default(), routes(&[], &["example.com"]));
        assert_eq!(
            MixnetDns::from_rendered(&render(&domains)),
            MixnetDns::default()
        );
    }

    #[test]
    fn mixnet_dns_follows_public_custom_servers_only() {
        let mut config = VpnServiceConfig {
            enable_custom_dns: true,
            custom_dns: [
                "127.0.0.1",
                "192.168.1.2",
                "fd00::53",
                "1.1.1.1",
                "2606:4700::1111",
            ]
            .iter()
            .map(|ip| ip.parse().unwrap())
            .collect(),
            ..VpnServiceConfig::default()
        };
        assert_eq!(
            MixnetDns::from_config(Some(&config)),
            MixnetDns {
                v4: "1.1.1.1".parse().unwrap(),
                v6: "2606:4700::1111".parse().unwrap(),
            }
        );

        // dnscrypt on the router cannot be reached through the mixnet.
        config.custom_dns = vec!["127.0.0.1".parse().unwrap(), "100.64.0.1".parse().unwrap()];
        assert_eq!(MixnetDns::from_config(Some(&config)), MixnetDns::default());

        config.custom_dns = vec!["1.1.1.1".parse().unwrap()];
        config.enable_custom_dns = false;
        assert_eq!(MixnetDns::from_config(Some(&config)), MixnetDns::default());
        assert_eq!(MixnetDns::from_config(None), MixnetDns::default());
    }

    #[test]
    fn split_targets_never_render_unvalidated_values() {
        // As `uci show` prints values set with `uci set`, bypassing split_add.
        let uci = "\
nym-vpn.cli_evil=exclusion
nym-vpn.cli_evil.type='client'
nym-vpn.cli_evil.mac='aa:bb:cc:dd:ee:ff meta mark set 0x1; } chain evil { type filter hook input priority 0; policy accept; }'
nym-vpn.cli_ok=exclusion
nym-vpn.cli_ok.type='client'
nym-vpn.cli_ok.mac='AA:BB:CC:DD:EE:01'
nym-vpn.cli_off=exclusion
nym-vpn.cli_off.type='client'
nym-vpn.cli_off.mac='aa:bb:cc:dd:ee:02'
nym-vpn.cli_off.enabled='0'
nym-vpn.dom_evil=exclusion
nym-vpn.dom_evil.type='domain'
nym-vpn.dom_evil.domain='evil.example.com/#/1.2.3.4'
nym-vpn.dom_comma=exclusion
nym-vpn.dom_comma.type='domain'
nym-vpn.dom_comma.domain='a.example.com,b.example.com'
nym-vpn.dom_ok=exclusion
nym-vpn.dom_ok.type='domain'
nym-vpn.dom_ok.domain='Ok.Example.ORG'
nym-vpn.cli_route=exclusion
nym-vpn.cli_route.type='client'
nym-vpn.cli_route.mac='aa:bb:cc:dd:ee:03'
nym-vpn.cli_route.via='mixnet meta mark set 0x1'
";
        let targets = split_targets(&parse_split_exclusions(uci));
        assert_eq!(targets.bypass.clients, vec!["aa:bb:cc:dd:ee:01"]);
        assert_eq!(targets.bypass.domains, vec!["ok.example.org"]);
        assert!(targets.mixnet.is_empty(), "an unknown route is no route");
        assert_eq!(targets.skipped.len(), 4, "{:?}", targets.skipped);
        assert!(targets.skipped.iter().any(|l| l.contains("cli_evil")));
        assert!(targets.skipped.iter().any(|l| l.contains("dom_evil")));
        assert!(targets.skipped.iter().any(|l| l.contains("dom_comma")));
        assert!(targets.skipped.iter().any(|l| l.contains("cli_route")));

        let rendered = render(&targets);
        for needle in ["evil", "0x1;", "hook input", "#/", ","] {
            assert!(
                !rendered.contains(needle),
                "{needle:?} reached the nft file"
            );
        }
        let chains: Vec<&str> = rendered
            .lines()
            .filter(|l| l.contains("chain"))
            .map(str::trim)
            .collect();
        assert_eq!(chains, vec!["chain nym_split {", "chain nym_mixnet_dns {"]);
        let ok = DomainSets::new("ok.example.org").unwrap();
        assert_eq!(
            marks(&rendered),
            vec![
                "ether saddr aa:bb:cc:dd:ee:01 meta mark set 0x14e".to_owned(),
                format!("ip daddr @{} meta mark set 0x14e", ok.v4),
                format!("ip6 daddr @{} meta mark set 0x14e", ok.v6),
            ]
        );
    }

    /// Records every `uci` call; replies come from `replies` keyed by the
    /// joined args, anything else succeeds with no output. With `staged`
    /// set, `changes dhcp` answers it as the reverts and sets made since
    /// leave it.
    #[derive(Default)]
    struct FakeUci {
        calls: Vec<String>,
        replies: BTreeMap<String, Result<String, String>>,
        staged: Option<String>,
        /// Reverts exit 0 but change nothing.
        stuck_reverts: bool,
        /// Only the first `changes dhcp` read succeeds.
        failing_reread: bool,
    }

    impl FakeUci {
        fn reply(mut self, args: &str, reply: Result<&str, &str>) -> Self {
            let reply = reply.map(str::to_owned).map_err(str::to_owned);
            self.replies.insert(args.to_owned(), reply);
            self
        }

        fn staged(mut self, changes: &str) -> Self {
            self.staged = Some(changes.to_owned());
            self
        }

        fn changes(&self) -> Result<String, String> {
            let reads = self.calls.iter().filter(|c| *c == "changes dhcp").count();
            if self.failing_reread && reads > 1 {
                return Err("uci changes dhcp: I/O error".to_owned());
            }
            let mut out = String::new();
            for line in self.staged.as_deref().unwrap_or_default().lines() {
                let key = line.split_once('=').map_or(line, |(key, _)| key);
                let mut staged = true;
                for call in &self.calls {
                    if *call == format!("revert {key}") && !self.stuck_reverts {
                        staged = false;
                    } else if call.starts_with(&format!("set {key}=")) {
                        staged = true;
                    }
                }
                if staged {
                    out.push_str(line);
                    out.push('\n');
                }
            }
            Ok(out)
        }
    }

    impl Uci for FakeUci {
        fn run(&mut self, args: &[&str]) -> Result<String, String> {
            let key = args.join(" ");
            self.calls.push(key.clone());
            if key == "changes dhcp" && self.staged.is_some() {
                return self.changes();
            }
            self.replies.get(&key).cloned().unwrap_or(Ok(String::new()))
        }
    }

    const STAGED_REPOINT: &str = "\
dhcp.cfg01411c.noresolv='0'
dhcp.cfg01411c.resolvfile='/tmp/resolv.conf.d/nym-resolv.conf'
dhcp.nym_split_ipset=ipset
";

    #[test]
    fn commit_dhcp_without_staged_repoint_just_commits() {
        let mut uci = FakeUci::default().reply("changes dhcp", Ok("dhcp.lan.start='50'\n"));
        assert_eq!(commit_dhcp(&mut uci), Ok(()));
        assert_eq!(uci.calls, vec!["changes dhcp", "commit dhcp"]);
    }

    #[test]
    fn commit_dhcp_reverts_the_repoint_around_the_commit() {
        let mut uci = FakeUci::default().staged(STAGED_REPOINT);
        assert_eq!(commit_dhcp(&mut uci), Ok(()));
        assert_eq!(
            uci.calls,
            vec![
                "changes dhcp",
                "revert dhcp.cfg01411c.resolvfile",
                "changes dhcp",
                "commit dhcp",
                "set dhcp.cfg01411c.resolvfile=/tmp/resolv.conf.d/nym-resolv.conf",
            ]
        );
    }

    #[test]
    fn commit_dhcp_leaves_other_resolvfile_values_alone() {
        let changes = "dhcp.cfg01411c.resolvfile='/tmp/resolv.conf.d/resolv.conf.auto'\n\
                       -dhcp.cfg01411c.resolvfile\n";
        let mut uci = FakeUci::default().reply("changes dhcp", Ok(changes));
        assert_eq!(commit_dhcp(&mut uci), Ok(()));
        assert_eq!(uci.calls, vec!["changes dhcp", "commit dhcp"]);
    }

    #[test]
    fn commit_dhcp_restages_after_a_failed_commit() {
        let mut uci = FakeUci::default()
            .staged(STAGED_REPOINT)
            .reply("commit dhcp", Err("uci commit dhcp: I/O error"));
        assert_eq!(
            commit_dhcp(&mut uci),
            Err("uci commit dhcp: I/O error".to_owned())
        );
        assert_eq!(
            uci.calls.last().map(String::as_str),
            Some("set dhcp.cfg01411c.resolvfile=/tmp/resolv.conf.d/nym-resolv.conf")
        );
    }

    #[test]
    fn commit_dhcp_never_commits_a_repoint_it_could_not_revert() {
        let restage = "set dhcp.cfg01411c.resolvfile=/tmp/resolv.conf.d/nym-resolv.conf";

        // The revert says it failed, and did.
        let mut uci = FakeUci {
            stuck_reverts: true,
            ..FakeUci::default()
        }
        .staged(STAGED_REPOINT)
        .reply("revert dhcp.cfg01411c.resolvfile", Err("busy"));
        assert!(commit_dhcp(&mut uci).is_err());
        assert!(!uci.calls.iter().any(|c| c == "commit dhcp"));
        assert_eq!(uci.calls.last().map(String::as_str), Some(restage));

        // The revert exits 0 and leaves the repoint staged.
        let mut uci = FakeUci {
            stuck_reverts: true,
            ..FakeUci::default()
        }
        .staged(STAGED_REPOINT);
        assert!(commit_dhcp(&mut uci).is_err());
        assert!(!uci.calls.iter().any(|c| c == "commit dhcp"));
        assert_eq!(uci.calls.last().map(String::as_str), Some(restage));

        // The revert worked but the check cannot read the changes back.
        let mut uci = FakeUci {
            failing_reread: true,
            ..FakeUci::default()
        }
        .staged(STAGED_REPOINT);
        assert!(commit_dhcp(&mut uci).is_err());
        assert!(!uci.calls.iter().any(|c| c == "commit dhcp"));
        assert_eq!(uci.calls.last().map(String::as_str), Some(restage));

        // A revert that reported failure but worked is fine.
        let mut uci = FakeUci::default()
            .staged(STAGED_REPOINT)
            .reply("revert dhcp.cfg01411c.resolvfile", Err("busy"));
        assert_eq!(commit_dhcp(&mut uci), Ok(()));

        let mut uci = FakeUci::default().reply("changes dhcp", Err("no uci"));
        assert!(commit_dhcp(&mut uci).is_err());
        assert_eq!(uci.calls, vec!["changes dhcp"]);
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    fn show_dhcp(uci_show: &str) -> FakeUci {
        FakeUci::default().reply("show dhcp", Ok(uci_show))
    }

    fn wanted_sections(domains: &[&str]) -> Vec<IpsetSection> {
        domain_sections(&targets(SplitRoutes::default(), routes(&[], domains))).unwrap()
    }

    /// What `uci show dhcp` prints for `section` as this bridge writes it.
    fn shown(section: &IpsetSection) -> String {
        let IpsetSection {
            section,
            names,
            domain,
        } = section;
        format!(
            "dhcp.{section}=ipset\ndhcp.{section}.name='{}'\ndhcp.{section}.domain='{domain}'\n\
             dhcp.{section}.table='nym_split'\ndhcp.{section}.table_family='inet'\n",
            names.join("' '")
        )
    }

    fn position(calls: &[String], call: &str) -> usize {
        calls
            .iter()
            .position(|c| c == call)
            .unwrap_or_else(|| panic!("{call:?} not in {calls:?}"))
    }

    #[test]
    fn unchanged_split_domains_leave_dhcp_alone() {
        let wanted = wanted_sections(&["example.com", "example.org"]);
        let current: String = wanted.iter().map(shown).collect();
        for (current, wanted) in [(current.as_str(), wanted.as_slice()), ("", &[])] {
            // Someone else's sections are not ours to compare.
            let current = format!(
                "dhcp.lan=dhcp\ndhcp.lan.start='100'\ndhcp.mine=ipset\n\
                 dhcp.mine.name='x4'\ndhcp.mine.domain='example.net'\n{current}"
            );
            let mut uci = show_dhcp(&current);
            assert_eq!(sync_ipsets(&mut uci, wanted), Ok(false));
            assert_eq!(uci.calls, vec!["show dhcp"]);
        }
    }

    #[test]
    fn a_domain_edit_touches_only_its_own_section() {
        let both = wanted_sections(&["example.com", "example.org"]);
        let [com, org] = both.as_slice() else {
            panic!("one section per domain: {both:?}");
        };

        let mut uci = show_dhcp(&shown(com));
        assert_eq!(sync_ipsets(&mut uci, &both), Ok(true));
        let section = format!("dhcp.{}", org.section);
        let create = position(&uci.calls, &format!("set {section}=ipset"));
        let v4 = position(
            &uci.calls,
            &format!("add_list {section}.name={}_4", org.section),
        );
        let v6 = position(
            &uci.calls,
            &format!("add_list {section}.name={}_6", org.section),
        );
        let domain = position(
            &uci.calls,
            &format!("add_list {section}.domain=example.org"),
        );
        let table = position(&uci.calls, &format!("set {section}.table=nym_split"));
        let commit = position(&uci.calls, "commit dhcp");
        assert!(create < v4 && v4 < v6 && v6 < domain && domain < table && table < commit);
        // Through the resolvfile-safe commit.
        assert!(position(&uci.calls, "changes dhcp") < commit);
        assert!(!uci.calls.iter().any(|c| c.contains(&com.section)));

        let mut uci = show_dhcp(&(shown(com) + &shown(org)));
        assert_eq!(sync_ipsets(&mut uci, std::slice::from_ref(com)), Ok(true));
        assert!(
            position(&uci.calls, &format!("delete {section}"))
                < position(&uci.calls, "commit dhcp")
        );
        assert!(!uci.calls.iter().any(|c| c.contains(&com.section)));
    }

    #[test]
    fn sections_an_earlier_version_or_a_hand_wrote_are_replaced() {
        let wanted = wanted_sections(&["example.com"]);
        let old = "dhcp.nym_split_ipset=ipset\ndhcp.nym_split_ipset.name='nym_bypass4' 'nym_bypass6'\n\
                   dhcp.nym_split_ipset.domain='example.com'\ndhcp.nym_split_ipset.table='fw4'\n\
                   dhcp.nym_mixnet_ipset=ipset\n";
        let mut uci = show_dhcp(old);
        assert_eq!(sync_ipsets(&mut uci, &wanted), Ok(true));
        position(&uci.calls, "delete dhcp.nym_split_ipset");
        position(&uci.calls, "delete dhcp.nym_mixnet_ipset");
        position(&uci.calls, &format!("set dhcp.{EXAMPLE_COM}=ipset"));

        // Ours by name, but filling a set in another table.
        let edited = shown(&wanted[0]).replace("table='nym_split'", "table='fw4'");
        let mut uci = show_dhcp(&edited);
        assert_eq!(sync_ipsets(&mut uci, &wanted), Ok(true));
        assert!(
            position(&uci.calls, &format!("delete dhcp.{EXAMPLE_COM}"))
                < position(&uci.calls, &format!("set dhcp.{EXAMPLE_COM}=ipset"))
        );
    }

    #[test]
    fn a_subdomain_fills_the_sets_of_its_listed_parents() {
        let names = |sections: &[IpsetSection], domain: &str| {
            let section = sections.iter().find(|s| s.domain == domain).unwrap();
            section.names.clone()
        };
        let sets = |domain: &str| {
            let sets = DomainSets::new(domain).unwrap();
            [sets.v4, sets.v6]
        };
        let nested = wanted_sections(&["example.com", "api.example.com", "notexample.com"]);
        assert_eq!(names(&nested, "example.com"), sets("example.com"));
        assert_eq!(names(&nested, "notexample.com"), sets("notexample.com"));
        assert_eq!(
            names(&nested, "api.example.com"),
            [sets("example.com"), sets("api.example.com")].concat()
        );

        // Not across routes: a bypassed subdomain of a mixnet domain is the
        // more specific choice, and the mixnet rule would win.
        let split = domain_sections(&targets(
            routes(&[], &["api.example.com"]),
            routes(&[], &["example.com"]),
        ))
        .unwrap();
        assert_eq!(names(&split, "api.example.com"), sets("api.example.com"));
    }

    #[test]
    fn a_failed_ipset_edit_is_reverted_not_committed() {
        let wanted = wanted_sections(&["example.com"]);
        let mut uci = show_dhcp("dhcp.nym_split_ipset=ipset\n").reply(
            &format!("add_list dhcp.{EXAMPLE_COM}.domain=example.com"),
            Err("uci: I/O error"),
        );
        assert_eq!(
            sync_ipsets(&mut uci, &wanted),
            Err("uci: I/O error".to_owned())
        );
        position(&uci.calls, &format!("revert dhcp.{EXAMPLE_COM}"));
        position(&uci.calls, "revert dhcp.nym_split_ipset");
        assert!(!uci.calls.iter().any(|c| c == "commit dhcp"));

        // An unreadable dhcp config is not an empty one.
        let mut uci = FakeUci::default().reply("show dhcp", Err("no uci"));
        assert!(sync_ipsets(&mut uci, &wanted).is_err());
        assert_eq!(uci.calls, vec!["show dhcp"]);
        // Without a domain to route it does not matter.
        assert_eq!(sync_ipsets(&mut uci, &[]), Ok(false));
    }

    /// Records the apply steps; `fail` names the steps that return an error.
    #[derive(Default)]
    struct FakeApply {
        steps: Vec<&'static str>,
        fail: Vec<&'static str>,
    }

    impl FakeApply {
        fn step(&mut self, name: &'static str) -> Result<(), String> {
            self.steps.push(name);
            if self.fail.contains(&name) {
                Err(format!("{name} failed"))
            } else {
                Ok(())
            }
        }
    }

    impl SplitApply for FakeApply {
        fn load_table(&mut self, content: Option<&str>) -> Result<(), String> {
            self.step(if content.is_some() { "load" } else { "delete" })
        }
        fn drop_fw4_rules(&mut self) -> Result<(), String> {
            self.step("fw4")
        }
        fn reload_dnsmasq(&mut self) -> Result<(), String> {
            self.step("dnsmasq")
        }
        fn delete_stale_sets(&mut self, _content: &str) -> Result<(), String> {
            self.step("stale")
        }
    }

    #[test]
    fn split_apply_order() {
        // The new rules mark before the old ones stop, and the sets exist
        // before dnsmasq is told about them.
        let mut sys = FakeApply::default();
        assert_eq!(apply_split(&mut sys, Some("table"), true), Ok(()));
        assert_eq!(sys.steps, vec!["load", "fw4", "dnsmasq", "stale"]);

        // No domain changed: dnsmasq keeps its cache.
        let mut sys = FakeApply::default();
        assert_eq!(apply_split(&mut sys, Some("table"), false), Ok(()));
        assert_eq!(sys.steps, vec!["load", "fw4", "stale"]);

        // Nothing listed.
        let mut sys = FakeApply::default();
        assert_eq!(apply_split(&mut sys, None, true), Ok(()));
        assert_eq!(sys.steps, vec!["delete", "fw4", "dnsmasq"]);
    }

    #[test]
    fn committed_dhcp_reaches_dnsmasq_after_earlier_failures() {
        let mut sys = FakeApply {
            fail: vec!["load", "fw4"],
            ..FakeApply::default()
        };
        assert_eq!(
            apply_split(&mut sys, Some("table"), true),
            Err("load failed; fw4 failed".to_owned())
        );
        assert_eq!(sys.steps, vec!["load", "fw4", "dnsmasq", "stale"]);

        let mut sys = FakeApply {
            fail: vec!["dnsmasq"],
            ..FakeApply::default()
        };
        assert_eq!(
            apply_split(&mut sys, Some("table"), true),
            Err("dnsmasq failed".to_owned())
        );
    }

    #[test]
    fn split_section_commit_reverts_on_failure() {
        let edits = [vec!["set".to_owned(), "nym-vpn.cli_x.enabled=0".to_owned()]];
        let mut uci = FakeUci::default();
        assert_eq!(commit_split_section(&mut uci, "cli_x", &edits), Ok(()));
        assert_eq!(
            uci.calls,
            vec!["set nym-vpn.cli_x.enabled=0", "commit nym-vpn"]
        );

        let mut uci = FakeUci::default().reply("commit nym-vpn", Err("read-only"));
        assert!(commit_split_section(&mut uci, "cli_x", &edits).is_err());
        assert_eq!(
            uci.calls.last().map(String::as_str),
            Some("revert nym-vpn.cli_x")
        );
    }

    #[test]
    fn split_lock_admits_one_holder_at_a_time() {
        let path = std::env::temp_dir().join(format!("nym-vpnc-split-lock-{}", std::process::id()));
        let held = lock_file(&path).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let waiter_path = path.clone();
        let waiter = std::thread::spawn(move || {
            let _lock = lock_file(&waiter_path).unwrap();
            tx.send(()).unwrap();
        });
        assert!(
            rx.recv_timeout(Duration::from_millis(200)).is_err(),
            "second holder got the lock while the first held it"
        );
        drop(held);
        rx.recv_timeout(Duration::from_secs(5))
            .expect("lock not handed over after release");
        waiter.join().unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn call_timeouts_stay_under_rpcd() {
        assert_eq!(call_timeout("status", None), CALL_TIMEOUT);
        assert_eq!(
            call_timeout("status", Some(Duration::from_secs(120))),
            CALL_TIMEOUT
        );
        assert_eq!(
            call_timeout("diagnostic_run", None),
            Duration::from_secs(28)
        );
        assert_eq!(
            call_timeout("diagnostic_run", Some(Duration::from_secs(120))),
            Duration::from_secs(118)
        );
        // Never below the default, even with a short rpcd timeout.
        assert_eq!(
            call_timeout("diagnostic_run", Some(Duration::from_secs(10))),
            CALL_TIMEOUT
        );
    }

    #[tokio::test]
    async fn a_hung_call_answers_daemon_timeout() {
        let limit = Duration::from_millis(10);
        let reply = with_deadline("connect", limit, std::future::pending()).await;
        assert_eq!(reply["success"], false);
        assert_eq!(reply["error_code"], DAEMON_TIMEOUT);
        assert!(reply["error"].as_str().unwrap().contains("did not answer"));

        // Methods the page reads as "unreachable" keep that shape.
        let reply = with_deadline("tunnel_get", limit, std::future::pending()).await;
        assert_eq!(reply["error_code"], DAEMON_TIMEOUT);
        assert_eq!(reply["two_hop"], "");
        assert!(
            reply["raw_config"]
                .as_str()
                .unwrap()
                .contains("did not answer")
        );

        let reply = with_deadline("status", limit, async { json!({ "state": "connected" }) }).await;
        assert_eq!(reply, json!({ "state": "connected" }));
    }

    #[test]
    fn split_section_names_match_shell_derivation() {
        assert_eq!(
            split_section_name("client", "aa:bb:cc:dd:ee:ff", "").as_deref(),
            Some("cli_aabbccddeeff")
        );
        // echo -n example.com | md5sum, first 16 hex chars. Needs md5sum on PATH.
        assert_eq!(
            split_section_name("domain", "", "example.com").as_deref(),
            Some("dom_5ababd603b227803")
        );
        assert!(split_section_name("bogus", "", "").is_none());
    }

    #[test]
    fn nftset_detection_handles_negated_token() {
        assert!(nftset_supported_in("Compile time options: IPv6 GNU-getopt nftset auth"));
        assert!(!nftset_supported_in("Compile time options: IPv6 no-nftset auth"));
        assert!(!nftset_supported_in("nftset no-nftset"));
        assert!(!nftset_supported_in("Compile time options: IPv6 auth"));
    }

    #[test]
    fn split_exclusion_parsing_preserves_order_and_skips_typeless() {
        let uci = "\
nym-vpn.settings=settings
nym-vpn.settings.always_on='1'
nym-vpn.cli_aabbccddeeff=exclusion
nym-vpn.cli_aabbccddeeff.type='client'
nym-vpn.cli_aabbccddeeff.mac='aa:bb:cc:dd:ee:ff'
nym-vpn.cli_aabbccddeeff.enabled='0'
nym-vpn.dom_0123456789abcdef=exclusion
nym-vpn.dom_0123456789abcdef.type='domain'
nym-vpn.dom_0123456789abcdef.domain='example.com'
nym-vpn.dom_0123456789abcdef.label='Test site'
nym-vpn.broken=exclusion
nym-vpn.broken.mac='11:22:33:44:55:66'
";
        let parsed = parse_split_exclusions(uci);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0]["id"], "cli_aabbccddeeff");
        assert_eq!(parsed[0]["type"], "client");
        assert_eq!(parsed[0]["mac"], "aa:bb:cc:dd:ee:ff");
        assert_eq!(parsed[0]["enabled"], false);
        assert_eq!(parsed[1]["id"], "dom_0123456789abcdef");
        assert_eq!(parsed[1]["domain"], "example.com");
        assert_eq!(parsed[1]["label"], "Test site");
        assert_eq!(parsed[1]["enabled"], true);
        // Sections predating the option are carve-outs.
        assert_eq!(parsed[0]["via"], "wan");
        assert_eq!(parsed[1]["via"], "wan");

        let mixnet = parse_split_exclusions(
            "nym-vpn.cli_1=exclusion\nnym-vpn.cli_1.type='client'\nnym-vpn.cli_1.via='mixnet'\n",
        );
        assert_eq!(mixnet[0]["via"], "mixnet");
    }

    #[test]
    fn dhcp_lease_parsing() {
        let leases = "\
1784000000 aa:bb:cc:dd:ee:ff 192.168.1.100 laptop 01:aa:bb:cc:dd:ee:ff
1784000001 11:22:33:44:55:66 192.168.1.101 * *
";
        let parsed = parse_dhcp_leases(leases);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0]["mac"], "aa:bb:cc:dd:ee:ff");
        assert_eq!(parsed[0]["hostname"], "laptop");
        assert_eq!(parsed[1]["ip"], "192.168.1.101");
        assert!(parsed[1].get("hostname").is_none());
    }

    #[test]
    fn ansi_stripping() {
        assert_eq!(
            strip_ansi("\u{1b}[2m2026-07-23\u{1b}[0m \u{1b}[32m INFO\u{1b}[0m ready"),
            "2026-07-23  INFO ready"
        );
        assert_eq!(strip_ansi("plain text"), "plain text");
    }

    #[test]
    fn always_on_status_shapes() {
        let off = always_on_json(&AlwaysOnStatus::default());
        assert_eq!(
            off,
            json!({ "enabled": false, "active": false, "paused": false, "attempt": 0,
                    "next_retry_secs": null, "last_error": null, "latched": null })
        );

        let retrying = always_on_json(&AlwaysOnStatus {
            enabled: true,
            active: true,
            paused: false,
            attempt: 3,
            next_retry_in: Some(Duration::from_secs(42)),
            last_error: Some(ErrorStateReason::SetRouting),
            latched_reason: None,
        });
        assert_eq!(retrying["attempt"], 3);
        assert_eq!(retrying["next_retry_secs"], 42);
        assert_eq!(retrying["last_error"], "SetRouting");
        assert!(retrying["latched"].is_null());

        let latched = always_on_json(&AlwaysOnStatus {
            enabled: true,
            active: true,
            paused: false,
            attempt: 0,
            next_retry_in: None,
            last_error: Some(ErrorStateReason::Internal("boom".into())),
            latched_reason: Some("Internal".into()),
        });
        assert_eq!(latched["latched"], "Internal");
        assert_eq!(latched["last_error"], "Internal");

        let paused = always_on_json(&AlwaysOnStatus {
            enabled: true,
            active: false,
            paused: true,
            ..AlwaysOnStatus::default()
        });
        assert_eq!(paused["enabled"], true);
        assert_eq!(paused["active"], false);
        assert_eq!(paused["paused"], true);
    }

    #[test]
    fn offline_state_mapping() {
        let mut out = serde_json::Map::new();
        insert_offline(&mut out, true);
        assert_eq!(out["state"], "offline");
        assert_eq!(out["connected"], false);
        assert_eq!(out["reconnect"], true);
        let mut out = serde_json::Map::new();
        insert_offline(&mut out, false);
        assert_eq!(out["reconnect"], false);
    }

    #[test]
    fn tunnel_flags_carry_always_on() {
        let mut config = VpnServiceConfig::default();
        assert_eq!(tunnel_flags_json(&config)["always_on"], "off");
        config.always_on = true;
        assert_eq!(tunnel_flags_json(&config)["always_on"], "on");
        assert!(degraded_tunnel_config("x".into())["always_on"].is_string());
    }

    #[test]
    fn mnemonic_and_label_validation() {
        assert!(valid_mnemonic("abandon ability able about"));
        assert!(!valid_mnemonic("Abandon ability"));
        assert!(!valid_mnemonic("abandon; rm -rf /"));
        assert!(!valid_mnemonic(""));
        assert!(valid_label("HTTPS reverse proxy (main)"));
        assert!(!valid_label("bad;label"));
    }

    #[test]
    fn arg_helpers_accept_jshn_and_json_shapes() {
        let args = json!({
            "a": true, "b": "1", "c": "true", "d": "0", "e": false,
            "on": "on", "off": "off", "num": "42", "jnum": 7
        });
        assert!(arg_flag(&args, "a"));
        assert!(arg_flag(&args, "b"));
        assert!(arg_flag(&args, "c"));
        assert!(!arg_flag(&args, "d"));
        assert!(!arg_flag(&args, "missing"));
        assert_eq!(arg_flag_present(&args, "e"), Some(false));
        assert_eq!(arg_flag_present(&args, "missing"), None);
        assert_eq!(arg_onoff(&args, "on"), Some(true));
        assert_eq!(arg_onoff(&args, "off"), Some(false));
        assert_eq!(arg_onoff(&args, "num"), None);
        assert_eq!(arg_u32(&args, "num"), Some(42));
        assert_eq!(arg_u32(&args, "jnum"), Some(7));
    }

    #[test]
    fn gateway_json_shape() {
        let gw = gateway("idX", "gw-x", Some("NL"), Score::High);
        let v = gateway_json(&gw, GatewayType::MixnetExit);
        assert_eq!(v["id"], "idX");
        assert_eq!(v["name"], "gw-x");
        assert_eq!(v["country"], "NL");
        assert_eq!(v["bridges"], false);
        assert!(v["lewes"].is_null(), "mixnet list: not applicable");
        assert!(v["performance"].as_str().unwrap().starts_with("High"));
    }

    #[test]
    fn lewes_is_reported_for_two_hop_lists_only() {
        let mut gw = gateway("idL", "gw-l", Some("NL"), Score::High);
        gw.lewes_protocol_details = Some(nym_vpn_lib_types::LewesProtocolDetails {
            content: nym_vpn_lib_types::LewesProtocolDetailsData {
                enabled: true,
                control_port: 41264,
                data_port: 51264,
                x25519: String::new(),
                kem_keys: Default::default(),
            },
            signature: String::new(),
        });
        assert_eq!(gateway_json(&gw, GatewayType::Wg)["lewes"], true);
        assert!(gateway_json(&gw, GatewayType::MixnetEntry)["lewes"].is_null());
        assert!(gateway_json(&gw, GatewayType::MixnetExit)["lewes"].is_null());
        gw.lewes_protocol_details = None;
        assert_eq!(gateway_json(&gw, GatewayType::Wg)["lewes"], false);
    }
}

// Copyright 2025 - Nym Technologies SA <contact@nymtech.net>
// SPDX-License-Identifier: GPL-3.0-only

use std::time::Duration;

use crate::common::{
    TestBench, account_summary::*, credential_proxy::MockCredentialProxy, endpoints, nyxd_endpoints,
};

use futures::FutureExt;
use nym_vpn_api_client::response::NymVpnDeviceStatus;
use nym_vpn_lib_types::{AccountControllerErrorStateReason, AccountControllerState};
use wiremock::Mock;

/// How to use these tests :
///
/// 1. Create a TestBench object with TestBench::new.
/// This will spawn an AccountController that will be stopped on drop. It has a mock API and offline monitor and everything
/// 2. Use TestBench::register_mocks to give behaviors to the mock VPN API.
/// Mock are in common::endpoints and some response helpers can be find in the common crate as well
/// 3. Run your tests by giving commands to the TestBench (e.g. store_mock_account, go_offline)
///
/// 4. Use TestBench::assert_state to test the AC state. This takes care of yielding back to the tokio and wait a certain time for the state we're looking for

#[tokio::test]
async fn offline_test() -> anyhow::Result<()> {
    // Get the test_bench
    let mut test_bench = TestBench::new().await?;
    let credential_proxy = test_bench.credential_proxy.clone();

    // Adding behavior to the VPN API
    let mocks = vec![
        endpoints::synced_health(),
        endpoints::account_summary_with_device_200(account_ready_to_connect()),
        endpoints::register_account_200(mock_api_device(NymVpnDeviceStatus::Active)),
        endpoints::zknym_available_200(credential_proxy.clone()),
        endpoints::zknym_post(credential_proxy.clone()),
        endpoints::zknym_id(credential_proxy.clone()),
        endpoints::partial_verification_key_200(credential_proxy.clone()),
        endpoints::confirm_zk_nym_download_by_id_200(credential_proxy.clone()),
        endpoints::account_update_device_200(mock_api_device(NymVpnDeviceStatus::DeleteMe)),
    ];
    test_bench.register_vpn_api_mocks(mocks).await;

    // Simulating offline mode
    test_bench.go_offline()?;
    test_bench
        .assert_state(AccountControllerState::Offline)
        .await;

    test_bench.go_online()?;
    test_bench
        .assert_state(AccountControllerState::LoggedOut)
        .await;

    test_bench.store_mock_account().await?;
    test_bench
        .assert_state(AccountControllerState::Syncing)
        .await;
    test_bench
        .assert_state(AccountControllerState::ReadyToConnect)
        .await;

    test_bench.go_offline()?;
    test_bench
        .assert_state(AccountControllerState::Offline)
        .await;

    test_bench.go_online()?;
    test_bench
        .assert_state(AccountControllerState::Syncing)
        .await;
    test_bench
        .assert_state(AccountControllerState::ReadyToConnect)
        .await;

    test_bench.forget_account().await?;
    test_bench
        .assert_state(AccountControllerState::LoggedOut)
        .await;
    Ok(())
}

#[tokio::test]
async fn api_error_reponse_test() -> anyhow::Result<()> {
    // Get the test_bench
    let mut test_bench = TestBench::new().await?;

    // Adding behaviors to the VPN API
    let mocks = vec![
        endpoints::synced_health(),
        endpoints::account_summary_with_device_403(unrelated_error()),
    ];
    test_bench.register_vpn_api_mocks(mocks).await;

    // Commands
    test_bench.store_mock_account().await?;

    test_bench
        .assert_state(AccountControllerState::Error(
            AccountControllerErrorStateReason::ApiFailure {
                context: "SYNCING_STATE".into(),
                details: "55cbd0ee-4ff5-4f3d-930e-6f6a95ce849f".into(),
            },
        ))
        .await;
    Ok(())
}

#[tokio::test]
async fn unregistered_account_test() -> anyhow::Result<()> {
    // Get the test_bench
    let mut test_bench = TestBench::new().await?;

    // Adding behavior to the VPN API
    let mocks = vec![
        endpoints::synced_health(),
        endpoints::account_summary_with_device_403(unregistered_account()),
    ];
    test_bench.register_vpn_api_mocks(mocks).await;

    test_bench.store_mock_account().await?;

    test_bench
        .assert_state(AccountControllerState::Error(
            AccountControllerErrorStateReason::AccountStatusNotActive {
                status: "unregistered".into(),
            },
        ))
        .await;
    Ok(())
}

#[tokio::test]
async fn desynced_device_test() -> anyhow::Result<()> {
    // Get the test_bench
    let mut test_bench = TestBench::new().await?;

    // Adding behavior to the VPN API
    let mocks = vec![
        endpoints::desynced_health(),
        endpoints::account_summary_with_device_200(account_ready_to_connect()),
    ];
    test_bench.register_vpn_api_mocks(mocks).await;

    test_bench.store_mock_account().await?;

    test_bench
        .assert_state(AccountControllerState::Error(
            AccountControllerErrorStateReason::DeviceTimeDesynced,
        ))
        .await;
    Ok(())
}

#[tokio::test]
async fn inactive_account_test() -> anyhow::Result<()> {
    // Get the test_bench
    let mut test_bench = TestBench::new().await?;

    // Adding behavior to the VPN API
    let mocks = vec![
        endpoints::synced_health(),
        endpoints::account_summary_with_device_200(inactive_account()),
    ];
    test_bench.register_vpn_api_mocks(mocks).await;

    test_bench.store_mock_account().await?;

    test_bench
        .assert_state(AccountControllerState::Error(
            AccountControllerErrorStateReason::AccountStatusNotActive {
                status: "Inactive".into(),
            },
        ))
        .await;
    Ok(())
}

#[tokio::test]
async fn account_with_inactive_sub_test() -> anyhow::Result<()> {
    // Get the test_bench
    let mut test_bench = TestBench::new().await?;

    // Adding behavior to the VPN API
    let mocks = vec![
        endpoints::synced_health(),
        endpoints::account_summary_with_device_200(account_with_inactive_sub()),
    ];
    test_bench.register_vpn_api_mocks(mocks).await;

    test_bench.store_mock_account().await?;

    test_bench
        .assert_state(AccountControllerState::Error(
            AccountControllerErrorStateReason::InactiveSubscription,
        ))
        .await;
    Ok(())
}

#[tokio::test]
async fn account_with_max_device_test() -> anyhow::Result<()> {
    // Get the test_bench
    let mut test_bench = TestBench::new().await?;

    // Adding behavior to the VPN API
    let mocks = vec![
        endpoints::synced_health(),
        endpoints::account_summary_with_device_200(account_max_devices()),
    ];
    test_bench.register_vpn_api_mocks(mocks).await;

    test_bench.store_mock_account().await?;

    test_bench
        .assert_state(AccountControllerState::Error(
            AccountControllerErrorStateReason::MaxDeviceReached,
        ))
        .await;
    Ok(())
}

#[tokio::test]
async fn account_with_no_fair_usage_test() -> anyhow::Result<()> {
    // Get the test_bench
    let mut test_bench = TestBench::new().await?;

    // Adding behavior to the VPN API
    let mocks = vec![
        endpoints::synced_health(),
        endpoints::account_summary_with_device_200(account_no_fair_usage()),
    ];
    test_bench.register_vpn_api_mocks(mocks).await;

    test_bench.store_mock_account().await?;

    test_bench
        .assert_state(AccountControllerState::Error(
            AccountControllerErrorStateReason::BandwidthExceeded {
                context: "SYNCING_STATE".into(),
            },
        ))
        .await;
    Ok(())
}

#[tokio::test]
async fn zk_nym_issuance_test() -> anyhow::Result<()> {
    // Get the test_bench
    let mut test_bench = TestBench::new().await?;

    let credential_proxy = test_bench.credential_proxy.clone();

    // Adding behavior to the VPN API
    let mocks = vec![
        endpoints::synced_health(),
        endpoints::account_summary_with_device_200(account_ready_to_connect()),
        endpoints::zknym_available_200(credential_proxy.clone()),
        endpoints::zknym_post(credential_proxy.clone()),
        endpoints::zknym_id(credential_proxy.clone()),
        endpoints::partial_verification_key_200(credential_proxy.clone()),
        endpoints::confirm_zk_nym_download_by_id_200(credential_proxy.clone()),
    ];
    test_bench.register_vpn_api_mocks(mocks).await;

    // Commands start there
    test_bench.store_mock_account().await?;

    // Resulting state
    test_bench
        .assert_state(AccountControllerState::ReadyToConnect)
        .await;
    Ok(())
}

#[tokio::test]
async fn e2e_new_device_test() -> anyhow::Result<()> {
    // Get the test_bench
    let mut test_bench = TestBench::new().await?;

    let credential_proxy = test_bench.credential_proxy.clone();

    // Adding behavior to the VPN API
    let mocks = vec![
        endpoints::synced_health(),
        endpoints::account_summary_with_device_200(account_with_unregistered_device()),
        endpoints::register_account_200(mock_api_device(NymVpnDeviceStatus::Active)),
        endpoints::zknym_available_200(credential_proxy.clone()),
        endpoints::zknym_post(credential_proxy.clone()),
        endpoints::zknym_id(credential_proxy.clone()),
        endpoints::partial_verification_key_200(credential_proxy.clone()),
        endpoints::confirm_zk_nym_download_by_id_200(credential_proxy.clone()),
    ];
    test_bench.register_vpn_api_mocks(mocks).await;

    // Commands start there
    test_bench.store_mock_account().await?;

    test_bench.go_offline()?;
    test_bench
        .assert_state(AccountControllerState::Offline)
        .await;

    test_bench.go_online()?;
    test_bench
        .assert_state(AccountControllerState::Syncing)
        .await;

    // Resulting state
    test_bench
        .assert_state(AccountControllerState::ReadyToConnect)
        .await;
    Ok(())
}

#[tokio::test]
async fn decentralised_account_test() -> anyhow::Result<()> {
    // Get the test_bench
    let mut test_bench = TestBench::new().await?;

    let mocks = vec![nyxd_endpoints::get_account_exists()];
    test_bench.register_nyxd_mocks(mocks).await;

    // Simulating offline mode
    test_bench.go_offline()?;
    test_bench
        .assert_state(AccountControllerState::Offline)
        .await;

    test_bench.go_online()?;
    test_bench
        .assert_state(AccountControllerState::LoggedOut)
        .await;

    test_bench.store_mock_decentralised_account().await?;

    test_bench
        .assert_state(AccountControllerState::Decentralised)
        .await;

    test_bench.go_offline()?;
    test_bench
        .assert_state(AccountControllerState::Offline)
        .await;

    test_bench.go_online()?;
    test_bench
        .assert_state(AccountControllerState::Decentralised)
        .await;

    test_bench.forget_account().await?;
    test_bench
        .assert_state(AccountControllerState::LoggedOut)
        .await;
    Ok(())
}

const SLOW_HEALTH_DELAY: Duration = Duration::from_millis(300);

/// Everything a sync needs to reach ReadyToConnect, behind a slow health
/// check so the test can act while a sync is in flight.
fn slow_ready_to_connect_mocks(credential_proxy: MockCredentialProxy) -> Vec<Mock> {
    vec![
        endpoints::slow_synced_health(SLOW_HEALTH_DELAY),
        endpoints::account_summary_with_device_200(account_ready_to_connect()),
        endpoints::register_account_200(mock_api_device(NymVpnDeviceStatus::Active)),
        endpoints::zknym_available_200(credential_proxy.clone()),
        endpoints::zknym_post(credential_proxy.clone()),
        endpoints::zknym_id(credential_proxy.clone()),
        endpoints::partial_verification_key_200(credential_proxy.clone()),
        endpoints::confirm_zk_nym_download_by_id_200(credential_proxy),
        endpoints::account_update_device_200(mock_api_device(NymVpnDeviceStatus::DeleteMe)),
    ]
}

#[tokio::test]
async fn recent_validation_does_not_hold_up_a_connect() -> anyhow::Result<()> {
    let mut test_bench = TestBench::new().await?;
    let mocks = slow_ready_to_connect_mocks(test_bench.credential_proxy.clone());
    test_bench.register_vpn_api_mocks(mocks).await;

    test_bench.store_mock_account().await?;
    test_bench
        .assert_state(AccountControllerState::ReadyToConnect)
        .await;

    // What a connect does: refresh, then firewall the VPN API mid-sync.
    assert_eq!(
        test_bench
            .command_sender
            .background_refresh_account_state()
            .await,
        Ok(())
    );
    assert_eq!(
        test_bench.command_sender.set_vpn_api_firewall_up().await,
        Ok(())
    );
    assert_eq!(
        test_bench.state_receiver.get_state(),
        AccountControllerState::Syncing
    );

    let mut state_receiver = test_bench.state_receiver.clone();
    assert_eq!(
        state_receiver
            .wait_for_account_ready_to_connect()
            .now_or_never(),
        Some(Ok(()))
    );

    // A new device identity hasn't been validated yet.
    assert_eq!(
        test_bench.command_sender.reset_device_identity(None).await,
        Ok(())
    );
    assert!(
        state_receiver
            .wait_for_account_ready_to_connect()
            .now_or_never()
            .is_none()
    );

    assert_eq!(
        test_bench.command_sender.set_vpn_api_firewall_down().await,
        Ok(())
    );
    let ready = tokio::time::timeout(
        Duration::from_secs(10),
        state_receiver.wait_for_account_ready_to_connect(),
    )
    .await?;
    assert_eq!(ready, Ok(()));
    assert_eq!(
        test_bench.state_receiver.get_state(),
        AccountControllerState::ReadyToConnect
    );
    Ok(())
}

#[tokio::test]
async fn failed_recheck_holds_up_a_connect() -> anyhow::Result<()> {
    let mut test_bench = TestBench::new().await?;
    let mocks = slow_ready_to_connect_mocks(test_bench.credential_proxy.clone());
    test_bench.register_vpn_api_mocks(mocks).await;

    test_bench.store_mock_account().await?;
    test_bench
        .assert_state(AccountControllerState::ReadyToConnect)
        .await;

    test_bench.vpn_api_server.reset().await;
    test_bench
        .register_vpn_api_mocks(vec![
            endpoints::desynced_health(),
            endpoints::account_summary_with_device_200(account_ready_to_connect()),
        ])
        .await;

    let mut state_watcher = test_bench.state_receiver.subscribe();
    state_watcher.borrow_and_update();
    assert_eq!(
        test_bench
            .command_sender
            .background_refresh_account_state()
            .await,
        Ok(())
    );
    // Entering Syncing, then the retry after the failed sync.
    for _ in 0..2 {
        tokio::time::timeout(Duration::from_secs(10), state_watcher.changed()).await??;
    }
    assert_eq!(
        test_bench.state_receiver.get_state(),
        AccountControllerState::Syncing
    );

    let mut state_receiver = test_bench.state_receiver.clone();
    assert!(
        state_receiver
            .wait_for_account_ready_to_connect()
            .now_or_never()
            .is_none()
    );
    Ok(())
}

#[tokio::test]
async fn firewall_toggles_do_not_back_off_the_sync() -> anyhow::Result<()> {
    let mut test_bench = TestBench::new().await?;
    let mocks = slow_ready_to_connect_mocks(test_bench.credential_proxy.clone());
    test_bench.register_vpn_api_mocks(mocks).await;

    test_bench.store_mock_account().await?;
    test_bench
        .assert_state(AccountControllerState::ReadyToConnect)
        .await;

    // One firewall cycle per connect attempt, each landing mid-sync.
    assert_eq!(
        test_bench
            .command_sender
            .background_refresh_account_state()
            .await,
        Ok(())
    );
    for _ in 0..8 {
        assert_eq!(
            test_bench.command_sender.set_vpn_api_firewall_up().await,
            Ok(())
        );
        assert_eq!(
            test_bench.command_sender.set_vpn_api_firewall_down().await,
            Ok(())
        );
    }
    assert_eq!(
        test_bench.state_receiver.get_state(),
        AccountControllerState::Syncing
    );

    // Counted as failures, eight aborts would back the sync off by 8s.
    test_bench
        .assert_state_within(
            AccountControllerState::ReadyToConnect,
            Duration::from_secs(3),
        )
        .await;
    Ok(())
}

fn health_requests(requests: &[wiremock::Request]) -> usize {
    requests
        .iter()
        .filter(|request| request.url.path() == "/public/v1/health")
        .count()
}

#[tokio::test]
async fn path_change_restarts_the_sync_in_flight() -> anyhow::Result<()> {
    let mut test_bench = TestBench::new().await?;
    let mocks = slow_ready_to_connect_mocks(test_bench.credential_proxy.clone());
    test_bench.register_vpn_api_mocks(mocks).await;

    test_bench.store_mock_account().await?;
    test_bench
        .assert_state(AccountControllerState::ReadyToConnect)
        .await;
    let before = health_requests(&test_bench.vpn_api_server.received_requests().await.unwrap());

    assert_eq!(
        test_bench
            .command_sender
            .background_refresh_account_state()
            .await,
        Ok(())
    );
    // The tunnel came up while the health check was in flight: wait for the
    // request to reach the server, or the restart beats it there and only
    // one request is ever sent.
    tokio::time::timeout(Duration::from_secs(5), async {
        while health_requests(&test_bench.vpn_api_server.received_requests().await.unwrap())
            == before
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the refresh sends a health request");
    assert_eq!(
        test_bench.command_sender.set_resolver_overrides(None).await,
        Ok(())
    );
    test_bench
        .assert_state_within(
            AccountControllerState::ReadyToConnect,
            Duration::from_secs(10),
        )
        .await;

    let after = health_requests(&test_bench.vpn_api_server.received_requests().await.unwrap());
    assert_eq!(after - before, 2, "the sync restarts on the new client");
    Ok(())
}

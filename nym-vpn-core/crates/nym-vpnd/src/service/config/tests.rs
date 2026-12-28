// Copyright 2025 - Nym Technologies SA <contact@nymtech.net>
// SPDX-License-Identifier: GPL-3.0-only

use std::{net::IpAddr, str::FromStr};

use pretty_assertions::assert_eq;
use tempfile::tempdir;

use super::*;

// Test migrating from TOML to the latest JSON version
async fn run_migrate_toml_test(
    toml_content: &str,
    json_latest_content: &str,
    entry_point: nym_vpn_lib_types::EntryPoint,
    exit_point: nym_vpn_lib_types::ExitPoint,
) {
    let temp_dir = tempdir().unwrap();
    let config_path = temp_dir.path();

    let network_config_path = config_path.join("tulips");
    let _ = fs::create_dir_all(&network_config_path).await;
    let toml_path = network_config_path.join(DEFAULT_CONFIG_FILE_TOML);
    let json_path = network_config_path.join(DEFAULT_CONFIG_FILE_JSON);

    fs::write(&toml_path, toml_content).await.unwrap();

    // Loading migrates and writes the latest JSON straight back to disk.
    let config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    let config = config_manager.config();
    assert_eq!(config.entry_point, entry_point);
    assert_eq!(config.exit_point, exit_point);

    assert!(!toml_path.exists());
    assert!(json_path.exists());

    let config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    let config = config_manager.config();
    assert_eq!(config.entry_point, entry_point);
    assert_eq!(config.exit_point, exit_point);

    let read_json_content = fs::read_to_string(&json_path).await.unwrap();
    assert_eq!(json_latest_content, read_json_content);
}

async fn run_migrate_json_test(json_old_content: &str, json_latest_content: &str) {
    let temp_dir = tempdir().unwrap();
    let config_path = temp_dir.path();

    let network_config_path = config_path.join("tulips");
    let _ = fs::create_dir_all(&network_config_path).await;
    let json_path = network_config_path.join(DEFAULT_CONFIG_FILE_JSON);

    fs::write(&json_path, json_old_content).await.unwrap();

    // Loading migrates and writes the latest JSON straight back to disk.
    let _config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();

    // Compared as values: whitespace and key order are irrelevant.
    let read_json_content = fs::read_to_string(&json_path).await.unwrap();
    let expected: serde_json::Value = serde_json::from_str(json_latest_content).unwrap();
    let actual: serde_json::Value = serde_json::from_str(&read_json_content).unwrap();
    assert_eq!(expected, actual);
}

async fn run_serialize_test(config: nym_vpn_lib_types::VpnServiceConfig) {
    let temp_dir = tempdir().unwrap();
    let config_path = temp_dir.path();

    let network_config_path = config_path.join("tulips");

    let mut config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    config_manager.set_config(config.clone()).await;
    assert!(config_manager.write_to_file().await.is_ok());
    drop(config_manager);

    let config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    let read_config = config_manager.config();
    assert_eq!(&config, read_config);
}

async fn run_fallback_test(broken_json_content: &str) {
    let temp_dir = tempdir().unwrap();
    let config_path = temp_dir.path();

    let network_config_path = config_path.join("tulips");
    let _ = fs::create_dir_all(&network_config_path).await;
    let json_path = network_config_path.join(DEFAULT_CONFIG_FILE_JSON);

    fs::write(&json_path, broken_json_content).await.unwrap();

    let config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();

    assert_eq!(
        config_manager.config(),
        &nym_vpn_lib_types::VpnServiceConfig::default()
    );

    // Preserved as .bak, not silently overwritten with defaults.
    let bak_path = json_path.with_extension("json.bak");
    let bak_content = fs::read_to_string(&bak_path).await.unwrap();
    assert_eq!(bak_content, broken_json_content);

    // The default written in its place must parse on the next start.
    let config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    assert_eq!(
        config_manager.config(),
        &nym_vpn_lib_types::VpnServiceConfig::default()
    );
    // Second start read a valid file, so the .bak must not have been replaced.
    let bak_content = fs::read_to_string(&bak_path).await.unwrap();
    assert_eq!(bak_content, broken_json_content);
}

#[tokio::test]
async fn test_service_config_migrate_toml_location() {
    let toml_content = r#"
[entry_point.Location]
location = "FR"

[exit_point.Location]
location = "BE"
"#;

    let json_content = r#"{
  "version": "v8",
  "entry_point": {
    "country": {
      "two_letter_iso_country_code": "FR"
    }
  },
  "exit_point": {
    "country": {
      "two_letter_iso_country_code": "BE"
    }
  },
  "allow_lan": true,
  "disable_ipv6": true,
  "enable_two_hop": true,
  "enable_bridges": false,
  "enable_lewes_protocol": false,
  "netstack": false,
  "min_gateway_vpn_performance": null,
  "residential_exit": false,
  "enable_custom_dns": false,
  "custom_dns": [],
  "enable_ad_blocking": false,
  "mixnet_traffic": {
    "poisson_parameter_for_loop_cover_stream": null,
    "average_packet_delay": null,
    "message_sending_average_delay": null,
    "disable_poisson_rate": false,
    "disable_background_cover_traffic": false,
    "min_mixnode_performance": null,
    "min_gateway_mixnet_performance": null
  },
  "killswitch": false,
  "legacy_split_tunnel": false,
  "inbound_exemptions": [],
  "stealth_api": false,
  "gateway_independence": {
    "enable_notifications": true,
    "different_node_family": true,
    "different_asn": true,
    "different_subnet": true
  },
  "always_on": false,
  "dual_tunnel": false,
  "mixnet_through_fast": true,
  "mixnet_entry_point": {
    "country": {
      "two_letter_iso_country_code": "FR"
    }
  },
  "mixnet_exit_point": {
    "country": {
      "two_letter_iso_country_code": "BE"
    }
  }
}"#;

    let entry_point = nym_vpn_lib_types::EntryPoint::Country {
        two_letter_iso_country_code: "FR".to_string(),
    };

    let exit_point = nym_vpn_lib_types::ExitPoint::Country {
        two_letter_iso_country_code: "BE".to_string(),
    };

    run_migrate_toml_test(toml_content, json_content, entry_point, exit_point).await;
}

#[tokio::test]
async fn test_service_config_migrate_gateway() {
    let toml_content = r#"
[entry_point.Gateway]
identity = [ 92, 25, 33, 77, 4, 117, 82, 117, 246, 239, 233, 11, 129, 183, 86, 194, 140, 95, 21, 196, 121, 130, 232, 195, 71, 173, 66, 124, 5, 14, 114, 107, ]

[exit_point.Gateway]
identity = [ 99, 23, 98, 234, 66, 161, 195, 63, 155, 161, 250, 207, 17, 158, 136, 114, 215, 90, 236, 161, 231, 176, 140, 190, 147, 182, 64, 171, 145, 31, 245, 186, ]
"#;

    let json_content = r#"{
  "version": "v8",
  "entry_point": {
    "gateway": {
      "identity": "7CWjY3QFoA9dgE535u9bQiXCfzgMZvSpJu842GA1Wn42"
    }
  },
  "exit_point": {
    "gateway": {
      "identity": "7fp3cmzCvgeRgbB1ycTnK6RokjHNqPmCCSBG23gyxshj"
    }
  },
  "allow_lan": true,
  "disable_ipv6": true,
  "enable_two_hop": true,
  "enable_bridges": false,
  "enable_lewes_protocol": false,
  "netstack": false,
  "min_gateway_vpn_performance": null,
  "residential_exit": false,
  "enable_custom_dns": false,
  "custom_dns": [],
  "enable_ad_blocking": false,
  "mixnet_traffic": {
    "poisson_parameter_for_loop_cover_stream": null,
    "average_packet_delay": null,
    "message_sending_average_delay": null,
    "disable_poisson_rate": false,
    "disable_background_cover_traffic": false,
    "min_mixnode_performance": null,
    "min_gateway_mixnet_performance": null
  },
  "killswitch": false,
  "legacy_split_tunnel": false,
  "inbound_exemptions": [],
  "stealth_api": false,
  "gateway_independence": {
    "enable_notifications": true,
    "different_node_family": true,
    "different_asn": true,
    "different_subnet": true
  },
  "always_on": false,
  "dual_tunnel": false,
  "mixnet_through_fast": true,
  "mixnet_entry_point": "random",
  "mixnet_exit_point": "random"
}"#;

    let entry_point = nym_vpn_lib_types::EntryPoint::Gateway {
        identity: nym_vpn_lib_types::NodeIdentity::from_str(
            "7CWjY3QFoA9dgE535u9bQiXCfzgMZvSpJu842GA1Wn42",
        )
        .unwrap(),
    };

    let exit_point = nym_vpn_lib_types::ExitPoint::Gateway {
        identity: nym_vpn_lib_types::NodeIdentity::from_str(
            "7fp3cmzCvgeRgbB1ycTnK6RokjHNqPmCCSBG23gyxshj",
        )
        .unwrap(),
    };

    run_migrate_toml_test(toml_content, json_content, entry_point, exit_point).await;
}

#[tokio::test]
#[ignore] // Temporarily disabled due to issues with ExitPoint::Address (de)serialisation.
async fn test_service_config_migrate_toml_address() {
    let toml_content = r#"
[entry_point.Gateway]
identity = [92, 25, 33, 77, 4, 117, 82, 117, 246, 239, 233, 11, 129, 183, 86, 194, 140, 95, 21, 196, 121, 130, 232, 195, 71, 173, 66, 124, 5, 14, 114, 107]

[exit_point.Address]
address = [5, 56, 84, 195, 94, 238, 210, 124, 65, 143, 209, 144, 22, 255, 91, 188, 35, 50, 144, 234, 226, 114, 99, 40, 10, 102, 200, 170, 19, 162, 86, 134, 84, 20, 195, 193, 42, 194, 230, 153, 163, 90, 214, 216, 196, 166, 87, 132, 206, 215, 91, 89, 51, 98, 72, 156, 159, 248, 109, 225, 152, 204, 80, 97, 9, 62, 22, 108, 155, 95, 153, 29, 143, 48, 208, 5, 101, 231, 176, 93, 107, 229, 11, 225, 145, 1, 14, 219, 44, 88, 199, 206, 40, 185, 150, 151]
"#;

    let json_content = r#"{
  "version": "v8",
  "entry_point": {
    "gateway": {
      "identity": "7CWjY3QFoA9dgE535u9bQiXCfzgMZvSpJu842GA1Wn42"
    }
  },
  "exit_point": {
    "address": {
            "address": "MNrmKzuKjNdbEhfPUzVNfjw63oBQNSayqoQKGL4JjAV.6fDcSN6faGpvA3pd3riCwjpzXc7RQfWmGMa82UVoEwKE@d5adfJNtcdZW2XwK85JAAU8nXAs9JCPYn2RNvDLZn4e"
    }
  },
  "disable_ipv6": true,
  "enable_two_hop": true,
  "enable_bridges": false,
  "enable_lewes_protocol": false,
  "netstack": false,
  "min_gateway_vpn_performance": null,
  "residential_exit": false,
  "custom_dns": null,
  "mixnet_traffic": {
    "poisson_parameter_for_loop_cover_stream": null,
    "average_packet_delay": null,
    "message_sending_average_delay": null,
    "disable_poisson_rate": false,
    "disable_background_cover_traffic": false,
    "min_mixnode_performance": null,
    "min_gateway_mixnet_performance": null
  },
  "killswitch": false,
  "legacy_split_tunnel": false,
  "inbound_exemptions": [],
  "stealth_api": false,
  "gateway_independence": {
    "enable_notifications": true,
    "different_node_family": true,
    "different_asn": true,
    "different_subnet": true
  },
  "always_on": false,
  "dual_tunnel": false,
  "mixnet_through_fast": true,
  "mixnet_entry_point": "random",
  "mixnet_exit_point": "random"
}"#;

    let entry_point = nym_vpn_lib_types::EntryPoint::Gateway {
        identity: nym_vpn_lib_types::NodeIdentity::from_str(
            "7CWjY3QFoA9dgE535u9bQiXCfzgMZvSpJu842GA1Wn42",
        )
        .unwrap(),
    };

    let exit_point = nym_vpn_lib_types::ExitPoint::Address {
            address: Box::new(
                nym_vpn_lib_types::Recipient::from_str("MNrmKzuKjNdbEhfPUzVNfjw63oBQNSayqoQKGL4JjAV.6fDcSN6faGpvA3pd3riCwjpzXc7RQfWmGMa82UVoEwKE@d5adfJNtcdZW2XwK85JAAU8nXAs9JCPYn2RNvDLZn4e").unwrap(),
            )
        };

    run_migrate_toml_test(toml_content, json_content, entry_point, exit_point).await;
}

#[tokio::test]
async fn test_service_config_migrate_toml_random() {
    let toml_content = r#"
entry_point = "Random"
exit_point = "Random"
"#;

    let json_content = r#"{
  "version": "v8",
  "entry_point": "random",
  "exit_point": "random",
  "allow_lan": true,
  "disable_ipv6": true,
  "enable_two_hop": true,
  "enable_bridges": false,
  "enable_lewes_protocol": false,
  "netstack": false,
  "min_gateway_vpn_performance": null,
  "residential_exit": false,
  "enable_custom_dns": false,
  "custom_dns": [],
  "enable_ad_blocking": false,
  "mixnet_traffic": {
    "poisson_parameter_for_loop_cover_stream": null,
    "average_packet_delay": null,
    "message_sending_average_delay": null,
    "disable_poisson_rate": false,
    "disable_background_cover_traffic": false,
    "min_mixnode_performance": null,
    "min_gateway_mixnet_performance": null
  },
  "killswitch": false,
  "legacy_split_tunnel": false,
  "inbound_exemptions": [],
  "stealth_api": false,
  "gateway_independence": {
    "enable_notifications": true,
    "different_node_family": true,
    "different_asn": true,
    "different_subnet": true
  },
  "always_on": false,
  "dual_tunnel": false,
  "mixnet_through_fast": true,
  "mixnet_entry_point": "random",
  "mixnet_exit_point": "random"
}"#;

    let entry_point = nym_vpn_lib_types::EntryPoint::Random;
    let exit_point = nym_vpn_lib_types::ExitPoint::Random;

    run_migrate_toml_test(toml_content, json_content, entry_point, exit_point).await;
}

#[tokio::test]
async fn test_service_config_migrate_from_v1() {
    let json_v1_content = r#"{
  "version": "v1",
  "entry_point": {
    "gateway": {
      "identity": "7CWjY3QFoA9dgE535u9bQiXCfzgMZvSpJu842GA1Wn42"
    }
  },
  "exit_point": {
    "address": {
      "address": "MNrmKzuKjNdbEhfPUzVNfjw63oBQNSayqoQKGL4JjAV.6fDcSN6faGpvA3pd3riCwjpzXc7RQfWmGMa82UVoEwKE@d5adfJNtcdZW2XwK85JAAU8nXAs9JCPYn2RNvDLZn4e"
    }
  }
}"#;

    let json_latest_content = r#"{
  "version": "v8",
  "entry_point": {
    "gateway": {
      "identity": "7CWjY3QFoA9dgE535u9bQiXCfzgMZvSpJu842GA1Wn42"
    }
  },
  "exit_point": {
    "address": {
      "address": "MNrmKzuKjNdbEhfPUzVNfjw63oBQNSayqoQKGL4JjAV.6fDcSN6faGpvA3pd3riCwjpzXc7RQfWmGMa82UVoEwKE@d5adfJNtcdZW2XwK85JAAU8nXAs9JCPYn2RNvDLZn4e"
    }
  },
  "allow_lan": true,
  "disable_ipv6": true,
  "enable_two_hop": true,
  "enable_bridges": false,
  "enable_lewes_protocol": false,
  "netstack": false,
  "min_gateway_vpn_performance": null,
  "residential_exit": false,
  "enable_custom_dns": false,
  "custom_dns": [],
  "enable_ad_blocking": false,
  "mixnet_traffic": {
    "poisson_parameter_for_loop_cover_stream": null,
    "average_packet_delay": null,
    "message_sending_average_delay": null,
    "disable_poisson_rate": false,
    "disable_background_cover_traffic": false,
    "min_mixnode_performance": null,
    "min_gateway_mixnet_performance": null
  },
  "killswitch": false,
  "legacy_split_tunnel": false,
  "inbound_exemptions": [],
  "stealth_api": false,
  "gateway_independence": {
    "enable_notifications": true,
    "different_node_family": true,
    "different_asn": true,
    "different_subnet": true
  },
  "always_on": false,
  "dual_tunnel": false,
  "mixnet_through_fast": true,
  "mixnet_entry_point": "random",
  "mixnet_exit_point": "random"
}"#;

    run_migrate_json_test(json_v1_content, json_latest_content).await;
}

#[tokio::test]
async fn test_service_config_migrate_from_v2() {
    let json_v2_content = r#"{
  "version": "v2",
  "entry_point": {
    "gateway": {
      "identity": "7CWjY3QFoA9dgE535u9bQiXCfzgMZvSpJu842GA1Wn42"
    }
  },
  "exit_point": {
    "address": {
      "address": "MNrmKzuKjNdbEhfPUzVNfjw63oBQNSayqoQKGL4JjAV.6fDcSN6faGpvA3pd3riCwjpzXc7RQfWmGMa82UVoEwKE@d5adfJNtcdZW2XwK85JAAU8nXAs9JCPYn2RNvDLZn4e"
    }
  },
  "dns": "192.168.50.1",
  "allow_lan": false,
  "disable_ipv6": false,
  "enable_two_hop": true,
  "enable_bridges": false,
  "netstack": false,
  "disable_poisson_rate": false,
  "disable_background_cover_traffic": false,
  "min_mixnode_performance": null,
  "min_gateway_mixnet_performance": null,
  "min_gateway_vpn_performance": null,
  "residential_exit": false
}"#;

    let json_latest_content = r#"{
  "version": "v8",
  "entry_point": {
    "gateway": {
      "identity": "7CWjY3QFoA9dgE535u9bQiXCfzgMZvSpJu842GA1Wn42"
    }
  },
  "exit_point": {
    "address": {
      "address": "MNrmKzuKjNdbEhfPUzVNfjw63oBQNSayqoQKGL4JjAV.6fDcSN6faGpvA3pd3riCwjpzXc7RQfWmGMa82UVoEwKE@d5adfJNtcdZW2XwK85JAAU8nXAs9JCPYn2RNvDLZn4e"
    }
  },
  "allow_lan": false,
  "disable_ipv6": false,
  "enable_two_hop": true,
  "enable_bridges": false,
  "enable_lewes_protocol": false,
  "netstack": false,
  "min_gateway_vpn_performance": null,
  "residential_exit": false,
  "enable_custom_dns": true,
  "custom_dns": [ "192.168.50.1" ],
  "enable_ad_blocking": false,
  "mixnet_traffic": {
    "poisson_parameter_for_loop_cover_stream": null,
    "average_packet_delay": null,
    "message_sending_average_delay": null,
    "disable_poisson_rate": false,
    "disable_background_cover_traffic": false,
    "min_mixnode_performance": null,
    "min_gateway_mixnet_performance": null
  },
  "killswitch": true,
  "legacy_split_tunnel": false,
  "inbound_exemptions": [],
  "stealth_api": false,
  "gateway_independence": {
    "enable_notifications": true,
    "different_node_family": true,
    "different_asn": true,
    "different_subnet": true
  },
  "always_on": false,
  "dual_tunnel": false,
  "mixnet_through_fast": true,
  "mixnet_entry_point": "random",
  "mixnet_exit_point": "random"
}"#;

    run_migrate_json_test(json_v2_content, json_latest_content).await;
}

#[tokio::test]
async fn test_service_config_migrate_from_v3() {
    let json_v3_content = r#"{
  "version": "v3",
  "entry_point": {
    "gateway": {
      "identity": "7CWjY3QFoA9dgE535u9bQiXCfzgMZvSpJu842GA1Wn42"
    }
  },
  "exit_point": {
    "address": {
      "address": "MNrmKzuKjNdbEhfPUzVNfjw63oBQNSayqoQKGL4JjAV.6fDcSN6faGpvA3pd3riCwjpzXc7RQfWmGMa82UVoEwKE@d5adfJNtcdZW2XwK85JAAU8nXAs9JCPYn2RNvDLZn4e"
    }
  },
  "allow_lan": false,
  "disable_ipv6": false,
  "enable_two_hop": true,
  "enable_bridges": false,
  "netstack": false,
  "disable_poisson_rate": false,
  "disable_background_cover_traffic": false,
  "min_mixnode_performance": null,
  "min_gateway_mixnet_performance": null,
  "min_gateway_vpn_performance": null,
  "residential_exit": false,
  "custom_dns": [
    "192.168.50.1",
    "2001:db8:85a3::8a2e:370:7334"
  ]
}"#;

    let json_latest_content = r#"{
  "version": "v8",
  "entry_point": {
    "gateway": {
      "identity": "7CWjY3QFoA9dgE535u9bQiXCfzgMZvSpJu842GA1Wn42"
    }
  },
  "exit_point": {
    "address": {
      "address": "MNrmKzuKjNdbEhfPUzVNfjw63oBQNSayqoQKGL4JjAV.6fDcSN6faGpvA3pd3riCwjpzXc7RQfWmGMa82UVoEwKE@d5adfJNtcdZW2XwK85JAAU8nXAs9JCPYn2RNvDLZn4e"
    }
  },
  "allow_lan": false,
  "disable_ipv6": false,
  "enable_two_hop": true,
  "enable_bridges": false,
  "enable_lewes_protocol": false,
  "netstack": false,
  "min_gateway_vpn_performance": null,
  "residential_exit": false,
  "enable_custom_dns": true,
  "custom_dns": [
    "192.168.50.1",
    "2001:db8:85a3::8a2e:370:7334"
  ],
  "enable_ad_blocking": false,
  "mixnet_traffic": {
    "poisson_parameter_for_loop_cover_stream": null,
    "average_packet_delay": null,
    "message_sending_average_delay": null,
    "disable_poisson_rate": false,
    "disable_background_cover_traffic": false,
    "min_mixnode_performance": null,
    "min_gateway_mixnet_performance": null
  },
  "killswitch": false,
  "legacy_split_tunnel": false,
  "inbound_exemptions": [],
  "stealth_api": false,
  "gateway_independence": {
    "enable_notifications": true,
    "different_node_family": true,
    "different_asn": true,
    "different_subnet": true
  },
  "always_on": false,
  "dual_tunnel": false,
  "mixnet_through_fast": true,
  "mixnet_entry_point": "random",
  "mixnet_exit_point": "random"
}"#;

    run_migrate_json_test(json_v3_content, json_latest_content).await;
}

#[tokio::test]
async fn test_service_config_migrate_from_v4() {
    let json_v4_content = r#"{
  "version": "v4",
  "entry_point": {
    "gateway": {
      "identity": "7CWjY3QFoA9dgE535u9bQiXCfzgMZvSpJu842GA1Wn42"
    }
  },
  "exit_point": {
    "address": {
      "address": "MNrmKzuKjNdbEhfPUzVNfjw63oBQNSayqoQKGL4JjAV.6fDcSN6faGpvA3pd3riCwjpzXc7RQfWmGMa82UVoEwKE@d5adfJNtcdZW2XwK85JAAU8nXAs9JCPYn2RNvDLZn4e"
    }
  },
  "allow_lan": false,
  "disable_ipv6": false,
  "enable_two_hop": true,
  "enable_bridges": false,
  "netstack": false,
  "disable_poisson_rate": true,
  "disable_background_cover_traffic": true,
  "min_mixnode_performance": 56,
  "min_gateway_mixnet_performance": 78,
  "min_gateway_vpn_performance": 23,
  "residential_exit": false,
  "enable_custom_dns": true,
  "custom_dns": [
    "192.168.50.1",
    "2001:db8:85a3::8a2e:370:7334"
  ],
  "network_stats": {
    "enabled": true,
    "allow_disconnected": false
  }
}"#;

    let json_latest_content = r#"{
  "version": "v8",
  "entry_point": {
    "gateway": {
      "identity": "7CWjY3QFoA9dgE535u9bQiXCfzgMZvSpJu842GA1Wn42"
    }
  },
  "exit_point": {
    "address": {
      "address": "MNrmKzuKjNdbEhfPUzVNfjw63oBQNSayqoQKGL4JjAV.6fDcSN6faGpvA3pd3riCwjpzXc7RQfWmGMa82UVoEwKE@d5adfJNtcdZW2XwK85JAAU8nXAs9JCPYn2RNvDLZn4e"
    }
  },
  "allow_lan": false,
  "disable_ipv6": false,
  "enable_two_hop": true,
  "enable_bridges": false,
  "enable_lewes_protocol": false,
  "netstack": false,
  "min_gateway_vpn_performance": 23,
  "residential_exit": false,
  "enable_custom_dns": true,
  "custom_dns": [
    "192.168.50.1",
    "2001:db8:85a3::8a2e:370:7334"
  ],
  "enable_ad_blocking": false,
  "mixnet_traffic": {
    "poisson_parameter_for_loop_cover_stream": null,
    "average_packet_delay": null,
    "message_sending_average_delay": null,
    "disable_poisson_rate": true,
    "disable_background_cover_traffic": true,
    "min_mixnode_performance": 56,
    "min_gateway_mixnet_performance": 78
  },
  "killswitch": false,
  "legacy_split_tunnel": false,
  "inbound_exemptions": [],
  "stealth_api": false,
  "gateway_independence": {
    "enable_notifications": true,
    "different_node_family": true,
    "different_asn": true,
    "different_subnet": true
  },
  "always_on": false,
  "dual_tunnel": false,
  "mixnet_through_fast": true,
  "mixnet_entry_point": "random",
  "mixnet_exit_point": "random"
}"#;

    run_migrate_json_test(json_v4_content, json_latest_content).await;
}

#[tokio::test]
async fn test_service_config_migrate_from_v5() {
    let json_v5_content = r#"{
  "version": "v5",
  "entry_point": {
    "gateway": {
      "identity": "7CWjY3QFoA9dgE535u9bQiXCfzgMZvSpJu842GA1Wn42"
    }
  },
  "exit_point": {
    "address": {
      "address": "MNrmKzuKjNdbEhfPUzVNfjw63oBQNSayqoQKGL4JjAV.6fDcSN6faGpvA3pd3riCwjpzXc7RQfWmGMa82UVoEwKE@d5adfJNtcdZW2XwK85JAAU8nXAs9JCPYn2RNvDLZn4e"
    }
  },
  "allow_lan": false,
  "disable_ipv6": false,
  "enable_two_hop": true,
  "enable_bridges": false,
  "netstack": false,
  "min_gateway_vpn_performance": 23,
  "residential_exit": false,
  "enable_custom_dns": true,
  "custom_dns": [
    "192.168.50.1",
    "2001:db8:85a3::8a2e:370:7334"
  ],
  "enable_ad_blocking": false,
  "mixnet_traffic": {
    "poisson_parameter_for_loop_cover_stream": 12,
    "average_packet_delay": 34,
    "message_sending_average_delay": 56,
    "disable_poisson_rate": true,
    "disable_background_cover_traffic": true,
    "min_mixnode_performance": 78,
    "min_gateway_mixnet_performance": 90
  },
  "network_stats": {
    "enabled": true,
    "allow_disconnected": false
  }
}"#;

    let json_latest_content = r#"{
  "version": "v8",
  "entry_point": {
    "gateway": {
      "identity": "7CWjY3QFoA9dgE535u9bQiXCfzgMZvSpJu842GA1Wn42"
    }
  },
  "exit_point": {
    "address": {
      "address": "MNrmKzuKjNdbEhfPUzVNfjw63oBQNSayqoQKGL4JjAV.6fDcSN6faGpvA3pd3riCwjpzXc7RQfWmGMa82UVoEwKE@d5adfJNtcdZW2XwK85JAAU8nXAs9JCPYn2RNvDLZn4e"
    }
  },
  "allow_lan": false,
  "disable_ipv6": false,
  "enable_two_hop": true,
  "enable_bridges": false,
  "enable_lewes_protocol": false,
  "netstack": false,
  "min_gateway_vpn_performance": 23,
  "residential_exit": false,
  "enable_custom_dns": true,
  "custom_dns": [
    "192.168.50.1",
    "2001:db8:85a3::8a2e:370:7334"
  ],
  "enable_ad_blocking": false,
  "mixnet_traffic": {
    "poisson_parameter_for_loop_cover_stream": 12,
    "average_packet_delay": 34,
    "message_sending_average_delay": 56,
    "disable_poisson_rate": true,
    "disable_background_cover_traffic": true,
    "min_mixnode_performance": 78,
    "min_gateway_mixnet_performance": 90
  },
  "killswitch": false,
  "legacy_split_tunnel": false,
  "inbound_exemptions": [],
  "stealth_api": false,
  "gateway_independence": {
    "enable_notifications": true,
    "different_node_family": true,
    "different_asn": true,
    "different_subnet": true
  },
  "always_on": false,
  "dual_tunnel": false,
  "mixnet_through_fast": true,
  "mixnet_entry_point": "random",
  "mixnet_exit_point": "random"
}"#;

    run_migrate_json_test(json_v5_content, json_latest_content).await;
}

#[tokio::test]
async fn test_service_config_migrate_from_v6() {
    let json_v6_content = r#"{
  "version": "v6",
  "entry_point": {
    "country": {
      "two_letter_iso_country_code": "CH"
    }
  },
  "exit_point": {
    "country": {
      "two_letter_iso_country_code": "CH"
    }
  },
  "allow_lan": true,
  "disable_ipv6": false,
  "enable_two_hop": true,
  "enable_bridges": false,
  "enable_lewes_protocol": false,
  "netstack": false,
  "min_gateway_vpn_performance": null,
  "residential_exit": false,
  "enable_custom_dns": false,
  "custom_dns": [],
  "mixnet_traffic": {
    "poisson_parameter_for_loop_cover_stream": null,
    "average_packet_delay": null,
    "message_sending_average_delay": null,
    "disable_poisson_rate": false,
    "disable_background_cover_traffic": false,
    "min_mixnode_performance": null,
    "min_gateway_mixnet_performance": null
  },
  "network_stats": {
    "enabled": true,
    "allow_disconnected": false
  }
}"#;

    let json_latest_content = r#"{
  "version": "v8",
  "entry_point": {
    "country": {
      "two_letter_iso_country_code": "CH"
    }
  },
  "exit_point": {
    "country": {
      "two_letter_iso_country_code": "CH"
    }
  },
  "allow_lan": true,
  "disable_ipv6": false,
  "enable_two_hop": true,
  "enable_bridges": false,
  "enable_lewes_protocol": false,
  "netstack": false,
  "min_gateway_vpn_performance": null,
  "residential_exit": false,
  "enable_custom_dns": false,
  "custom_dns": [],
  "enable_ad_blocking": false,
  "mixnet_traffic": {
    "poisson_parameter_for_loop_cover_stream": null,
    "average_packet_delay": null,
    "message_sending_average_delay": null,
    "disable_poisson_rate": false,
    "disable_background_cover_traffic": false,
    "min_mixnode_performance": null,
    "min_gateway_mixnet_performance": null
  },
  "killswitch": false,
  "legacy_split_tunnel": false,
  "inbound_exemptions": [],
  "stealth_api": false,
  "gateway_independence": {
    "enable_notifications": true,
    "different_node_family": true,
    "different_asn": true,
    "different_subnet": true
  },
  "always_on": false,
  "dual_tunnel": false,
  "mixnet_through_fast": true,
  "mixnet_entry_point": {
    "country": {
      "two_letter_iso_country_code": "CH"
    }
  },
  "mixnet_exit_point": {
    "country": {
      "two_letter_iso_country_code": "CH"
    }
  }
}"#;

    run_migrate_json_test(json_v6_content, json_latest_content).await;
}

#[tokio::test]
async fn test_service_config_fallback_default_v1() {
    let broken_json_content = r#"{
  "version": "v1",
  "entrXy_point": {
    "gateway": {
      "identity": "7CWjY3QFoA9dgE535u9bQiXCfzgMZvSpJu842GA1Wn42"
    }
  },
  "exit_point": {
    "address": {
      "address": "MNrmKzuKjNdbEhfPUzVNfjw63oBQNSayqoQKGL4JjAV.6fDcSN6faGpvA3pd3riCwjpzXc7RQfWmGMa82UVoEwKE@d5adfJNtcdZW2XwK85JAAU8nXAs9JCPYn2RNvDLZn4e"
    }
  }
}"#;
    run_fallback_test(broken_json_content).await;
}

#[tokio::test]
async fn test_service_config_fallback_default_v2() {
    let broken_json_content = r#"{
  "version": "v2",
  "entry_point": {
    "gateway": {
      "identity": "7CWjY3QFoA9dgE535u9bQiXCfzgMZvSpJu842GA1Wn42"
    }
  },
  "exit_point": {
    "address": {
      "address": "MNrmKzuKjNdbEhfPUzVNfjw63oBQNSayqoQKGL4JjAV.6fDcSN6faGpvA3pd3riCwjpzXc7RQfWmGMa82UVoEwKE@d5adfJNtcdZW2XwK85JAAU8nXAs9JCPYn2RNvDLZn4e"
    }
  },
  "dns": null,
  "disable_ipv6": false,
  "enable_two_hop": true,
  "enable_bridges": false,
  "netstack": false,
  "disable_poisson_rate": false,
  "disable_background_cover_traffic": false,
  "min_mixnode_performance": null,
  "min_gateway_mixnet_performance": null,
  "min_gateway_vpn_performance": null,
  "residential_exit": false
}"#;

    run_fallback_test(broken_json_content).await;
}

#[tokio::test]
async fn test_service_config_fallback_default_v3() {
    let broken_json_content = r#"{
  "version": "v3",
  "entry_point": {
    "gateway": {
      "identity": "7CWjY3QFoA9dgE535u9bQiXCfzgMZvSpJu842GA1Wn42"
    }
  },
  "exit_point": {
    "address": {
      "address": "MNrmKzuKjNdbEhfPUzVNfjw63oBQNSayqoQKGL4JjAV.6fDcSN6faGpvA3pd3riCwjpzXc7RQfWmGMa82UVoEwKE@d5adfJNtcdZW2XwK85JAAU8nXAs9JCPYn2RNvDLZn4e"
    }
  },
  "dns": null,
  "disable_ipv6": false,
  "enable_two_hop": true,
  "enable_bridges": false,
  "netstack": false,
  "disable_poisson_rate": false,
  "disable_background_cover_traffic": false,
  "min_mixnode_performance": null,
  "min_gateway_mixnet_performance": null,
  "min_gateway_vpn_performance": null,
  "residential_exit": false,
  "custom_dns": [ "1.2.3.4" ]
}"#;

    run_fallback_test(broken_json_content).await;
}

#[tokio::test]
async fn test_service_config_fallback_default_v4() {
    let broken_json_content = r#"{
  "version": "v4",
  "entry_point": {
    "gateway": {
      "identity": "7CWjY3QFoA9dgE535u9bQiXCfzgMZvSpJu842GA1Wn42"
    }
  },
  "exit_point": {
    "address": {
      "address": "MNrmKzuKjNdbEhfPUzVNfjw63oBQNSayqoQKGL4JjAV.6fDcSN6faGpvA3pd3riCwjpzXc7RQfWmGMa82UVoEwKE@d5adfJNtcdZW2XwK85JAAU8nXAs9JCPYn2RNvDLZn4e"
    }
  },
  "allow_lan": false,
  "disable_ipv6": false,
  "enable_two_hop": true,
  "enable_bridges": false,
  "netstack": false,
  "disable_poisson_rate": true,
  "disable_background_cover_traffic": true,
  "min_mixnode_performance": 56,
  "min_gateway_mixnet_performance": 78,
  "min_gateway_vpn_performance": 23,
  "residential_exit": false,
  "enable_custom_dns": true,
  "custom_ dns": [
    "192.168.50.1",
    "2001:db8:85a3::8a2e:370:7334"
  ]
  "network_stats": {
    "enabled": true,
    "allow_disconnected": false
  }
}"#;

    run_fallback_test(broken_json_content).await;
}

#[tokio::test]
async fn test_service_config_serialize_defaults() {
    let config = nym_vpn_lib_types::VpnServiceConfig::default();
    run_serialize_test(config).await;
}

// Legacy/PBR mode depends on WAN egress the kill-switch would block, so the
// effective kill-switch must be off even when the stored one is on.
#[tokio::test]
async fn test_legacy_split_tunnel_forces_killswitch_off() {
    let temp_dir = tempdir().unwrap();
    let network_config_path = temp_dir.path().join("tulips");

    let mut config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    config_manager.set_killswitch(true).await.unwrap();
    config_manager.set_legacy_split_tunnel(true).await.unwrap();

    let settings = config_manager.generate_tunnel_settings();
    assert!(settings.legacy_split_tunnel);
    assert!(
        !settings.killswitch,
        "kill-switch must be forced off while legacy split tunneling is enabled"
    );

    // Disabling legacy mode restores the stored kill-switch value.
    config_manager.set_legacy_split_tunnel(false).await.unwrap();
    let settings = config_manager.generate_tunnel_settings();
    assert!(!settings.legacy_split_tunnel);
    assert!(settings.killswitch);
}

#[tokio::test]
async fn test_service_config_serialize_full() {
    let config = nym_vpn_lib_types::VpnServiceConfig {
        entry_point: nym_vpn_lib_types::EntryPoint::Country {
            two_letter_iso_country_code: "US".to_string(),
        },
        exit_point: nym_vpn_lib_types::ExitPoint::Gateway {
            identity: nym_vpn_lib_types::NodeIdentity::from_str(
                "7fp3cmzCvgeRgbB1ycTnK6RokjHNqPmCCSBG23gyxshj",
            )
            .unwrap(),
        },
        mixnet_entry_point: nym_vpn_lib_types::EntryPoint::Gateway {
            identity: nym_vpn_lib_types::NodeIdentity::from_str(
                "2djmrzZ62M8jpzpYb7MMq6QjP15CkbnKHf3ZV3kSCXUE",
            )
            .unwrap(),
        },
        mixnet_exit_point: nym_vpn_lib_types::ExitPoint::Country {
            two_letter_iso_country_code: "CH".to_string(),
        },
        allow_lan: true,
        disable_ipv6: true,
        enable_two_hop: true,
        enable_bridges: false,
        enable_lewes_protocol: true,
        netstack: true,
        min_gateway_vpn_performance: Some(1u8),
        residential_exit: true,
        enable_custom_dns: true,
        custom_dns: vec![
            IpAddr::from_str("192.168.50.1").unwrap(),
            IpAddr::from_str("2001:db8:85a3::8a2e:370:7334").unwrap(),
        ],
        enable_ad_blocking: false,
        mixnet_traffic: nym_vpn_lib_types::MixnetTrafficConfig {
            poisson_parameter_for_loop_cover_stream: Some(10),
            average_packet_delay: Some(200),
            message_sending_average_delay: Some(150),
            disable_poisson_rate: false,
            disable_background_cover_traffic: false,
            min_mixnode_performance: Some(65),
            min_gateway_mixnet_performance: Some(75),
        },
        killswitch: true,
        legacy_split_tunnel: true,
        inbound_exemptions: vec![nym_vpn_lib_types::InboundExemption {
            proto: nym_vpn_lib_types::InboundExemptionProtocol::Tcp,
            dport: 8096,
            label: Some("jellyfin".to_string()),
        }],
        stealth_api: true,
        gateway_independence: nym_vpn_lib_types::GatewayIndependence {
            enable_notifications: false,
            different_node_family: true,
            different_asn: false,
            different_subnet: true,
        },
        always_on: true,
        dual_tunnel: true,
        mixnet_through_fast: false,
    };
    run_serialize_test(config).await;
}

#[tokio::test]
async fn test_stealth_api_persists_across_restart() {
    let temp_dir = tempdir().unwrap();
    let network_config_path = temp_dir.path().join("tulips");

    let mut config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    assert!(!config_manager.config().stealth_api);
    config_manager.set_stealth_api(true).await.unwrap();
    drop(config_manager);

    let config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    assert!(config_manager.config().stealth_api);
}

#[tokio::test]
async fn test_dual_tunnel_persists_and_reaches_the_tunnel_settings() {
    let temp_dir = tempdir().unwrap();
    let network_config_path = temp_dir.path().join("tulips");

    let mut config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    assert!(!config_manager.config().dual_tunnel);
    assert!(!config_manager.generate_tunnel_settings().dual_tunnel);
    config_manager.set_dual_tunnel(true).await.unwrap();
    drop(config_manager);

    let config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    assert!(config_manager.config().dual_tunnel);
    assert!(config_manager.generate_tunnel_settings().dual_tunnel);
}

#[tokio::test]
async fn test_mixnet_through_fast_defaults_to_on_and_persists() {
    let temp_dir = tempdir().unwrap();
    let network_config_path = temp_dir.path().join("tulips");

    let mut config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    assert!(config_manager.config().mixnet_through_fast);
    config_manager.set_mixnet_through_fast(false).await.unwrap();
    drop(config_manager);

    let config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    assert!(!config_manager.config().mixnet_through_fast);
    assert!(
        !config_manager
            .generate_tunnel_settings()
            .mixnet_through_fast
    );
    drop(config_manager);

    // Written before the setting existed.
    let path = network_config_path.join(DEFAULT_CONFIG_FILE_JSON);
    let json = std::fs::read_to_string(&path).unwrap();
    let without = json.replace("  \"mixnet_through_fast\": false,\n", "");
    assert_ne!(json, without);
    std::fs::write(&path, without).unwrap();
    let config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    assert!(config_manager.config().mixnet_through_fast);
}

/// A minimal v8 file with one shared pair (pinned entry, country exit), as
/// written before the pairs were split per tunnel type.
fn v8_shared_pair_json(two_hop: bool) -> String {
    format!(
        r#"{{
  "version": "v8",
  "entry_point": {{
    "gateway": {{
      "identity": "2djmrzZ62M8jpzpYb7MMq6QjP15CkbnKHf3ZV3kSCXUE"
    }}
  }},
  "exit_point": {{
    "country": {{
      "two_letter_iso_country_code": "BE"
    }}
  }},
  "allow_lan": true,
  "disable_ipv6": true,
  "enable_two_hop": {two_hop},
  "enable_bridges": false,
  "enable_lewes_protocol": false,
  "netstack": false,
  "min_gateway_vpn_performance": null,
  "residential_exit": false,
  "enable_custom_dns": false,
  "custom_dns": [],
  "enable_ad_blocking": false,
  "mixnet_traffic": {{
    "poisson_parameter_for_loop_cover_stream": null,
    "average_packet_delay": null,
    "message_sending_average_delay": null,
    "disable_poisson_rate": false,
    "disable_background_cover_traffic": false,
    "min_mixnode_performance": null,
    "min_gateway_mixnet_performance": null
  }}
}}"#
    )
}

/// The manager plus the directory it lives in, which must outlive it.
async fn load_v8(json: &str) -> (tempfile::TempDir, VpnServiceConfigManager) {
    let temp_dir = tempdir().unwrap();
    let network_config_path = temp_dir.path().join("tulips");
    let _ = fs::create_dir_all(&network_config_path).await;
    fs::write(network_config_path.join(DEFAULT_CONFIG_FILE_JSON), json)
        .await
        .unwrap();
    let config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    (temp_dir, config_manager)
}

fn pinned_entry() -> nym_vpn_lib_types::EntryPoint {
    nym_vpn_lib_types::EntryPoint::from_base58_string(
        "2djmrzZ62M8jpzpYb7MMq6QjP15CkbnKHf3ZV3kSCXUE",
    )
    .unwrap()
}

fn belgium() -> nym_vpn_lib_types::ExitPoint {
    nym_vpn_lib_types::ExitPoint::Country {
        two_letter_iso_country_code: "BE".to_owned(),
    }
}

// The shared pair stays with the mode it served; the other mode gets the
// country but not the pin.
#[tokio::test]
async fn test_shared_pair_stays_with_the_two_hop_mode() {
    let (_dir, config_manager) = load_v8(&v8_shared_pair_json(true)).await;
    let config = config_manager.config();
    assert_eq!(config.entry_point, pinned_entry());
    assert_eq!(config.exit_point, belgium());
    assert_eq!(
        config.mixnet_entry_point,
        nym_vpn_lib_types::EntryPoint::Random
    );
    assert_eq!(config.mixnet_exit_point, belgium());
}

#[tokio::test]
async fn test_shared_pair_stays_with_the_mixnet_mode() {
    let (_dir, config_manager) = load_v8(&v8_shared_pair_json(false)).await;
    let config = config_manager.config();
    assert_eq!(config.mixnet_entry_point, pinned_entry());
    assert_eq!(config.mixnet_exit_point, belgium());
    assert_eq!(config.entry_point, nym_vpn_lib_types::EntryPoint::Random);
    assert_eq!(config.exit_point, belgium());

    // Mixnet mode connects through the pair it always used.
    let settings = config_manager.generate_tunnel_settings();
    assert_eq!(*settings.entry_point, pinned_entry());
    assert_eq!(*settings.exit_point, belgium());
}

// Each mode connects through its own pair; the side tunnel always takes the
// mixnet pair, and the pairs survive a restart.
#[tokio::test]
async fn test_each_tunnel_takes_its_type_s_pair() {
    let temp_dir = tempdir().unwrap();
    let network_config_path = temp_dir.path().join("tulips");
    let mut config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    config_manager
        .set_mixnet_entry_point(pinned_entry())
        .await
        .unwrap();
    config_manager
        .set_mixnet_exit_point(belgium())
        .await
        .unwrap();
    drop(config_manager);

    let mut config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    let wireguard_entry = config_manager.config().entry_point.clone();
    let settings = config_manager.generate_tunnel_settings();
    assert_eq!(*settings.entry_point, wireguard_entry);
    assert_eq!(*settings.side_entry_point, pinned_entry());
    assert_eq!(*settings.side_exit_point, belgium());

    config_manager.set_enable_two_hop(false).await.unwrap();
    let settings = config_manager.generate_tunnel_settings();
    assert_eq!(*settings.entry_point, pinned_entry());
    assert_eq!(*settings.exit_point, belgium());
}

// A v8 file predating the field is already the latest version, so the loader
// leaves it alone; the field appears on the next save.
#[tokio::test]
async fn test_service_config_v8_without_stealth_api_loads_off() {
    let json_v8_content = r#"{
  "version": "v8",
  "entry_point": {
    "country": {
      "two_letter_iso_country_code": "FR"
    }
  },
  "exit_point": {
    "country": {
      "two_letter_iso_country_code": "BE"
    }
  },
  "allow_lan": true,
  "disable_ipv6": true,
  "enable_two_hop": true,
  "enable_bridges": false,
  "enable_lewes_protocol": false,
  "netstack": false,
  "min_gateway_vpn_performance": null,
  "residential_exit": false,
  "enable_custom_dns": false,
  "custom_dns": [],
  "enable_ad_blocking": false,
  "mixnet_traffic": {
    "poisson_parameter_for_loop_cover_stream": null,
    "average_packet_delay": null,
    "message_sending_average_delay": null,
    "disable_poisson_rate": false,
    "disable_background_cover_traffic": false,
    "min_mixnode_performance": null,
    "min_gateway_mixnet_performance": null
  },
  "network_stats": {
    "enabled": true,
    "allow_disconnected": false
  },
  "killswitch": false,
  "legacy_split_tunnel": false,
  "inbound_exemptions": []
}"#;

    let temp_dir = tempdir().unwrap();
    let network_config_path = temp_dir.path().join("tulips");
    let _ = fs::create_dir_all(&network_config_path).await;
    let json_path = network_config_path.join(DEFAULT_CONFIG_FILE_JSON);
    fs::write(&json_path, json_v8_content).await.unwrap();

    let config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    assert!(!config_manager.config().stealth_api);

    // No migration happened, so the file on disk is untouched.
    let read_json_content = fs::read_to_string(&json_path).await.unwrap();
    assert_eq!(json_v8_content, read_json_content);
}

// Gateway independence is on by default, both switches persist, and only the
// criteria reach the tunnel settings the selector reads.
#[tokio::test]
async fn test_gateway_independence_defaults_on_and_persists() {
    let temp_dir = tempdir().unwrap();
    let network_config_path = temp_dir.path().join("tulips");

    let mut config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    assert!(config_manager.config().gateway_independence.full_enabled());
    assert!(config_manager.config().gateway_independence.enable_notifications);
    assert!(
        config_manager
            .generate_tunnel_settings()
            .gateway_independence
            .full_enabled()
    );

    config_manager
        .set_gateway_independence_enabled(false)
        .await
        .unwrap();
    config_manager
        .set_gateway_independence_notifications(false)
        .await
        .unwrap();
    assert!(
        config_manager
            .generate_tunnel_settings()
            .gateway_independence
            .full_disabled()
    );
    drop(config_manager);

    let mut config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    assert!(config_manager.config().gateway_independence.full_disabled());
    assert!(!config_manager.config().gateway_independence.enable_notifications);

    // Re-enabling the criteria leaves the reminder switch alone.
    config_manager
        .set_gateway_independence_enabled(true)
        .await
        .unwrap();
    assert!(config_manager.config().gateway_independence.full_enabled());
    assert!(!config_manager.config().gateway_independence.enable_notifications);
}

// A v8 file written before gateway independence existed must load with every
// criterion on, so existing installs get the feature without a migration. The
// file is already the latest version, so the loader leaves it alone.
#[tokio::test]
async fn test_service_config_v8_without_gateway_independence_loads_on() {
    let json_v8_content = r#"{
  "version": "v8",
  "entry_point": {
    "country": {
      "two_letter_iso_country_code": "FR"
    }
  },
  "exit_point": {
    "country": {
      "two_letter_iso_country_code": "BE"
    }
  },
  "allow_lan": true,
  "disable_ipv6": true,
  "enable_two_hop": true,
  "enable_bridges": false,
  "enable_lewes_protocol": false,
  "netstack": false,
  "min_gateway_vpn_performance": null,
  "residential_exit": false,
  "enable_custom_dns": false,
  "custom_dns": [],
  "enable_ad_blocking": false,
  "mixnet_traffic": {
    "poisson_parameter_for_loop_cover_stream": null,
    "average_packet_delay": null,
    "message_sending_average_delay": null,
    "disable_poisson_rate": false,
    "disable_background_cover_traffic": false,
    "min_mixnode_performance": null,
    "min_gateway_mixnet_performance": null
  },
  "network_stats": {
    "enabled": true,
    "allow_disconnected": false
  },
  "killswitch": false,
  "legacy_split_tunnel": false,
  "inbound_exemptions": [],
  "stealth_api": true
}"#;

    let temp_dir = tempdir().unwrap();
    let network_config_path = temp_dir.path().join("tulips");
    let _ = fs::create_dir_all(&network_config_path).await;
    let json_path = network_config_path.join(DEFAULT_CONFIG_FILE_JSON);
    fs::write(&json_path, json_v8_content).await.unwrap();

    let config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    assert!(config_manager.config().stealth_api);
    assert_eq!(
        config_manager.config().gateway_independence,
        nym_vpn_lib_types::GatewayIndependence::default()
    );

    // No migration happened, so the file on disk is untouched.
    let read_json_content = fs::read_to_string(&json_path).await.unwrap();
    assert_eq!(json_v8_content, read_json_content);
}

// Always On is a daemon policy switch: persisted with the service config, off
// by default, restored on restart, and absent from the tunnel settings so a
// toggle never reconnects.
#[tokio::test]
async fn test_always_on_persists_across_restart() {
    let temp_dir = tempdir().unwrap();
    let network_config_path = temp_dir.path().join("tulips");

    let mut config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    assert!(!config_manager.config().always_on);
    let before = config_manager.generate_tunnel_settings();
    config_manager.set_always_on(true).await.unwrap();
    assert!(
        before
            .diff(&config_manager.generate_tunnel_settings())
            .is_none(),
        "always_on must not change the tunnel settings"
    );
    drop(config_manager);

    let config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    assert!(config_manager.config().always_on);
}

// A v8 file written before the key existed loads with Always On off, and the
// loader leaves the file alone (no migration happened).
#[tokio::test]
async fn test_service_config_v8_without_always_on_loads_off() {
    let json_v8_content = r#"{
  "version": "v8",
  "entry_point": {
    "country": {
      "two_letter_iso_country_code": "FR"
    }
  },
  "exit_point": {
    "country": {
      "two_letter_iso_country_code": "BE"
    }
  },
  "allow_lan": true,
  "disable_ipv6": true,
  "enable_two_hop": true,
  "enable_bridges": false,
  "enable_lewes_protocol": false,
  "netstack": false,
  "min_gateway_vpn_performance": null,
  "residential_exit": false,
  "enable_custom_dns": false,
  "custom_dns": [],
  "enable_ad_blocking": false,
  "mixnet_traffic": {
    "poisson_parameter_for_loop_cover_stream": null,
    "average_packet_delay": null,
    "message_sending_average_delay": null,
    "disable_poisson_rate": false,
    "disable_background_cover_traffic": false,
    "min_mixnode_performance": null,
    "min_gateway_mixnet_performance": null
  },
  "killswitch": true,
  "legacy_split_tunnel": false,
  "inbound_exemptions": [],
  "stealth_api": false,
  "gateway_independence": {
    "enable_notifications": true,
    "different_node_family": true,
    "different_asn": true,
    "different_subnet": true
  }
}"#;

    let temp_dir = tempdir().unwrap();
    let network_config_path = temp_dir.path().join("tulips");
    let _ = fs::create_dir_all(&network_config_path).await;
    let json_path = network_config_path.join(DEFAULT_CONFIG_FILE_JSON);
    fs::write(&json_path, json_v8_content).await.unwrap();

    let config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    assert!(!config_manager.config().always_on);

    let read_json_content = fs::read_to_string(&json_path).await.unwrap();
    assert_eq!(json_v8_content, read_json_content);
}

// The v8 loader reads the key back when it is present.
#[tokio::test]
async fn test_service_config_v8_with_always_on_loads_on() {
    let json_v8_content = r#"{
  "version": "v8",
  "entry_point": {
    "country": {
      "two_letter_iso_country_code": "FR"
    }
  },
  "exit_point": {
    "country": {
      "two_letter_iso_country_code": "BE"
    }
  },
  "allow_lan": true,
  "disable_ipv6": true,
  "enable_two_hop": true,
  "enable_bridges": false,
  "enable_lewes_protocol": false,
  "netstack": false,
  "min_gateway_vpn_performance": null,
  "residential_exit": false,
  "enable_custom_dns": false,
  "custom_dns": [],
  "enable_ad_blocking": false,
  "mixnet_traffic": {
    "poisson_parameter_for_loop_cover_stream": null,
    "average_packet_delay": null,
    "message_sending_average_delay": null,
    "disable_poisson_rate": false,
    "disable_background_cover_traffic": false,
    "min_mixnode_performance": null,
    "min_gateway_mixnet_performance": null
  },
  "killswitch": true,
  "legacy_split_tunnel": false,
  "inbound_exemptions": [],
  "stealth_api": false,
  "always_on": true
}"#;

    let temp_dir = tempdir().unwrap();
    let network_config_path = temp_dir.path().join("tulips");
    let _ = fs::create_dir_all(&network_config_path).await;
    let json_path = network_config_path.join(DEFAULT_CONFIG_FILE_JSON);
    fs::write(&json_path, json_v8_content).await.unwrap();

    let config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    assert!(config_manager.config().always_on);
}

// The key is only missing from a hand-edited file; it then takes the same
// default as a fresh config and the boot guard (`v8::default_killswitch`).
#[tokio::test]
async fn test_service_config_v8_without_killswitch_loads_on() {
    let json_v8_content = r#"{
  "version": "v8",
  "entry_point": {
    "country": {
      "two_letter_iso_country_code": "FR"
    }
  },
  "exit_point": {
    "country": {
      "two_letter_iso_country_code": "BE"
    }
  },
  "allow_lan": true,
  "disable_ipv6": true,
  "enable_two_hop": true,
  "enable_bridges": false,
  "enable_lewes_protocol": false,
  "netstack": false,
  "min_gateway_vpn_performance": null,
  "residential_exit": false,
  "enable_custom_dns": false,
  "custom_dns": [],
  "enable_ad_blocking": false,
  "mixnet_traffic": {
    "poisson_parameter_for_loop_cover_stream": null,
    "average_packet_delay": null,
    "message_sending_average_delay": null,
    "disable_poisson_rate": false,
    "disable_background_cover_traffic": false,
    "min_mixnode_performance": null,
    "min_gateway_mixnet_performance": null
  },
  "legacy_split_tunnel": false,
  "inbound_exemptions": [],
  "stealth_api": false
}"#;

    let temp_dir = tempdir().unwrap();
    let network_config_path = temp_dir.path().join("tulips");
    let _ = fs::create_dir_all(&network_config_path).await;
    let json_path = network_config_path.join(DEFAULT_CONFIG_FILE_JSON);
    fs::write(&json_path, json_v8_content).await.unwrap();

    let config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    assert!(config_manager.config().killswitch);
}

// Configs written before telemetry was removed carry a `network_stats` block.
// It must be ignored on load and dropped on the next save.
#[tokio::test]
async fn test_service_config_v8_with_network_stats_loads_and_drops_it() {
    let json_v8_content = r#"{
  "version": "v8",
  "entry_point": {
    "country": {
      "two_letter_iso_country_code": "FR"
    }
  },
  "exit_point": {
    "country": {
      "two_letter_iso_country_code": "BE"
    }
  },
  "allow_lan": true,
  "disable_ipv6": true,
  "enable_two_hop": true,
  "enable_bridges": false,
  "enable_lewes_protocol": false,
  "netstack": false,
  "min_gateway_vpn_performance": null,
  "residential_exit": false,
  "enable_custom_dns": false,
  "custom_dns": [],
  "enable_ad_blocking": false,
  "mixnet_traffic": {
    "poisson_parameter_for_loop_cover_stream": null,
    "average_packet_delay": null,
    "message_sending_average_delay": null,
    "disable_poisson_rate": false,
    "disable_background_cover_traffic": false,
    "min_mixnode_performance": null,
    "min_gateway_mixnet_performance": null
  },
  "network_stats": {
    "enabled": false,
    "allow_disconnected": true
  },
  "killswitch": true,
  "legacy_split_tunnel": false,
  "inbound_exemptions": [],
  "stealth_api": false
}"#;

    let temp_dir = tempdir().unwrap();
    let network_config_path = temp_dir.path().join("tulips");
    let _ = fs::create_dir_all(&network_config_path).await;
    let json_path = network_config_path.join(DEFAULT_CONFIG_FILE_JSON);
    fs::write(&json_path, json_v8_content).await.unwrap();

    let config_manager = VpnServiceConfigManager::new(&network_config_path, None)
        .await
        .unwrap();
    let config = config_manager.config();
    assert_eq!(
        config.entry_point,
        nym_vpn_lib_types::EntryPoint::Country {
            two_letter_iso_country_code: "FR".to_string(),
        }
    );
    assert!(config.killswitch);

    assert!(config_manager.write_to_file().await.is_ok());
    let read_json_content = fs::read_to_string(&json_path).await.unwrap();
    assert!(!read_json_content.contains("network_stats"));
}

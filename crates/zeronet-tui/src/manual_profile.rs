//! Manual Profile Creator Form with live field editing.

use anyhow::Result;
use serde::{Deserialize, Serialize};

pub const PROTOCOLS: [&str; 5] = ["vless", "trojan", "shadowsocks", "vmess", "psiphon"];
pub const SECURITIES: [&str; 3] = ["reality", "tls", "none"];
pub const TRANSPORTS: [&str; 4] = ["tcp", "ws", "grpc", "xhttp"];
pub const FLOWS: [&str; 2] = ["xtls-rprx-vision", "none"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManualProfileForm {
    pub remark: String,
    pub protocol_idx: usize,
    pub address: String,
    pub port: u16,
    pub uuid_or_password: String,
    pub security_idx: usize,
    pub sni: String,
    pub pbk: String,
    pub sid: String,
    pub flow_idx: usize,
    pub transport_idx: usize,
    pub ws_path: String,
    pub carrier_link: String,
    pub psiphon_server_entries: String,
    pub psiphon_server_list_url: String,
    pub psiphon_signature_key: String,
    pub psiphon_egress_region: String,
    pub psiphon_upstream_proxy_url: String,
    pub focused_field: usize,
}

impl Default for ManualProfileForm {
    fn default() -> Self {
        Self {
            remark: "My Custom Node".into(),
            protocol_idx: 0, // vless
            address: "203.0.113.42".into(),
            port: 443,
            uuid_or_password: "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d".into(),
            security_idx: 0, // reality
            sni: "www.googletagmanager.com".into(),
            pbk: "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA".into(),
            sid: "0123456789abcdef".into(),
            flow_idx: 0,      // vision
            transport_idx: 0, // tcp
            ws_path: "/".into(),
            carrier_link: String::new(),
            psiphon_server_entries: String::new(),
            psiphon_server_list_url: String::new(),
            psiphon_signature_key: String::new(),
            psiphon_egress_region: String::new(),
            psiphon_upstream_proxy_url: String::new(),
            focused_field: 0,
        }
    }
}

impl ManualProfileForm {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of fields in the standard profile form.
    pub fn field_count() -> usize {
        13
    }

    /// The Psiphon settings appear only when that protocol is selected.
    pub fn field_count_for(&self) -> usize {
        if PROTOCOLS[self.protocol_idx % PROTOCOLS.len()] == "psiphon" {
            18
        } else {
            Self::field_count()
        }
    }

    /// Validate and assemble the signed-list inputs expected by the native Psiphon client.
    fn psiphon_settings(&self) -> Result<serde_json::Value> {
        let entries = self.psiphon_server_entries.trim();
        let list_url = self.psiphon_server_list_url.trim();
        let signature_key = self.psiphon_signature_key.trim();
        if signature_key.is_empty() || (entries.is_empty() && list_url.is_empty()) {
            anyhow::bail!("Psiphon needs a signature key and server entries or a signed list URL");
        }

        let mut settings = serde_json::json!({
            "serverEntrySignaturePublicKey": signature_key
        });
        if !entries.is_empty() {
            let entries: serde_json::Value = serde_json::from_str(entries)
                .map_err(|error| anyhow::anyhow!("server entries are not valid JSON: {error}"))?;
            if !entries.is_object()
                && !entries
                    .as_array()
                    .is_some_and(|items| items.iter().all(serde_json::Value::is_object))
            {
                anyhow::bail!("server entries must be an object or an array of objects");
            }
            settings["serverEntries"] = entries;
        }
        if !list_url.is_empty() {
            settings["remoteServerListUrls"] = serde_json::json!([list_url]);
        }
        if !self.psiphon_egress_region.trim().is_empty() {
            settings["egressRegion"] = serde_json::json!(self.psiphon_egress_region.trim());
        }
        if !self.psiphon_upstream_proxy_url.trim().is_empty() {
            settings["upstreamProxyUrl"] =
                serde_json::json!(self.psiphon_upstream_proxy_url.trim());
        }
        Ok(settings)
    }

    /// Whether the focused field takes free text rather than cycling through
    /// a fixed set of values.
    ///
    /// Drives the key router: on a text field printable keys are literal, on
    /// a cycler Space and the arrows change the value.
    pub fn focused_field_is_text(&self) -> bool {
        !matches!(self.focused_field, 1 | 5 | 9 | 10)
    }

    /// Indices of the fields that cycle through fixed options.
    pub const CYCLER_FIELDS: [usize; 4] = [1, 5, 9, 10];

    pub fn to_json(&self) -> Result<String> {
        let proto = PROTOCOLS[self.protocol_idx % PROTOCOLS.len()];
        let sec = SECURITIES[self.security_idx % SECURITIES.len()];
        let trans = TRANSPORTS[self.transport_idx % TRANSPORTS.len()];
        let flow = if self.flow_idx == 0 {
            "xtls-rprx-vision"
        } else {
            ""
        };
        if proto == "psiphon" {
            if !self.carrier_link.trim().is_empty() {
                anyhow::bail!("Psiphon is a carrier, not a chain exit");
            }
            let full_config = serde_json::json!({
                "inbounds": [{
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "port": 10808,
                    "protocol": "socks"
                }, {
                    "tag": "http-in",
                    "listen": "127.0.0.1",
                    "port": 10809,
                    "protocol": "http"
                }],
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "psiphon",
                        "settings": self.psiphon_settings()?
                    },
                    {"tag": "direct", "protocol": "freedom"},
                    {"tag": "block", "protocol": "blackhole"}
                ]
            });
            zero_config::parse_config(&full_config).map_err(anyhow::Error::msg)?;
            return Ok(serde_json::to_string_pretty(&full_config)?);
        }

        let mut outbound = serde_json::json!({
            "tag": "proxy",
            "protocol": proto,
            "streamSettings": {
                "network": trans,
                "security": sec,
            }
        });

        if proto == "vless" {
            outbound["settings"] = serde_json::json!({
                "vnext": [{
                    "address": self.address,
                    "port": self.port,
                    "users": [{
                        "id": self.uuid_or_password,
                        "flow": flow,
                        "encryption": "none"
                    }]
                }]
            });
        } else if proto == "trojan" {
            outbound["settings"] = serde_json::json!({
                "servers": [{
                    "address": self.address,
                    "port": self.port,
                    "password": self.uuid_or_password
                }]
            });
        } else if proto == "shadowsocks" {
            outbound["settings"] = serde_json::json!({
                "servers": [{
                    "address": self.address,
                    "port": self.port,
                    "method": "chacha20-ietf-poly1305",
                    "password": self.uuid_or_password
                }]
            });
        } else {
            outbound["settings"] = serde_json::json!({
                "vnext": [{
                    "address": self.address,
                    "port": self.port,
                    "users": [{
                        "id": self.uuid_or_password,
                        "security": "auto"
                    }]
                }]
            });
        }

        if sec == "reality" {
            outbound["streamSettings"]["realitySettings"] = serde_json::json!({
                "serverName": self.sni,
                "publicKey": self.pbk,
                "shortId": self.sid,
                "fingerprint": "chrome"
            });
        } else if sec == "tls" {
            outbound["streamSettings"]["tlsSettings"] = serde_json::json!({
                "serverName": self.sni
            });
        }

        if trans == "ws" {
            outbound["streamSettings"]["wsSettings"] = serde_json::json!({
                "path": self.ws_path
            });
        }

        let mut outbounds = vec![outbound];
        if !self.carrier_link.trim().is_empty() {
            let carrier_link = self.carrier_link.trim();
            if carrier_link
                .split_once("://")
                .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("chain"))
            {
                anyhow::bail!("nested chain profiles are not supported");
            }
            zero_config::parse_link(carrier_link)
                .map_err(|error| anyhow::anyhow!("carrier link: {error}"))?;
            outbounds[0]["streamSettings"]["sockopt"] =
                serde_json::json!({"dialerProxy": "chain-carrier"});
            outbounds.push(serde_json::json!({
                "tag": "chain-carrier",
                "link": carrier_link
            }));
        }
        outbounds.push(serde_json::json!({"tag": "direct", "protocol": "freedom"}));
        outbounds.push(serde_json::json!({"tag": "block", "protocol": "blackhole"}));

        let full_config = serde_json::json!({
            "inbounds": [{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": 10808,
                "protocol": "socks"
            }, {
                "tag": "http-in",
                "listen": "127.0.0.1",
                "port": 10809,
                "protocol": "http"
            }],
            "outbounds": outbounds
        });

        Ok(serde_json::to_string_pretty(&full_config)?)
    }
}

#[cfg(test)]
mod tests {
    use super::ManualProfileForm;

    #[test]
    fn a_manual_profile_can_dial_its_server_through_a_carrier_link() {
        let mut form = ManualProfileForm::new();
        form.carrier_link =
            "trojan://secret@carrier.example.test:443?security=tls&sni=carrier.example.test"
                .into();
        let config: serde_json::Value = serde_json::from_str(&form.to_json().unwrap()).unwrap();
        let (compiled, _) = zero_config::parse_config(&config).unwrap();

        assert_eq!(
            compiled.outbounds[0]
                .stream
                .sockopt
                .dialer_proxy
                .as_deref(),
            Some("chain-carrier")
        );
        assert!(compiled
            .outbounds
            .iter()
            .any(|outbound| outbound.tag.as_ref() == "chain-carrier"));
    }

    #[test]
    fn psiphon_form_builds_a_native_signed_server_list_profile() {
        use base64::Engine as _;

        let mut form = ManualProfileForm::new();
        form.protocol_idx = super::PROTOCOLS
            .iter()
            .position(|protocol| *protocol == "psiphon")
            .unwrap();
        form.psiphon_server_list_url = "https://servers.example.test/list".into();
        form.psiphon_signature_key =
            base64::engine::general_purpose::STANDARD.encode([7u8; 32]);

        let config: serde_json::Value = serde_json::from_str(&form.to_json().unwrap()).unwrap();
        let (parsed, _) = zero_config::parse_config(&config).unwrap();
        assert!(matches!(
            parsed.outbounds[0].protocol,
            zero_config::model::OutboundProtocol::Psiphon(_)
        ));
        let outbound = &config["outbounds"][0];
        assert_eq!(outbound["protocol"], "psiphon");
        assert_eq!(
            outbound["settings"]["remoteServerListUrls"][0],
            "https://servers.example.test/list"
        );
        assert_eq!(
            outbound["settings"]["serverEntrySignaturePublicKey"],
            form.psiphon_signature_key
        );

        let incomplete = ManualProfileForm {
            protocol_idx: form.protocol_idx,
            ..ManualProfileForm::new()
        };
        assert!(incomplete.to_json().is_err());
    }
}

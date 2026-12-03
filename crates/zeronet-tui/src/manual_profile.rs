//! Manual Profile Creator Form with live field editing.

use anyhow::Result;
use serde::{Deserialize, Serialize};

pub const PROTOCOLS: &[&str] = &[
    "vless",
    "trojan",
    "shadowsocks",
    "vmess",
    #[cfg(feature = "psiphon")]
    "psiphon",
];
pub const SECURITIES: [&str; 3] = ["reality", "tls", "none"];
pub const TRANSPORTS: [&str; 4] = ["tcp", "ws", "grpc", "xhttp"];
pub const FLOWS: [&str; 2] = ["xtls-rprx-vision", "none"];

#[derive(Clone, Serialize, Deserialize)]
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
    #[serde(default)]
    pub carrier_link: String,
    #[serde(default)]
    pub psiphon_server_entries: String,
    #[serde(default)]
    pub psiphon_server_list_url: String,
    #[serde(default)]
    pub psiphon_signature_key: String,
    #[serde(default)]
    pub psiphon_egress_region: String,
    #[serde(default)]
    pub psiphon_upstream_proxy_url: String,
    pub focused_field: usize,
}

impl std::fmt::Debug for ManualProfileForm {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ManualProfileForm")
            .field("protocol_idx", &self.protocol_idx)
            .field("security_idx", &self.security_idx)
            .field("flow_idx", &self.flow_idx)
            .field("transport_idx", &self.transport_idx)
            .field("focused_field", &self.focused_field)
            .finish_non_exhaustive()
    }
}

impl Default for ManualProfileForm {
    fn default() -> Self {
        Self {
            remark: "My Custom Node".into(),
            protocol_idx: 0, // vless
            address: "155.117.13.26".into(),
            port: 443,
            uuid_or_password: "245abd35-7efa-4bc8-85d4-a04f3798329f".into(),
            security_idx: 0, // reality
            sni: "www.googletagmanager.com".into(),
            pbk: "F6PK1mARGsyeoVDKws76F0tNoIC1wd9sEG20c7yF2wY".into(),
            sid: "7963d08380d47375".into(),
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

    pub fn protocol(&self) -> &'static str {
        PROTOCOLS[self.protocol_idx % PROTOCOLS.len()]
    }

    /// IDs stay stable for mouse handling; tab order only includes visible fields.
    pub fn visible_fields(&self) -> &'static [usize] {
        if self.protocol() == "psiphon" {
            &[0, 1, 13, 14, 15, 16, 17]
        } else {
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]
        }
    }

    pub fn move_focus(&mut self, forward: bool) {
        let fields = self.visible_fields();
        self.focused_field = match fields.iter().position(|field| *field == self.focused_field) {
            Some(index) if forward => fields[(index + 1) % fields.len()],
            Some(index) => fields[(index + fields.len() - 1) % fields.len()],
            None if forward => fields[0],
            None => fields[fields.len() - 1],
        };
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
        let proto = self.protocol();
        let sec = SECURITIES[self.security_idx % SECURITIES.len()];
        let trans = TRANSPORTS[self.transport_idx % TRANSPORTS.len()];
        let flow = if self.flow_idx == 0 {
            "xtls-rprx-vision"
        } else {
            ""
        };
        if proto == "psiphon" {
            // A carrier belongs to the other protocols' form. Ignore its
            // retained draft value if the user switches back to Psiphon.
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
            "trojan://secret@carrier.example.test:443?security=tls&sni=carrier.example.test".into();
        let config: serde_json::Value = serde_json::from_str(&form.to_json().unwrap()).unwrap();
        let (compiled, _) = zero_config::parse_config(&config).unwrap();

        assert_eq!(
            compiled.outbounds[0].stream.sockopt.dialer_proxy.as_deref(),
            Some("chain-carrier")
        );
        assert!(compiled
            .outbounds
            .iter()
            .any(|outbound| outbound.tag.as_ref() == "chain-carrier"));
    }

    #[cfg(feature = "psiphon")]
    #[test]
    fn psiphon_form_builds_a_native_signed_server_list_profile() {
        use base64::Engine as _;

        let mut form = ManualProfileForm::new();
        form.protocol_idx = super::PROTOCOLS
            .iter()
            .position(|protocol| *protocol == "psiphon")
            .unwrap();
        form.psiphon_server_list_url = "https://servers.example.test/list".into();
        form.psiphon_signature_key = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);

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

    #[cfg(feature = "psiphon")]
    #[test]
    fn psiphon_focus_skips_hidden_fields_and_wraps() {
        let mut form = ManualProfileForm::new();
        form.protocol_idx = super::PROTOCOLS
            .iter()
            .position(|p| *p == "psiphon")
            .unwrap();
        form.focused_field = 1;
        for field in [13, 14, 15, 16, 17, 0, 1] {
            form.move_focus(true);
            assert_eq!(form.focused_field, field);
        }
        form.move_focus(false);
        assert_eq!(form.focused_field, 0);
        form.move_focus(false);
        assert_eq!(form.focused_field, 17);
    }

    #[test]
    fn debug_omits_profile_secrets() {
        let mut form = ManualProfileForm::new();
        form.carrier_link = "private_carrier".into();
        form.psiphon_server_list_url = "private_server_list".into();
        form.psiphon_upstream_proxy_url = "private_proxy".into();
        assert!(!format!("{form:?}").contains("private_"));
    }
}

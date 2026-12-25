//! DMZ outbound egress IP/CIDR policy and DNS-resolution guard.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ot_mcp_gate_core::domain::error::GateError;

/// Parsed IPv4 or IPv6 CIDR network range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IpNet {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl IpNet {
    /// Parses a strict CIDR notation string (`10.20.0.0/16` or `fd00::/48`).
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        let Some((addr_str, prefix_str)) = raw.split_once('/') else {
            return Err(format!("CIDR `{raw}` is missing `/prefix`"));
        };
        if !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("CIDR `{raw}` has invalid prefix `{prefix_str}`"));
        }
        let prefix = prefix_str
            .parse::<u8>()
            .map_err(|err| format!("CIDR `{raw}` has invalid prefix `{prefix_str}`: {err}"))?;
        let addr = addr_str
            .parse::<IpAddr>()
            .map_err(|err| format!("CIDR `{raw}` has invalid IP `{addr_str}`: {err}"))?;
        match addr {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(format!("IPv4 CIDR `{raw}` prefix {prefix} exceeds 32"));
                }
                let mask = ipv4_mask(prefix);
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(format!("IPv6 CIDR `{raw}` prefix {prefix} exceeds 128"));
                }
                let mask = ipv6_mask(prefix);
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    /// Returns `true` when `ip` falls inside this CIDR range.
    #[must_use]
    pub(crate) fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            (Self::V4 { .. }, IpAddr::V6(v6)) => v6
                .to_ipv4_mapped()
                .is_some_and(|mapped| self.contains(IpAddr::V4(mapped))),
            (Self::V6 { .. }, IpAddr::V4(_)) => false,
        }
    }
}

fn ipv4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        let shift = 32_u32.saturating_sub(u32::from(prefix));
        u32::MAX.checked_shl(shift).unwrap_or(0)
    }
}

fn ipv6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        let shift = 128_u32.saturating_sub(u32::from(prefix));
        u128::MAX.checked_shl(shift).unwrap_or(0)
    }
}

/// Fail-closed DMZ outbound egress rules governing resolved OT source IPs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct EgressPolicy {
    pub(crate) allow_loopback: bool,
    pub(crate) allowed_cidrs: Vec<IpNet>,
}

impl EgressPolicy {
    /// Checks a literal host (or `"localhost"`) synchronously during policy validation.
    pub(crate) fn validate_literal_host(&self, host: &str) -> Result<(), GateError> {
        let trimmed = host.trim();
        if trimmed.eq_ignore_ascii_case("localhost") {
            return self.check_ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return self.check_ip(ip);
        }
        Ok(())
    }

    /// Resolves `(host, port)` and verifies every resolved address passes egress policy.
    pub(crate) async fn validate_host_port(&self, host: &str, port: u16) -> Result<(), GateError> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return self.check_ip(ip);
        }
        if host.eq_ignore_ascii_case("localhost") {
            self.check_ip(IpAddr::V4(Ipv4Addr::LOCALHOST))?;
        }
        let addrs = tokio::net::lookup_host((host, port)).await.map_err(|err| {
            GateError::ConnectorError {
                reason: format!("failed to resolve OT host `{host}:{port}`: {err}"),
            }
        })?;
        let mut count = 0_usize;
        for addr in addrs {
            self.check_ip(addr.ip())?;
            count = count.saturating_add(1);
        }
        if count == 0 {
            return Err(GateError::ConnectorError {
                reason: format!("OT host `{host}:{port}` resolved to no IP addresses"),
            });
        }
        Ok(())
    }

    /// Evaluates an IP address against DMZ egress guardrails.
    pub(crate) fn check_ip(&self, ip: IpAddr) -> Result<(), GateError> {
        match ip {
            IpAddr::V4(v4) => self.check_ipv4(v4),
            IpAddr::V6(v6) => self.check_ipv6(v6),
        }
    }

    fn check_ipv4(&self, v4: Ipv4Addr) -> Result<(), GateError> {
        let ip = IpAddr::V4(v4);
        if v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() {
            return Err(GateError::ConnectorError {
                reason: format!("outbound OT connection blocked to special IPv4 address `{v4}`"),
            });
        }
        if v4.is_link_local() && !self.matches_allowed_cidr(ip) {
            return Err(GateError::ConnectorError {
                reason: format!("outbound OT connection blocked to link-local IP `{v4}`"),
            });
        }
        if v4.is_loopback() && !self.allow_loopback && !self.matches_allowed_cidr(ip) {
            return Err(GateError::ConnectorError {
                reason: format!(
                    "outbound OT connection blocked to loopback IP `{v4}` (set egress.allow_loopback: true to permit)"
                ),
            });
        }
        self.check_cidr_allowlist(ip)
    }

    fn check_ipv6(&self, v6: Ipv6Addr) -> Result<(), GateError> {
        if let Some(mapped) = v6.to_ipv4_mapped() {
            return self.check_ipv4(mapped);
        }
        let ip = IpAddr::V6(v6);
        if v6.is_unspecified() || v6.is_multicast() {
            return Err(GateError::ConnectorError {
                reason: format!("outbound OT connection blocked to special IPv6 address `{v6}`"),
            });
        }
        if is_ipv6_link_local(v6) && !self.matches_allowed_cidr(ip) {
            return Err(GateError::ConnectorError {
                reason: format!("outbound OT connection blocked to link-local IPv6 `{v6}`"),
            });
        }
        if v6.is_loopback() && !self.allow_loopback && !self.matches_allowed_cidr(ip) {
            return Err(GateError::ConnectorError {
                reason: format!(
                    "outbound OT connection blocked to loopback IPv6 `{v6}` (set egress.allow_loopback: true to permit)"
                ),
            });
        }
        self.check_cidr_allowlist(ip)
    }

    fn matches_allowed_cidr(&self, ip: IpAddr) -> bool {
        self.allowed_cidrs.iter().any(|cidr| cidr.contains(ip))
    }

    fn check_cidr_allowlist(&self, ip: IpAddr) -> Result<(), GateError> {
        if !self.allowed_cidrs.is_empty() && !self.matches_allowed_cidr(ip) {
            return Err(GateError::ConnectorError {
                reason: format!("outbound OT IP `{ip}` is outside egress.allowed_cidrs"),
            });
        }
        Ok(())
    }
}

const fn is_ipv6_link_local(v6: Ipv6Addr) -> bool {
    let [b0, b1, ..] = v6.octets();
    b0 == 0xfe && (b1 & 0xc0) == 0x80
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::{EgressPolicy, IpNet};

    #[test]
    fn ip_net_parses_and_matches_ipv4_and_ipv6() {
        let v4 = IpNet::parse("10.20.0.0/16").unwrap();
        assert!(v4.contains(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5))));
        assert!(!v4.contains(IpAddr::V4(Ipv4Addr::new(10, 21, 1, 5))));
        assert!(v4.contains(IpAddr::V6(Ipv4Addr::new(10, 20, 1, 5).to_ipv6_mapped())));

        let v6 = IpNet::parse("fd00:10::/32").unwrap();
        assert!(v6.contains("fd00:10::42".parse().unwrap()));
        assert!(!v6.contains("fd00:11::42".parse().unwrap()));
        assert!(!v6.contains(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5))));

        let all_v4 = IpNet::parse("0.0.0.0/0").unwrap();
        assert!(all_v4.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        let host_v4 = IpNet::parse("10.20.1.5/32").unwrap();
        assert!(host_v4.contains(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5))));
        let host_v6 = IpNet::parse("fd00::1/128").unwrap();
        assert!(host_v6.contains("fd00::1".parse().unwrap()));

        for bad in [
            "10.0.0.1",
            "10.0.0.1/",
            "10.0.0.1/33",
            "fd00::/129",
            "bad/8",
        ] {
            let _err = IpNet::parse(bad).unwrap_err();
        }
    }

    #[test]
    fn egress_policy_blocks_loopback_link_local_mapped_v6_and_enforces_cidrs() {
        let default_policy = EgressPolicy::default();
        drop(
            default_policy
                .check_ip(IpAddr::V4(Ipv4Addr::LOCALHOST))
                .unwrap_err(),
        );
        drop(
            default_policy
                .check_ip(IpAddr::V6(Ipv6Addr::LOCALHOST))
                .unwrap_err(),
        );
        drop(
            default_policy
                .check_ip(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()))
                .unwrap_err(),
        );
        drop(
            default_policy
                .check_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)))
                .unwrap_err(),
        );
        drop(
            default_policy
                .check_ip("fe80::1".parse().unwrap())
                .unwrap_err(),
        );
        drop(
            default_policy
                .check_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
                .unwrap_err(),
        );
        default_policy
            .check_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 0, 5)))
            .unwrap();
        drop(
            default_policy
                .validate_literal_host("localhost")
                .unwrap_err(),
        );

        let restricted = EgressPolicy {
            allow_loopback: true,
            allowed_cidrs: vec![IpNet::parse("10.20.0.0/16").unwrap()],
        };
        restricted
            .check_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 4, 5)))
            .unwrap();
        drop(
            restricted
                .check_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)))
                .unwrap_err(),
        );
        drop(
            restricted
                .check_ip(IpAddr::V4(Ipv4Addr::LOCALHOST))
                .unwrap_err(),
        );

        let loopback_ok = EgressPolicy {
            allow_loopback: true,
            allowed_cidrs: Vec::new(),
        };
        loopback_ok.validate_literal_host("127.0.0.1").unwrap();
        loopback_ok.validate_literal_host("localhost").unwrap();
        loopback_ok.validate_literal_host("plc.ot.local").unwrap();

        assert!(super::is_ipv6_link_local("fe80::1".parse().unwrap()));
        assert!(!super::is_ipv6_link_local("2001:db8::1".parse().unwrap()));
        assert!(!super::is_ipv6_link_local("fe00::1".parse().unwrap()));

        default_policy
            .check_ip("2001:db8::1".parse().unwrap())
            .unwrap();
        drop(
            default_policy
                .check_ip(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)))
                .unwrap_err(),
        );
        drop(
            default_policy
                .check_ip(IpAddr::V4(Ipv4Addr::BROADCAST))
                .unwrap_err(),
        );
        drop(
            default_policy
                .check_ip("ff02::1".parse().unwrap())
                .unwrap_err(),
        );
        let cidr_loopback_v6 = EgressPolicy {
            allow_loopback: false,
            allowed_cidrs: vec![IpNet::parse("::1/128").unwrap()],
        };
        cidr_loopback_v6
            .check_ip(IpAddr::V6(Ipv6Addr::LOCALHOST))
            .unwrap();
        loopback_ok
            .check_ip(IpAddr::V6(Ipv6Addr::LOCALHOST))
            .unwrap();
    }

    #[tokio::test]
    async fn validate_host_port_checks_literals_and_dns_resolution() {
        let deny = EgressPolicy::default();
        deny.validate_host_port("10.20.1.5", 4840).await.unwrap();
        drop(
            deny.validate_host_port("127.0.0.1", 4840)
                .await
                .unwrap_err(),
        );
        drop(
            deny.validate_host_port("localhost", 4840)
                .await
                .unwrap_err(),
        );

        let allow = EgressPolicy {
            allow_loopback: true,
            allowed_cidrs: Vec::new(),
        };
        allow.validate_host_port("localhost", 4840).await.unwrap();
        allow.validate_host_port("::1", 4840).await.unwrap();
    }
}

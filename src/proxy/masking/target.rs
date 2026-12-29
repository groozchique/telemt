use super::*;

/// Detect client type based on initial data.
pub(super) fn detect_client_type(data: &[u8]) -> &'static str {
    // Check for HTTP request
    if is_http_probe(data) {
        return "HTTP";
    }

    // Check for TLS ClientHello (0x16 = handshake, 0x03 0x01-0x03 = TLS version)
    if data.len() > 3 && data[0] == 0x16 && data[1] == 0x03 {
        return "TLS-scanner";
    }

    // Check for SSH
    if data.starts_with(b"SSH-") {
        return "SSH";
    }

    // Port scanner (very short data)
    if data.len() < 10 {
        return "port-scanner";
    }

    "unknown"
}

pub(super) fn parse_mask_host_ip_literal(host: &str) -> Option<IpAddr> {
    if host.starts_with('[') && host.ends_with(']') {
        return host[1..host.len() - 1].parse::<IpAddr>().ok();
    }
    host.parse::<IpAddr>().ok()
}

pub(super) async fn resolve_mask_target_addrs(
    mask_host: &str,
    mask_port: u16,
    upstream_manager: Option<&crate::transport::UpstreamManager>,
) -> std::io::Result<Vec<SocketAddr>> {
    if let Some(ip) = parse_mask_host_ip_literal(mask_host) {
        return Ok(vec![SocketAddr::new(ip, mask_port)]);
    }

    if let Some(upstream_manager) = upstream_manager {
        return upstream_manager
            .resolve_all(mask_host, mask_port)
            .await
            .map_err(|error| IoError::new(ErrorKind::NotFound, error.to_string()));
    }

    let addrs = timeout(MASK_TIMEOUT, lookup_host((mask_host, mask_port)))
        .await
        .map_err(|_| IoError::new(ErrorKind::TimedOut, "mask target DNS lookup timed out"))??;
    let addrs = addrs
        .take(MASK_DNS_RESULT_MAX_ADDRESSES)
        .collect::<Vec<_>>();
    if addrs.is_empty() {
        return Err(IoError::new(
            ErrorKind::NotFound,
            "mask target DNS lookup returned no addresses",
        ));
    }

    Ok(addrs)
}

pub(super) fn matching_tls_domain_for_sni<'a>(
    config: &'a ProxyConfig,
    sni: &str,
) -> Option<&'a str> {
    config.censorship.matching_tls_domain(sni)
}

pub(super) fn exclusive_mask_target_for_sni<'a>(
    config: &'a ProxyConfig,
    sni: &str,
) -> Option<MaskTcpTarget<'a>> {
    config
        .censorship
        .exclusive_mask_target_for_sni(sni)
        .map(|(host, port)| MaskTcpTarget {
            host: std::borrow::Cow::Borrowed(host),
            port,
        })
}

#[cfg(test)]
pub(super) fn mask_host_for_initial_data<'a>(
    config: &'a ProxyConfig,
    initial_data: &[u8],
) -> std::borrow::Cow<'a, str> {
    mask_tcp_target_for_initial_data(config, initial_data).host
}

#[cfg(test)]
pub(super) fn mask_tcp_target_for_initial_data<'a>(
    config: &'a ProxyConfig,
    initial_data: &[u8],
) -> MaskTcpTarget<'a> {
    let sni = tls::extract_sni_from_client_hello(initial_data);
    if let Some(target) = sni
        .as_deref()
        .and_then(|sni| exclusive_mask_target_for_sni(config, sni))
    {
        return target;
    }

    default_mask_tcp_target_for_initial_data(config, initial_data, sni.as_deref())
}

pub(super) fn default_mask_tcp_target_for_initial_data<'a>(
    config: &'a ProxyConfig,
    initial_data: &[u8],
    sni: Option<&str>,
) -> MaskTcpTarget<'a> {
    if config.censorship.mask_host.is_none() && config.censorship.mask_dynamic {
        let extracted_sni = if sni.is_none() {
            tls::extract_sni_from_client_hello(initial_data)
        } else {
            None
        };
        if let Some(matched_sni) = sni.or(extracted_sni.as_deref())
            && let Some(matched_domain) = matching_tls_domain_for_sni(config, matched_sni)
        {
            let host = std::borrow::Cow::Borrowed(
                matched_domain.strip_prefix("*.").unwrap_or(matched_domain),
            );
            return MaskTcpTarget {
                host,
                port: config.censorship.mask_port,
            };
        }
    }

    if let Some(mask_host) = config.censorship.mask_host.as_deref() {
        return MaskTcpTarget {
            host: std::borrow::Cow::Borrowed(mask_host),
            port: config.censorship.mask_port,
        };
    }

    let configured_mask_host = config
        .censorship
        .tls_domain
        .strip_prefix("*.")
        .unwrap_or(config.censorship.tls_domain.as_str());
    MaskTcpTarget {
        host: std::borrow::Cow::Borrowed(configured_mask_host),
        port: config.censorship.mask_port,
    }
}

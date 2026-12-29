use super::*;
use crate::config::ClientMssPrefix;
use std::io::ErrorKind;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn test_configure_socket() {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => return,
        Err(e) => panic!("bind failed: {e}"),
    };
    let addr = listener.local_addr().unwrap();

    let stream = match TcpStream::connect(addr).await {
        Ok(s) => s,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => return,
        Err(e) => panic!("connect failed: {e}"),
    };
    if let Err(e) = configure_tcp_socket(&stream, true, Duration::from_secs(30)) {
        if e.kind() == ErrorKind::PermissionDenied {
            return;
        }
        panic!("configure_tcp_socket failed: {e}");
    }
}

#[cfg(target_os = "linux")]
fn getsockopt_tcp_int(fd: std::os::fd::RawFd, optname: libc::c_int) -> libc::c_int {
    let mut val: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            optname,
            (&mut val as *mut libc::c_int).cast::<libc::c_void>(),
            &mut len,
        )
    };
    assert_eq!(rc, 0, "getsockopt({optname}) failed");
    val
}

#[tokio::test]
async fn test_configure_client_socket() {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => return,
        Err(e) => panic!("bind failed: {e}"),
    };
    let addr = match listener.local_addr() {
        Ok(addr) => addr,
        Err(e) => panic!("local_addr failed: {e}"),
    };

    let stream = match TcpStream::connect(addr).await {
        Ok(s) => s,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => return,
        Err(e) => panic!("connect failed: {e}"),
    };

    if let Err(e) = configure_client_socket(&stream, 30, 30) {
        if e.kind() == ErrorKind::PermissionDenied {
            return;
        }
        panic!("configure_client_socket failed: {e}");
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let sock_ref = socket2::SockRef::from(&stream);
        assert!(sock_ref.tcp_nodelay().unwrap());
        assert!(sock_ref.keepalive().unwrap());
        let fd = stream.as_raw_fd();
        assert_eq!(getsockopt_tcp_int(fd, libc::TCP_KEEPIDLE), 30);
        assert_eq!(getsockopt_tcp_int(fd, libc::TCP_KEEPINTVL), 30);
        assert_eq!(
            getsockopt_tcp_int(fd, libc::TCP_KEEPCNT),
            CLIENT_KEEPALIVE_RETRIES as libc::c_int
        );
        assert_eq!(getsockopt_tcp_int(fd, libc::TCP_USER_TIMEOUT), 30_000);
    }
}

#[tokio::test]
async fn test_configure_client_socket_zero_ack_timeout() {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => return,
        Err(e) => panic!("bind failed: {e}"),
    };
    let addr = match listener.local_addr() {
        Ok(addr) => addr,
        Err(e) => panic!("local_addr failed: {e}"),
    };

    let stream = match TcpStream::connect(addr).await {
        Ok(s) => s,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => return,
        Err(e) => panic!("connect failed: {e}"),
    };

    if let Err(e) = configure_client_socket(&stream, 30, 0) {
        if e.kind() == ErrorKind::PermissionDenied {
            return;
        }
        panic!("configure_client_socket with zero ack timeout failed: {e}");
    }
}

#[tokio::test]
async fn test_configure_client_socket_roundtrip_io() {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => return,
        Err(e) => panic!("bind failed: {e}"),
    };
    let addr = match listener.local_addr() {
        Ok(addr) => addr,
        Err(e) => panic!("local_addr failed: {e}"),
    };

    let server_task = tokio::spawn(async move {
        let (mut accepted, _) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => panic!("accept failed: {e}"),
        };
        let mut payload = [0u8; 4];
        if let Err(e) = accepted.read_exact(&mut payload).await {
            panic!("server read_exact failed: {e}");
        }
        if let Err(e) = accepted.write_all(b"pong").await {
            panic!("server write_all failed: {e}");
        }
        payload
    });

    let mut stream = match TcpStream::connect(addr).await {
        Ok(s) => s,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => return,
        Err(e) => panic!("connect failed: {e}"),
    };

    if let Err(e) = configure_client_socket(&stream, 30, 30) {
        if e.kind() == ErrorKind::PermissionDenied {
            return;
        }
        panic!("configure_client_socket failed: {e}");
    }

    if let Err(e) = stream.write_all(b"ping").await {
        panic!("client write_all failed: {e}");
    }

    let mut reply = [0u8; 4];
    if let Err(e) = stream.read_exact(&mut reply).await {
        panic!("client read_exact failed: {e}");
    }
    assert_eq!(&reply, b"pong");

    let server_seen = match server_task.await {
        Ok(value) => value,
        Err(e) => panic!("server task join failed: {e}"),
    };
    assert_eq!(&server_seen, b"ping");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_configure_client_socket_ack_timeout_overflow_rejected() {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => return,
        Err(e) => panic!("bind failed: {e}"),
    };
    let addr = match listener.local_addr() {
        Ok(addr) => addr,
        Err(e) => panic!("local_addr failed: {e}"),
    };

    let stream = match TcpStream::connect(addr).await {
        Ok(s) => s,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => return,
        Err(e) => panic!("connect failed: {e}"),
    };

    let too_large_secs = (i32::MAX as u64 / 1000) + 1;
    let err = match configure_client_socket(&stream, 30, too_large_secs) {
        Ok(()) => panic!("expected overflow validation error"),
        Err(e) => e,
    };
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
}

#[test]
fn test_normalize_ip() {
    // IPv4 stays IPv4
    let v4: SocketAddr = "192.168.1.1:8080".parse().unwrap();
    assert_eq!(normalize_ip(v4), v4);

    // Pure IPv6 stays IPv6
    let v6: SocketAddr = "[::1]:8080".parse().unwrap();
    assert_eq!(normalize_ip(v6), v6);
}

#[test]
fn test_listen_options_default() {
    let opts = ListenOptions::default();
    assert!(opts.reuse_addr);
    assert!(opts.reuse_port);
    assert_eq!(opts.backlog, 1024);
    assert_eq!(opts.client_mss, None);
}

#[cfg(target_os = "linux")]
#[test]
fn test_create_listener_applies_client_mss() {
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let options = ListenOptions {
        reuse_port: false,
        client_mss: Some(256),
        ..Default::default()
    };
    let socket = match create_listener(addr, &options) {
        Ok(socket) => socket,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => return,
        Err(e) => panic!("create_listener failed: {e}"),
    };
    let mss = match socket.tcp_mss() {
        Ok(mss) => mss,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => return,
        Err(e) => panic!("tcp_mss failed: {e}"),
    };
    assert_eq!(mss, 256);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_listener_client_socket_defaults_inherited_by_accepted_stream() {
    use std::os::fd::AsRawFd;

    let options = ListenOptions {
        reuse_port: false,
        ..Default::default()
    };
    let socket = match bind_listener_socket("127.0.0.1:0".parse().unwrap(), &options) {
        Ok(socket) => socket,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => return,
        Err(e) => panic!("bind_listener_socket failed: {e}"),
    };
    let defaults = InheritedClientSocketOptions {
        keepalive_secs: 45,
        ack_timeout_secs: 25,
    };
    if let Err(e) = configure_listener_client_socket_defaults(&socket, defaults) {
        if e.kind() == ErrorKind::PermissionDenied {
            return;
        }
        panic!("configure_listener_client_socket_defaults failed: {e}");
    }
    activate_listener_socket(&socket, options.backlog).unwrap();

    let listener = TcpListener::from_std(socket.into()).unwrap();
    let addr = listener.local_addr().unwrap();
    let _client = TcpStream::connect(addr).await.unwrap();
    let (accepted, _) = listener.accept().await.unwrap();

    let sock_ref = socket2::SockRef::from(&accepted);
    assert!(
        sock_ref.tcp_nodelay().unwrap(),
        "TCP_NODELAY should be inherited"
    );
    assert!(
        sock_ref.keepalive().unwrap(),
        "SO_KEEPALIVE should be inherited"
    );
    let mut keepidle: libc::c_int = 0;
    let mut keepidle_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc_idle = unsafe {
        libc::getsockopt(
            accepted.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_KEEPIDLE,
            (&mut keepidle as *mut libc::c_int).cast::<libc::c_void>(),
            &mut keepidle_len,
        )
    };
    assert_eq!(rc_idle, 0, "getsockopt(TCP_KEEPIDLE) failed");
    assert_eq!(keepidle, 45, "TCP_KEEPIDLE should be inherited");

    let mut keepintvl: libc::c_int = 0;
    let mut keepintvl_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc_intvl = unsafe {
        libc::getsockopt(
            accepted.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_KEEPINTVL,
            (&mut keepintvl as *mut libc::c_int).cast::<libc::c_void>(),
            &mut keepintvl_len,
        )
    };
    assert_eq!(rc_intvl, 0, "getsockopt(TCP_KEEPINTVL) failed");
    assert_eq!(keepintvl, 45, "TCP_KEEPINTVL should be inherited");

    assert_eq!(
        getsockopt_tcp_int(accepted.as_raw_fd(), libc::TCP_KEEPCNT),
        CLIENT_KEEPALIVE_RETRIES as libc::c_int,
        "TCP_KEEPCNT should be inherited"
    );

    let mut user_timeout_ms: libc::c_int = 0;
    let mut optlen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            accepted.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_USER_TIMEOUT,
            (&mut user_timeout_ms as *mut libc::c_int).cast::<libc::c_void>(),
            &mut optlen,
        )
    };
    assert_eq!(rc, 0, "getsockopt(TCP_USER_TIMEOUT) failed");
    assert_eq!(
        user_timeout_ms, 25_000,
        "TCP_USER_TIMEOUT should be inherited"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn test_listener_client_socket_defaults_rejects_ack_timeout_overflow() {
    let options = ListenOptions {
        reuse_port: false,
        ..Default::default()
    };
    let socket = match bind_listener_socket("127.0.0.1:0".parse().unwrap(), &options) {
        Ok(socket) => socket,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => return,
        Err(e) => panic!("bind_listener_socket failed: {e}"),
    };
    let too_large_secs = (i32::MAX as u64 / 1000) + 1;
    let err = configure_listener_client_socket_defaults(
        &socket,
        InheritedClientSocketOptions {
            keepalive_secs: 30,
            ack_timeout_secs: too_large_secs,
        },
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_chunked_send_preserves_stream_and_configured_mss() {
    use std::os::fd::AsRawFd;

    let options = ListenOptions {
        reuse_port: false,
        client_mss: Some(1400),
        ..Default::default()
    };
    let socket = match create_listener("127.0.0.1:0".parse().unwrap(), &options) {
        Ok(socket) => socket,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => return,
        Err(e) => panic!("create_listener failed: {e}"),
    };
    let listener = TcpListener::from_std(socket.into()).unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).await.unwrap();
    let (mut server, _) = listener.accept().await.unwrap();

    let initial_response: Vec<u8> = (0..4096).map(|value| (value % 251) as u8).collect();
    let bulk_payload = vec![0xA5; 8192];
    let expected_len = initial_response.len() + bulk_payload.len();
    let reader = tokio::spawn(async move {
        let mut client = client;
        let mut received = vec![0; expected_len];
        client.read_exact(&mut received).await.unwrap();
        received
    });

    let mss_before = socket2::SockRef::from(&server).tcp_mss().unwrap();
    send_tcp_fragmented_fd(
        server.as_raw_fd(),
        &initial_response,
        92,
        ClientMssPrefix::Full,
    )
    .await
    .unwrap();
    server.write_all(&bulk_payload).await.unwrap();
    let mss_after = socket2::SockRef::from(&server).tcp_mss().unwrap();

    let mut expected = initial_response;
    expected.extend_from_slice(&bulk_payload);
    assert_eq!(
        reader.await.unwrap(),
        expected,
        "chunked send must preserve the byte stream"
    );
    assert_eq!(
        mss_after, mss_before,
        "chunked send must not change the configured socket MSS"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_chunked_send_keeps_mss_after_send_error() {
    use std::os::fd::AsRawFd;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _client = TcpStream::connect(addr).await.unwrap();
    let (server, _) = listener.accept().await.unwrap();
    let mss_before = socket2::SockRef::from(&server).tcp_mss().unwrap();
    let shutdown_result = unsafe { libc::shutdown(server.as_raw_fd(), libc::SHUT_WR) };
    assert_eq!(shutdown_result, 0);

    let error =
        send_tcp_fragmented_fd(server.as_raw_fd(), &[0xA5; 4096], 92, ClientMssPrefix::Full)
            .await
            .unwrap_err();

    assert!(matches!(
        error.kind(),
        ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::NotConnected
    ));
    assert_eq!(
        socket2::SockRef::from(&server).tcp_mss().unwrap(),
        mss_before
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_chunked_send_rejects_zero_fragment_size() {
    let error = send_tcp_fragmented_fd(-1, b"response", 0, ClientMssPrefix::Full)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_chunked_send_rejects_invalid_fd() {
    let error = send_tcp_fragmented_fd(-1, b"response", 92, ClientMssPrefix::Full)
        .await
        .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EBADF));
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "manual descriptor-pressure gate"]
async fn test_chunked_send_has_no_fd_growth_after_success_and_cancellation_stress() {
    use std::os::fd::AsRawFd;
    use std::sync::Arc;

    let baseline_fds = std::fs::read_dir("/proc/self/fd").unwrap().count();
    let payload = Arc::new(vec![0xA5; 1024 * 1024]);

    let options = ListenOptions {
        reuse_port: false,
        client_mss: Some(1400),
        ..Default::default()
    };
    let blocked_socket = create_listener("127.0.0.1:0".parse().unwrap(), &options).unwrap();
    let blocked_listener = TcpListener::from_std(blocked_socket.into()).unwrap();
    let blocked_addr = blocked_listener.local_addr().unwrap();
    for _ in 0..5_000 {
        let blocked_client = TcpStream::connect(blocked_addr).await.unwrap();
        let (blocked_server, _) = blocked_listener.accept().await.unwrap();
        let blocked_mss_before = socket2::SockRef::from(&blocked_server).tcp_mss().unwrap();
        socket2::SockRef::from(&blocked_server)
            .set_send_buffer_size(4 * 1024)
            .unwrap();
        let blocked_fd = blocked_server.as_raw_fd();
        let payload = payload.clone();
        let sender = tokio::spawn(async move {
            send_tcp_fragmented_fd(blocked_fd, payload.as_slice(), 92, ClientMssPrefix::Full).await
        });
        tokio::task::yield_now().await;
        sender.abort();
        let _ = sender.await;
        assert_eq!(
            socket2::SockRef::from(&blocked_server).tcp_mss().unwrap(),
            blocked_mss_before,
            "cancellation must leave the accepted socket MSS unchanged"
        );
        drop(blocked_server);
        drop(blocked_client);
    }

    let success_socket = create_listener("127.0.0.1:0".parse().unwrap(), &options).unwrap();
    let success_listener = TcpListener::from_std(success_socket.into()).unwrap();
    let success_addr = success_listener.local_addr().unwrap();
    for iteration in 0..5_000 {
        let mut success_client = TcpStream::connect(success_addr).await.unwrap();
        let (success_server, _) = success_listener.accept().await.unwrap();
        let success_mss_before = socket2::SockRef::from(&success_server).tcp_mss().unwrap();
        let success_fd = success_server.as_raw_fd();
        send_tcp_fragmented_fd(success_fd, &[0x5A], 92, ClientMssPrefix::Full)
            .await
            .unwrap_or_else(|error| {
                panic!("success cycle {iteration} failed with MSS {success_mss_before}: {error}")
            });
        let mut received = [0_u8; 1];
        success_client.read_exact(&mut received).await.unwrap();
        assert_eq!(received, [0x5A]);
        assert_eq!(
            socket2::SockRef::from(&success_server).tcp_mss().unwrap(),
            success_mss_before,
            "successful send must leave the accepted socket MSS unchanged"
        );
        drop(success_server);
        drop(success_client);
    }

    drop(success_listener);
    drop(blocked_listener);

    let final_fds = std::fs::read_dir("/proc/self/fd").unwrap().count();
    assert_eq!(final_fds, baseline_fds);
}

#[cfg(target_os = "linux")]
#[test]
fn test_create_outgoing_socket_bound_sets_keepalive_and_user_timeout() {
    use std::os::fd::AsRawFd;

    let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let socket = create_outgoing_socket_bound(addr, None).unwrap();
    let sock_ref = socket2::SockRef::from(&socket);
    assert!(sock_ref.tcp_nodelay().unwrap());
    assert!(sock_ref.keepalive().unwrap());
    let fd = socket.as_raw_fd();
    assert_eq!(getsockopt_tcp_int(fd, libc::TCP_KEEPIDLE), 30);
    assert_eq!(getsockopt_tcp_int(fd, libc::TCP_KEEPINTVL), 10);
    assert_eq!(getsockopt_tcp_int(fd, libc::TCP_KEEPCNT), 3);
    assert_eq!(getsockopt_tcp_int(fd, libc::TCP_USER_TIMEOUT), 60_000);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_configure_outgoing_stream_sets_keepalive_and_user_timeout() {
    use std::os::fd::AsRawFd;

    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => return,
        Err(e) => panic!("bind failed: {e}"),
    };
    let addr = listener.local_addr().unwrap();
    let stream = TcpStream::connect(addr).await.unwrap();
    configure_outgoing_stream(&stream).unwrap();

    let sock_ref = socket2::SockRef::from(&stream);
    assert!(sock_ref.tcp_nodelay().unwrap());
    assert!(sock_ref.keepalive().unwrap());
    let fd = stream.as_raw_fd();
    assert_eq!(getsockopt_tcp_int(fd, libc::TCP_KEEPIDLE), 30);
    assert_eq!(getsockopt_tcp_int(fd, libc::TCP_KEEPINTVL), 10);
    assert_eq!(getsockopt_tcp_int(fd, libc::TCP_KEEPCNT), 3);
    assert_eq!(getsockopt_tcp_int(fd, libc::TCP_USER_TIMEOUT), 60_000);
}

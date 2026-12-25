//! Local TCP port → process attribution for loopback (mixed) connections.
//!
//! On macOS, performs a single `libproc` scan across running processes (skipping
//! myproxy itself and mihomo) and reads `argv` via `sysctl(KERN_PROCARGS2)` only
//! for matched PIDs. Non-macOS targets return an empty map.

use std::collections::{HashMap, HashSet};

use crate::traffic::identity;
use crate::traffic::model::AppIdentity;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessAttribution {
    pub pid: i32,
    pub exe_path: String,
    pub argv: Vec<String>,
}

/// Resolves unresolved loopback TCP source ports to normalized `AppIdentity`s.
///
/// Called at most once per collector tick and only when at least one new
/// loopback connection could not be attributed by NE overlay or mihomo metadata.
pub fn resolve_loopback_ports(
    target_ports: &HashSet<u16>,
    exclude_pids: &[i32],
    expected_remote_port: Option<u16>,
) -> HashMap<u16, AppIdentity> {
    if target_ports.is_empty() {
        return HashMap::new();
    }
    let own_pid = std::process::id() as i32;
    let mut excluded = Vec::with_capacity(exclude_pids.len() + 1);
    excluded.push(own_pid);
    excluded.extend_from_slice(exclude_pids);
    let raw = scan_loopback_tcp_ports(target_ports, &excluded, expected_remote_port);
    raw.into_iter()
        .map(|(port, proc_info)| {
            let id = identity::resolve_from_process(&proc_info.exe_path, &proc_info.argv);
            (port, id)
        })
        .collect()
}

/// Scans local TCP sockets matching `target_ports`, excluding `exclude_pids`
/// and this process's own PID.
#[cfg(target_os = "macos")]
pub fn scan_loopback_tcp_ports(
    target_ports: &HashSet<u16>,
    exclude_pids: &[i32],
    expected_remote_port: Option<u16>,
) -> HashMap<u16, ProcessAttribution> {
    macos::scan_loopback_tcp_ports(target_ports, exclude_pids, expected_remote_port)
}

#[cfg(not(target_os = "macos"))]
pub fn scan_loopback_tcp_ports(
    _target_ports: &HashSet<u16>,
    _exclude_pids: &[i32],
    _expected_remote_port: Option<u16>,
) -> HashMap<u16, ProcessAttribution> {
    HashMap::new()
}

/// Parses a raw macOS `KERN_PROCARGS2` buffer into `(exec_path, argv)`.
/// Stops strictly after `argc` arguments and never reads environment variables.
pub(crate) fn parse_kern_procargs2(buf: &[u8]) -> Option<(String, Vec<String>)> {
    if buf.len() < 4 {
        return None;
    }
    let argc = i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if argc < 0 || argc > 10_000 {
        return None;
    }
    let mut pos = 4usize;

    // 1. Null-terminated exec_path
    let exec_end = buf[pos..].iter().position(|&b| b == 0)?;
    let exec_path = String::from_utf8_lossy(&buf[pos..pos + exec_end]).into_owned();
    pos += exec_end;

    // 2. Skip NUL padding bytes between exec_path and argv[0]
    while pos < buf.len() && buf[pos] == 0 {
        pos += 1;
    }

    // 3. Read `argc` NUL-terminated strings (cap at 64 args for attribution)
    let want = (argc as usize).min(64);
    let mut argv = Vec::with_capacity(want);
    for _ in 0..want {
        if pos >= buf.len() {
            break;
        }
        let Some(len) = buf[pos..].iter().position(|&b| b == 0) else {
            break;
        };
        argv.push(String::from_utf8_lossy(&buf[pos..pos + len]).into_owned());
        pos += len + 1;
    }

    Some((exec_path, argv))
}

#[cfg(target_os = "macos")]
mod macos {
    use std::collections::{HashMap, HashSet};
    use std::mem::{size_of, zeroed};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::raw::{c_int, c_void};

    use super::{parse_kern_procargs2, ProcessAttribution};

    const PROC_PIDFDSOCKETINFO: c_int = 3;
    const SOCKINFO_TCP: c_int = 2;
    const INI_IPV4: u8 = 0x1;
    const INI_IPV6: u8 = 0x2;
    const TSI_S_LISTEN: c_int = 1;

    // Exact Darwin `<sys/proc_info.h>` layout for `struct socket_fdinfo` (792 bytes).
    #[repr(C)]
    struct ProcFileInfo {
        fi_openflags: u32,
        fi_status: u32,
        fi_offset: libc::off_t,
        fi_type: i32,
        fi_guardflags: u32,
    }

    #[repr(C)]
    struct VinfoStat {
        vst_dev: u32,
        vst_mode: u16,
        vst_nlink: u16,
        vst_ino: u64,
        vst_uid: libc::uid_t,
        vst_gid: libc::gid_t,
        vst_atime: i64,
        vst_atimensec: i64,
        vst_mtime: i64,
        vst_mtimensec: i64,
        vst_ctime: i64,
        vst_ctimensec: i64,
        vst_birthtime: i64,
        vst_birthtimensec: i64,
        vst_size: libc::off_t,
        vst_blocks: i64,
        vst_blksize: i32,
        vst_flags: u32,
        vst_gen: u32,
        vst_rdev: u32,
        vst_qspare: [i64; 2],
    }

    #[repr(C)]
    struct SockBufInfo {
        sbi_cc: u32,
        sbi_hiwat: u32,
        sbi_mbcnt: u32,
        sbi_mbmax: u32,
        sbi_lowat: i16,
        sbi_flags: i16,
        sbi_timeo: i16,
        _pad: i16,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct In4In6Addr {
        i46a_pad32: [u32; 3],
        i46a_addr4: [u8; 4],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    union InAddrUnion {
        ina_46: In4In6Addr,
        ina_6: [u8; 16],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct InSockInfoV4 {
        in4_tos: u8,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct InSockInfoV6 {
        in6_hlim: u8,
        in6_cksum: c_int,
        in6_ifindex: u16,
        in6_hops: i16,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct InSockInfo {
        insi_fport: c_int,
        insi_lport: c_int,
        insi_gencnt: u64,
        insi_flags: u32,
        insi_flow: u32,
        insi_vflag: u8,
        insi_ip_ttl: u8,
        rfu_1: u32,
        insi_faddr: InAddrUnion,
        insi_laddr: InAddrUnion,
        insi_v4: InSockInfoV4,
        insi_v6: InSockInfoV6,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct TcpSockInfo {
        tcpsi_ini: InSockInfo,
        tcpsi_state: c_int,
        tcpsi_timer: [c_int; 4],
        tcpsi_mss: c_int,
        tcpsi_flags: u32,
        rfu_1: u32,
        tcpsi_tp: u64,
    }

    #[repr(C)]
    union SocketProtoUnion {
        pri_in: InSockInfo,
        pri_tcp: TcpSockInfo,
        // Largest union member in `<sys/proc_info.h>` is `un_sockinfo` (528 bytes, align 8).
        _raw: [u64; 66],
    }

    #[repr(C)]
    struct SocketInfo {
        soi_stat: VinfoStat,
        soi_so: u64,
        soi_pcb: u64,
        soi_type: c_int,
        soi_protocol: c_int,
        soi_family: c_int,
        soi_options: i16,
        soi_linger: i16,
        soi_state: i16,
        soi_qlen: i16,
        soi_incqlen: i16,
        soi_qlimit: i16,
        soi_timeo: i16,
        soi_error: u16,
        soi_oobmark: u32,
        soi_rcv: SockBufInfo,
        soi_snd: SockBufInfo,
        soi_kind: c_int,
        rfu_1: u32,
        soi_proto: SocketProtoUnion,
    }

    #[repr(C)]
    pub(super) struct SocketFdInfo {
        pfi: ProcFileInfo,
        psi: SocketInfo,
    }

    const _: () = assert!(size_of::<ProcFileInfo>() == 24);
    const _: () = assert!(size_of::<VinfoStat>() == 136);
    const _: () = assert!(size_of::<SockBufInfo>() == 24);
    const _: () = assert!(size_of::<InSockInfo>() == 80);
    const _: () = assert!(size_of::<TcpSockInfo>() == 120);
    const _: () = assert!(size_of::<SocketInfo>() == 768);
    const _: () = assert!(size_of::<SocketFdInfo>() == 792);

    pub(super) fn scan_loopback_tcp_ports(
        target_ports: &HashSet<u16>,
        exclude_pids: &[i32],
        expected_remote_port: Option<u16>,
    ) -> HashMap<u16, ProcessAttribution> {
        let mut results: HashMap<u16, ProcessAttribution> = HashMap::new();
        if target_ports.is_empty() {
            return results;
        }

        let pids = list_all_pids();
        if pids.is_empty() {
            return results;
        }

        let mut matched_port_pid: HashMap<u16, i32> = HashMap::with_capacity(target_ports.len());
        let mut fd_buf: Vec<libc::proc_fdinfo> = Vec::with_capacity(128);
        let sock_info_size = size_of::<SocketFdInfo>() as c_int;

        for pid in pids {
            if pid <= 1 || exclude_pids.contains(&pid) {
                continue;
            }
            if matched_port_pid.len() >= target_ports.len() {
                break;
            }

            let fd_bytes = unsafe {
                libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0)
            };
            if fd_bytes <= 0 {
                continue;
            }
            let fd_cap = (fd_bytes as usize / size_of::<libc::proc_fdinfo>()) + 16;
            fd_buf.resize_with(fd_cap, || unsafe { zeroed() });

            let filled_bytes = unsafe {
                libc::proc_pidinfo(
                    pid,
                    libc::PROC_PIDLISTFDS,
                    0,
                    fd_buf.as_mut_ptr() as *mut c_void,
                    (fd_buf.len() * size_of::<libc::proc_fdinfo>()) as c_int,
                )
            };
            if filled_bytes <= 0 {
                continue;
            }
            let fd_count = (filled_bytes as usize / size_of::<libc::proc_fdinfo>()).min(fd_buf.len());

            for fd_info in &fd_buf[..fd_count] {
                if fd_info.proc_fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
                    continue;
                }
                let mut sock: SocketFdInfo = unsafe { zeroed() };
                let ret = unsafe {
                    libc::proc_pidfdinfo(
                        pid,
                        fd_info.proc_fd,
                        PROC_PIDFDSOCKETINFO,
                        (&mut sock as *mut SocketFdInfo) as *mut c_void,
                        sock_info_size,
                    )
                };
                if ret < sock_info_size {
                    continue;
                }
                if sock.psi.soi_kind != SOCKINFO_TCP {
                    continue;
                }
                let tcp = unsafe { sock.psi.soi_proto.pri_tcp };
                if tcp.tcpsi_state == TSI_S_LISTEN {
                    continue;
                }
                let lport = u16::from_be(tcp.tcpsi_ini.insi_lport as u16);
                if lport == 0 || !target_ports.contains(&lport) {
                    continue;
                }
                if let Some(want_fport) = expected_remote_port {
                    let fport = u16::from_be(tcp.tcpsi_ini.insi_fport as u16);
                    if want_fport > 0 && fport != want_fport {
                        continue;
                    }
                }
                if !is_loopback_sock(&tcp.tcpsi_ini) {
                    continue;
                }
                matched_port_pid.entry(lport).or_insert(pid);
                if matched_port_pid.len() >= target_ports.len() {
                    break;
                }
            }
        }

        // Resolve exe path + argv only once per matched PID.
        let mut pid_meta: HashMap<i32, ProcessAttribution> = HashMap::new();
        for (port, pid) in matched_port_pid {
            let meta = pid_meta.entry(pid).or_insert_with(|| {
                let (sysctl_path, argv) = read_procargs2(pid).unwrap_or_default();
                let exe_path = read_pid_path(pid).unwrap_or(sysctl_path);
                ProcessAttribution {
                    pid,
                    exe_path,
                    argv,
                }
            });
            if !meta.exe_path.is_empty() {
                results.insert(port, meta.clone());
            }
        }
        results
    }

    fn is_loopback_sock(ini: &InSockInfo) -> bool {
        if ini.insi_vflag & INI_IPV4 != 0 {
            let laddr = unsafe { Ipv4Addr::from(ini.insi_laddr.ina_46.i46a_addr4) };
            let faddr = unsafe { Ipv4Addr::from(ini.insi_faddr.ina_46.i46a_addr4) };
            if laddr.is_loopback() || faddr.is_loopback() {
                return true;
            }
        }
        if ini.insi_vflag & INI_IPV6 != 0 {
            let laddr = unsafe { Ipv6Addr::from(ini.insi_laddr.ina_6) };
            let faddr = unsafe { Ipv6Addr::from(ini.insi_faddr.ina_6) };
            let is_lb6 = |ip: Ipv6Addr| {
                ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            };
            if is_lb6(laddr) || is_lb6(faddr) {
                return true;
            }
        }
        false
    }

    fn list_all_pids() -> Vec<i32> {
        let count = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
        if count <= 0 {
            return Vec::new();
        }
        let mut pids = vec![0i32; (count as usize) + 64];
        let filled = unsafe {
            libc::proc_listallpids(
                pids.as_mut_ptr() as *mut c_void,
                (pids.len() * size_of::<i32>()) as c_int,
            )
        };
        if filled <= 0 {
            return Vec::new();
        }
        let n = (filled as usize).min(pids.len());
        pids.truncate(n);
        pids
    }

    pub(super) fn read_pid_path(pid: i32) -> Option<String> {
        let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        let len = unsafe {
            libc::proc_pidpath(pid, buf.as_mut_ptr() as *mut c_void, buf.len() as u32)
        };
        if len <= 0 {
            return None;
        }
        std::str::from_utf8(&buf[..len as usize])
            .ok()
            .map(str::to_owned)
    }

    pub(super) fn read_procargs2(pid: i32) -> Option<(String, Vec<String>)> {
        let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
        let mut size: libc::size_t = 0;
        let ret = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as u32,
                std::ptr::null_mut(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if ret != 0 || size < 4 {
            return None;
        }
        // Cap allocation to avoid giant environment blocks.
        let mut buf = vec![0u8; size.min(256 * 1024)];
        let mut len = buf.len();
        let ret = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as u32,
                buf.as_mut_ptr() as *mut c_void,
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if ret != 0 || len < 4 {
            return None;
        }
        buf.truncate(len);
        parse_kern_procargs2(&buf)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::mem::offset_of;
        use std::net::{TcpListener, TcpStream};

        #[test]
        fn socket_fdinfo_offsets_match_darwin_sdk() {
            assert_eq!(offset_of!(SocketFdInfo, psi), 24);
            assert_eq!(offset_of!(SocketFdInfo, psi) + offset_of!(SocketInfo, soi_family), 184);
            assert_eq!(offset_of!(SocketFdInfo, psi) + offset_of!(SocketInfo, soi_kind), 256);
            assert_eq!(offset_of!(SocketFdInfo, psi) + offset_of!(SocketInfo, soi_proto), 264);
            assert_eq!(offset_of!(InSockInfo, insi_fport), 0);
            assert_eq!(offset_of!(InSockInfo, insi_lport), 4);
            assert_eq!(offset_of!(InSockInfo, insi_vflag), 24);
            assert_eq!(offset_of!(InSockInfo, insi_faddr), 32);
            assert_eq!(offset_of!(InSockInfo, insi_laddr), 48);
            assert_eq!(offset_of!(TcpSockInfo, tcpsi_state), 80);
        }

        #[test]
        fn finds_real_loopback_tcp_client_socket_and_respects_exclusions() {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let server_port = listener.local_addr().unwrap().port();
            let client = TcpStream::connect(("127.0.0.1", server_port)).expect("connect loopback");
            let _accepted = listener.accept().expect("accept loopback");
            let client_port = client.local_addr().unwrap().port();

            let mut ports = HashSet::new();
            ports.insert(client_port);

            let own_pid = std::process::id() as i32;
            let found = scan_loopback_tcp_ports(&ports, &[], Some(server_port));
            let attr = found
                .get(&client_port)
                .expect("should resolve own loopback client socket");
            assert_eq!(attr.pid, own_pid);
            assert!(!attr.exe_path.is_empty());
            assert!(!attr.argv.is_empty());

            // Excluding own pid skips the match.
            let excluded = scan_loopback_tcp_ports(&ports, &[own_pid], Some(server_port));
            assert!(!excluded.contains_key(&client_port));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kern_procargs2_and_ignores_envp() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&3i32.to_ne_bytes());
        buf.extend_from_slice(b"/opt/homebrew/bin/node\0\0\0\0");
        buf.extend_from_slice(b"node\0");
        buf.extend_from_slice(b"--max-old-space-size=4096\0");
        buf.extend_from_slice(b"/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js\0");
        buf.extend_from_slice(b"SECRET_TOKEN=must_not_be_parsed\0");

        let (exe, argv) = parse_kern_procargs2(&buf).unwrap();
        assert_eq!(exe, "/opt/homebrew/bin/node");
        assert_eq!(
            argv,
            vec![
                "node",
                "--max-old-space-size=4096",
                "/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js"
            ]
        );
    }

    #[test]
    fn rejects_invalid_kern_procargs2_buffers() {
        assert!(parse_kern_procargs2(&[]).is_none());
        assert!(parse_kern_procargs2(&[0, 0]).is_none());
        let mut neg = Vec::new();
        neg.extend_from_slice(&(-1i32).to_ne_bytes());
        assert!(parse_kern_procargs2(&neg).is_none());
    }
}

use myproxy::network_extension::{self, Phase, RuntimeStatus};

pub(crate) fn automatic_proxy_status(status: &RuntimeStatus, enabled: bool) -> &'static str {
    if !enabled {
        return "未开启";
    }
    if !status.observed {
        return "等待确认";
    }
    if status.desired_revision > 0 && status.is_running_for(status.desired_revision) {
        return "已开启";
    }
    match status.phase {
        Phase::Running => match status.dns_phase {
            network_extension::DnsPhase::Waiting
            | network_extension::DnsPhase::Unknown
            | network_extension::DnsPhase::Stopping => "等待确认",
            network_extension::DnsPhase::Failed => "需要处理",
            network_extension::DnsPhase::Running if !status.capture_enabled => "需要处理",
            network_extension::DnsPhase::Running => "配置未生效",
            network_extension::DnsPhase::Disabled => "需要处理",
        },
        Phase::WaitingApproval => "需要允许",
        Phase::Requesting => "正在开启",
        Phase::Stopping => "正在关闭",
        Phase::RequiresReboot => "需要重启",
        Phase::Failed => "需要处理",
        Phase::Unsupported | Phase::Unbundled => "暂不可用",
        Phase::Disabled => "未开启",
    }
}

fn dns_status_label(status: &RuntimeStatus, enabled: bool) -> &'static str {
    if !enabled || !status.observed {
        return if enabled { "等待确认" } else { "未开启" };
    }
    match status.dns_phase {
        network_extension::DnsPhase::Running => "已就绪",
        network_extension::DnsPhase::Waiting => "正在检查",
        network_extension::DnsPhase::Stopping => "正在关闭",
        network_extension::DnsPhase::Failed => "需要处理",
        network_extension::DnsPhase::Unknown => "等待确认",
        network_extension::DnsPhase::Disabled => "未开启",
    }
}

pub(crate) fn runtime_dns_label(
    status: &RuntimeStatus,
    extension_enabled: bool,
    tun_enabled: bool,
    pending: bool,
    connected: bool,
) -> &'static str {
    if pending {
        "待应用"
    } else if tun_enabled {
        if connected {
            "由 TUN 提供"
        } else {
            "等待连接"
        }
    } else {
        dns_status_label(status, extension_enabled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn running_status() -> RuntimeStatus {
        RuntimeStatus {
            phase: Phase::Running,
            dns_phase: network_extension::DnsPhase::Running,
            observed: true,
            desired_revision: 7,
            applied_revision: Some(7),
            message: None,
            dns_message: None,
            capture_enabled: true,
            fail_open: true,
        }
    }

    #[test]
    fn automatic_proxy_label_requires_capture_dns_and_revision() {
        let mut status = running_status();
        assert_eq!(automatic_proxy_status(&status, true), "已开启");

        status.capture_enabled = false;
        assert_eq!(automatic_proxy_status(&status, true), "需要处理");

        status.capture_enabled = true;
        status.dns_phase = network_extension::DnsPhase::Failed;
        assert_eq!(automatic_proxy_status(&status, true), "需要处理");

        status.dns_phase = network_extension::DnsPhase::Running;
        status.applied_revision = None;
        assert_eq!(automatic_proxy_status(&status, true), "配置未生效");
    }

    #[test]
    fn runtime_dns_label_distinguishes_tun_and_pending_capture() {
        let status = running_status();
        assert_eq!(runtime_dns_label(&status, false, true, false, true), "由 TUN 提供");
        assert_eq!(runtime_dns_label(&status, false, true, false, false), "等待连接");
        assert_eq!(runtime_dns_label(&status, false, true, true, true), "待应用");
    }
}

//! Runtime bridge used by `AppView` so the GPUI window works identically both
//! in classic single-process mode (`Local`) and as an ephemeral `--ui-window`
//! child process talking to the signed Lite Host over `host_control` (`Remote`).

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{bail, Result};

use myproxy::catalog::Catalog;
use myproxy::controller::{self, LiveNeed, LiveSnapshot, TrafficSnapshot};
use myproxy::host_control::{self, UiRequest, UiResponse, UiStateSnapshot};
use myproxy::network_extension::{self, ActivityProcess, DnsPhase, Phase, RuntimeStatus};
use myproxy::strategy::Strategy;
use myproxy::supervisor::{OperationState, RuntimeIdentity, Supervisor};
use myproxy::updates::UpdateChannel;

#[derive(Clone)]
pub enum RuntimeClient {
    Local(Arc<Supervisor>),
    #[cfg(target_os = "macos")]
    Remote,
}

impl RuntimeClient {
    pub fn local() -> Self {
        Self::Local(Supervisor::shared())
    }

    #[cfg(target_os = "macos")]
    pub fn remote() -> Self {
        Self::Remote
    }

    pub fn is_remote(&self) -> bool {
        match self {
            Self::Local(_) => false,
            #[cfg(target_os = "macos")]
            Self::Remote => true,
        }
    }

    pub fn local_operation_state(&self) -> Option<OperationState> {
        match self {
            Self::Local(_) => Supervisor::local_operation_state(),
            #[cfg(target_os = "macos")]
            Self::Remote => None,
        }
    }

    pub fn initial_extension_status(&self) -> RuntimeStatus {
        match self {
            Self::Local(_) => network_extension::status(),
            #[cfg(target_os = "macos")]
            Self::Remote => RuntimeStatus {
                phase: Phase::Disabled,
                dns_phase: DnsPhase::Unknown,
                observed: false,
                desired_revision: 0,
                applied_revision: None,
                message: None,
                dns_message: None,
                capture_enabled: false,
                fail_open: true,
            },
        }
    }

    pub fn snapshot(&self, observe: bool) -> Result<UiStateSnapshot> {
        match self {
            Self::Local(_) => Ok(host_control::capture_ui_snapshot(observe)),
            #[cfg(target_os = "macos")]
            Self::Remote => match host_control::ui_request(UiRequest::Snapshot { observe })? {
                UiResponse::Snapshot(snapshot) => Ok(*snapshot),
                other => bail!("unexpected host response for snapshot: {other:?}"),
            },
        }
    }

    pub fn apply(&self, strategy: &Strategy, refresh: bool) -> Result<Catalog> {
        match self {
            Self::Local(supervisor) => {
                if refresh {
                    supervisor.apply(strategy)
                } else {
                    supervisor.apply_cached(strategy)
                }
            }
            #[cfg(target_os = "macos")]
            Self::Remote => {
                host_control::ui_request(UiRequest::Apply {
                    strategy: Box::new(strategy.clone()),
                    refresh,
                })?;
                Catalog::load()
            }
        }
    }

    pub fn connect(&self, strategy: &Strategy) -> Result<()> {
        match self {
            Self::Local(supervisor) => supervisor.connect(strategy),
            #[cfg(target_os = "macos")]
            Self::Remote => {
                host_control::ui_request(UiRequest::Connect {
                    strategy: Box::new(strategy.clone()),
                })?;
                Ok(())
            }
        }
    }

    pub fn disconnect(&self) -> Result<()> {
        match self {
            Self::Local(supervisor) => supervisor.disconnect(),
            #[cfg(target_os = "macos")]
            Self::Remote => {
                host_control::ui_request(UiRequest::Disconnect)?;
                Ok(())
            }
        }
    }

    pub fn select_proxy(
        &self,
        identity: RuntimeIdentity,
        group: &str,
        node: &str,
    ) -> Result<()> {
        match self {
            Self::Local(supervisor) => supervisor.select_proxy(identity, group, node),
            #[cfg(target_os = "macos")]
            Self::Remote => {
                host_control::ui_request(UiRequest::SelectProxy {
                    identity,
                    group: group.to_string(),
                    node: node.to_string(),
                })?;
                Ok(())
            }
        }
    }

    pub fn close_connection(&self, identity: RuntimeIdentity, id: Option<&str>) -> Result<()> {
        match self {
            Self::Local(supervisor) => match id {
                Some(id) => supervisor.close_one(identity, id),
                None => supervisor.close_all(identity),
            },
            #[cfg(target_os = "macos")]
            Self::Remote => {
                host_control::ui_request(UiRequest::CloseConnection {
                    identity,
                    id: id.map(str::to_owned),
                })?;
                Ok(())
            }
        }
    }

    pub fn fetch_connections(
        &self,
        mixed_port: u16,
        system_extension: bool,
    ) -> Result<TrafficSnapshot> {
        match self {
            Self::Local(_) => controller::fetch(mixed_port, system_extension),
            #[cfg(target_os = "macos")]
            Self::Remote => {
                controller::fetch_with_activity(mixed_port, system_extension, remote_activity_ports)
            }
        }
    }

    pub fn fetch_live(
        &self,
        mixed_port: u16,
        need: LiveNeed,
        system_extension: bool,
    ) -> Result<LiveSnapshot> {
        match self {
            Self::Local(_) => controller::fetch_live(mixed_port, need, system_extension),
            #[cfg(target_os = "macos")]
            Self::Remote => controller::fetch_live_with_activity(
                mixed_port,
                need,
                system_extension,
                remote_activity_ports,
            ),
        }
    }

    pub fn set_ui_visible(&self, visible: bool) {
        match self {
            Self::Local(_) => Supervisor::set_ui_visible(visible),
            #[cfg(target_os = "macos")]
            Self::Remote => {
                let _ = std::thread::Builder::new()
                    .name("ui-visibility".into())
                    .spawn(move || {
                        let _ = host_control::ui_request(UiRequest::SetUiVisible { visible });
                    });
            }
        }
    }

    pub fn set_update_channel(&self, channel: UpdateChannel) {
        match self {
            Self::Local(_) => crate::sparkle::set_channel(channel),
            #[cfg(target_os = "macos")]
            Self::Remote => {
                let _ = std::thread::Builder::new()
                    .name("ui-update-channel".into())
                    .spawn(move || {
                        let _ = host_control::ui_request(UiRequest::SetUpdateChannel { channel });
                    });
            }
        }
    }

    pub fn check_for_updates(&self) {
        match self {
            Self::Local(_) => crate::sparkle::check(),
            #[cfg(target_os = "macos")]
            Self::Remote => {
                let _ = std::thread::Builder::new()
                    .name("ui-check-updates".into())
                    .spawn(|| {
                        let _ = host_control::ui_request(UiRequest::CheckForUpdates);
                    });
            }
        }
    }

    pub fn sync_login_item(&self, enabled: bool) -> Result<()> {
        match self {
            Self::Local(_) => myproxy::login_item::sync(enabled),
            #[cfg(target_os = "macos")]
            Self::Remote => {
                host_control::ui_request(UiRequest::SyncLoginItem { enabled })?;
                Ok(())
            }
        }
    }

    pub fn open_login_items_settings(&self) -> Result<()> {
        match self {
            Self::Local(_) => network_extension::open_login_items_settings(),
            #[cfg(target_os = "macos")]
            Self::Remote => {
                host_control::ui_request(UiRequest::OpenLoginItemsSettings)?;
                Ok(())
            }
        }
    }

    pub fn shutdown(&self) -> Result<()> {
        match self {
            Self::Local(supervisor) => supervisor.shutdown(),
            #[cfg(target_os = "macos")]
            Self::Remote => {
                host_control::ui_request(UiRequest::Shutdown)?;
                Ok(())
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn remote_activity_ports(system_extension: bool, ports: &[u16]) -> HashMap<u16, ActivityProcess> {
    if !system_extension || ports.is_empty() {
        return HashMap::new();
    }
    match host_control::ui_request(UiRequest::ActivityPorts {
        system_extension,
        ports: ports.to_vec(),
    }) {
        Ok(UiResponse::ActivityPorts(map)) => map,
        _ => HashMap::new(),
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Prepared launches that prohibit host ACL mutation and backend degradation.

use crate::mxc_common::models::{ContainmentBackend, ExecutionRequest};
use crate::policy::ContainerRequest;
use crate::sandbox::{MxcProcess, MxcPtyProcess, MxcPtySize};
use crate::{Error, ErrorCode};
use std::path::PathBuf;

/// Host-owned runtime controls, separate from workload-authored configuration.
#[derive(Debug, Default)]
pub struct RestrictedLaunchOptions {
    /// Allow the host to finish reaping a stopped Linux network supervisor.
    #[cfg(target_os = "linux")]
    pub network_reaper: Option<std::sync::Arc<dyn crate::v1::NetworkReaper>>,
    /// A trusted Bubblewrap executable selected by the embedding application.
    pub bubblewrap_executable: Option<PathBuf>,
    /// Unix socket directories allowed by an otherwise socket-denying Seatbelt profile.
    pub unix_socket_paths: Vec<String>,
    /// Additional Seatbelt deny rules compiled by the embedding application.
    /// The SDK retains ownership of the baseline profile.
    pub seatbelt_denials: String,
    /// Typed restrictions compiled by the Seatbelt backend; never grants access.
    pub filesystem_restrictions: Vec<crate::seatbelt_restrictions::FilesystemRestriction>,
}

/// A validated platform process launch. Windows requires PSEC; no ACL fallback is used.
pub struct RestrictedLaunch {
    request: ExecutionRequest,
    #[cfg(windows)]
    psec_pty_executor: Option<PathBuf>,
}

/// Prepare a platform process without launching the workload or changing host ACLs.
/// Missing Windows policy capabilities report `UnsupportedContainment`; OS failures
/// preserve their structured diagnostic. Launch failures never choose another backend.
pub fn prepare_restricted(
    request: &ContainerRequest,
    options: &RestrictedLaunchOptions,
) -> Result<RestrictedLaunch, Error> {
    let mut request = crate::policy::prepare_creation_request(request, None)?.inner;
    let expected = if cfg!(target_os = "windows") {
        ContainmentBackend::ProcessContainer
    } else if cfg!(target_os = "linux") {
        ContainmentBackend::Bubblewrap
    } else {
        ContainmentBackend::Seatbelt
    };
    if request.containment != expected {
        return Err(Error::new(
            ErrorCode::UnsupportedContainment,
            "restricted launches require the host platform process backend",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        request.network_reaper = options.network_reaper.clone();
    }
    request.bubblewrap_executable = options.bubblewrap_executable.clone();
    #[cfg(target_os = "windows")]
    crate::process_container_common::base_container_runner::BaseContainerRunner::require_psec(
        &request,
    )
    .map_err(Error::from)?;
    #[cfg(target_os = "macos")]
    {
        let seatbelt = request.seatbelt.get_or_insert_with(Default::default);
        seatbelt.allow_unix_sockets = false;
        seatbelt.allowed_unix_socket_paths = options
            .unix_socket_paths
            .iter()
            .map(|path| crate::seatbelt_common::profile_preparation::resolve_policy_path(path))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| Error::new(ErrorCode::UnsupportedContainment, error.to_string()))?;
        let seatbelt_denials = format!(
            "{}{}",
            options.seatbelt_denials,
            crate::seatbelt_restrictions::compile(&options.filesystem_restrictions)?
        );
        if !seatbelt_denials.is_empty() {
            if seatbelt.profile_override.is_some() {
                return Err(Error::new(
                    ErrorCode::UnsupportedContainment,
                    "additional Seatbelt denials cannot extend a profile override",
                ));
            }
            let mut profile = crate::seatbelt_common::profile_builder::build_profile_with_proxy(
                &request,
                request.policy.network_proxy.address.as_ref(),
                &crate::seatbelt_common::profile_preparation::prepare_profile(&request).map_err(
                    |error| Error::new(ErrorCode::UnsupportedContainment, error.to_string()),
                )?,
            )
            .map_err(|error| Error::new(ErrorCode::UnsupportedContainment, error.to_string()))?;
            profile.push_str(&seatbelt_denials);
            request
                .seatbelt
                .as_mut()
                .expect("Seatbelt configuration was created")
                .profile_override = Some(profile);
        }
    }
    #[cfg(not(target_os = "macos"))]
    if !options.unix_socket_paths.is_empty()
        || !options.seatbelt_denials.is_empty()
        || !options.filesystem_restrictions.is_empty()
    {
        return Err(Error::new(
            ErrorCode::UnsupportedContainment,
            "Seatbelt restrictions require macOS",
        ));
    }
    Ok(RestrictedLaunch {
        request,
        #[cfg(windows)]
        psec_pty_executor: None,
    })
}

impl RestrictedLaunch {
    /// Launch with separate pipes. The caller owns output draining and execution budgets.
    pub fn spawn(self) -> Result<MxcProcess, Error> {
        crate::mxc_engine::spawn_execution_request(&self.request, true).map(MxcProcess::new)
    }

    /// Launch attached to a caller-controlled terminal. On Windows, install
    /// the SDK's matching `wxc-psec-pty.exe` beside the application.
    pub fn spawn_with_pty(self, size: MxcPtySize) -> Result<MxcPtyProcess, Error> {
        size.validate()?;
        #[cfg(windows)]
        if let Some(executor) = &self.psec_pty_executor {
            return crate::mxc_engine::spawn_with_psec_pty_executor(
                &self.request,
                size.into(),
                executor,
            )
            .and_then(MxcPtyProcess::new);
        }
        crate::mxc_engine::spawn_with_pty(&self.request, size.into()).and_then(MxcPtyProcess::new)
    }

    /// Select an application-owned executable that dispatches the SDK role
    /// before running any product code. The path must be absolute and trusted.
    #[cfg(windows)]
    pub fn with_psec_pty_executor(mut self, executor: PathBuf) -> Self {
        self.psec_pty_executor = Some(executor);
        self
    }

    /// Inherit the embedding helper's standard streams and console.
    pub fn spawn_inherited(self) -> Result<MxcProcess, Error> {
        crate::mxc_engine::spawn_with_stdio(
            &self.request,
            crate::mxc_common::sandbox_process::StdioMode::Inherit,
        )
        .map(MxcProcess::new)
    }
}

#[cfg(all(test, not(target_os = "windows")))]
mod tests {
    use super::*;

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn preparation_preserves_explicit_environment_and_denies_host_acl_changes() {
        let mut request = ContainerRequest::new("exit 0");
        request.environment = Some(Vec::new());
        request.inherit_default_environment = Some(false);
        let prepared = prepare_restricted(&request, &RestrictedLaunchOptions::default()).unwrap();
        assert_eq!(prepared.request.env, Some(Vec::new()));
        assert!(!prepared.request.inherit_default_env);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn denials_extend_the_baseline_and_cannot_replace_an_override() {
        let denials = "\n(deny file-write* (literal \"/private/blocked\"))";
        let prepared = prepare_restricted(
            &ContainerRequest::new("exit 0"),
            &RestrictedLaunchOptions {
                seatbelt_denials: denials.into(),
                ..Default::default()
            },
        )
        .unwrap();
        let seatbelt = prepared.request.seatbelt.unwrap();
        assert!(!seatbelt.allow_unix_sockets);
        let profile = seatbelt.profile_override.unwrap();
        assert!(profile.starts_with("(version 1)"));
        assert!(profile.ends_with(denials));
        let mut config = crate::v1::configs::SeatbeltConfig::default();
        config.profile_override = Some("(version 1)(allow default)".into());
        let mut request = ContainerRequest::new("exit 0");
        request.containment = crate::v1::Containment::Seatbelt(config);
        assert!(matches!(
            prepare_restricted(
                &request,
                &RestrictedLaunchOptions {
                    seatbelt_denials: denials.into(),
                    ..Default::default()
                }
            ),
            Err(Error {
                code: ErrorCode::UnsupportedContainment,
                ..
            })
        ));
    }
}

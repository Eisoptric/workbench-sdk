//! What the sandbox says it can do on each system, and the folders it leaves writable there.
use std::ffi::OsString;

use workbench_sandbox::sandbox::{
    Platform, SandboxMode, SandboxSettings, SandboxSupport, sandbox_support, wrap_command,
    writable_folders,
};
use workbench_sandbox::shell::{Env, Invocation};

/// An environment of the given variables.
fn env(entries: &[(&str, &str)]) -> Env {
    entries
        .iter()
        .map(|(name, value)| (OsString::from(name), OsString::from(value)))
        .collect()
}

#[test]
fn windows_has_no_sandbox_in_a_program_that_named_no_launcher() {
    assert_eq!(
        sandbox_support(Platform::Windows, &env(&[])),
        SandboxSupport::Unavailable("this program cannot start a Windows sandbox")
    );
}

#[test]
fn linux_needs_bubblewrap_on_the_path() {
    assert_eq!(
        sandbox_support(Platform::Linux, &env(&[("PATH", "/nonexistent")])),
        SandboxSupport::Unavailable("bubblewrap (bwrap) is not installed")
    );
}

#[cfg(unix)]
#[test]
fn linux_finds_bubblewrap_on_the_path() {
    use std::os::unix::fs::PermissionsExt;

    let folder = tempfile::tempdir().expect("a temporary folder");
    let program = folder.path().join("bwrap");
    std::fs::write(&program, "#!/bin/sh\n").expect("a file");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).expect("executable");
    let path = folder.path().to_string_lossy().into_owned();
    assert_eq!(
        sandbox_support(Platform::Linux, &env(&[("PATH", &path)])),
        SandboxSupport::Available("bubblewrap")
    );
}

#[cfg(unix)]
fn linux_sandbox_args(
    root: &str,
    extra_writable: &[String],
    hidden: &[String],
    mode: SandboxMode,
) -> Vec<String> {
    use std::os::unix::fs::PermissionsExt;

    let folder = tempfile::tempdir().expect("a temporary folder");
    let program = folder.path().join("bwrap");
    std::fs::write(&program, "#!/bin/sh\n").expect("a file");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).expect("executable");
    let path = folder.path().to_string_lossy().into_owned();
    wrap_command(
        Invocation {
            file: "program".to_owned(),
            args: Vec::new(),
            verbatim: false,
        },
        SandboxSettings {
            mode,
            network: true,
        },
        root,
        extra_writable,
        hidden,
        &[],
        Platform::Linux,
        &env(&[("PATH", &path)]),
    )
    .invocation
    .args
}

#[cfg(unix)]
fn mount_position(args: &[String], flag: &str, path: &str) -> Option<usize> {
    args.windows(3)
        .position(|mount| mount[0] == flag && mount[1] == path && mount[2] == path)
}

#[cfg(unix)]
#[test]
fn linux_read_only_protects_a_workspace_beneath_tmp() {
    let args = linux_sandbox_args("/tmp/workspace", &[], &[], SandboxMode::ReadOnly);
    let temporary = mount_position(&args, "--bind-try", "/tmp").expect("temporary writes");
    let workspace = mount_position(&args, "--ro-bind-try", "/tmp/workspace")
        .expect("a read-only workspace bind");

    assert!(temporary < workspace, "the narrower read-only bind wins");
    assert_eq!(mount_position(&args, "--bind-try", "/tmp/workspace"), None);
}

#[cfg(unix)]
#[test]
fn linux_read_only_reopens_workspace_descendants_read_only() {
    let extra = ["/tmp/workspace/cache".to_owned()];
    let hidden = ["/tmp".to_owned()];
    let args = linux_sandbox_args(
        "/tmp/workspace",
        &extra,
        &hidden,
        SandboxMode::ReadOnly,
    );

    assert_eq!(
        mount_position(&args, "--bind-try", "/tmp/workspace/cache"),
        None
    );
    assert!(mount_position(&args, "--ro-bind-try", "/tmp/workspace/cache").is_some());
}

#[cfg(unix)]
#[test]
fn linux_read_only_does_not_treat_a_tmp_prefix_as_temporary() {
    let args = linux_sandbox_args("/tmp-prefix/workspace", &[], &[], SandboxMode::ReadOnly);

    assert_eq!(
        mount_position(&args, "--bind-try", "/tmp-prefix/workspace"),
        None
    );
    assert!(mount_position(&args, "--bind-try", "/tmp").is_some());
}

#[cfg(unix)]
#[test]
fn linux_workspace_write_still_opens_the_workspace() {
    let args = linux_sandbox_args(
        "/tmp-prefix/workspace",
        &[],
        &[],
        SandboxMode::WorkspaceWrite,
    );

    assert!(mount_position(&args, "--bind-try", "/tmp-prefix/workspace").is_some());
    assert_eq!(
        mount_position(&args, "--ro-bind-try", "/tmp-prefix/workspace"),
        None
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_uses_seatbelt() {
    assert_eq!(
        sandbox_support(Platform::Mac, &env(&[])),
        SandboxSupport::Available("seatbelt")
    );
}

// Unix paths, for the macOS and Linux sandboxes; Windows has neither.
#[cfg(unix)]
#[test]
fn the_workspace_extra_folders_and_caches_stay_writable() {
    let home = tempfile::tempdir().expect("a temporary folder");
    let root = tempfile::tempdir().expect("a temporary folder");
    let extra = tempfile::tempdir().expect("a temporary folder");
    let real = |folder: &std::path::Path| {
        std::fs::canonicalize(folder)
            .expect("it exists")
            .to_string_lossy()
            .into_owned()
    };
    let home_text = real(home.path());
    let root_text = real(root.path());
    let extra_text = real(extra.path());
    let folders = writable_folders(
        &root_text,
        std::slice::from_ref(&extra_text),
        &env(&[("HOME", &home_text), ("PATH", "")]),
        Platform::Mac,
    );
    assert_eq!(folders[0], root_text, "the workspace comes first");
    assert!(folders.contains(&extra_text));
    assert!(
        folders.iter().any(|folder| folder.ends_with("/.npm")),
        "{folders:?}"
    );
    assert!(
        folders.iter().any(|folder| folder.ends_with("/.cache")),
        "{folders:?}"
    );
    let mut unique = folders.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), folders.len(), "each once: {folders:?}");
}

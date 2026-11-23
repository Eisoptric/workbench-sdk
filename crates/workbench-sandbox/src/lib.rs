//! Cross-platform command sandboxing, process-group lifecycle management, shell invocation helpers,
//! and SSRF-safe public-network host resolution.
pub mod appcontainer;
pub mod confine;
pub mod process;
pub mod public_address;
pub mod public_host;
pub mod sandbox;
pub mod shell;

pub use process::{
    Captured, EndOnDrop, continue_group, force, group_alive, group_of, in_own_group, launch_env,
    leave_session, no_window, no_window_blocking, pause_group, run_captured, terminate,
};
#[cfg(windows)]
pub use process::{process_started, tree_usage};

/// Strips the Windows `\\?\` or `\\?\UNC\` extended-length path prefix when present.
pub fn plain_path(path: std::path::PathBuf) -> std::path::PathBuf {
    let Some(text) = path.to_str() else {
        return path;
    };
    if let Some(share) = text.strip_prefix(r"\\?\UNC\") {
        return std::path::PathBuf::from(format!(r"\\{share}"));
    }
    match text.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => std::path::PathBuf::from(rest),
        _ => path,
    }
}

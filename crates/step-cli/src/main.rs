//! `stepvm` command-line client talking to `step-daemon` over HTTP/JSON.

use std::collections::HashMap;
use std::process::Command;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use reqwest::blocking::Client;
use serde_json::{json, Value};

#[derive(Parser)]
#[command(
    name = "stepvm",
    version,
    about = "Sub-10ms step-level MicroVM snapshot, in-place rollback, and zero-copy branching CLI"
)]
struct Cli {
    /// Base URL of `step-daemon`
    #[arg(
        long,
        env = "STEPVM_DAEMON_URL",
        default_value = "http://127.0.0.1:7654"
    )]
    daemon_url: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Build a pre-warmed MicroVM image (`State_0`) from an OCI/Docker image reference
    ImageBuild {
        /// OCI / Docker image reference (e.g. `python:3.12-slim` or `alpine:3.20`)
        oci_ref: String,
        /// Template name inside stepvm
        #[arg(long)]
        name: String,
        /// Filesystem storage mode (`dax` or `block`)
        #[arg(long, default_value = "dax")]
        fs_mode: String,
        /// Rootfs image size in MiB
        #[arg(long, default_value_t = 2048)]
        size_mib: u64,
        /// vCPU count for pre-warmed baseline
        #[arg(long, default_value_t = 2)]
        vcpus: u8,
        /// Guest RAM size in MiB
        #[arg(long, default_value_t = 512)]
        mem_mib: u64,
    },
    /// Create a new MicroVM sandbox from a pre-warmed template
    Create {
        #[arg(long, default_value = "default")]
        image: String,
        #[arg(long, default_value = "dax")]
        fs_mode: String,
        #[arg(long, default_value_t = 2)]
        vcpus: u8,
        #[arg(long, default_value_t = 512)]
        mem_mib: u64,
        /// Enable isolated host `netns + TAP NAT` outbound internet access
        #[arg(long)]
        network: bool,
        /// Sliding-window retention count (`0` = keep all states)
        #[arg(long, default_value_t = 20)]
        keep_last: usize,
    },
    /// Execute a command inside a sandbox and atomically capture a new `StateID` at the Quiescent Point
    Step {
        sandbox_id: String,
        cmd: String,
        #[arg(long)]
        cwd: Option<String>,
        /// Force synchronous `fdatasync` durability barrier and pin the state
        #[arg(long)]
        sync: bool,
    },
    /// Roll a running sandbox back in-place (`same vm_fd`) to an arbitrary historical `StateID`
    Checkout {
        sandbox_id: String,
        state_id: u64,
    },
    /// Fork `count` zero-copy parallel branches sharing a `SharedMemfdPool` via `UFFDIO_CONTINUE`
    Fork {
        sandbox_id: String,
        #[arg(long)]
        state_id: Option<u64>,
        #[arg(long, default_value_t = 1)]
        count: usize,
    },
    /// Execute a probe command without creating a new snapshot
    Exec {
        sandbox_id: String,
        cmd: String,
    },
    /// List all retained `StateID`s in a sandbox's snapshot DAG
    States {
        sandbox_id: String,
    },
    /// Pin a `StateID` against sliding-window auto-GC and flush to NVMe
    Pin {
        sandbox_id: String,
        state_id: u64,
    },
    /// Explicitly delete an unpinned `StateID` and reclaim zero-refcount 4 KiB slots via TRIM
    DeleteState {
        sandbox_id: String,
        state_id: u64,
    },
    /// Terminate and destroy a sandbox
    Destroy {
        sandbox_id: String,
    },
    /// List active sandboxes managed by `step-daemon`
    List,
    /// Idempotently clean up leftover `stepvm-*` host network namespaces, links, and nftables rules
    CleanNet,
}

fn call_json(
    client: &Client,
    method: reqwest::Method,
    url: &str,
    body: Option<Value>,
) -> Result<Value> {
    let mut req = client.request(method, url);
    if let Some(b) = body {
        req = req.json(&b);
    }
    let resp = req.send().with_context(|| format!("request to {url} failed"))?;
    let status = resp.status();
    let text = resp.text().unwrap_or_default();
    if !status.is_success() {
        bail!("HTTP {}: {}", status.as_u16(), text);
    }
    if text.trim().is_empty() {
        Ok(json!({}))
    } else {
        Ok(serde_json::from_str(&text)?)
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let base = cli.daemon_url.trim_end_matches('/');
    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(600))
        .build()?;

    match cli.command {
        Commands::ImageBuild {
            oci_ref,
            name,
            fs_mode,
            size_mib,
            vcpus,
            mem_mib,
        } => {
            let res = call_json(
                &client,
                reqwest::Method::POST,
                &format!("{base}/v1/images/build"),
                Some(json!({
                    "oci_ref": oci_ref,
                    "name": name,
                    "fs_mode": fs_mode,
                    "size_mib": size_mib,
                    "vcpus": vcpus,
                    "mem_mib": mem_mib,
                })),
            )?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::Create {
            image,
            fs_mode,
            vcpus,
            mem_mib,
            network,
            keep_last,
        } => {
            let res = call_json(
                &client,
                reqwest::Method::POST,
                &format!("{base}/v1/sandboxes"),
                Some(json!({
                    "image": image,
                    "fs_mode": fs_mode,
                    "vcpus": vcpus,
                    "mem_mib": mem_mib,
                    "network": network,
                    "keep_last": keep_last,
                })),
            )?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::Step {
            sandbox_id,
            cmd,
            cwd,
            sync,
        } => {
            let empty_env: HashMap<String, String> = HashMap::new();
            let res = call_json(
                &client,
                reqwest::Method::POST,
                &format!("{base}/v1/sandboxes/{sandbox_id}/steps"),
                Some(json!({
                    "cmd": cmd,
                    "cwd": cwd,
                    "env": empty_env,
                    "sync": sync,
                    "timeout_ms": 0,
                })),
            )?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::Checkout {
            sandbox_id,
            state_id,
        } => {
            let res = call_json(
                &client,
                reqwest::Method::POST,
                &format!("{base}/v1/sandboxes/{sandbox_id}/checkout"),
                Some(json!({ "state_id": state_id })),
            )?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::Fork {
            sandbox_id,
            state_id,
            count,
        } => {
            let res = call_json(
                &client,
                reqwest::Method::POST,
                &format!("{base}/v1/sandboxes/{sandbox_id}/fork"),
                Some(json!({ "state_id": state_id, "count": count })),
            )?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::Exec { sandbox_id, cmd } => {
            let res = call_json(
                &client,
                reqwest::Method::POST,
                &format!("{base}/v1/sandboxes/{sandbox_id}/exec"),
                Some(json!({ "cmd": cmd, "env": {} })),
            )?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::States { sandbox_id } => {
            let res = call_json(
                &client,
                reqwest::Method::GET,
                &format!("{base}/v1/sandboxes/{sandbox_id}/states"),
                None,
            )?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::Pin {
            sandbox_id,
            state_id,
        } => {
            let res = call_json(
                &client,
                reqwest::Method::POST,
                &format!("{base}/v1/sandboxes/{sandbox_id}/states/{state_id}/pin"),
                Some(json!({})),
            )?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::DeleteState {
            sandbox_id,
            state_id,
        } => {
            let res = call_json(
                &client,
                reqwest::Method::DELETE,
                &format!("{base}/v1/sandboxes/{sandbox_id}/states/{state_id}"),
                None,
            )?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::Destroy { sandbox_id } => {
            let res = call_json(
                &client,
                reqwest::Method::DELETE,
                &format!("{base}/v1/sandboxes/{sandbox_id}"),
                None,
            )?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::List => {
            let res = call_json(
                &client,
                reqwest::Method::GET,
                &format!("{base}/v1/sandboxes"),
                None,
            )?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::CleanNet => {
            let status = Command::new("build/scripts/clean_net.sh")
                .status()
                .context("failed to execute build/scripts/clean_net.sh")?;
            if !status.success() {
                bail!("clean_net.sh exited with {status}");
            }
        }
    }

    Ok(())
}

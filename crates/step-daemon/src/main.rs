//! `step-daemon`: Host node orchestrator, StateID DAG manager, and `uffd-forkd` pool host for `stepvm`.

mod netns;
mod transport;

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use clap::Parser;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use step_store::{StateId, StepStore};
use uffd_forkd::{ForkPoolServer, SharedMemfdPool};
use uuid::Uuid;

use crate::netns::NetnsHandle;
use crate::transport::{base64_decode, base64_encode, uds_http_json, vsock_http_json, wait_for_envd_ready};

const ENVD_VSOCK_PORT: u32 = 49983;

#[derive(Parser, Debug, Clone)]
#[command(name = "step-daemon", version, about = "Host node orchestrator for stepvm")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:7654")]
    listen: String,

    #[arg(long, default_value = "/var/tmp/stepvm")]
    data_dir: PathBuf,

    #[arg(long, default_value = "dist/vmlinux")]
    kernel: PathBuf,

    #[arg(long, default_value = "dist/firecracker-stepvm")]
    firecracker: PathBuf,

    #[arg(long, default_value = "build/scripts/build_rootfs.sh")]
    rootfs_script: PathBuf,

    #[arg(long, default_value = "python:3.12-slim")]
    default_oci_image: String,
}

struct ApiError(StatusCode, anyhow::Error);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = Json(json!({ "error": format!("{:#}", self.1) }));
        (self.0, body).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(err: anyhow::Error) -> Self {
        Self(StatusCode::INTERNAL_SERVER_ERROR, err)
    }
}

impl From<std::io::Error> for ApiError {
    fn from(err: std::io::Error) -> Self {
        Self(StatusCode::INTERNAL_SERVER_ERROR, anyhow::Error::from(err))
    }
}

impl From<step_store::StoreError> for ApiError {
    fn from(err: step_store::StoreError) -> Self {
        Self(StatusCode::INTERNAL_SERVER_ERROR, anyhow::Error::from(err))
    }
}

impl From<uffd_forkd::ForkError> for ApiError {
    fn from(err: uffd_forkd::ForkError) -> Self {
        Self(StatusCode::INTERNAL_SERVER_ERROR, anyhow::Error::from(err))
    }
}

type ApiResult<T> = std::result::Result<Json<T>, ApiError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ImageRecord {
    name: String,
    oci_ref: String,
    fs_mode: String,
    network: bool,
    vcpus: u8,
    mem_mib: u64,
    size_mib: u64,
    base_state_id: StateId,
    store_dir: PathBuf,
    rootfs_path: PathBuf,
}

struct ForkPoolEntry {
    pool: Arc<SharedMemfdPool>,
    _server: ForkPoolServer,
    uds_path: PathBuf,
    shared_rootfs_path: PathBuf,
}

impl Drop for ForkPoolEntry {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.uds_path);
        let _ = fs::remove_file(&self.shared_rootfs_path);
    }
}

struct SandboxInstance {
    sandbox_id: String,
    fs_mode: String,
    vcpus: u8,
    mem_mib: u64,
    network: bool,
    keep_last: usize,
    head_state_id: StateId,
    work_dir: PathBuf,
    store_dir: PathBuf,
    rootfs_path: PathBuf,
    api_sock: PathBuf,
    vsock_uds: PathBuf,
    fc_child: Child,
    _netns: Option<NetnsHandle>,
    _fork_pool: Option<Arc<ForkPoolEntry>>,
    op_lock: Arc< tokio::sync::Mutex<()> >,
}

impl Drop for SandboxInstance {
    fn drop(&mut self) {
        let _ = self.fc_child.kill();
        let _ = self.fc_child.wait();
        let _ = fs::remove_file(&self.api_sock);
        let _ = fs::remove_file(&self.vsock_uds);
    }
}

struct DaemonState {
    args: Args,
    next_cid: AtomicU64,
    images: Mutex<HashMap<String, ImageRecord>>,
    sandboxes: Mutex<HashMap<String, Arc<Mutex<SandboxInstance>>>>,
    fork_pools: Mutex<HashMap<String, Arc<ForkPoolEntry>>>,
}

#[derive(Deserialize)]
struct BuildImageReq {
    oci_ref: String,
    name: String,
    #[serde(default = "default_fs_mode")]
    fs_mode: String,
    #[serde(default = "default_size_mib")]
    size_mib: u64,
    #[serde(default = "default_vcpus")]
    vcpus: u8,
    #[serde(default = "default_mem_mib")]
    mem_mib: u64,
    #[serde(default)]
    network: bool,
}

#[derive(Deserialize)]
struct CreateSandboxReq {
    #[serde(default = "default_image_name")]
    image: String,
    #[serde(default = "default_fs_mode")]
    fs_mode: String,
    #[serde(default = "default_vcpus")]
    vcpus: u8,
    #[serde(default = "default_mem_mib")]
    mem_mib: u64,
    #[serde(default)]
    network: bool,
    #[serde(default = "default_keep_last")]
    keep_last: usize,
}

#[derive(Deserialize)]
struct StepReq {
    cmd: String,
    cwd: Option<String>,
    #[serde(default)]
    env: HashMap<String, String>,
    #[serde(default)]
    sync: bool,
    #[serde(default)]
    timeout_ms: i64,
}

#[derive(Deserialize)]
struct CheckoutReq {
    state_id: StateId,
}

#[derive(Deserialize)]
struct ForkReq {
    state_id: Option<StateId>,
    #[serde(default = "default_one")]
    count: usize,
}

#[derive(Deserialize)]
struct ExecReq {
    cmd: String,
    cwd: Option<String>,
    #[serde(default)]
    env: HashMap<String, String>,
}

#[derive(Deserialize)]
struct PutFileReq {
    path: String,
    content_b64: String,
}

#[derive(Deserialize)]
struct GetFileQuery {
    path: String,
}

fn default_fs_mode() -> String {
    String::from("dax")
}
fn default_image_name() -> String {
    String::from("default")
}
fn default_size_mib() -> u64 {
    2048
}
fn default_vcpus() -> u8 {
    2
}
fn default_mem_mib() -> u64 {
    512
}
fn default_keep_last() -> usize {
    20
}
fn default_one() -> usize {
    1
}

fn image_key(name: &str, fs_mode: &str, vcpus: u8, mem_mib: u64, network: bool) -> String {
    format!(
        "{name}-{fs_mode}-{vcpus}c-{mem_mib}m-{}",
        if network { "net" } else { "local" }
    )
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = Args::parse();
    args.data_dir = absolutize(&args.data_dir)?;
    args.kernel = absolutize(&args.kernel)?;
    args.firecracker = absolutize(&args.firecracker)?;
    args.rootfs_script = absolutize(&args.rootfs_script)?;

    fs::create_dir_all(args.data_dir.join("images"))?;
    fs::create_dir_all(args.data_dir.join("sandboxes"))?;
    fs::create_dir_all(args.data_dir.join("pools"))?;

    let state = Arc::new(DaemonState {
        args: args.clone(),
        next_cid: AtomicU64::new(10),
        images: Mutex::new(load_existing_images(&args.data_dir.join("images"))),
        sandboxes: Mutex::new(HashMap::new()),
        fork_pools: Mutex::new(HashMap::new()),
    });

    let app = Router::new()
        .route("/health", get(handle_health))
        .route("/v1/images/build", post(handle_build_image))
        .route("/v1/sandboxes", post(handle_create_sandbox).get(handle_list_sandboxes))
        .route("/v1/sandboxes/:id", delete(handle_destroy_sandbox))
        .route("/v1/sandboxes/:id/steps", post(handle_step))
        .route("/v1/sandboxes/:id/checkout", post(handle_checkout))
        .route("/v1/sandboxes/:id/fork", post(handle_fork))
        .route("/v1/sandboxes/:id/exec", post(handle_exec_nosnap))
        .route("/v1/sandboxes/:id/files", put(handle_put_file).get(handle_get_file))
        .route("/v1/sandboxes/:id/states", get(handle_list_states))
        .route("/v1/sandboxes/:id/states/:state_id/pin", post(handle_pin_state))
        .route("/v1/sandboxes/:id/states/:state_id", delete(handle_delete_state))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(&args.listen)
        .await
        .with_context(|| format!("bind {}", args.listen))?;
    println!(
        "[step-daemon] listening on http://{} (data_dir={})",
        args.listen,
        args.data_dir.display()
    );
    axum::serve(listener, app).await?;
    Ok(())
}

fn absolutize(p: &Path) -> Result<PathBuf> {
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(p))
    }
}

fn load_existing_images(images_root: &Path) -> HashMap<String, ImageRecord> {
    let mut map = HashMap::new();
    if let Ok(entries) = fs::read_dir(images_root) {
        for entry in entries.flatten() {
            let meta_path = entry.path().join("image_meta.json");
            if let Ok(bytes) = fs::read(&meta_path) {
                if let Ok(rec) = serde_json::from_slice::<ImageRecord>(&bytes) {
                    let key = image_key(
                        &rec.name,
                        &rec.fs_mode,
                        rec.vcpus,
                        rec.mem_mib,
                        rec.network,
                    );
                    map.insert(key, rec);
                }
            }
        }
    }
    map
}

async fn handle_health() -> ApiResult<Value> {
    Ok(Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
    })))
}

async fn handle_build_image(
    State(st): State<Arc<DaemonState>>,
    Json(req): Json<BuildImageReq>,
) -> ApiResult<Value> {
    validate_fs_mode(&req.fs_mode)?;
    let rec = build_prewarmed_image(&st, req).await?;
    Ok(Json(json!({
        "name": rec.name,
        "fs_mode": rec.fs_mode,
        "base_state_id": rec.base_state_id,
        "rootfs_path": rec.rootfs_path,
    })))
}

fn validate_fs_mode(mode: &str) -> Result<(), ApiError> {
    if mode != "dax" && mode != "block" {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            anyhow!("invalid fs_mode {mode:?} (expected 'dax' or 'block')"),
        ));
    }
    Ok(())
}

async fn build_prewarmed_image(st: &DaemonState, req: BuildImageReq) -> Result<ImageRecord> {
    let key = image_key(&req.name, &req.fs_mode, req.vcpus, req.mem_mib, req.network);
    let img_dir = st.args.data_dir.join("images").join(&key);
    let _ = fs::remove_dir_all(&img_dir);
    fs::create_dir_all(&img_dir)?;

    let rootfs_path = img_dir.join("base.ext4");
    let store_dir = img_dir.join("store");
    fs::create_dir_all(&store_dir)?;

    // 1. Run build_rootfs.sh to build 4 KiB-block ext4 image with stepvm-init and envd.
    let script = st.args.rootfs_script.clone();
    let oci_ref = req.oci_ref.clone();
    let out_ext4 = rootfs_path.clone();
    let size_mib = req.size_mib;
    tokio::task::spawn_blocking(move || -> Result<()> {
        let status = Command::new(&script)
            .arg(&oci_ref)
            .arg(&out_ext4)
            .arg(size_mib.to_string())
            .status()
            .with_context(|| format!("exec {}", script.display()))?;
        if !status.success() {
            bail!("build_rootfs.sh exited with {status}");
        }
        Ok(())
    })
    .await??;

    // 2. Cold-boot temporary firecracker-stepvm to pre-warm Guest Linux + envd and commit State_0 (`State_1`).
    let api_sock = img_dir.join("bake_api.sock");
    let vsock_uds = img_dir.join("bake.vsock");
    let netns = if req.network {
        Some(NetnsHandle::create()?)
    } else {
        None
    };

    let mut fc_child = spawn_firecracker_process(&st.args.firecracker, &api_sock, netns.as_ref())?;
    let bake_res: Result<StateId> = async {
        wait_for_socket_file(&api_sock, Duration::from_secs(5)).await?;

        expect_2xx(
            uds_http_json(
                &api_sock,
                "PUT",
                "/stepvm/config",
                Some(&json!({
                    "store_dir": store_dir,
                    "fs_mode": req.fs_mode,
                    "parent_state_id": Value::Null,
                    "rootfs_path": rootfs_path,
                    "sync_on_step": true,
                })),
                Duration::from_secs(10),
            )
            .await?,
            "PUT /stepvm/config",
        )?;

        expect_2xx(
            uds_http_json(
                &api_sock,
                "PUT",
                "/machine-config",
                Some(&json!({
                    "vcpu_count": req.vcpus,
                    "mem_size_mib": req.mem_mib,
                    "smt": req.vcpus > 1 && req.vcpus.is_multiple_of(2),
                    "track_dirty_pages": true,
                })),
                Duration::from_secs(5),
            )
            .await?,
            "PUT /machine-config",
        )?;

        let root_args = if req.fs_mode == "dax" {
            "root=/dev/pmem0 rw rootflags=dax=always"
        } else {
            "root=/dev/vda rw rootflags=discard"
        };
        let boot_args = format!(
            "console=ttyS0 reboot=k panic=1 pci=off no-kvmapf init=/sbin/stepvm-init {root_args} init_on_alloc=1 init_on_free=0 page_poison=0"
        );
        expect_2xx(
            uds_http_json(
                &api_sock,
                "PUT",
                "/boot-source",
                Some(&json!({
                    "kernel_image_path": st.args.kernel,
                    "boot_args": boot_args,
                })),
                Duration::from_secs(5),
            )
            .await?,
            "PUT /boot-source",
        )?;

        if req.fs_mode == "dax" {
            expect_2xx(
                uds_http_json(
                    &api_sock,
                    "PUT",
                    "/pmem/rootfs",
                    Some(&json!({
                        "id": "rootfs",
                        "path_on_host": rootfs_path,
                        "root_device": false,
                        "read_only": false,
                    })),
                    Duration::from_secs(5),
                )
                .await?,
                "PUT /pmem/rootfs",
            )?;
        } else {
            expect_2xx(
                uds_http_json(
                    &api_sock,
                    "PUT",
                    "/drives/rootfs",
                    Some(&json!({
                        "drive_id": "rootfs",
                        "path_on_host": rootfs_path,
                        "is_root_device": false,
                        "is_read_only": false,
                    })),
                    Duration::from_secs(5),
                )
                .await?,
                "PUT /drives/rootfs",
            )?;
        }

        if let Some(ref ns) = netns {
            expect_2xx(
                uds_http_json(
                    &api_sock,
                    "PUT",
                    "/network-interfaces/eth0",
                    Some(&json!({
                        "iface_id": "eth0",
                        "guest_mac": "06:00:ac:10:00:02",
                        "host_dev_name": ns.tap_name,
                    })),
                    Duration::from_secs(5),
                )
                .await?,
                "PUT /network-interfaces/eth0",
            )?;
        }

        let cid = st.next_cid.fetch_add(1, Ordering::Relaxed);
        expect_2xx(
            uds_http_json(
                &api_sock,
                "PUT",
                "/vsock",
                Some(&json!({
                    "guest_cid": cid,
                    "uds_path": vsock_uds,
                })),
                Duration::from_secs(5),
            )
            .await?,
            "PUT /vsock",
        )?;

        expect_2xx(
            uds_http_json(
                &api_sock,
                "PUT",
                "/actions",
                Some(&json!({ "action_type": "InstanceStart" })),
                Duration::from_secs(10),
            )
            .await?,
            "InstanceStart",
        )?;

        wait_for_envd_ready(&vsock_uds, ENVD_VSOCK_PORT, Duration::from_secs(15)).await?;

        // Trigger quiescent baseline snapshot (`State_0` -> ID 1) via envd `/stepvm/quiesce`.
        let drop_caches = req.fs_mode == "block";
        expect_2xx(
            vsock_http_json(
                &vsock_uds,
                ENVD_VSOCK_PORT,
                "POST",
                "/stepvm/quiesce",
                Some(&json!({ "drop_caches": drop_caches })),
                Duration::from_secs(30),
            )
            .await?,
            "POST /stepvm/quiesce",
        )?;

        let (_, status_val) = expect_2xx(
            uds_http_json(
                &api_sock,
                "GET",
                "/stepvm/status",
                None,
                Duration::from_secs(5),
            )
            .await?,
            "GET /stepvm/status",
        )?;
        let base_id = status_val["head_state_id"]
            .as_u64()
            .ok_or_else(|| anyhow!("missing head_state_id after bake: {status_val}"))?;
        Ok(base_id)
    }
    .await;

    let _ = fc_child.kill();
    let _ = fc_child.wait();
    let _ = fs::remove_file(&api_sock);
    let _ = fs::remove_file(&vsock_uds);
    drop(netns);

    let base_state_id = bake_res?;

    let record = ImageRecord {
        name: req.name,
        oci_ref: req.oci_ref,
        fs_mode: req.fs_mode,
        network: req.network,
        vcpus: req.vcpus,
        mem_mib: req.mem_mib,
        size_mib: req.size_mib,
        base_state_id,
        store_dir,
        rootfs_path,
    };
    fs::write(
        img_dir.join("image_meta.json"),
        serde_json::to_vec_pretty(&record)?,
    )?;
    st.images.lock().insert(key, record.clone());
    Ok(record)
}

async fn handle_create_sandbox(
    State(st): State<Arc<DaemonState>>,
    Json(req): Json<CreateSandboxReq>,
) -> ApiResult<Value> {
    validate_fs_mode(&req.fs_mode)?;

    let key = image_key(&req.image, &req.fs_mode, req.vcpus, req.mem_mib, req.network);
    let maybe_img = st.images.lock().get(&key).cloned();
    let img = match maybe_img {
        Some(r) => r,
        None => {
            let oci = if req.image == "default" {
                st.args.default_oci_image.clone()
            } else {
                req.image.clone()
            };
            build_prewarmed_image(
                &st,
                BuildImageReq {
                    oci_ref: oci,
                    name: req.image.clone(),
                    fs_mode: req.fs_mode.clone(),
                    size_mib: default_size_mib(),
                    vcpus: req.vcpus,
                    mem_mib: req.mem_mib,
                    network: req.network,
                },
            )
            .await?
        }
    };

    let sbx_id = format!("sbx-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let work_dir = st.args.data_dir.join("sandboxes").join(&sbx_id);
    fs::create_dir_all(&work_dir)?;
    let store_dir = work_dir.join("store");
    StepStore::create_fork_overlay(&img.store_dir, &store_dir)?;

    let rootfs_path = work_dir.join("rootfs.ext4");
    clone_sparse_file(&img.rootfs_path, &rootfs_path)?;

    let inst = launch_sandbox_from_state(
        &st,
        sbx_id.clone(),
        req.fs_mode.clone(),
        req.vcpus,
        req.mem_mib,
        req.network,
        req.keep_last,
        img.base_state_id,
        work_dir,
        store_dir,
        rootfs_path,
        None,
        None,
        None,
        true,
        false,
    )
    .await?;

    st.sandboxes
        .lock()
        .insert(sbx_id.clone(), Arc::new(Mutex::new(inst)));

    Ok(Json(json!({
        "sandbox_id": sbx_id,
        "head_state_id": img.base_state_id,
        "fs_mode": req.fs_mode,
    })))
}

#[allow(clippy::too_many_arguments)]
async fn launch_sandbox_from_state(
    st: &DaemonState,
    sandbox_id: String,
    fs_mode: String,
    vcpus: u8,
    mem_mib: u64,
    network: bool,
    keep_last: usize,
    state_id: StateId,
    work_dir: PathBuf,
    store_dir: PathBuf,
    rootfs_path: PathBuf,
    shared_memfd_path: Option<String>,
    uffd_uds_path: Option<PathBuf>,
    fork_pool: Option<Arc<ForkPoolEntry>>,
    skip_rootfs_sync: bool,
    pmem_map_private: bool,
) -> Result<SandboxInstance> {
    let api_sock = work_dir.join("api.sock");
    let vsock_uds = work_dir.join("vm.vsock");
    let netns = if network {
        Some(NetnsHandle::create()?)
    } else {
        None
    };
    let tap_name = netns.as_ref().map(|n| n.tap_name.clone());

    let mut fc_child = spawn_firecracker_process(&st.args.firecracker, &api_sock, netns.as_ref())?;
    let boot_res: Result<()> = async {
        wait_for_socket_file(&api_sock, Duration::from_secs(5)).await?;
        expect_2xx(
            uds_http_json(
                &api_sock,
                "PUT",
                "/stepvm/load_state",
                Some(&json!({
                    "store_dir": store_dir,
                    "state_id": state_id,
                    "fs_mode": fs_mode,
                    "rootfs_path": rootfs_path,
                    "vsock_uds_path": vsock_uds,
                    "tap_name": tap_name,
                    "use_shared_pool": shared_memfd_path.is_some(),
                    "shared_memfd_path": shared_memfd_path,
                    "uffd_uds_path": uffd_uds_path,
                    "resume_vm": true,
                    "skip_rootfs_sync": skip_rootfs_sync,
                    "pmem_map_private": pmem_map_private,
                })),
                Duration::from_secs(30),
            )
            .await?,
            "PUT /stepvm/load_state",
        )?;
        wait_for_envd_ready(&vsock_uds, ENVD_VSOCK_PORT, Duration::from_secs(10)).await?;
        Ok(())
    }
    .await;

    if let Err(e) = boot_res {
        let _ = fc_child.kill();
        let _ = fc_child.wait();
        return Err(e);
    }

    Ok(SandboxInstance {
        sandbox_id,
        fs_mode,
        vcpus,
        mem_mib,
        network,
        keep_last,
        head_state_id: state_id,
        work_dir,
        store_dir,
        rootfs_path,
        api_sock,
        vsock_uds,
        fc_child,
        _netns: netns,
        _fork_pool: fork_pool,
        op_lock: Arc::new(tokio::sync::Mutex::new(())),
    })
}

async fn handle_list_sandboxes(State(st): State<Arc<DaemonState>>) -> ApiResult<Value> {
    let list: Vec<Value> = st
        .sandboxes
        .lock()
        .values()
        .map(|arc| {
            let s = arc.lock();
            json!({
                "sandbox_id": s.sandbox_id,
                "fs_mode": s.fs_mode,
                "vcpus": s.vcpus,
                "mem_mib": s.mem_mib,
                "network": s.network,
                "head_state_id": s.head_state_id,
            })
        })
        .collect();
    Ok(Json(json!({ "sandboxes": list })))
}

async fn handle_destroy_sandbox(
    State(st): State<Arc<DaemonState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Value> {
    let removed = st.sandboxes.lock().remove(&id);
    let Some(inst) = removed else {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            anyhow!("sandbox {id} not found"),
        ));
    };
    let work_dir = inst.lock().work_dir.clone();
    drop(inst);
    // Evict any cached `ForkPoolEntry` whose last live child branch just dropped (releasing
    // `SharedMemfdPool` `shmem` DRAM, closing `ForkPoolServer`, and unpinning parent `active_forks`).
    st.fork_pools
        .lock()
        .retain(|_, entry| Arc::strong_count(entry) > 1);
    let _ = fs::remove_dir_all(&work_dir);
    Ok(Json(json!({ "deleted": id })))
}

fn get_sandbox(
    st: &DaemonState,
    id: &str,
) -> std::result::Result<Arc<Mutex<SandboxInstance>>, ApiError> {
    st.sandboxes
        .lock()
        .get(id)
        .cloned()
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, anyhow!("sandbox {id} not found")))
}

async fn handle_step(
    State(st): State<Arc<DaemonState>>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<StepReq>,
) -> ApiResult<Value> {
    let sbx_arc = get_sandbox(&st, &id)?;
    let (op_lock, vsock_uds, api_sock, fs_mode, keep_last) = {
        let s = sbx_arc.lock();
        (
            Arc::clone(&s.op_lock),
            s.vsock_uds.clone(),
            s.api_sock.clone(),
            s.fs_mode.clone(),
            s.keep_last,
        )
    };
    let _guard = op_lock.lock().await;

    let t0 = Instant::now();
    let drop_caches = fs_mode == "block";
    let timeout_dur = if req.timeout_ms > 0 {
        Duration::from_millis((req.timeout_ms as u64) + 30_000)
    } else {
        Duration::from_secs(300)
    };

    let (_, step_resp) = expect_2xx(
        vsock_http_json(
            &vsock_uds,
            ENVD_VSOCK_PORT,
            "POST",
            "/stepvm/step",
            Some(&json!({
                "cmd": req.cmd,
                "cwd": req.cwd.unwrap_or_default(),
                "env": req.env,
                "drop_caches": drop_caches,
                "timeout_ms": req.timeout_ms,
            })),
            timeout_dur,
        )
        .await?,
        "POST /stepvm/step",
    )?;
    let total_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let (_, status_val) = expect_2xx(
        uds_http_json(&api_sock, "GET", "/stepvm/status", None, Duration::from_secs(5)).await?,
        "GET /stepvm/status",
    )?;

    let new_state_id = status_val["head_state_id"]
        .as_u64()
        .ok_or_else(|| anyhow!("missing head_state_id in {status_val}"))?;
    let pause_ms = status_val["last_pause_ms"].as_f64().unwrap_or(0.0);
    let saved_bytes = status_val["last_saved_bytes"].as_u64().unwrap_or(0);
    let new_slots = status_val["last_new_slots"].as_u64().unwrap_or(0);
    let unbound_pages = status_val["last_unbound_pages"].as_u64().unwrap_or(0);

    sbx_arc.lock().head_state_id = new_state_id;

    if req.sync {
        let _ = uds_http_json(
            &api_sock,
            "POST",
            "/stepvm/admin",
            Some(&json!({ "action": "pin", "state_id": new_state_id })),
            Duration::from_secs(10),
        )
        .await;
    }
    if keep_last > 0 {
        let _ = uds_http_json(
            &api_sock,
            "POST",
            "/stepvm/admin",
            Some(&json!({
                "action": "retention",
                "head_id": new_state_id,
                "keep_last": keep_last,
            })),
            Duration::from_secs(10),
        )
        .await;
    }

    Ok(Json(json!({
        "stdout": step_resp["stdout"].as_str().unwrap_or(""),
        "stderr": step_resp["stderr"].as_str().unwrap_or(""),
        "exit_code": step_resp["exit_code"].as_i64().unwrap_or(0),
        "state_id": new_state_id,
        "exec_ms": (total_ms - pause_ms).max(0.0),
        "pause_ms": pause_ms,
        "saved_bytes": saved_bytes,
        "new_slots": new_slots,
        "unbound_pages": unbound_pages,
    })))
}

async fn handle_checkout(
    State(st): State<Arc<DaemonState>>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<CheckoutReq>,
) -> ApiResult<Value> {
    let sbx_arc = get_sandbox(&st, &id)?;
    let (op_lock, api_sock) = {
        let s = sbx_arc.lock();
        (Arc::clone(&s.op_lock), s.api_sock.clone())
    };
    let _guard = op_lock.lock().await;

    let (_, resp) = expect_2xx(
        uds_http_json(
            &api_sock,
            "POST",
            "/stepvm/checkout",
            Some(&json!({ "state_id": req.state_id })),
            Duration::from_secs(30),
        )
        .await?,
        "POST /stepvm/checkout",
    )?;
    sbx_arc.lock().head_state_id = req.state_id;
    Ok(Json(resp))
}

async fn handle_fork(
    State(st): State<Arc<DaemonState>>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<ForkReq>,
) -> ApiResult<Value> {
    let sbx_arc = get_sandbox(&st, &id)?;
    let (op_lock, api_sock, parent_store_dir, parent_rootfs, fs_mode, vcpus, mem_mib, network, keep_last, head_id) = {
        let s = sbx_arc.lock();
        (
            Arc::clone(&s.op_lock),
            s.api_sock.clone(),
            s.store_dir.clone(),
            s.rootfs_path.clone(),
            s.fs_mode.clone(),
            s.vcpus,
            s.mem_mib,
            s.network,
            s.keep_last,
            s.head_state_id,
        )
    };
    let _guard = op_lock.lock().await;
    let target_state = req.state_id.unwrap_or(head_id);

    // Pin & flush parent store index so `StepStore::open` sees `target_state` cleanly on disk.
    let _ = uds_http_json(
        &api_sock,
        "POST",
        "/stepvm/admin",
        Some(&json!({ "action": "pin", "state_id": target_state })),
        Duration::from_secs(15),
    )
    .await;

    // Create or reuse ONE SharedMemfdPool + ForkPoolServer + immutable pool rootfs for `(parent_store_dir, target_state)`.
    let pool_key = format!("{}:{}", parent_store_dir.display(), target_state);
    let pool_entry = {
        let existing = st.fork_pools.lock().get(&pool_key).cloned();
        match existing {
            Some(e) => e,
            None => {
                let pool_uuid = Uuid::new_v4().simple().to_string();
                let pool_tag = &pool_uuid[..12];
                let shared_rootfs_path = st
                    .args
                    .data_dir
                    .join("pools")
                    .join(format!("pool-{pool_tag}.ext4"));
                let pmem_aligned_bytes = if fs_mode == "dax" {
                    let disk_len = fs::metadata(&parent_rootfs)?.len();
                    (disk_len + 0x1f_ffff) & !0x1f_ffff
                } else {
                    clone_sparse_file(&parent_rootfs, &shared_rootfs_path)?;
                    0
                };

                let store = StepStore::open(&parent_store_dir)?;
                let total_ram_bytes = mem_mib * 1024 * 1024;
                let pool = SharedMemfdPool::new(
                    store,
                    target_state,
                    total_ram_bytes + pmem_aligned_bytes,
                )?;
                let uds_path = st
                    .args
                    .data_dir
                    .join("pools")
                    .join(format!("pool-{pool_tag}.sock"));
                let server = ForkPoolServer::bind_and_serve(&uds_path, Arc::clone(&pool))?;
                let entry = Arc::new(ForkPoolEntry {
                    pool,
                    _server: server,
                    uds_path,
                    shared_rootfs_path,
                });
                st.fork_pools.lock().insert(pool_key, Arc::clone(&entry));
                entry
            }
        }
    };

    let shared_memfd_path = format!(
        "/proc/{}/fd/{}",
        std::process::id(),
        pool_entry.pool.memfd_raw_fd()
    );
    let is_head_fork = target_state == head_id;

    let mut handles = Vec::with_capacity(req.count);
    for _ in 0..req.count {
        let st_clone = Arc::clone(&st);
        let p_store = parent_store_dir.clone();
        let pool_rootfs = pool_entry.shared_rootfs_path.clone();
        let mode = fs_mode.clone();
        let memfd_p = shared_memfd_path.clone();
        let uffd_p = pool_entry.uds_path.clone();
        let pool_ref = Arc::clone(&pool_entry);
        handles.push(tokio::spawn(async move {
            let child_id = format!("sbx-{}", &Uuid::new_v4().simple().to_string()[..12]);
            let work_dir = st_clone.args.data_dir.join("sandboxes").join(&child_id);
            fs::create_dir_all(&work_dir)?;
            let child_store = work_dir.join("store");
            StepStore::create_fork_overlay(&p_store, &child_store)?;

            let (child_rootfs, skip_sync, pmem_priv) = if mode == "dax" {
                // Zero-copy DAX rootfs sharing: all K forked branches map 1 `SharedMemfdPool`
                // DAX range (`[total_ram_bytes .. +pmem_len)`) protected by `UFFDIO_CONTINUE(MODE_WP)`!
                (pool_rootfs, true, true)
            } else {
                let cr = work_dir.join("rootfs.ext4");
                clone_sparse_file(&pool_rootfs, &cr)?;
                (cr, is_head_fork, false)
            };

            let inst = launch_sandbox_from_state(
                &st_clone,
                child_id.clone(),
                mode.clone(),
                vcpus,
                mem_mib,
                network,
                keep_last,
                target_state,
                work_dir,
                child_store,
                child_rootfs,
                Some(memfd_p),
                Some(uffd_p),
                Some(pool_ref),
                skip_sync,
                pmem_priv,
            )
            .await?;
            st_clone
                .sandboxes
                .lock()
                .insert(child_id.clone(), Arc::new(Mutex::new(inst)));
            Ok::<Value, anyhow::Error>(json!({
                "sandbox_id": child_id,
                "head_state_id": target_state,
                "fs_mode": mode,
            }))
        }));
    }

    let mut branches = Vec::with_capacity(req.count);
    for h in handles {
        branches.push(h.await.context("fork task join")??);
    }

    Ok(Json(json!({ "branches": branches })))
}

async fn handle_exec_nosnap(
    State(st): State<Arc<DaemonState>>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<ExecReq>,
) -> ApiResult<Value> {
    let sbx_arc = get_sandbox(&st, &id)?;
    let vsock_uds = sbx_arc.lock().vsock_uds.clone();
    let (_, resp) = expect_2xx(
        vsock_http_json(
            &vsock_uds,
            ENVD_VSOCK_PORT,
            "POST",
            "/stepvm/exec",
            Some(&json!({
                "cmd": req.cmd,
                "cwd": req.cwd.unwrap_or_default(),
                "env": req.env,
            })),
            Duration::from_secs(120),
        )
        .await?,
        "POST /stepvm/exec",
    )?;
    Ok(Json(resp))
}

async fn handle_put_file(
    State(st): State<Arc<DaemonState>>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<PutFileReq>,
) -> ApiResult<Value> {
    let sbx_arc = get_sandbox(&st, &id)?;
    let vsock_uds = sbx_arc.lock().vsock_uds.clone();
    let _decoded = base64_decode(&req.content_b64)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e))?;
    let trimmed = req.content_b64.trim();
    let escaped_path = shell_escape(&req.path);
    // Chunk base64 at 65,536-byte (4-char-aligned) boundaries so large files never hit Linux MAX_ARG_STRLEN (128 KiB).
    const B64_CHUNK: usize = 65_536;
    let bytes = trimmed.as_bytes();
    let total = bytes.len();
    let mut offset = 0usize;
    let mut first = true;
    while first || offset < total {
        let end = (offset + B64_CHUNK).min(total);
        let chunk_str = std::str::from_utf8(&bytes[offset..end])
            .map_err(|e| ApiError(StatusCode::BAD_REQUEST, anyhow!("invalid utf-8 base64: {e}")))?;
        let cmd = if first {
            format!(
                "mkdir -p \"$(dirname '{escaped_path}')\" && printf '%s' '{chunk_str}' | base64 -d > '{escaped_path}'"
            )
        } else {
            format!("printf '%s' '{chunk_str}' | base64 -d >> '{escaped_path}'")
        };
        let (_, resp) = expect_2xx(
            vsock_http_json(
                &vsock_uds,
                ENVD_VSOCK_PORT,
                "POST",
                "/stepvm/exec",
                Some(&json!({ "cmd": cmd })),
                Duration::from_secs(60),
            )
            .await?,
            "put_file via /stepvm/exec",
        )?;
        if resp["exit_code"].as_i64().unwrap_or(1) != 0 {
            return Err(ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                anyhow!("write_file failed: {resp}"),
            ));
        }
        first = false;
        offset = end;
    }
    Ok(Json(json!({ "written": req.path })))
}

async fn handle_get_file(
    State(st): State<Arc<DaemonState>>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<GetFileQuery>,
) -> ApiResult<Value> {
    let sbx_arc = get_sandbox(&st, &id)?;
    let vsock_uds = sbx_arc.lock().vsock_uds.clone();
    let cmd = format!("base64 < '{}'", shell_escape(&q.path));
    let (_, resp) = expect_2xx(
        vsock_http_json(
            &vsock_uds,
            ENVD_VSOCK_PORT,
            "POST",
            "/stepvm/exec",
            Some(&json!({ "cmd": cmd })),
            Duration::from_secs(60),
        )
        .await?,
        "get_file via /stepvm/exec",
    )?;
    if resp["exit_code"].as_i64().unwrap_or(1) != 0 {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            anyhow!("read_file failed: {}", resp["stderr"].as_str().unwrap_or("")),
        ));
    }
    let raw_b64: String = resp["stdout"]
        .as_str()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let bytes = base64_decode(&raw_b64)?;
    Ok(Json(json!({ "content_b64": base64_encode(&bytes) })))
}

async fn handle_list_states(
    State(st): State<Arc<DaemonState>>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Value> {
    let sbx_arc = get_sandbox(&st, &id)?;
    let api_sock = sbx_arc.lock().api_sock.clone();
    let (_, resp) = expect_2xx(
        uds_http_json(
            &api_sock,
            "POST",
            "/stepvm/admin",
            Some(&json!({ "action": "list_states" })),
            Duration::from_secs(10),
        )
        .await?,
        "list_states",
    )?;
    Ok(Json(resp))
}

async fn handle_pin_state(
    State(st): State<Arc<DaemonState>>,
    AxumPath((id, state_id)): AxumPath<(String, StateId)>,
) -> ApiResult<Value> {
    let sbx_arc = get_sandbox(&st, &id)?;
    let api_sock = sbx_arc.lock().api_sock.clone();
    let (_, resp) = expect_2xx(
        uds_http_json(
            &api_sock,
            "POST",
            "/stepvm/admin",
            Some(&json!({ "action": "pin", "state_id": state_id })),
            Duration::from_secs(15),
        )
        .await?,
        "pin_state",
    )?;
    Ok(Json(resp))
}

async fn handle_delete_state(
    State(st): State<Arc<DaemonState>>,
    AxumPath((id, state_id)): AxumPath<(String, StateId)>,
) -> ApiResult<Value> {
    let sbx_arc = get_sandbox(&st, &id)?;
    let api_sock = sbx_arc.lock().api_sock.clone();
    let (_, resp) = expect_2xx(
        uds_http_json(
            &api_sock,
            "POST",
            "/stepvm/admin",
            Some(&json!({ "action": "delete_state", "state_id": state_id })),
            Duration::from_secs(15),
        )
        .await?,
        "delete_state",
    )?;
    Ok(Json(resp))
}

fn shell_escape(s: &str) -> String {
    s.replace('\'', "'\\''")
}

fn expect_2xx(res: (u16, Value), ctx_label: &str) -> Result<(u16, Value)> {
    if (200..300).contains(&res.0) {
        Ok(res)
    } else {
        bail!("{ctx_label} failed with HTTP {}: {}", res.0, res.1);
    }
}

fn spawn_firecracker_process(
    fc_bin: &Path,
    api_sock: &Path,
    netns: Option<&NetnsHandle>,
) -> Result<Child> {
    let _ = fs::remove_file(api_sock);
    let mut cmd = match netns {
        Some(ns) => ns.wrap_firecracker_command(fc_bin),
        None => Command::new(fc_bin),
    };
    cmd.arg("--api-sock")
        .arg(api_sock)
        .arg("--no-seccomp")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    cmd.spawn()
        .with_context(|| format!("spawn {}", fc_bin.display()))
}

async fn wait_for_socket_file(sock: &Path, max_wait: Duration) -> Result<()> {
    let deadline = Instant::now() + max_wait;
    while Instant::now() < deadline {
        if sock.exists() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    bail!("Firecracker API socket {} did not appear", sock.display())
}

fn clone_sparse_file(src: &Path, dst: &Path) -> Result<()> {
    let status = Command::new("cp")
        .args(["--reflink=auto", "--sparse=always", "-f"])
        .arg(src)
        .arg(dst)
        .status()?;
    if !status.success() {
        bail!("clone_sparse_file failed ({status})");
    }
    Ok(())
}

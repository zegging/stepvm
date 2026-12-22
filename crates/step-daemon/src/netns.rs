//! Isolated per-sandbox Linux Network Namespace (`netns + veth + TAP + nftables` NAT) manager.
//!
//! Enables K forked MicroVMs that share the exact same guest IP (`172.16.0.2/30`, gw `172.16.0.1`)
//! in cloned memory to access the internet concurrently with zero IP/ARP collisions and SSRF blocking.

use std::process::Command;
use std::sync::atomic::{AtomicU16, Ordering};

use anyhow::{bail, Context, Result};

static NEXT_NET_SLOT: AtomicU16 = AtomicU16::new(1);

pub struct NetnsHandle {
    pub ns_name: String,
    pub tap_name: String,
    host_veth: String,
}

impl NetnsHandle {
    /// Allocate and configure an isolated `stepvm-ns-<idx>` network namespace with `tap0` (`172.16.0.1/30`).
    pub fn create() -> Result<Self> {
        let idx = NEXT_NET_SLOT.fetch_add(1, Ordering::Relaxed);
        let ns_name = format!("stepvm-ns-{idx}");
        let host_veth = format!("stepvm-h{idx}");
        let guest_veth = format!("stepvm-g{idx}");
        let tap_name = String::from("tap0");

        // Each slot gets a unique /30 inside 10.200.0.0/16:
        // subnet_base = idx * 4 -> 10.200.<hi>.<lo..lo+3>
        let base = (idx as u32) * 4;
        let hi = ((base >> 8) & 0xff) as u8;
        let lo = (base & 0xfc) as u8;
        let host_ip = format!("10.200.{hi}.{}", lo + 1);
        let ns_ip = format!("10.200.{hi}.{}", lo + 2);

        ensure_host_nat_table()?;

        let setup_script = format!(
            concat!(
                "set -e\n",
                "ip netns del {ns} 2>/dev/null || true\n",
                "ip link del {hv} 2>/dev/null || true\n",
                "ip netns add {ns}\n",
                "ip link add {hv} type veth peer name {gv}\n",
                "ip link set {gv} netns {ns}\n",
                "ip addr add {hip}/30 dev {hv}\n",
                "ip link set {hv} up\n",
                "ip netns exec {ns} ip link set lo up\n",
                "ip netns exec {ns} ip addr add {nip}/30 dev {gv}\n",
                "ip netns exec {ns} ip link set {gv} up\n",
                "ip netns exec {ns} ip route add default via {hip} dev {gv}\n",
                "ip netns exec {ns} ip tuntap add dev {tap} mode tap\n",
                "ip netns exec {ns} ip addr add 172.16.0.1/30 dev {tap}\n",
                "ip netns exec {ns} ip link set {tap} up\n",
                "ip netns exec {ns} sysctl -qw net.ipv4.ip_forward=1\n",
                "ip netns exec {ns} nft -f - <<'EOF'\n",
                "table ip stepvm_inner {{\n",
                "    chain forward {{\n",
                "        type filter hook forward priority 0; policy accept;\n",
                "        ip daddr 169.254.169.254 drop\n",
                "    }}\n",
                "    chain postrouting {{\n",
                "        type nat hook postrouting priority 100; policy accept;\n",
                "        oifname \"{gv}\" masquerade\n",
                "    }}\n",
                "}}\n",
                "EOF\n"
            ),
            ns = ns_name,
            hv = host_veth,
            gv = guest_veth,
            hip = host_ip,
            nip = ns_ip,
            tap = tap_name,
        );

        run_priv_shell(&setup_script)
            .with_context(|| format!("failed to setup netns {ns_name} (requires root/CAP_NET_ADMIN or passwordless sudo)"))?;

        Ok(Self {
            ns_name,
            tap_name,
            host_veth,
        })
    }

    /// Wrap a Firecracker command so it executes inside this isolated `netns` while keeping current uid/gid.
    pub fn wrap_firecracker_command(&self, fc_bin: &std::path::Path) -> Command {
        if unsafe { libc::geteuid() } == 0 {
            let mut cmd = Command::new("ip");
            cmd.args(["netns", "exec", &self.ns_name])
                .arg(fc_bin);
            cmd
        } else {
            let uid = unsafe { libc::getuid() };
            let gid = unsafe { libc::getgid() };
            let mut cmd = Command::new("sudo");
            cmd.args([
                "-n",
                "ip",
                "netns",
                "exec",
                &self.ns_name,
                "setpriv",
                &format!("--reuid={uid}"),
                &format!("--regid={gid}"),
                "--init-groups",
            ])
            .arg(fc_bin);
            cmd
        }
    }
}

impl Drop for NetnsHandle {
    fn drop(&mut self) {
        let cleanup = format!(
            "ip netns del {} 2>/dev/null || true; ip link del {} 2>/dev/null || true",
            self.ns_name, self.host_veth
        );
        let _ = run_priv_shell(&cleanup);
    }
}

fn ensure_host_nat_table() -> Result<()> {
    let script = concat!(
        "set -e\n",
        "sysctl -qw net.ipv4.ip_forward=1\n",
        "if ! nft list table inet stepvm_nat >/dev/null 2>&1; then\n",
        "    nft -f - <<'EOF'\n",
        "table inet stepvm_nat {\n",
        "    chain postrouting {\n",
        "        type nat hook postrouting priority 100; policy accept;\n",
        "        ip saddr 10.200.0.0/16 ip daddr != 10.200.0.0/16 masquerade\n",
        "    }\n",
        "}\n",
        "EOF\n",
        "fi\n",
    );
    run_priv_shell(script)
}

fn run_priv_shell(script: &str) -> Result<()> {
    let out = if unsafe { libc::geteuid() } == 0 {
        Command::new("bash").arg("-c").arg(script).output()?
    } else {
        Command::new("sudo")
            .args(["-n", "bash", "-c", script])
            .output()?
    };
    if !out.status.success() {
        bail!(
            "privileged network command failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

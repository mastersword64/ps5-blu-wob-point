# PS5 Blu-Wob-Point

### DHCPv6 Pre-Auth RCE + Wobkot Deterministic Kernel UAF

Pre-authentication remote code execution chain for the PlayStation 5, combining **Blu-Point's** DHCPv6 network entry with **Wobkot's** deterministic AIO multi-wait kernel UAF. No browser, no USB, no user interaction — just plug in Ethernet and trigger "Test Internet Connection".

https://github.com/user-attachments/assets/3fa6a87e-b61e-4d9c-bab6-b09c4fc2942c

**Patched in PS5 system software 14.42.** The OOB read and stack overflow are both fixed. This release is for educational and archival purposes — if your PS5 is on 14.42 or later, these vulnerabilities no longer exist.

> **System stability is not guaranteed.** The exploit hijacks a DHCPv6 timer callback inside `libSceNet`'s timer manager thread and corrupts the timer chain and session list via heap unlink. While `repair_net_state` zeroes the corrupted data structures and releases the sceNetSync(3) mutex, the hijacked thread either halts in an infinite sleep or exits via `scePthreadExit`, and the network stack internals remain in a non-standard state. PSN sign-in, "Test Internet Connection", and network-heavy operations after exploitation may behave unexpectedly or crash. A full power cycle restores normal operation.

---

## What Changed (Blu-Point → Blu-Wob-Point)

The original Blu-Point used a **race-based** AIO UAF for kernel exploitation. This worked on older firmwares but consistently failed on **FW 6.02+** — 8 of 10 AIO groups completed instantly, leaving no race window.

Blu-Wob-Point replaces the entire race-based kernel exploit stage with **Wobkot's deterministic timeout-based UAF**:

| | Blu-Point (old) | Blu-Wob-Point (this) |
|---|---|---|
| **UAF trigger** | Race between multi_wait and AIO completion | Deterministic 1μs timeout frees waiter while requests still reference it |
| **Spray method** | Separate ROP chains per target, with network round-trips | Single combined ROP chain — wait + all 4 sprays + cancels, zero round-trips |
| **Reliability on 6.02** | ~0% (race never opens) | Reliable (timeout is deterministic, tested multiple runs) |
| **Total exploit time** | N/A on 6.02 | **~0.8 seconds** from first Solicit to payload server |

---

## How It Works

The full chain completes in under 1 second:

```
PS5 boots → DHCPv6 Solicit → Blu-Point takes over
```

### Stage 1: Network Entry (Blu-Point)

Three chained bugs in `libSceNet.sprx` get userland code execution:

1. **Out-of-bounds read** in IA_NA option parsing — leaks heap metadata, defeating ASLR in one DHCPv6 exchange
2. **Stack buffer overflow** in DNS server address processing — 9 DNS options overflow a 16-entry buffer via MOVBE indexed store, overwriting a pointer passed to `FreeChunk`
3. **Unsafe unlink** in NetPool allocator — no fd/bk validation, giving a write-what-where primitive

This arms a delayed timer with `LC_PIVOT` → stack pivot into a ROP chain → opens a TCP back-channel → reads next-stage payload.

### Stage 2: KASLR Leak

Route socket trick leaks a kernel return address over the TCP channel, defeating kernel ASLR.

### Stage 3: Kernel R/W (Wobkot UAF)

This is the new part. Wobkot's deterministic AIO multi-wait mode-0 UAF:

```
1. Submit one AIO multi request with num_reqs = targets + 2
   (fd=-1, nbyte=0 for each — never completes, stays pending)

2. Poll to confirm all entries are pending

3. Call aio_multi_wait with timeout = 1 microsecond
   → Timeout fires → kernel frees the aio_waiter struct
   → But individual AIO entries still reference it (UAF!)

4. For each of 4 targets:
   - Spray sendmsg with iov array sized to match the freed waiter
     (iov[0].iov_base = target address, all iov_len = 0)
   - Cancel one AIO entry → decrements the byte at target address
```

All of step 3-4 runs in a **single ROP chain** with zero network round-trips — the freed waiter is sprayed and exploited before the kernel can reclaim it.

The 4 decrements corrupt two sysctl OID nodes (`kern.smp.cpus` and `kern.smp.maxcpus`):
- Make their `kind` byte writable (0x80 → 0x7F)
- Redirect `cpus.arg1` to point at `maxcpus.arg1` (arbitrary kernel R/W window)
- Enable `maxcpus.oid_enabled` for userland access

Result: **arbitrary kernel read/write** via sysctl.

### Stage 4: Privilege Escalation + Payload

With kernel R/W established:
- Walk `allproc` to find the SceNet process
- Zero `ucred` → full privileges
- Create JIT shared memory, map as RWX
- Load `elfldr-ps5.elf` directly into JIT page (no intermediate kexp)
- Set up IPv6 socket R/W via pktinfo overlap (crossed pipes)
- Spawn elfldr thread → payload server on port 9021
- Restore OIDs and ucred

---

## Supported Firmware

56 firmware versions with full kernel exploit offsets (2.00–13.60). All three userland vulnerabilities confirmed present in every libSceNet binary from **2.00 through 14.23**.

> **Only FW 6.02 has been tested with the wobkot combined chain.** The offsets and kernel structures are shared across all 56 versions, so it *should* work — but we have not run it on anything else yet. If you test on another firmware, let us know.

| Range | Versions | Chain | Tested (this repo) |
|-------|----------|-------|--------------------|
| **2.00–5.50** | 19 versions | **Full jailbreak** (offsets present) | **Not tested** — original Blu-Point confirmed on 4.51, 5.02 |
| **6.00–6.02** | 2 versions | **Full jailbreak** (wobkot UAF) | **6.02 confirmed** — 0.8s, fully reliable |
| **6.20–7.61** | 7 versions | **Full jailbreak** (offsets present) | **Not tested** — original Blu-Point confirmed on 7.20, 7.40, 7.61 |
| **8.00–13.60** | 28 versions | **Full jailbreak** (offsets present) | **Not tested** — original Blu-Point confirmed on 9.40, 11.40, 12.00, 12.70, 13.20, 13.40, 13.60 |
| **14.00** | 1 version | **DHCPv6 RCE** (userland only, no kernel exploit) | Notification RCE tested on retail |
| 14.10–14.23 | — | Vulns confirmed, offsets not derived | — |
| **14.42+** | — | **Patched** | OOB read and stack overflow both fixed |

---

## Network Setup

The PS5 and your computer must be on the same Layer 2 network (same switch or direct Ethernet cable).

### Quick Setup

1. **Connect your PS5 directly to your computer** via Ethernet, or put both on the same switch/VLAN.

2. **On the PS5**, go to Settings > Network > Settings > Set Up Internet Connection. Select your connection and configure with **Manual** IP settings:
   - IP Address: `10.77.0.2`
   - Subnet Mask: `255.255.255.0`
   - Default Gateway: `10.77.0.1`
   - Primary DNS: `10.77.0.1`

3. **On your computer**, assign a static IP:
   ```bash
   # Linux
   sudo ip addr add 10.77.0.1/24 dev eth0
   sudo ip link set eth0 up

   # Windows (admin PowerShell)
   New-NetIPAddress -InterfaceAlias "Ethernet" -IPAddress 10.77.0.1 -PrefixLength 24
   ```

4. **Verify**: `ping 10.77.0.2`

---

## Usage

All tools require root/admin for raw socket access.

### Full Exploit (Jailbreak)

```bash
# Linux
sudo python3 exploit.py --iface eth0 --payload relapse

# Specify firmware
sudo python3 exploit.py --iface eth0 --firmware 6.02

# Windows (admin PowerShell)
python exploit.py --ifindex 2 --payload relapse

# Forever mode — persistent server, jailbreaks any PS5 that connects
sudo python3 exploit.py --iface eth0 --forever
```

Then trigger **"Test Internet Connection"** on the PS5. The exploit completes in ~0.8 seconds.

### Vulnerability Test (any firmware, no offsets needed)

```bash
sudo python3 vuln_test.py --iface eth0
```

### Proof-of-Concept (notification on screen)

```bash
sudo python3 poc.py --iface eth0
```

### Finding Your Interface (Windows)

```powershell
Get-NetAdapter | Format-Table Name, InterfaceIndex, Status, LinkSpeed
```

Use the `InterfaceIndex` value with `--ifindex`.

---

## Files

| File | Purpose |
|------|---------|
| `exploit.py` | Full exploit chain — ASLR bypass, GOT leak, ROP, TCP pivot, KASLR leak, kernel exploit, jailbreak |
| `poc.py` | Proof-of-concept — displays attacker-controlled notification on PS5 screen |
| `vuln_test.py` | Firmware-independent vulnerability tester — confirms OOB read and DNS overflow |
| `offsets.py` | Firmware-specific offsets for libSceNet, libSceLibcInternal, libkernel_sys, and kernel (57 versions) |
| `rop.py` | ROP chain builder with firmware-aware gadget selection |
| `kaslr_leak.py` | KASLR leak payload (route socket trick) |
| `chains/relapse.py` | Kernel exploit orchestrator — wobkot UAF, sysctl R/W, priv esc, elfldr load |
| `chains/relapse_stages.py` | ROP chain stage builders (wobkot submit/poll/uaf_all, kread, kwrite, shellcode call) |
| `chains/relapse_offsets.py` | Per-firmware OID addresses and kernel offsets (56 versions) |
| `tools/verify.py` | Offset verification: NID resolution, byte patterns, Unicorn emulation |
| `external/` | [elfldr](https://github.com/ps5-payload-dev/elfldr) ELF loader, post-escalation shellcode |

## Requirements

- Python 3.8+
- Linux: root/sudo for raw sockets
- Windows: admin PowerShell, [Scapy](https://scapy.readthedocs.io/) (`pip install scapy`), [Npcap](https://npcap.com/)
- PS5 and host on the same L2 network segment

---

## Credits

This project combines work from multiple researchers:

- **[Blu-Point](https://github.com/Blu-Point)** — DHCPv6 pre-auth RCE chain (OOB read, stack overflow, unsafe unlink, ROP framework, TCP pivot, KASLR leak)
- **[Wobkot](https://github.com/ufm42/wobkot)** by [ufm42](https://github.com/ufm42) — Deterministic AIO multi-wait mode-0 timeout UAF, sendmsg spray technique
- **Relapse** kernel exploit (AIO multi-wait UAF, sysctl OID corruption) by [ntfargo](https://github.com/ntfargo) and [soniciso1](https://github.com/soniciso1)
- **[elfldr](https://github.com/ps5-payload-dev/elfldr)** ELF loader by ps5-payload-dev
- **[Dr.Yenyen](https://github.com/DrYenyen)** — Domain knowledge and testing
- **[Singh2996](https://github.com/Singh2996)** — 7.61 relapse fixes (firmware-aware buffers, proc_aio_info, post_esc patching)
- **[15432](https://github.com/15432)** — 4.51 relapse fixes (RSI/RDX ordering, CONN_FD relocation, oid_c corrections)
- **[mastersword64](https://github.com/mastersword64)** — Wobkot UAF integration into Blu-Point's ROP framework, combined single-chain spray, pre-flight stub stabilizer, FW 6.02 porting and testing

## License

This project is released for educational and research purposes. Use responsibly.

import type { Skill } from '../types';

// Core skills of the network interfaces lesson. Lab: Debian VMs with e1000 NICs keep eth0 (altname enp1s0),
// srv01's eth0 is 52:54:00:c3:00:0a, sw01 is a VLAN-aware Linux bridge br0 with ports swp1–swp9, srv01 is on
// swp6 as an access port in VLAN 20 (servers, 10.0.20.0/24).

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'netif-read-state',
    title: 'Read an interface\'s admin state, carrier and operstate from ip link',
    why: 'The first question in any "server unreachable" fault is whether the interface exists, is switched on and has a link. One line of `ip link` answers all three, if you know which word means what.',
    teach: `
\`ip link\` (or the one-line \`ip -br link\`) reports three independent things. Read them separately, because each has different causes.

1. **Does it exist?** The name is listed. If the configuration names an interface that is not in the list, nothing configures the real NIC.
2. **Is it administratively up?** Look for the word **UP inside the angle brackets**. It means someone (ifupdown, NetworkManager, \`ip link set dev X up\`) switched it on. If UP is missing, the interface is admin-down and nothing else about it matters yet.
3. **Does it have carrier?** **LOWER_UP** in the brackets means the driver reports a link: cable plugged in and the far end up, or for a VM, a virtual NIC that is connected to a vSwitch port. **NO-CARRIER** means admin-up but no link.
4. **The operstate** after \`state\` sums it up: **UP** (usable), **DOWN**, **UNKNOWN** (normal for \`lo\` and dummy interfaces, which have no idea of carrier), **LOWERLAYERDOWN** (a stacked interface such as eth3.30 whose parent is down).
5. **master br0** means the interface is a bridge or bond member. It carries no IP address of its own.

The same facts are in sysfs: \`/sys/class/net/IF/operstate\`, \`/sys/class/net/IF/carrier\` (1 or 0, and "Invalid argument" while the interface is admin-down, because carrier is only reported for interfaces that are up).

The order matters: carrier tells you nothing about the cable until the interface is admin-up, so fix admin state first.
`,
    example: {
      problem: 'Read this output from a server that "dropped off the network" after maintenance:\n```\n$ ip -br link\nlo               UNKNOWN        00:00:00:00:00:00 <LOOPBACK,UP,LOWER_UP>\neth0             DOWN           52:54:00:c3:00:0a <NO-CARRIER,BROADCAST,MULTICAST,UP>\neth1             DOWN           52:54:00:c3:01:0a <BROADCAST,MULTICAST>\n```',
      steps: [
        '`lo` is UNKNOWN with LOWER_UP: normal for loopback, which has no carrier concept.',
        '`eth0` has **UP** in its flags, so it is admin-up, but **NO-CARRIER** and state DOWN: no link. The cause is outside the OS: cable, switch port, or the VM\'s virtual NIC set to disconnected.',
        '`eth1` has no UP flag: it is **admin-down**. Its state DOWN says nothing about the cable yet.',
        'So eth0 needs checking at the switch or hypervisor, and eth1 needs bringing up (or its `auto` stanza checked) before its link can be judged.',
      ],
      answer: 'eth0 is enabled but has no link (look at the cable, switch port or hypervisor). eth1 is administratively down (bring it up first).',
    },
    drills: [
      {
        id: 'netif-read-state-d1', kind: 'single', level: 'beginner', concepts: ['net.interfaces'], learn: ['lesson/netif/skills', 'lesson/netif/internals'],
        prompt: 'Which flag in `<BROADCAST,MULTICAST,UP,LOWER_UP>` tells you that the interface has carrier?',
        options: [
          { text: 'LOWER_UP', correct: true },
          { text: 'UP', misconception: 'UP is the administrative state: someone switched the interface on. It says nothing about the cable.' },
          { text: 'BROADCAST', misconception: 'BROADCAST says the link type supports broadcast (Ethernet does). It is there whether or not a cable is plugged in.' },
        ],
        explanation: 'LOWER_UP means the driver reports carrier. Without it, an admin-up interface shows NO-CARRIER.',
      },
      {
        id: 'netif-read-state-d2', kind: 'text', level: 'beginner', concepts: ['net.interfaces'], learn: ['lesson/netif/skills', 'lesson/netif/operate'],
        prompt: '`ip -br link` shows `eth1  DOWN  52:54:00:c3:01:0a <BROADCAST,MULTICAST>`. Type the iproute2 command that brings eth1 up at runtime.',
        accept: [
          'ip link set dev eth1 up',
          /^(sudo\s+)?ip\s+l(i(nk?)?)?\s+set\s+(dev\s+)?eth1\s+up$/i,
          /^(sudo\s+)?ip\s+l(i(nk?)?)?\s+set\s+up\s+(dev\s+)?eth1$/i,
        ], placeholder: 'command',
        explanation: 'The UP flag is missing, so eth1 is admin-down. `ip link set dev eth1 up` switches it on; then LOWER_UP or NO-CARRIER tells you about the link. To make it survive a reboot, it needs an `auto eth1` stanza.',
      },
      {
        id: 'netif-read-state-d3', kind: 'single', level: 'intermediate', concepts: ['net.interfaces', 'net.vlan'], learn: ['lesson/netif/skills', 'lesson/netif/internals'],
        prompt: 'rtr01 shows `eth3.30@eth3: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 ... state LOWERLAYERDOWN`. Where is the fault?',
        options: [
          { text: 'On eth3, the parent interface the VLAN sits on', correct: true },
          { text: 'On eth3.30: it is admin-down', misconception: 'eth3.30 has UP in its flags, so it is admin-up. LOWERLAYERDOWN points below it.' },
          { text: 'In VLAN 30 on the switch', misconception: 'A switch VLAN problem would not change the kernel\'s operstate. LOWERLAYERDOWN is about the interface the VLAN device is stacked on.' },
        ],
        explanation: 'LOWERLAYERDOWN means "my lower layer is down". For a VLAN sub-interface that is its parent, eth3: check `ip link show eth3`.',
      },
      {
        id: 'netif-read-state-d4', kind: 'multi', level: 'intermediate', concepts: ['net.interfaces'], learn: ['lesson/netif/skills', 'lesson/netif/internals'],
        prompt: 'eth0 on a VM is admin-up and shows NO-CARRIER. Which of these can cause it? Select all that apply.',
        options: [
          { text: 'The VM\'s virtual NIC has "Connected" unticked in the hypervisor', correct: true },
          { text: 'The VM\'s adapter is set to "Not attached" in VirtualBox', correct: true },
          { text: 'The VM\'s own firewall drops all traffic', misconception: 'A firewall filters packets above the link layer. Carrier is reported by the virtual NIC and is not affected by it.' },
          { text: 'There is no `auto eth0` line in /etc/network/interfaces', misconception: 'Without auto, eth0 would stay admin-down (no UP flag). Here UP is set, so the problem is the link.' },
          { text: 'eth0 has no IP address', misconception: 'Carrier is a link-layer fact. An interface with no address still shows LOWER_UP if the link is there.' },
        ],
        explanation: 'NO-CARRIER on an admin-up interface means no link. In a VM the link is the virtual NIC\'s connection to the hypervisor\'s switch, so look at the VM\'s network adapter settings: "Connected" unticked or "Not attached" both look like an unplugged cable to the guest.',
      },
      {
        id: 'netif-read-state-d5', kind: 'text', level: 'advanced', concepts: ['net.interfaces'], learn: ['lesson/netif/skills', 'lesson/netif/internals'],
        prompt: 'A monitoring script reads `/sys/class/net/eth2/operstate` on rtr01 and gets `down`. It then reads `carrier` and gets `cat: /sys/class/net/eth2/carrier: Invalid argument`. Which state is eth2 in? Answer with the two words the lesson uses.',
        accept: ['administratively down', 'admin down', 'admin-down', 'administratively-down'], placeholder: 'state',
        explanation: 'The kernel only reports carrier for interfaces that are up. "Invalid argument" therefore means eth2 is administratively down.',
      },
    ],
  },
  {
    id: 'netif-names',
    title: 'Decode predictable interface names and fix a configuration that names the wrong one',
    why: 'Migrations, cloned VMs and NIC changes rename interfaces. A configuration that names an interface that no longer exists leaves the real NIC unconfigured, and the server looks powered off from the network.',
    teach: `
systemd-udevd renames NICs at boot to **predictable names** built from where the hardware sits. Each name is a prefix plus a location:

1. **Type**: \`en\` Ethernet, \`wl\` WLAN, \`ww\` WWAN.
2. **Location**, in the order udev tries them:
   - \`o<n>\`: onboard device index from firmware (eno1).
   - \`s<n>\`: PCI Express hot-plug **slot** number (ens18 on Proxmox virtio, ens192 on VMware vmxnet3).
   - \`p<bus>s<slot>\`: PCI **bus and slot** (enp1s0, enp0s3 on VirtualBox), with \`f<n>\` for a function (enp3s0f1).
   - \`x<MAC>\`: from the MAC, opt-in (enx525400c3000a).
3. Candidates that were not chosen appear as **altname** lines in \`ip link\`.

So a name changes when the hardware layout changes: new hypervisor, new NIC model, extra PCI card. When that happens:

1. **Compare** \`ip -br link\` (what exists) with the configuration (what is named).
2. **Read the error**: \`journalctl -u networking -b\` shows \`Cannot find device "eth0"\`. The unit fails and the real NIC stays down without an address.
3. **Fix every reference**: /etc/network/interfaces, nftables \`iifname\`/\`oifname\`, DHCP server and relay interface lists, monitoring.
4. **Or pin the name**: a systemd \`.link\` file that matches the MAC and sets \`Name=\` (choose a name outside ethN, such as lan0), or \`net.ifnames=0\` on the kernel command line to keep kernel names.
`,
    example: {
      problem: 'A Debian VM moved from VirtualBox to Proxmox (virtio NIC). It has no network. On the console:\n```\n$ ip -br link\nlo               UNKNOWN        00:00:00:00:00:00 <LOOPBACK,UP,LOWER_UP>\nens18            DOWN           bc:24:11:3a:5e:01 <BROADCAST,MULTICAST>\n$ grep -n enp /etc/network/interfaces\n9:auto enp0s3\n10:iface enp0s3 inet static\n```',
      steps: [
        'The configuration names **enp0s3**: PCI bus 0, slot 3, the name VirtualBox hardware gave the NIC.',
        'On Proxmox the virtio NIC sits in hot-plug slot 18, so udev named it **ens18**. enp0s3 no longer exists.',
        '`ifup -a` failed with "Cannot find device", so ens18 is admin-down (no UP flag) with no address.',
        'Change enp0s3 to ens18 in /etc/network/interfaces (and in any firewall or service config that names it), then restart networking from the console.',
      ],
      answer: 'Rename the stanza to ens18 (or pin a stable name with a .link file matching the new MAC) and restart networking.',
    },
    drills: [
      {
        id: 'netif-names-d1', kind: 'single', level: 'beginner', concepts: ['net.interfaces'], learn: ['lesson/netif/skills', 'lesson/netif/internals'],
        prompt: 'What does the name **eno2** tell you about the NIC?',
        options: [
          { text: 'Ethernet, onboard device 2 as numbered by the firmware', correct: true },
          { text: 'Ethernet in PCI Express hot-plug slot 2', misconception: 'Slot names use `s`, as in ens2. `o` means an onboard device index.' },
          { text: 'The second Ethernet interface the kernel found', misconception: 'That is the kernel\'s ethN scheme (eth1 for the second). Predictable names describe the hardware location, not the order of discovery.' },
        ],
        explanation: '`en` is Ethernet and `o2` is the onboard index 2 from the firmware.',
      },
      {
        id: 'netif-names-d2', kind: 'text', level: 'intermediate', concepts: ['net.interfaces'], learn: ['lesson/netif/skills', 'lesson/netif/internals'],
        prompt: 'Which predictable name does udev give an Ethernet NIC on **PCI bus 2, slot 0, function 1**, when it uses the bus-and-slot policy?',
        accept: ['enp2s0f1'], placeholder: 'name',
        explanation: '`en` (Ethernet) + `p2` (bus 2) + `s0` (slot 0) + `f1` (function 1) gives enp2s0f1.',
      },
      {
        id: 'netif-names-d3', kind: 'text', level: 'intermediate', concepts: ['net.interfaces'], learn: ['lesson/netif/skills', 'lesson/netif/troubleshoot'],
        prompt: 'A cloned VM has no network. Which command shows networking.service\'s log for the current boot, where you expect to find `Cannot find device`?',
        accept: [
          'journalctl -u networking -b',
          /^(sudo\s+)?journalctl\s+(-u\s+networking(\.service)?\s+-b|-b\s+-u\s+networking(\.service)?|--unit[= ]networking(\.service)?\s+(-b|--boot)|(-b|--boot)\s+--unit[= ]networking(\.service)?|-u\s+networking(\.service)?\s+--boot|--boot\s+-u\s+networking(\.service)?)$/i,
        ], placeholder: 'command',
        explanation: '`journalctl -u networking -b` limits the journal to the networking unit and the current boot. "Cannot find device" means a stanza names an interface that does not exist.',
      },
      {
        id: 'netif-names-d4', kind: 'single', level: 'advanced', concepts: ['net.interfaces'], learn: ['lesson/netif/skills', 'lesson/netif/internals'],
        prompt: 'You want srv01\'s NIC (MAC 52:54:00:c3:00:0a) to keep the same name whatever hypervisor it runs on. Which .link file does that safely?',
        options: [
          { text: '[Match] MACAddress=52:54:00:c3:00:0a and [Link] Name=lan0', correct: true },
          { text: '[Match] MACAddress=52:54:00:c3:00:0a and [Link] Name=eth1', misconception: 'ethN is the kernel\'s own namespace, so the chosen name can collide with a name the kernel assigns at boot. Pick a name outside it.' },
          { text: '[Match] Path=pci-0000:01:00.0 and [Link] Name=lan0', misconception: 'Matching the PCI path ties the name to the slot, which is exactly what changes when the VM moves. Match the MAC instead.' },
        ],
        explanation: 'Matching the MAC makes the name follow the NIC, and a name like lan0 cannot collide with kernel names. Update the initramfs if it brings up the network, and the MAC if the virtual NIC is ever replaced.',
      },
    ],
  },
  {
    id: 'netif-bridge',
    title: 'Check that a port is a bridge member in the right VLAN',
    why: 'A switch port that is up but not in the bridge, or in the wrong VLAN, gives a green LED and LOWER_UP on the server while ARP fails. Only the switch side shows it.',
    teach: `
A Linux bridge is a switch in the kernel. sw01 is one: br0 with ports swp1–swp9 and VLAN filtering on. Three commands show whether a port can carry a server's traffic, and you check them in this order:

1. **Membership**: \`bridge link\` lists only ports that are members of a bridge, with \`master br0\` and their STP state (\`forwarding\`). A port missing from this list has carrier but the bridge never forwards its frames. \`ip -d link show swp6\` without \`master br0\` says the same.
2. **VLAN**: \`bridge vlan show\` lists, per port, the VLAN IDs it carries. **PVID** marks the VLAN untagged frames are put in, and **Egress Untagged** means frames leave without a tag. An access port has exactly one VLAN, marked PVID and Egress Untagged. A trunk has several, tagged.
3. **Learning**: \`bridge fdb show br br0\` lists the MAC addresses the bridge has learned and the port it learned them on. If the server's MAC appears on the right port, frames from it are reaching the bridge.

Persistent configuration on sw01 (ifupdown2): \`bridge-ports\` lists the members, \`bridge-vids\` the VLANs the bridge carries, \`bridge-access 20\` makes a port an access port in VLAN 20. \`ifreload -a\` applies changes.

One more rule: a bridge port carries no IP address. On a host that bridges its own NIC (a KVM host with eth0 in br0), the host's address belongs on **br0**.
`,
    example: {
      problem: 'srv01 (10.0.20.10/24, on swp6) cannot reach the other servers on 10.0.20.0/24, although its eth0 shows LOWER_UP. On sw01:\n```\n$ bridge vlan show\nport              vlan-id\nswp1              10 PVID Egress Untagged\nswp6              10 PVID Egress Untagged\nswp9              10\n                  20\n                  30\n```',
      steps: [
        'swp6 appears, so it is a bridge member with VLAN settings: membership is fine.',
        'swp6 is an access port with PVID 10, so srv01\'s untagged frames go into VLAN 10, the office VLAN.',
        'srv01 is on the server network 10.0.20.0/24, which is VLAN 20. Its ARP requests are flooded only to ports in VLAN 10, so the other servers, whose ports are in VLAN 20, never see them.',
        'Fix: make swp6 an access port in VLAN 20 (`bridge-access 20` on swp6, then `ifreload -a`).',
      ],
      answer: 'swp6 is in VLAN 10 instead of 20. Change its access VLAN to 20.',
    },
    drills: [
      {
        id: 'netif-bridge-d1', kind: 'text', level: 'beginner', concepts: ['net.interfaces'], learn: ['lesson/netif/skills', 'lesson/netif/operate'],
        prompt: 'On sw01, which command lists the ports that are members of a bridge, with their STP state?',
        accept: ['bridge link', 'bridge link show', /^(sudo\s+)?bridge\s+link(\s+show)?$/i], placeholder: 'command',
        explanation: '`bridge link` lists only bridge members, each with `master br0` and its state (forwarding, blocking...). A port missing from it is not switched at all.',
      },
      {
        id: 'netif-bridge-d2', kind: 'single', level: 'intermediate', concepts: ['net.interfaces', 'net.vlan'], learn: ['lesson/netif/skills', 'lesson/netif/internals'],
        prompt: 'In `bridge vlan show`, a port shows `swp6  20 PVID Egress Untagged` and nothing else. What kind of port is it?',
        options: [
          { text: 'An access port in VLAN 20: untagged frames in and out belong to VLAN 20', correct: true },
          { text: 'A trunk that carries VLAN 20 tagged', misconception: 'Egress Untagged means frames leave without a tag. A trunk carries several VLANs, tagged.' },
          { text: 'A port that is not a member of the bridge', misconception: 'Non-members do not appear in bridge vlan show at all. This port has VLAN settings, so it is a member.' },
        ],
        explanation: 'One VLAN, marked PVID (untagged frames in go to it) and Egress Untagged (frames out carry no tag): that is an access port.',
      },
      {
        id: 'netif-bridge-d3', kind: 'single', level: 'intermediate', concepts: ['net.interfaces', 'net.arp'], learn: ['lesson/netif/skills', 'lesson/netif/troubleshoot'],
        prompt: 'srv01 shows LOWER_UP and the right address. On sw01, `bridge link` lists swp1–swp5 and swp7–swp9, but not swp6. What do you change?',
        options: [
          { text: 'Add swp6 to bridge-ports on sw01 and run ifreload -a', correct: true },
          { text: 'Bring srv01\'s eth0 up', misconception: 'srv01 already has LOWER_UP, which needs it to be admin-up. The fault is on the switch side.' },
          { text: 'Change srv01\'s VLAN to 20', misconception: 'A port must be a bridge member before its VLAN settings matter. swp6 is not in the bridge at all.' },
        ],
        explanation: 'A port with carrier that is not a bridge member is switched nowhere. Adding it to `bridge-ports` (or `ip link set swp6 master br0` at runtime) puts it back.',
      },
      {
        id: 'netif-bridge-d4', kind: 'text', level: 'intermediate', concepts: ['net.interfaces'], learn: ['lesson/netif/skills', 'lesson/netif/operate'],
        prompt: 'Type the iproute2 command that makes swp6 a member of br0 at runtime.',
        accept: [
          'ip link set swp6 master br0',
          /^(sudo\s+)?ip\s+l(i(nk?)?)?\s+set\s+(dev\s+)?swp6\s+master\s+br0$/i,
          /^(sudo\s+)?ip\s+l(i(nk?)?)?\s+set\s+master\s+br0\s+(dev\s+)?swp6$/i,
        ], placeholder: 'command',
        explanation: '`ip link set swp6 master br0` enslaves the port to the bridge. It is lost at reboot, so add swp6 to `bridge-ports` in /etc/network/interfaces as well.',
      },
      {
        id: 'netif-bridge-d5', kind: 'single', level: 'advanced', concepts: ['net.interfaces'], learn: ['lesson/netif/skills', 'lesson/netif/deploy'],
        prompt: 'A KVM host had 10.0.20.50/24 on eth0. You ran `ip link set eth0 master br0` and `ip link set br0 up`. The host is now unreachable. What is missing?',
        options: [
          { text: 'The address must move from eth0 to br0', correct: true },
          { text: 'eth0 must be brought down', misconception: 'eth0 must stay up: it is the bridge\'s uplink. What changed is where the host\'s own address lives.' },
          { text: 'STP must be turned on before the bridge forwards', misconception: 'STP is off by default and the bridge forwards without it. It matters for loops, not for this.' },
        ],
        explanation: 'Once eth0 is a bridge port, its frames are handed to the bridge, and an address on a bridge port no longer works. The host\'s address belongs on br0, which is the bridge\'s own interface.',
      },
    ],
  },
  {
    id: 'netif-virtual-switch',
    title: 'Choose the right virtual switch and bond mode for a requirement',
    why: 'A VM attached to the wrong switch type or port group is isolated exactly like a server in the wrong switch port, and a bond in the wrong mode for the switch does not aggregate or fail over as planned.',
    teach: `
Every hypervisor contains a switch, and the attachment decides what a VM can reach. Work from the requirement:

1. **Hyper-V switch type**: **External** is bound to a physical NIC (VMs, host and the physical network). **Internal** connects VMs and the host only. **Private** connects VMs to each other only.
2. **VMware port groups**: the VM's NIC attaches to a **port group**, and the port group's **VLAN ID** decides the VLAN. 1–4094 puts the VM in that VLAN (the switch tags and untags). **0** means untagged. **4095** passes tags through, so the guest must handle VLANs itself with sub-interfaces.
3. **KVM/Proxmox**: the VM NIC is a **tap** device that is a port on a Linux bridge (vmbr0). On a VLAN-aware bridge, a \`tag=\` on the VM NIC sets its VLAN. libvirt's default network is **virbr0**, a NAT network (192.168.122.0/24).
4. **Docker**: each container gets a **veth pair**, one end as eth0 inside the container, the other on **docker0** (172.17.0.0/16).

For **bonds**, the question is what the switch supports:
- **active-backup** (mode 1): one link carries traffic, the other takes over when carrier is lost. Needs nothing from the switch.
- **802.3ad** (mode 4, LACP): all links active, but the switch ports must be in a matching LACP port-channel. In \`/proc/net/bonding/bond0\`, \`Partner Mac Address: 00:00:00:00:00:00\` means no switch answered LACP.
`,
    example: {
      problem: 'A test VM on Hyper-V must talk to two other test VMs and to the Hyper-V host (for file copies), but must never reach the physical network. Which switch type do you attach it to?',
      steps: [
        'List the requirement: other VMs yes, host yes, physical network no.',
        'External includes the physical network, so it is too wide.',
        'Private excludes the host, so it is too narrow.',
        'Internal connects VMs and the host, and nothing else.',
      ],
      answer: 'An Internal virtual switch.',
    },
    drills: [
      {
        id: 'netif-virtual-switch-d1', kind: 'single', level: 'beginner', concepts: ['net.interfaces'], learn: ['lesson/netif/skills', 'lesson/netif/internals'],
        prompt: 'Which Hyper-V switch type gives VMs access to the physical network?',
        options: [
          { text: 'External', correct: true },
          { text: 'Internal', misconception: 'Internal connects VMs and the host only. It is not bound to a physical NIC.' },
          { text: 'Private', misconception: 'Private connects VMs to each other only, not even to the host.' },
        ],
        explanation: 'An External switch is bound to a physical NIC, so VMs on it share the physical network with the host.',
      },
      {
        id: 'netif-virtual-switch-d2', kind: 'text', level: 'intermediate', concepts: ['net.interfaces', 'net.vlan'], learn: ['lesson/netif/skills', 'lesson/netif/internals'],
        prompt: 'In VMware, which port group VLAN ID makes the switch send frames to the VM **untagged**, without putting them in a numbered VLAN?',
        accept: ['0'], placeholder: 'VLAN ID',
        explanation: 'VLAN ID 0 means untagged. 1–4094 puts the VM in that VLAN with the switch handling the tag, and 4095 passes tags through to the guest.',
      },
      {
        id: 'netif-virtual-switch-d3', kind: 'single', level: 'intermediate', concepts: ['net.interfaces'], learn: ['lesson/netif/skills', 'lesson/netif/internals'],
        prompt: 'A server has two NICs cabled to two unmanaged switches with no LACP support. It must keep working if one cable is pulled. Which bond mode do you configure?',
        options: [
          { text: 'active-backup', correct: true },
          { text: '802.3ad', misconception: '802.3ad (LACP) needs the switch ports in a matching LACP port-channel. Unmanaged switches cannot do that.' },
          { text: 'No bond: two addresses on two NICs fail over by themselves', misconception: 'Two separate interfaces do not move an address between them. Without a bond, losing the cable loses that address.' },
        ],
        explanation: 'active-backup keeps one link active and moves to the other on carrier loss, without needing anything from the switch.',
      },
      {
        id: 'netif-virtual-switch-d4', kind: 'multi', level: 'advanced', concepts: ['net.interfaces'], learn: ['lesson/netif/skills', 'lesson/netif/internals'],
        prompt: 'Which of these are virtual interfaces you might find on a Proxmox host running VMs and Docker? Select all that apply.',
        options: [
          { text: 'vmbr0', correct: true },
          { text: 'tap100i0', correct: true },
          { text: 'veth3f2a1b9@if7', correct: true },
          { text: 'eno1', misconception: 'eno1 is an onboard physical NIC, named from the firmware index.' },
        ],
        explanation: 'vmbr0 is a Linux bridge, tap100i0 is a VM\'s NIC (VM 100, interface 0) as a bridge port, and veth… is the host end of a container\'s veth pair. eno1 is hardware.',
      },
    ],
  },
  {
    id: 'netif-bottom-up',
    title: 'Diagnose "server unreachable, console works" from the bottom up',
    why: 'When a running server is unreachable, the fault is often on the server or its switch port, not further away. Working up the layers in order stops you from changing routes or firewalls when the interface was never up.',
    teach: `
Each check depends on the one below it, so go in order and stop at the first that fails.

1. **Exists?** \`ip -br link\`. The configured name must be in the list. If not: renamed NIC, fix the configuration.
2. **Admin up?** UP in the flags. If not: missing \`auto\`, failed \`ifup\` (\`systemctl status networking\`), or someone set it down.
3. **Carrier?** LOWER_UP, or \`cat /sys/class/net/IF/carrier\` gives 1. If NO-CARRIER: cable or shut switch port (physical server), or a disconnected virtual NIC (VM). \`ethtool IF\` shows "Link detected" and the negotiated speed and duplex.
4. **Address and routes?** \`ip -br addr\`, \`ip route\`.
5. **Neighbour?** Ping the gateway, then \`ip neigh\`. **FAILED** with carrier on both ends means the layer-2 path between them is broken: wrong VLAN, port not in the bridge, wrong port group.
6. **Switch side**: \`bridge link\`, \`bridge vlan show\`, \`bridge fdb show\` on the bridge (or the port group and VLAN in the hypervisor).

Why this order? A higher layer cannot work if a lower one is broken, and a lower layer's symptom (no reply) looks the same from above. Checking from the bottom gives you the first broken layer, which is the one to fix.
`,
    example: {
      problem: 'srv01 is unreachable. From its console:\n```\n$ ip -br link show eth0\neth0             UP             52:54:00:c3:00:0a <BROADCAST,MULTICAST,UP,LOWER_UP>\n$ ip -br addr show eth0\neth0             UP             10.0.20.10/24\n$ ping -c 2 10.0.20.1\nFrom 10.0.20.10 icmp_seq=1 Destination Host Unreachable\n$ ip neigh\n10.0.20.1 dev eth0 FAILED\n```',
      steps: [
        'eth0 exists, has UP (admin) and LOWER_UP (carrier): layers 1–3 of the checklist pass.',
        'The address 10.0.20.10/24 is right for the server network: check 4 passes.',
        'ARP for the gateway 10.0.20.1 is FAILED. Both ends have carrier (the router\'s too), so the layer-2 path between them is the problem.',
        'Go to the switch side on sw01: is swp6 in `bridge link`, and is it in VLAN 20 in `bridge vlan show`?',
      ],
      answer: 'The interface is fine. The fault is in the layer-2 path, so check swp6\'s membership and VLAN on sw01.',
    },
    drills: [
      {
        id: 'netif-bottom-up-d1', kind: 'order', level: 'beginner', concepts: ['net.interfaces', 'net.arp'], learn: ['lesson/netif/skills', 'lesson/netif/troubleshoot'],
        prompt: 'Put these checks for an unreachable server in the order the lesson\'s method uses.',
        items: [
          'The configured interface name appears in ip -br link',
          'UP appears in the interface flags',
          'LOWER_UP appears in the interface flags',
          'ip -br addr shows the expected address',
          'ip neigh shows the gateway as REACHABLE',
        ],
        explanation: 'Exists, admin up, carrier, address, neighbour. Each depends on the one before, so the first that fails is the layer to fix.',
      },
      {
        id: 'netif-bottom-up-d2', kind: 'single', level: 'intermediate', concepts: ['net.interfaces'], learn: ['lesson/netif/skills', 'lesson/netif/troubleshoot'],
        prompt: 'After a reboot, srv01 is unreachable. `systemctl status networking` shows `failed`, and `ip -br link` shows `eth0 DOWN ... <BROADCAST,MULTICAST>`. Which step of the method failed first?',
        options: [
          { text: 'Admin state: eth0 was never brought up because ifup failed', correct: true },
          { text: 'Carrier: the cable is unplugged', misconception: 'Without the UP flag you cannot judge carrier yet. The failed networking unit explains why eth0 is down.' },
          { text: 'Addressing: eth0 has the wrong address', misconception: 'eth0 is admin-down, so it has no usable address at all. Fix the lower layer first.' },
        ],
        explanation: 'eth0 exists but has no UP flag, and networking.service failed. Read `journalctl -u networking -b` to find out why ifup failed (a misnamed stanza, for instance).',
      },
      {
        id: 'netif-bottom-up-d3', kind: 'text', level: 'intermediate', concepts: ['net.interfaces'], learn: ['lesson/netif/skills', 'lesson/netif/operate'],
        prompt: 'Which command shows eth0\'s negotiated speed, duplex and "Link detected" line?',
        accept: ['ethtool eth0', /^(sudo\s+)?ethtool\s+eth0$/i], placeholder: 'command',
        explanation: '`ethtool eth0` prints Speed, Duplex and Link detected. `ethtool -i eth0` shows the driver instead.',
      },
      {
        id: 'netif-bottom-up-d4', kind: 'single', level: 'advanced', concepts: ['net.interfaces', 'net.vlan'], learn: ['lesson/netif/skills', 'lesson/netif/troubleshoot'],
        prompt: 'A VM in VMware has LOWER_UP, the right address, and the gateway shows FAILED in `ip neigh`. Last night the VM was moved to another port group. Which is the most likely cause?',
        options: [
          { text: 'The new port group is in a different VLAN from the gateway', correct: true },
          { text: 'The virtual NIC is disconnected', misconception: 'A disconnected virtual NIC gives NO-CARRIER in the guest. This VM has LOWER_UP.' },
          { text: 'The interface was renamed by the move', misconception: 'A renamed interface would leave the configured name missing and the NIC unaddressed. This one has its address.' },
        ],
        explanation: 'Everything up to the address is fine, and ARP fails. The port group decides the VLAN, so after the move the VM sits in a different broadcast domain from its gateway.',
      },
    ],
  },
];

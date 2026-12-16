import type { Skill } from '../types';

// Core skills of the Windows Defender Firewall lesson. Lab: win01 10.0.20.30/24 (Windows Server 2022,
// workgroup, adapter Ethernet0 in the Private profile; IIS, RDP, SMB, WinRM), ws01 10.0.10.25,
// dc01 10.0.20.5, fs01 10.0.20.60, log01 10.0.20.50.

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'windows-firewall-profile',
    title: 'Work out the active profile and whether a rule counts in it',
    why: 'A rule that is enabled and correct still does nothing in a profile it doesn\'t list. When a working service stops after a network change, the profile is the first thing to check.',
    teach: `
Windows puts every network adapter in a **network category**, and the category picks the firewall **profile** whose settings and rules apply to that adapter:

| Category | Profile | When |
|---|---|---|
| DomainAuthenticated | Domain | The machine is domain-joined and reaches one of its domain controllers on this adapter |
| Private | Private | An administrator marked the network as trusted |
| Public | Public | Anything else, including every network Windows hasn't seen before |

Each profile has its own on/off switch, default actions and logging. Each rule lists the profiles it applies to, or Any. To decide whether a rule counts:

1. **Find the adapter's category**: \`Get-NetConnectionProfile\` shows InterfaceAlias and NetworkCategory.
2. **Read the rule's Profile**: \`Get-NetFirewallRule -DisplayName "..." | Format-List Profile\`.
3. **Compare.** If the active profile isn't in the rule's list, the rule is skipped, however right its other conditions are.

Remember why the category can change without anyone touching the firewall. Network Location Awareness re-evaluates it when the network changes: a new switch port or VLAN can turn a network Public, and a domain member that can't reach a DC at boot loses the Domain profile.

To fix a wrong category on a trusted network, use \`Set-NetConnectionProfile -InterfaceAlias Ethernet0 -NetworkCategory Private\`. You can't set Domain by hand: a machine only gets it by reaching a DC. And a workgroup server like win01 never has the Domain profile at all.

Adding Public to a rule's profiles to "make it work" is the wrong fix: it opens the service on untrusted networks.
`,
    example: {
      problem: 'After win01 was moved to a new switch port, RDP from ws01 times out. The Remote Desktop rules are enabled with Profile Domain, Private. What do you check, and what is the fix?',
      steps: [
        '`Get-NetConnectionProfile` shows `InterfaceAlias : Ethernet0` and `NetworkCategory : Public`. The new port made Windows treat the network as unknown.',
        'The active profile is therefore Public. The RDP rules list Domain and Private only, so they are skipped.',
        'With no matching Allow rule, the Public profile\'s default inbound action (Block) drops the SYN, and ws01 times out.',
        'The network is the same trusted server VLAN, so restore its category: `Set-NetConnectionProfile -InterfaceAlias Ethernet0 -NetworkCategory Private`. Then test RDP from ws01 again.',
      ],
      answer: 'The adapter fell into the Public profile, where the RDP rules don\'t apply. Set the category back to Private instead of widening the rules.',
    },
    drills: [
      {
        id: 'windows-firewall-profile-d1', kind: 'text', level: 'beginner', concepts: ['win.firewall'], learn: ['lesson/windows-firewall/skills', 'lesson/windows-firewall/internals'],
        prompt: 'Type the PowerShell cmdlet that shows the network category (Domain, Private or Public) of each connected adapter.',
        accept: ['Get-NetConnectionProfile'], placeholder: 'cmdlet',
        explanation: '`Get-NetConnectionProfile` lists each connection with its InterfaceAlias and NetworkCategory. The category picks the firewall profile.',
      },
      {
        id: 'windows-firewall-profile-d2', kind: 'single', level: 'beginner', concepts: ['win.firewall'], learn: ['lesson/windows-firewall/skills', 'lesson/windows-firewall/internals'],
        prompt: 'win01 is in a workgroup. A new Allow rule for TCP 9182 is enabled with Profile **Domain**. Does it let anything in?',
        options: [
          { text: 'No: a workgroup machine never has the Domain profile, so the rule never applies', correct: true },
          { text: 'Yes: Domain is the strongest profile and covers the others', misconception: 'Profiles do not include each other. A rule applies only in the profiles it lists.' },
          { text: 'Yes, once gpupdate /force has run', misconception: 'Group Policy cannot make a workgroup machine authenticate to a domain. The profile stays Private or Public.' },
        ],
        explanation: 'The Domain profile needs a domain-joined machine that reaches a DC. On win01 the rule should list Private (its actual profile).',
      },
      {
        id: 'windows-firewall-profile-d3', kind: 'multi', level: 'intermediate', concepts: ['win.firewall'], learn: ['lesson/windows-firewall/skills', 'lesson/windows-firewall/internals'],
        prompt: 'An enabled Allow rule has Profile **Domain, Private**. In which situations does it apply? Select all that apply.',
        options: [
          { text: 'A workgroup server whose adapter is in the Private category', correct: true },
          { text: 'A domain member whose adapter can reach a domain controller', correct: true },
          { text: 'A laptop on a hotel network Windows has never seen', misconception: 'An unknown network is Public, and the rule does not list Public.' },
          { text: 'A domain member that booted while every DC was unreachable, on a network marked Public', misconception: 'Without a DC it cannot get the Domain profile, and the network\'s own category is Public, which the rule does not list.' },
        ],
        explanation: 'Work out the active profile first, then check it against the rule\'s list.',
      },
      {
        id: 'windows-firewall-profile-d4', kind: 'single', level: 'intermediate', concepts: ['win.firewall'], learn: ['lesson/windows-firewall/skills', 'lesson/windows-firewall/internals'],
        prompt: 'Which NetworkCategory can you **not** set with Set-NetConnectionProfile?',
        options: [
          { text: 'DomainAuthenticated', correct: true },
          { text: 'Private', misconception: 'Private is exactly what an administrator sets for a trusted network.' },
          { text: 'Public', misconception: 'Public can be set by hand, for example to lock a network down.' },
        ],
        explanation: 'DomainAuthenticated is earned: Windows assigns it when the domain-joined machine reaches a domain controller on that adapter.',
      },
      {
        id: 'windows-firewall-profile-d5', kind: 'text', level: 'advanced', concepts: ['win.firewall'], learn: ['lesson/windows-firewall/skills', 'lesson/windows-firewall/internals'],
        prompt: 'win01\'s adapter Ethernet0 is wrongly in the Public category on the trusted server network. Type the command that sets it to Private.',
        accept: ['Set-NetConnectionProfile -InterfaceAlias Ethernet0 -NetworkCategory Private', /^set-netconnectionprofile\s+(-interfacealias\s+["']?ethernet0["']?\s+-networkcategory\s+["']?private["']?|-networkcategory\s+["']?private["']?\s+-interfacealias\s+["']?ethernet0["']?)$/i], placeholder: 'command',
        explanation: '`Set-NetConnectionProfile -InterfaceAlias Ethernet0 -NetworkCategory Private`. The Private profile\'s rules then apply to that adapter.',
      },
    ],
  },
  {
    id: 'windows-firewall-conditions',
    title: 'Check each condition of a rule against the real packet',
    why: 'An enabled Allow rule that "should" work but doesn\'t almost always has one condition that doesn\'t match the real traffic. Checking each condition against the packet finds it without widening anything.',
    teach: `
A rule matches only when **every** condition matches the packet (AND). One mismatch is enough for the rule to be skipped.

First, write down the real packet: protocol, client address, server address, the port the client connects to, which process owns that port, and the active profile. Then walk the rule's conditions:

1. **Direction**: Inbound for a service on this machine, Outbound for a connection it makes.
2. **Protocol**: TCP, UDP or ICMP must be right. A TCP rule never matches UDP 161.
3. **Ports**: for an inbound service the service's port is the **LocalPort** (this machine's port). **RemotePort** is the other side's port, which for a client is a random high number. For an outbound connection it's the other way round: the destination's port is the RemotePort.
4. **RemoteAddress**: does the client's real address fall inside it? **LocalSubnet** means the networks of this machine's own adapters: on win01 that's 10.0.20.0/24, which excludes ws01 at 10.0.10.25.
5. **Program**: the process that **owns the socket**, not the one you'd guess. http.sys (IIS and WinRM, ports 80, 443, 5985) and SMB (445) are in the kernel and appear as **System**, PID 4. Find the owner with \`Get-NetTCPConnection -LocalPort 443 -State Listen\` (OwningProcess).
6. **Profile**: the previous skill.

\`Get-NetFirewallRule\` only shows the name, direction, action, enabled and profile. The other conditions are in filter objects: pipe the rule into \`Get-NetFirewallPortFilter\`, \`Get-NetFirewallAddressFilter\` and \`Get-NetFirewallApplicationFilter\`.

Fix the one condition that doesn't match. Don't set it to Any.
`,
    example: {
      problem: 'HTTPS to IIS on win01 times out from ws01. The rule "Intranet HTTPS" is enabled, Allow, Profile Private, and its filters show: TCP, LocalPort 443, RemoteAddress 10.0.10.0/24, Program `%SystemRoot%\\system32\\inetsrv\\w3wp.exe`. Which condition fails?',
      steps: [
        'Real packet: TCP from 10.0.10.25 to 10.0.20.30 port 443, adapter in Private.',
        'Direction inbound, protocol TCP, LocalPort 443, RemoteAddress 10.0.10.0/24 (contains 10.0.10.25) and Profile Private all match.',
        'Program: `Get-NetTCPConnection -LocalPort 443 -State Listen` shows OwningProcess 4, which is System (http.sys). w3wp.exe only receives requests from http.sys; it never owns the socket.',
        'So the program condition does not match and the rule is skipped. Set it to the real owner: `Set-NetFirewallRule -DisplayName "Intranet HTTPS" -Program System`.',
      ],
      answer: 'The Program condition: the socket belongs to System (http.sys), not w3wp.exe. Change the rule\'s program to System; leave the rest as it is.',
    },
    drills: [
      {
        id: 'windows-firewall-conditions-d1', kind: 'single', level: 'beginner', concepts: ['win.firewall'], learn: ['lesson/windows-firewall/skills', 'lesson/windows-firewall/config'],
        prompt: 'Clients must reach SQL Server on TCP 1433 on this machine. Which port condition does the inbound rule need?',
        options: [
          { text: 'LocalPort 1433', correct: true },
          { text: 'RemotePort 1433', misconception: 'For an inbound connection the remote port is the client\'s random source port. 1433 is this machine\'s port, the LocalPort.' },
          { text: 'Both LocalPort 1433 and RemotePort 1433', misconception: 'The client does not use 1433 as its source port, so requiring it would make the rule match nothing.' },
        ],
        explanation: 'Local means this machine. For a service it hosts, the service\'s port is the LocalPort.',
      },
      {
        id: 'windows-firewall-conditions-d2', kind: 'text', level: 'intermediate', concepts: ['win.firewall', 'svc.listening'], learn: ['lesson/windows-firewall/skills', 'lesson/windows-firewall/internals'],
        prompt: '`Get-NetTCPConnection -LocalPort 445 -State Listen` shows OwningProcess 4. What program name do you use in a rule for that socket?',
        accept: ['System'], placeholder: 'program',
        explanation: 'PID 4 is System. Kernel listeners (SMB on 445, http.sys on 80/443/5985) all appear as System, so a rule naming svchost.exe or another process would not match.',
      },
      {
        id: 'windows-firewall-conditions-d3', kind: 'multi', level: 'intermediate', concepts: ['win.firewall', 'net.cidr'], learn: ['lesson/windows-firewall/skills', 'lesson/windows-firewall/internals'],
        prompt: 'On win01 (Private profile), the only rule for RDP is: Inbound, Allow, TCP, LocalPort 3389, RemoteAddress 10.0.10.0/24, Profile Private. Which clients can connect? Select all that apply.',
        options: [
          { text: '10.0.10.25', correct: true },
          { text: '10.0.10.200', correct: true },
          { text: '10.0.11.5', misconception: '10.0.10.0/24 only covers 10.0.10.0 to 10.0.10.255. The third octet 11 is outside it.' },
          { text: '10.0.20.10', misconception: 'Being on win01\'s own subnet does not matter: the rule names 10.0.10.0/24, not LocalSubnet.' },
        ],
        explanation: 'Every condition matches for the two 10.0.10.x clients. For the others the RemoteAddress condition fails, so no rule matches and the default Block applies.',
      },
      {
        id: 'windows-firewall-conditions-d4', kind: 'single', level: 'advanced', concepts: ['win.firewall'], learn: ['lesson/windows-firewall/skills', 'lesson/windows-firewall/config'],
        prompt: 'windows_exporter listens on TCP 9182 on win01. Only the monitoring host 10.0.10.25 may scrape it. Which command creates the right rule?',
        options: [
          { text: 'New-NetFirewallRule -DisplayName "windows_exporter (TCP-In)" -Direction Inbound -Protocol TCP -LocalPort 9182 -RemoteAddress 10.0.10.25 -Action Allow', correct: true },
          { text: 'New-NetFirewallRule -DisplayName "windows_exporter (TCP-In)" -Direction Inbound -Protocol TCP -RemotePort 9182 -RemoteAddress 10.0.10.25 -Action Allow', misconception: 'RemotePort is the scraper\'s source port. The exporter\'s port on win01 is the LocalPort.' },
          { text: 'New-NetFirewallRule -DisplayName "windows_exporter (TCP-In)" -Direction Outbound -Protocol TCP -RemotePort 9182 -RemoteAddress 10.0.10.25 -Action Allow', misconception: 'The scraper connects to win01, so the rule must be Inbound. Outbound rules cover connections win01 starts.' },
          { text: 'New-NetFirewallRule -DisplayName "windows_exporter (TCP-In)" -Direction Inbound -LocalPort 9182 -RemoteAddress 10.0.10.25 -Action Allow', misconception: 'Without -Protocol TCP the cmdlet refuses the port: ports are only valid when the protocol is TCP or UDP.' },
        ],
        explanation: 'Inbound, TCP, the service\'s port as LocalPort, the one client as RemoteAddress, Allow. The default inbound Block handles everyone else.',
      },
    ],
  },
  {
    id: 'windows-firewall-precedence',
    title: 'Predict the outcome when several rules and the defaults apply',
    why: 'Windows does not read rules top to bottom like nftables or pfSense. If you reason about order, you will build rule sets that block everyone or allow too much.',
    teach: `
For each new connection, Windows Defender Firewall collects **every** enabled rule of that direction that applies in the active profile and matches all its conditions. Then it decides by **action**, not by order:

1. Allow rules marked "override block rules" (authenticated bypass, IPsec only, rare).
2. **Block**: if any matching Block rule exists, the packet is dropped.
3. **Allow**: otherwise, if any matching Allow rule exists, the packet passes.
4. **Default action**: otherwise the profile's DefaultInboundAction (Block) or DefaultOutboundAction (Allow) applies.

Disabled rules are skipped entirely. When the rule was created, how specific it is, and where it appears in a list all make no difference.

Two more facts complete the picture:
- **State**: once a connection is allowed, its replies pass without a rule. With DefaultOutboundAction Block, the server still answers its clients; what breaks are the connections **it starts** (file shares, updates, syslog).
- **Loopback** traffic is not filtered, so a test on the server itself proves nothing.

The design that follows: an **allow list**. Leave the default inbound action on Block and write Allow rules scoped by RemoteAddress. Use a Block rule only for a narrow exception inside a wider Allow, never as a "block everyone else" catch-all, because it would also match the clients you allowed.

A dropped packet gets no answer, so the client sees a **timeout**. A **refused** connection means the packet passed the firewall and nothing listens.
`,
    example: {
      problem: 'win01 has two enabled rules for TCP 3389: A "Allow from 10.0.0.0/16" and B "Block from 10.0.99.0/24". Default inbound is Block. What happens to connections from 10.0.10.25, 10.0.99.5 and 192.168.5.5?',
      steps: [
        '10.0.10.25: inside 10.0.0.0/16, so A matches; not in 10.0.99.0/24, so B does not. No Block, one Allow: **allowed**.',
        '10.0.99.5: inside 10.0.0.0/16 (A matches) and inside 10.0.99.0/24 (B matches). A Block matches, and Block wins: **dropped**.',
        '192.168.5.5: neither rule matches. The default inbound action applies: **dropped**.',
        'The order in which A and B were created plays no part in any of the three results.',
      ],
      answer: '10.0.10.25 allowed; 10.0.99.5 dropped by the Block rule; 192.168.5.5 dropped by the default action.',
    },
    drills: [
      {
        id: 'windows-firewall-precedence-d1', kind: 'single', level: 'beginner', concepts: ['win.firewall'], learn: ['lesson/windows-firewall/skills', 'lesson/windows-firewall/internals'],
        prompt: 'Two enabled inbound rules: "Allow TCP 80 from Any" and "Block TCP 80 from 10.0.10.0/24". What happens to a connection from 10.0.10.25 to port 80?',
        options: [
          { text: 'Dropped: both rules match and Block wins', correct: true },
          { text: 'Allowed: the Allow rule covers everyone', misconception: 'When a Block rule also matches, the Allow does not count.' },
          { text: 'It depends on which rule was created first', misconception: 'Windows Defender Firewall has no rule order. Precedence is by action.' },
        ],
        explanation: 'Matching Block rules beat matching Allow rules. Everyone outside 10.0.10.0/24 still gets in through the Allow rule.',
      },
      {
        id: 'windows-firewall-precedence-d2', kind: 'single', level: 'intermediate', concepts: ['win.firewall', 'fw.stateful'], learn: ['lesson/windows-firewall/skills', 'lesson/windows-firewall/internals'],
        prompt: 'win01 is set to DefaultOutboundAction Block with no outbound rules. Which of these still works?',
        options: [
          { text: 'An RDP session from ws01 to win01', correct: true },
          { text: 'win01 downloading updates from an update server', misconception: 'win01 starts that connection, so with outbound Block and no rule it is dropped.' },
          { text: 'win01 sending syslog to log01', misconception: 'win01 starts that traffic, so it needs an outbound rule (UDP RemotePort 514 to 10.0.20.50).' },
          { text: 'win01 mapping a share on fs01', misconception: 'Outbound SMB to fs01 needs an outbound rule for TCP RemotePort 445.' },
        ],
        explanation: 'RDP is an inbound connection allowed by an inbound rule; its replies pass because the firewall is stateful. Only connections win01 starts hit the outbound default.',
      },
      {
        id: 'windows-firewall-precedence-d3', kind: 'single', level: 'intermediate', concepts: ['win.firewall'], learn: ['lesson/windows-firewall/skills', 'lesson/windows-firewall/internals'],
        prompt: 'To allow WinRM (5985) only from 10.0.10.0/24, a colleague creates "Allow TCP 5985 from 10.0.10.0/24" and "Block TCP 5985 from Any". Now nobody can connect. What is the correct set of rules?',
        options: [
          { text: 'Only the Allow rule: the default inbound Block already drops everyone else', correct: true },
          { text: 'Keep both, but create the Allow rule again so it comes after the Block', misconception: 'Order means nothing here. The Block matches 10.0.10.x too and always wins.' },
          { text: 'Keep both and set DefaultInboundAction to Allow', misconception: 'That would open every other port on the server, and the Block would still beat the Allow on 5985.' },
        ],
        explanation: 'A catch-all Block matches the allowed clients as well. On Windows, "only these" is an Allow rule plus the default action.',
      },
      {
        id: 'windows-firewall-precedence-d4', kind: 'single', level: 'advanced', concepts: ['win.firewall'], learn: ['lesson/windows-firewall/skills', 'lesson/windows-firewall/internals'],
        prompt: 'Inbound rules for TCP 445: (1) Allow from 10.0.0.0/8, enabled; (2) Block from 10.0.20.0/24, **disabled**; (3) Block from 10.0.20.60, enabled. What happens to a connection from 10.0.20.10?',
        options: [
          { text: 'Allowed: rule 2 is disabled and rule 3 does not match 10.0.20.10', correct: true },
          { text: 'Dropped by rule 2', misconception: 'Disabled rules are skipped entirely.' },
          { text: 'Dropped by rule 3', misconception: 'Rule 3 only matches the single address 10.0.20.60.' },
          { text: 'Dropped by the default action', misconception: 'Rule 1 matches (10.0.20.10 is in 10.0.0.0/8), so the default action is never reached.' },
        ],
        explanation: 'Only enabled, matching rules count. The one matching rule is the Allow, so the connection passes.',
      },
    ],
  },
  {
    id: 'windows-firewall-read-log',
    title: 'Read a pfirewall.log line and say what was dropped, and by which direction',
    why: 'The log shows the real source, port and direction of the packet that was dropped. It settles arguments about whether a rule "should" match.',
    teach: `
With \`LogBlocked True\` on a profile, every packet that profile drops goes to \`C:\\Windows\\System32\\LogFiles\\Firewall\\pfirewall.log\`. Logging is **per profile** and **off by default**: \`Set-NetFirewallProfile -All -LogBlocked True\` turns it on for all three.

The file's header names the fields (some recent Windows builds add a \`pid\` field after path, so read the header of your own file):
\`\`\`
#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path
\`\`\`

Read a line in this order:

1. **action**: DROP (or ALLOW, if LogAllowed is on).
2. **protocol**: TCP, UDP or ICMP.
3. **src-ip then dst-ip**: source first. The machine that wrote the log is one of the two.
4. **src-port then dst-port**: the destination port names the service the sender wanted.
5. **tcpflags**: S is a SYN, the first packet of a new connection.
6. For ICMP, **icmptype** and **icmpcode**: 8 0 is an echo request (ping).
7. **path**, after info: **RECEIVE** means the packet was arriving at this machine (look at the **inbound** rules); **SEND** means this machine was sending it (look at the **outbound** rules and DefaultOutboundAction).

Two things the log does not do: it doesn't show packets dropped **before** this machine (by a router or another firewall), and it isn't the Firewall event log, which records changes to rules and settings, not packets.
`,
    example: {
      problem: 'Monitoring from 10.0.10.40 can\'t reach WinRM on win01. win01\'s pfirewall.log shows:\n```\n2026-10-21 10:15:42 DROP TCP 10.0.10.40 10.0.20.30 50322 5985 52 S 2219405871 0 64240 - - - RECEIVE\n```\nWhat does it tell you?',
      steps: [
        'DROP TCP: a TCP packet was dropped.',
        'Source 10.0.10.40, destination 10.0.20.30 (win01), destination port 5985: the monitoring host trying to reach WinRM over HTTP.',
        'Flags S: a new connection, the packet rules decide on.',
        'Path RECEIVE: it was arriving at win01, so win01\'s **inbound** rules did not allow it. Check the 5985 rule\'s address filter: does its RemoteAddress include 10.0.10.40?',
      ],
      answer: 'win01 dropped an inbound new WinRM connection from 10.0.10.40. Look at the inbound rules for TCP 5985, starting with their RemoteAddress.',
    },
    drills: [
      {
        id: 'windows-firewall-read-log-d1', kind: 'text', level: 'beginner', concepts: ['win.firewall'], learn: ['lesson/windows-firewall/skills', 'lesson/windows-firewall/internals'],
        prompt: 'Which address tried to connect, according to this line from win01\'s pfirewall.log?',
        exhibit: '2026-10-21 11:02:17 DROP TCP 10.0.30.7 10.0.20.30 49822 3389 52 S 918273645 0 64240 - - - RECEIVE',
        accept: ['10.0.30.7'], placeholder: 'a.b.c.d',
        explanation: 'The fields after the protocol are src-ip then dst-ip. 10.0.30.7 sent a SYN to win01 (10.0.20.30) on port 3389, and win01 dropped it on arrival.',
      },
      {
        id: 'windows-firewall-read-log-d2', kind: 'single', level: 'beginner', concepts: ['win.firewall', 'net.icmp'], learn: ['lesson/windows-firewall/skills', 'lesson/windows-firewall/internals'],
        prompt: 'What was dropped here?',
        exhibit: '2026-10-21 11:05:40 DROP ICMP 10.0.10.25 10.0.20.30 - - 60 - - - - 8 0 - RECEIVE',
        options: [
          { text: 'A ping (echo request) from ws01 arriving at win01', correct: true },
          { text: 'A ping reply that win01 was sending to ws01', misconception: 'The source is 10.0.10.25 and the path is RECEIVE, so it was arriving at win01. Type 8 is a request; a reply is type 0.' },
          { text: 'A TCP connection to port 8', misconception: 'The protocol is ICMP, which has no ports. The 8 is in the icmptype field.' },
        ],
        explanation: 'icmptype 8, code 0 is an echo request. Allowing it takes an inbound rule with -Protocol ICMPv4 -IcmpType 8, scoped to the monitoring network.',
      },
      {
        id: 'windows-firewall-read-log-d3', kind: 'single', level: 'intermediate', concepts: ['win.firewall', 'fw.stateful'], learn: ['lesson/windows-firewall/skills', 'lesson/windows-firewall/troubleshoot'],
        prompt: 'log01 stopped receiving syslog from win01. win01\'s pfirewall.log shows the line below. Where do you look?',
        exhibit: '2026-10-21 11:20:03 DROP UDP 10.0.20.30 10.0.20.50 61022 514 146 - - - - - - - SEND',
        options: [
          { text: 'win01\'s DefaultOutboundAction and outbound rules: win01\'s own syslog message to log01 was dropped as it left', correct: true },
          { text: 'log01\'s firewall rules for UDP 514', misconception: 'This is win01\'s log, and SEND means win01 dropped the packet before it left. log01 never received it.' },
          { text: 'win01\'s inbound rules for UDP 514', misconception: 'win01 is the sender (src-ip 10.0.20.30). Inbound rules only cover packets arriving at win01.' },
        ],
        explanation: 'SEND plus win01 as the source means outbound filtering. With DefaultOutboundAction Block, add an outbound rule: UDP, RemotePort 514, RemoteAddress 10.0.20.50.',
      },
      {
        id: 'windows-firewall-read-log-d4', kind: 'text', level: 'intermediate', concepts: ['win.firewall'], learn: ['lesson/windows-firewall/skills', 'lesson/windows-firewall/internals'],
        prompt: 'Give the default full path of the Windows Defender Firewall packet log.',
        accept: ['C:\\Windows\\System32\\LogFiles\\Firewall\\pfirewall.log', '%SystemRoot%\\System32\\LogFiles\\Firewall\\pfirewall.log', '%windir%\\System32\\LogFiles\\Firewall\\pfirewall.log'], placeholder: 'path',
        explanation: 'pfirewall.log lives in %SystemRoot%\\System32\\LogFiles\\Firewall. Nothing is written there until LogBlocked or LogAllowed is turned on for a profile.',
      },
      {
        id: 'windows-firewall-read-log-d5', kind: 'single', level: 'advanced', concepts: ['win.firewall'], learn: ['lesson/windows-firewall/skills', 'lesson/windows-firewall/troubleshoot'],
        prompt: 'Clients time out on win01, yet pfirewall.log stays empty. `Get-NetFirewallProfile` shows LogBlocked True for Domain and False for Private and Public. win01 is in a workgroup. Why is the log empty?',
        options: [
          { text: 'Logging is per profile, and win01\'s active profile (Private) does not log drops', correct: true },
          { text: 'The packets are not being dropped by any firewall', misconception: 'The clients time out, so something drops them. The log is not on for the profile doing the dropping.' },
          { text: 'pfirewall.log only records allowed connections', misconception: 'LogBlocked records drops; LogAllowed records allowed connections.' },
        ],
        explanation: 'A workgroup machine is never in Domain, so the Domain setting has no effect. Turn on LogBlocked for Private (or -All), reproduce, and read the log.',
      },
    ],
  },
  {
    id: 'windows-firewall-policy-store',
    title: 'Find which rules and settings are in force when Group Policy is involved',
    why: 'In a domain, the local view of the firewall can be misleading: a correct local rule may be ignored, and a local setting may be overridden. You have to look at what is in force, and change it where it comes from.',
    teach: `
Firewall rules and settings live in **stores**. The \`-PolicyStore\` parameter of the NetSecurity cmdlets chooses which one you see:

| Store | What it holds |
|---|---|
| PersistentStore | The local rules and settings (the default for New-NetFirewallRule and the Get cmdlets) |
| RSOP | What Group Policy delivered to this machine (read-only here) |
| ActiveStore | What is **in force**: local merged with policy |
| "ad.corp.lab\\GPO name" | The contents of one GPO (edited on a DC or management host) |

Three rules explain most surprises:
- When policy and the local store set the same profile setting, **policy wins**.
- A GPO can set **AllowLocalFirewallRules False** ("Apply local firewall rules: No"). Then only rules from Group Policy are enforced and every local rule is ignored. The local view still shows those rules as enabled, and \`Get-NetFirewallProfile\` without a store shows the setting as NotConfigured.
- You can't change policy settings on the member. The RSOP store is read-only there, and a value you set in the local store is overridden by the policy.

The method:

1. \`Get-NetFirewallProfile -PolicyStore ActiveStore\`: the defaults, logging and AllowLocalFirewallRules actually in force.
2. \`Get-NetFirewallRule -PolicyStore RSOP\`: the rules that came from Group Policy.
3. \`gpresult /r\`: which GPO applies, so you know where to make the change.
4. Make the change **in the GPO**, for example \`New-NetFirewallRule -PolicyStore "ad.corp.lab\\Server Firewall" ...\`.
5. On the member, \`gpupdate /force\` (or wait for the next refresh, about every 90 minutes), then check the ActiveStore again.
`,
    example: {
      problem: 'win01 has been joined to ad.corp.lab and moved to OU=Servers. A local Allow rule for TCP 8080 is enabled and correct, but clients now time out on 8080 while RDP still works. Find the cause and the fix.',
      steps: [
        'The rule looks right locally, so check what is in force: `Get-NetFirewallProfile -Name Domain -PolicyStore ActiveStore | Format-List AllowLocalFirewallRules` shows **False**.',
        'So local rules are ignored. RDP works because the GPO itself contains an RDP rule: `Get-NetFirewallRule -PolicyStore RSOP` lists it, and nothing for 8080.',
        '`gpresult /r` shows the GPO "Server Firewall" applies to win01.',
        'On dc01, add the rule to the GPO: `New-NetFirewallRule -PolicyStore "ad.corp.lab\\Server Firewall" -DisplayName "Intranet app (TCP-In)" -Protocol TCP -LocalPort 8080 -RemoteAddress 10.0.10.0/24 -Action Allow -Profile Domain`.',
        'On win01, `gpupdate /force`, then test 8080 from a client.',
      ],
      answer: 'The GPO switches local rules off. The 8080 rule has to be in the GPO; after gpupdate it is in force.',
    },
    drills: [
      {
        id: 'windows-firewall-policy-store-d1', kind: 'text', level: 'beginner', concepts: ['ad.gpo'], learn: ['lesson/windows-firewall/skills', 'lesson/windows-firewall/deploy'],
        prompt: 'You added a rule to the GPO. Type the command you run on win01 to apply Group Policy now instead of waiting for the next refresh.',
        accept: ['gpupdate /force', /^gpupdate(\.exe)?\s+\/force$/i, /^gpupdate(\.exe)?\s+\/target:computer\s+\/force$/i, /^gpupdate(\.exe)?\s+\/force\s+\/target:computer$/i], placeholder: 'command',
        explanation: '`gpupdate /force` reapplies all policy settings at once. Without it, members pick up changes at startup or at the next background refresh.',
      },
      {
        id: 'windows-firewall-policy-store-d2', kind: 'text', level: 'intermediate', concepts: ['win.firewall', 'ad.gpo'], learn: ['lesson/windows-firewall/skills', 'lesson/windows-firewall/internals'],
        prompt: 'Which value of `-PolicyStore` shows the firewall settings and rules actually in force on this machine, local and policy merged?',
        accept: ['ActiveStore'], placeholder: 'store name',
        explanation: 'ActiveStore is the merged result. PersistentStore is local only; RSOP is what Group Policy delivered.',
      },
      {
        id: 'windows-firewall-policy-store-d3', kind: 'single', level: 'intermediate', concepts: ['win.firewall', 'ad.gpo'], learn: ['lesson/windows-firewall/skills', 'lesson/windows-firewall/troubleshoot'],
        prompt: 'On a domain member, LogBlocked for the Domain profile is set to False by a GPO. You need it True. What should you do?',
        options: [
          { text: 'Make the change in the GPO that configures the firewall (gpresult /r shows which), then run gpupdate /force on the member', correct: true },
          { text: 'Run Set-NetFirewallProfile -Profile Domain -LogBlocked True on the member', misconception: 'That writes the local store. Where policy and the local store set the same setting, policy wins, so the ActiveStore still shows False.' },
          { text: 'Edit HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall by hand', misconception: 'That key is written by Group Policy and is overwritten at the next refresh. Change the policy itself.' },
        ],
        explanation: 'RSOP is the read-only result of Group Policy on the member. Policy settings are changed in the GPO and delivered from there.',
      },
      {
        id: 'windows-firewall-policy-store-d4', kind: 'single', level: 'advanced', concepts: ['win.firewall', 'ad.gpo'], learn: ['lesson/windows-firewall/skills', 'lesson/windows-firewall/internals'],
        prompt: 'A GPO sets AllowLocalFirewallRules False on the Domain profile. On a member, `Get-NetFirewallProfile -Name Domain` (no -PolicyStore) shows AllowLocalFirewallRules **NotConfigured**. Are local rules enforced?',
        options: [
          { text: 'No: that command shows only the local store; the ActiveStore shows the GPO\'s False, which is in force', correct: true },
          { text: 'Yes: NotConfigured means local rules are merged', misconception: 'NotConfigured is the local store\'s own value. Policy overrides it, and only the ActiveStore shows the merged result.' },
          { text: 'Only for rules created after the GPO was linked', misconception: 'The setting ignores every local rule, whenever it was created.' },
        ],
        explanation: 'Without -PolicyStore the Get cmdlets read the local store. `Get-NetFirewallProfile -Name Domain -PolicyStore ActiveStore` shows AllowLocalFirewallRules False.',
      },
    ],
  },
];

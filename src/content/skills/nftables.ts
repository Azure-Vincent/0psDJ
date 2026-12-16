import type { Skill } from '../types';

// Core skills of the nftables lesson. Lab: ws01 10.0.10.25 (admin LAN 10.0.10.0/24), router rtr01,
// srv01 10.0.20.10 (Debian 12, nftables 1.0.6, /etc/nftables.conf), ns1 10.0.10.53.

// Accepted spellings of a rule typed after "nft add rule inet filter input" (answers are lower-cased
// and whitespace-collapsed before matching). Built by concatenation to keep the parts readable.
const PFX = '^(?:(?:sudo )?nft (?:add|insert) rule inet filter input )?';
const SRC_ADMIN = 'ip saddr (?:10\\.0\\.10\\.0/24|\\{ ?10\\.0\\.10\\.0/24 ?\\})';
const DPORT_443 = 'tcp dport (?:443|https|\\{ ?(?:443|https) ?\\})';
const ICMP_ECHO = '(?:(?:meta l4proto icmp|ip protocol icmp) )?icmp type (?:echo-request|\\{ ?echo-request ?\\})';
const END = '(?: counter)? accept$';

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'nftables-pick-chain',
    title: 'Pick the hook and chain that sees a packet',
    why: 'A correct rule in the wrong chain does nothing. Before you write or debug any rule you have to know which machine, and which of its chains, the packet actually passes through.',
    teach: `
Netfilter inspects packets at fixed points called **hooks**. A base chain attaches to one hook, so the hook decides which packets the chain ever sees. Three of them do the filtering:

| The packet is | Hook |
|---|---|
| arriving, and addressed to one of this machine's own addresses | **input** |
| arriving, and only passing through to somewhere else (the machine routes, \`net.ipv4.ip_forward=1\`) | **forward** |
| created by this machine | **output** |

To place a rule, answer two questions in order:

1. **Which machine am I on?** Each machine has its own ruleset. A rule on srv01 can't stop traffic that never reaches srv01.
2. **Is this packet for me, through me, or from me?** That picks input, forward or output. The routing decision makes the split between input and forward: a packet whose destination is one of this machine's addresses goes to input, anything else goes to forward.

For a connection across a router, follow the first packet hop by hop and write down one chain per machine: the client's **output**, each router's **forward**, the server's **input**. Each one can drop it.

Replies travel the other way: the server's output, the router's forward, the client's input. You rarely write rules for them because \`ct state established,related accept\` near the top of each chain admits them.
`,
    example: {
      problem: 'alice on ws01 (10.0.10.25) opens https://srv01 (10.0.20.10). rtr01 routes between the two networks. Which chains can drop the first packet (the SYN), and which see the reply?',
      steps: [
        'On ws01 the SYN is created locally, so it passes ws01\'s **output** chain.',
        'On rtr01 the destination 10.0.20.10 is not one of rtr01\'s addresses, so the routing decision sends it through **forward**.',
        'On srv01 the destination is srv01\'s own address, so it goes through **input**.',
        'The SYN-ACK is created by srv01 (its **output**), routed by rtr01 (**forward**) and delivered to ws01 (**input**). Established-state rules admit it at each step.',
      ],
      answer: 'The SYN can be dropped by ws01 output, rtr01 forward or srv01 input. The reply passes srv01 output, rtr01 forward and ws01 input.',
    },
    drills: [
      {
        id: 'nftables-pick-chain-d1', kind: 'text', level: 'beginner', concepts: ['fw.path'], learn: ['lesson/nftables/skills', 'lesson/nftables/internals'],
        prompt: 'ns1 (10.0.10.53) answers DNS queries from ws01. Which hook on ns1 do the queries pass through?',
        accept: ['input', 'the input hook', 'input chain'], placeholder: 'hook',
        explanation: 'The queries are addressed to ns1\'s own address, so after the routing decision they go to input.',
      },
      {
        id: 'nftables-pick-chain-d2', kind: 'single', level: 'beginner', concepts: ['fw.path'], learn: ['lesson/nftables/skills', 'lesson/nftables/internals'],
        prompt: 'An administrator logged in to rtr01 runs `ping 10.0.20.10` on rtr01 itself. Which of rtr01\'s chains sees the echo request?',
        options: [
          { text: 'output', correct: true },
          { text: 'forward', misconception: 'forward is for packets that arrive on one interface and are routed on. This packet is created by rtr01 itself.' },
          { text: 'input', misconception: 'input is for packets addressed to rtr01. The echo request is leaving rtr01; only the echo reply will come in through input.' },
        ],
        explanation: 'Locally generated packets pass output. Being a router does not change that: forward only sees traffic between other hosts.',
      },
      {
        id: 'nftables-pick-chain-d3', kind: 'multi', level: 'intermediate', concepts: ['fw.path'], learn: ['lesson/nftables/skills', 'lesson/nftables/internals'],
        prompt: 'ws01 opens SSH to srv01 through rtr01. Which chains could drop the SYN? Select all that apply.',
        options: [
          { text: 'ws01 output', correct: true },
          { text: 'rtr01 forward', correct: true },
          { text: 'srv01 input', correct: true },
          { text: 'rtr01 input', misconception: 'The SYN is addressed to srv01, not to rtr01, so rtr01 routes it through forward and never through input.' },
          { text: 'srv01 forward', misconception: 'srv01 is the destination. Packets for its own address go to input; forward is for traffic it routes on.' },
        ],
        explanation: 'One chain per machine on the path: the sender\'s output, every router\'s forward, the receiver\'s input.',
      },
      {
        id: 'nftables-pick-chain-d4', kind: 'single', level: 'advanced', concepts: ['fw.path', 'fw.stateful'], learn: ['lesson/nftables/skills', 'lesson/nftables/internals'],
        prompt: 'srv01 is a database server, not a router. Someone adds `tcp dport 3306 drop` to srv01\'s **forward** chain to protect MySQL from the guest network. Does it help?',
        options: [
          { text: 'No: connections to MySQL on srv01 are addressed to srv01 and pass input, so the rule never sees them', correct: true },
          { text: 'Yes: forward filters every packet that arrives from another network', misconception: 'forward is chosen by the destination, not by where the packet comes from. Packets for srv01\'s own address go to input.' },
          { text: 'Only if net.ipv4.ip_forward=1 is set on srv01', misconception: 'Turning forwarding on would make srv01 route other traffic; packets for its own address would still go to input.' },
        ],
        explanation: 'Put host protection in the input chain. The forward chain of a router (rtr01) could block guests from reaching srv01, but that is a different machine.',
      },
    ],
  },
  {
    id: 'nftables-evaluate-chain',
    title: 'Follow a packet through a chain to its verdict',
    why: 'Predicting what a chain does with a packet is how you review a ruleset, explain a block, and check a change before you load it.',
    teach: `
A base chain is read **top to bottom**, one rule at a time, for every packet that reaches its hook.

1. **Check every match expression in the rule.** All of them must match (they're combined with AND). A set in braces, such as \`{ 80, 443 }\`, matches if **any** element matches. A rule with no match expressions matches every packet.
2. **If the rule matches, run its statements.** \`counter\` and \`log\` are non-terminal: they do their job and evaluation carries on with the next rule. A **verdict** (\`accept\`, \`drop\`, \`reject\`) ends evaluation of the chain. \`jump name\` runs a regular chain and comes back if that chain gave no verdict.
3. **If the rule doesn't match**, go to the next one.
4. **If no rule gave a verdict**, the chain's **policy** applies.

Two habits make this fast and right:
- **Look at ct state first.** Most chains start with \`ct state established,related accept\`, so only the first packet of a connection (state new) is checked against the rest. Replies and later packets stop at rule 1.
- **Match the right field.** \`tcp dport\` is the destination port of **this** packet. For a reply coming back from a web server, the destination port is the client's high port, not 80.

Prefixes need care too: 10.0.10.0/23 covers 10.0.10.0 to 10.0.11.255, twice what a /24 would.
`,
    example: {
      problem: 'srv01\'s input chain is below. A new TCP SYN arrives from 10.0.30.7 to port 22. What happens?\n```\nchain input {\n\ttype filter hook input priority filter; policy drop;\n\tct state established,related accept\n\tiif "lo" accept\n\tip saddr 10.0.10.0/24 tcp dport 22 accept\n\ttcp dport { 80, 443 } accept\n\tlog prefix "nft-input-drop: " counter\n}\n```',
      steps: [
        'Rule 1: a SYN starts a new connection, so its state is new, not established or related. No match.',
        'Rule 2: the packet came in on eth0, not lo. No match.',
        'Rule 3: the port is 22, but 10.0.30.7 is not in 10.0.10.0/24 (third octet 30, not 10). Both conditions must match, so no match.',
        'Rule 4: port 22 is not in { 80, 443 }. No match.',
        'Rule 5 has no match expression, so it matches: it writes a kernel log line and counts the packet. Neither is a verdict, so evaluation continues.',
        'No rule is left, so the policy applies: **drop**. The client sees a timeout.',
      ],
      answer: 'The SYN is logged with the prefix "nft-input-drop: ", counted, and dropped by the policy.',
    },
    drills: [
      {
        id: 'nftables-evaluate-chain-d1', kind: 'single', level: 'beginner', concepts: ['fw.stateful'], learn: ['lesson/nftables/skills', 'lesson/nftables/internals'],
        prompt: 'Same input chain as the worked example. A new SYN arrives from 10.0.10.25 to port 22. Which rule decides?',
        exhibit: 'ct state established,related accept\niif "lo" accept\nip saddr 10.0.10.0/24 tcp dport 22 accept\ntcp dport { 80, 443 } accept\nlog prefix "nft-input-drop: " counter\n(policy drop)',
        options: [
          { text: 'Rule 3 accepts it', correct: true },
          { text: 'Rule 1 accepts it', misconception: 'A SYN opens a new connection; its state is new, so the established,related rule does not match.' },
          { text: 'It is logged by rule 5, then dropped by the policy', misconception: 'Rule 3 matches first (source in 10.0.10.0/24, port 22) and accept ends evaluation, so rule 5 is never reached.' },
        ],
        explanation: '10.0.10.25 is in 10.0.10.0/24 and the port is 22, so both conditions of rule 3 match and its accept is the verdict.',
      },
      {
        id: 'nftables-evaluate-chain-d2', kind: 'single', level: 'beginner', concepts: ['fw.stateful'], learn: ['lesson/nftables/skills', 'lesson/nftables/internals'],
        prompt: 'Same chain. A new SYN arrives from 203.0.113.9 (the Internet) to port 443. What happens?',
        exhibit: 'ct state established,related accept\niif "lo" accept\nip saddr 10.0.10.0/24 tcp dport 22 accept\ntcp dport { 80, 443 } accept\nlog prefix "nft-input-drop: " counter\n(policy drop)',
        options: [
          { text: 'Accepted by rule 4', correct: true },
          { text: 'Dropped: only 10.0.10.0/24 is allowed', misconception: 'The source restriction is part of rule 3 only. Rule 4 has no source condition, so it matches any address.' },
          { text: 'Logged and dropped', misconception: 'Rule 4 gives a verdict before the log rule is reached.' },
        ],
        explanation: 'Rule 4 only checks the destination port, and 443 is in its set. Web is open to everyone; SSH is limited to the admin LAN.',
      },
      {
        id: 'nftables-evaluate-chain-d3', kind: 'single', level: 'intermediate', concepts: ['fw.stateful'], learn: ['lesson/nftables/skills', 'lesson/nftables/internals'],
        prompt: 'Same chain. A new SYN arrives from 10.0.10.25 to port 3306. What happens?',
        exhibit: 'ct state established,related accept\niif "lo" accept\nip saddr 10.0.10.0/24 tcp dport 22 accept\ntcp dport { 80, 443 } accept\nlog prefix "nft-input-drop: " counter\n(policy drop)',
        options: [
          { text: 'Rule 5 logs and counts it, then the policy drops it', correct: true },
          { text: 'It is dropped silently with no log line', misconception: 'Rule 5 has no conditions, so every packet that reaches it is logged. log does not end evaluation, but it does write the line.' },
          { text: 'Rule 3 accepts it because the source is in the admin LAN', misconception: 'Rule 3 also requires port 22. Every condition must match.' },
          { text: 'Rule 5 drops it', misconception: 'log and counter are not verdicts. The drop comes from the chain\'s policy.' },
        ],
        explanation: 'Only the source matches rule 3, not the port; rule 4 does not match either. Rule 5 logs, then the policy drops.',
      },
      {
        id: 'nftables-evaluate-chain-d4', kind: 'single', level: 'intermediate', concepts: ['net.cidr', 'fw.stateful'], learn: ['lesson/nftables/skills', 'lesson/nftables/internals'],
        prompt: 'Rule 3 is changed to `ip saddr 10.0.10.0/23 tcp dport 22 accept`. Can a new SSH connection from 10.0.11.40 get in now?',
        options: [
          { text: 'Yes: 10.0.10.0/23 covers 10.0.10.0 to 10.0.11.255', correct: true },
          { text: 'No: the rule only covers 10.0.10.x', misconception: 'A /23 is two /24s: the block size is 512 addresses, so it spans third octets 10 and 11.' },
          { text: 'No: 10.0.10.0/23 is not a valid network', misconception: '10 is a multiple of 2, so 10.0.10.0 is a correct /23 network address.' },
        ],
        explanation: '/23 leaves 9 host bits, 512 addresses, which is two values of the third octet starting at an even number: 10 and 11. One bit shorter doubles the range.',
      },
      {
        id: 'nftables-evaluate-chain-d5', kind: 'single', level: 'advanced', concepts: ['fw.stateful'], learn: ['lesson/nftables/skills', 'lesson/nftables/internals'],
        prompt: 'srv01 runs `apt update`. A reply arrives from the mirror 151.101.2.132, source port 80, destination port 41862. Which rule of the same chain accepts it?',
        exhibit: 'ct state established,related accept\niif "lo" accept\nip saddr 10.0.10.0/24 tcp dport 22 accept\ntcp dport { 80, 443 } accept\nlog prefix "nft-input-drop: " counter\n(policy drop)',
        options: [
          { text: 'Rule 1: it belongs to a connection srv01 opened, so its state is established', correct: true },
          { text: 'Rule 4: it is HTTP traffic', misconception: 'tcp dport is this packet\'s destination port, 41862. Port 80 is its source port, which rule 4 does not look at.' },
          { text: 'None: it is dropped by the policy', misconception: 'Conntrack saw srv01\'s outgoing SYN, so the reply is established and rule 1 accepts it.' },
        ],
        explanation: 'Replies to connections the host itself opened are established. That is why the ct state rule must be first: without it, apt and DNS lookups break while inbound services still work.',
      },
    ],
  },
  {
    id: 'nftables-write-rule',
    title: 'Write a rule from a requirement and put it in the right place',
    why: 'Every firewall change starts as a sentence like "the monitoring host needs port 9100". Turning that sentence into a narrow rule, in a position where it takes effect, is the core of firewall work.',
    teach: `
Build the rule from left to right by answering three questions:

1. **From where?** \`ip saddr 10.0.10.40\` for one host, \`ip saddr 10.0.10.0/24\` for a network. Several sources go in a set: \`ip saddr { 10.0.10.0/24, 172.16.5.9 }\`. Leave it out only when the service really is for everyone.
2. **Which protocol and port?** \`tcp dport 9100\`, \`udp dport 123\`, or a set \`tcp dport { 80, 443 }\`. For a port used over both TCP and UDP, write \`meta l4proto { tcp, udp } th dport 53\`. Ping is \`icmp type echo-request\`.
3. **What to do?** Usually \`accept\`, because the chain's policy already drops the rest.

Two mistakes to avoid when combining conditions:
- Two \`ip saddr\` expressions in one rule mean AND: a packet can't come from two addresses at once, so the rule never matches. Use a set.
- \`sport\` is the sender's port. For a service on this host you want \`dport\`.

Then decide **where** it goes, because the first verdict wins:
- A narrow drop or reject must sit **above** a broader accept, or it never matches.
- \`nft add rule inet filter input ...\` **appends** at the end. \`nft insert rule ...\` puts the rule at the top, and \`position HANDLE\` places it next to a rule whose handle you read with \`nft -a list chain inet filter input\`.
- A runtime rule is lost at reboot, so also write it into /etc/nftables.conf at the same place.
`,
    example: {
      problem: 'The monitoring host 10.0.10.40 must scrape node_exporter on srv01 (TCP 9100), and nobody else may. srv01\'s input chain ends with `log prefix "nft-input-drop: " counter` and has policy drop. Write the rule and say where it goes.',
      steps: [
        'From where: one host, so `ip saddr 10.0.10.40`.',
        'Protocol and port: `tcp dport 9100`.',
        'Verdict: `accept`. Everyone else already falls through to the policy drop.',
        'Rule: `ip saddr 10.0.10.40 tcp dport 9100 accept`.',
        'Placement: if you append it with `nft add rule`, it lands after the log rule. It still works (log is not a verdict), but every scrape would first be logged as "nft-input-drop", which is misleading. Put it above the log rule: in /etc/nftables.conf, or at runtime with `position` and the log rule\'s handle.',
      ],
      answer: '`ip saddr 10.0.10.40 tcp dport 9100 accept`, placed above the final log rule (and saved in /etc/nftables.conf).',
    },
    drills: [
      {
        id: 'nftables-write-rule-d1', kind: 'text', level: 'beginner', concepts: ['fw.stateful', 'net.cidr'], learn: ['lesson/nftables/skills', 'lesson/nftables/config'],
        prompt: 'Write the rule (as you would type it after `nft add rule inet filter input`) that accepts HTTPS (TCP 443) from the admin LAN 10.0.10.0/24 only.',
        accept: ['ip saddr 10.0.10.0/24 tcp dport 443 accept', new RegExp(PFX + '(?:' + SRC_ADMIN + ' ' + DPORT_443 + '|' + DPORT_443 + ' ' + SRC_ADMIN + ')' + END)], placeholder: 'nft rule',
        explanation: 'Source, then protocol and port, then the verdict: `ip saddr 10.0.10.0/24 tcp dport 443 accept`. The order of the two match expressions does not matter.',
      },
      {
        id: 'nftables-write-rule-d2', kind: 'text', level: 'intermediate', concepts: ['fw.stateful', 'net.icmp'], learn: ['lesson/nftables/skills', 'lesson/nftables/config'],
        prompt: 'Write the rule that lets the admin LAN 10.0.10.0/24 ping srv01 (ICMP echo request), and nothing else from ICMP.',
        accept: ['ip saddr 10.0.10.0/24 icmp type echo-request accept', new RegExp(PFX + '(?:' + SRC_ADMIN + ' ' + ICMP_ECHO + '|' + ICMP_ECHO + ' ' + SRC_ADMIN + ')' + END)], placeholder: 'nft rule',
        explanation: '`icmp type echo-request` matches pings. Replies to srv01\'s own pings and ICMP errors for allowed flows are already admitted by the established,related rule.',
      },
      {
        id: 'nftables-write-rule-d3', kind: 'single', level: 'intermediate', concepts: ['fw.stateful'], learn: ['lesson/nftables/skills', 'lesson/nftables/internals'],
        prompt: 'srv01\'s input chain contains `tcp dport 22 accept`. You run `nft add rule inet filter input ip saddr 10.0.50.0/24 tcp dport 22 drop` to keep a contractor network out. A contractor at 10.0.50.8 can still log in. Why?',
        options: [
          { text: '"add" appended the drop at the end, below the broad accept, which matches first', correct: true },
          { text: 'drop rules only take effect after systemctl reload nftables', misconception: 'nft add rule changes the running ruleset at once. The problem is the position.' },
          { text: 'The contractor\'s session was already established before the rule was added', misconception: 'That would explain one old session, but new logins also succeed, which only the rule order explains.' },
          { text: '10.0.50.8 is not in 10.0.50.0/24', misconception: '10.0.50.0/24 covers 10.0.50.0 to 10.0.50.255, so it is.' },
        ],
        explanation: 'The first verdict wins. Use `nft insert rule ...` (top of the chain) or `position` with the accept rule\'s handle so the narrow drop sits above the broad accept.',
      },
      {
        id: 'nftables-write-rule-d4', kind: 'single', level: 'advanced', concepts: ['fw.stateful', 'net.cidr'], learn: ['lesson/nftables/skills', 'lesson/nftables/internals'],
        prompt: 'node_exporter (TCP 9100) on srv01 must be reachable from the monitoring network 10.0.10.0/24 and from the host 172.16.5.9, and from nowhere else. Which rule does that?',
        options: [
          { text: 'ip saddr { 10.0.10.0/24, 172.16.5.9 } tcp dport 9100 accept', correct: true },
          { text: 'ip saddr 10.0.10.0/24 ip saddr 172.16.5.9 tcp dport 9100 accept', misconception: 'Two expressions in one rule are ANDed: no packet comes from both places, so the rule never matches. A set means "any of".' },
          { text: 'ip saddr { 10.0.10.0/24, 172.16.5.9 } tcp sport 9100 accept', misconception: 'sport is the client\'s source port, a random high number. The service port is the destination port.' },
          { text: 'tcp dport 9100 accept', misconception: 'Without a source condition, every address can reach the port.' },
        ],
        explanation: 'A set in braces matches if any element matches, so one rule covers both sources while keeping everyone else out.',
      },
    ],
  },
  {
    id: 'nftables-find-drop',
    title: 'Find which filter and which rule acted on a connection',
    why: 'Knowing that "something blocks it" is not enough to fix it safely. You need the machine and the rule, so you change one thing instead of opening the firewall wider.',
    teach: `
Work from the symptom inwards.

1. **Classify what the client saw.** Each verdict produces its own symptom:
   - drop (or policy drop): nothing comes back, so the client **times out**.
   - \`reject with tcp reset\`: an RST comes back, so the client says **Connection refused**, at once. A closed port looks exactly the same. A plain \`reject\` on a TCP rule also gives **Connection refused** at once.
   - \`reject with icmpx type admin-prohibited\`: an ICMP error comes back, and the client says **No route to host**, even though routing is fine.
2. **Find how far the packet gets.** Run \`tcpdump -ni eth0 tcp port 80\` on the destination while you test. Nothing arrives: the drop is before it, in a router's forward chain or the client's output chain. SYNs arrive but nothing goes back: the destination's input chain drops them (or it can't route the reply). An RST goes back: nothing listens, or a reject rule answered.
3. **Find the rule.** On the machine that drops, run \`nft -a list ruleset\`, repeat the test, and list again. The rule whose counter went up is the one that acted. Remember that the first matching verdict ends evaluation, so later rules don't count.
4. **Or log it.** Add \`log prefix "..."\` to a suspicious rule and read the kernel log with \`journalctl -k\`. Each line shows IN=, SRC=, DST=, PROTO= and DPT=.

Fix the one rule you found, in /etc/nftables.conf, and test both what must work and what must stay blocked.
`,
    example: {
      problem: 'From ws01, `curl http://srv01/` times out. On srv01, `tcpdump -ni eth0 tcp port 80` shows `IP 10.0.10.25.51514 > 10.0.20.10.80: Flags [S]` three times and nothing sent back. Where is the drop, and how do you find the rule?',
      steps: [
        'A timeout means nothing came back, so a drop somewhere (not a reject, not a closed port).',
        'The SYNs reach srv01, so rtr01 and ws01 let them through. The drop is on srv01 itself.',
        'Nothing leaves srv01 in reply, so either its input chain drops the SYNs or it cannot route a reply. `ip route get 10.0.10.25` on srv01 shows a route via the gateway, so the input chain is left.',
        'Run `nft -a list ruleset`, repeat the curl, and list again. The counter on the final `log prefix "nft-input-drop: " counter` rule went up by 3, so no accept rule matched and the policy dropped them.',
      ],
      answer: 'srv01\'s input chain drops them by policy: no rule accepts TCP 80. Add a rule for port 80 above the log rule.',
    },
    drills: [
      {
        id: 'nftables-find-drop-d1', kind: 'text', level: 'beginner', concepts: ['net.icmp', 'fw.stateful'], learn: ['lesson/nftables/skills', 'lesson/nftables/internals'],
        prompt: 'srv01 has the rule `tcp dport 5432 reject with icmpx type admin-prohibited`. What error does `nc -zv srv01 5432` on ws01 report? (Give the error text.)',
        accept: ['No route to host', 'no route to host (ehostunreach)', 'ehostunreach'], placeholder: 'error message',
        explanation: 'Admin-prohibited is ICMP type 3 code 13. The client\'s kernel reports it as EHOSTUNREACH, "No route to host", which misleadingly points at routing.',
      },
      {
        id: 'nftables-find-drop-d2', kind: 'single', level: 'intermediate', concepts: ['tcp.handshake', 'svc.listening'], learn: ['lesson/nftables/skills', 'lesson/nftables/troubleshoot'],
        prompt: 'During a test from ws01, tcpdump on srv01 shows the two lines below. What do they tell you?',
        exhibit: 'IP 10.0.10.25.51514 > 10.0.20.10.8080: Flags [S], seq 3912442117, win 64240, length 0\nIP 10.0.20.10.8080 > 10.0.10.25.51514: Flags [R.], seq 0, ack 3912442118, win 0, length 0',
        options: [
          { text: 'srv01 answered with a reset: nothing listens on 8080, or a rule rejects with tcp reset. ws01 sees "Connection refused"', correct: true },
          { text: 'A drop rule on srv01 blocks port 8080', misconception: 'A drop sends nothing. Here srv01 sends an RST back.' },
          { text: 'rtr01\'s forward chain blocks the connection', misconception: 'The SYN reached srv01 and srv01 itself replied, so the path through rtr01 works.' },
        ],
        explanation: 'Flags [R.] is a reset. Next check `ss -tlnp` on srv01; if something listens on 8080, look for a reject rule whose counter moves.',
      },
      {
        id: 'nftables-find-drop-d3', kind: 'text', level: 'intermediate', concepts: ['fw.stateful'], learn: ['lesson/nftables/skills', 'lesson/nftables/deploy'],
        prompt: 'You added `log prefix "nft-input-drop: "` to a rule. Type the journalctl command that shows only kernel messages, where those log lines appear.',
        accept: ['journalctl -k', /^(sudo\s+)?journalctl\s+(-k|--dmesg)$/], placeholder: 'command',
        explanation: 'nftables log statements write to the kernel log. `journalctl -k` shows it; add `-g nft-input-drop` to search for the prefix.',
      },
      {
        id: 'nftables-find-drop-d4', kind: 'single', level: 'advanced', concepts: ['fw.stateful', 'net.cidr'], learn: ['lesson/nftables/skills', 'lesson/nftables/troubleshoot'],
        prompt: 'A client at 10.0.30.7 times out connecting to MySQL (3306) on srv01. You list srv01\'s input rules before and after one test. Which rule dropped the connection?',
        exhibit: 'BEFORE\nip saddr 10.0.10.0/24 tcp dport 22 counter packets 40 bytes 2400 accept # handle 4\nip saddr 10.0.0.0/16 tcp dport 3306 counter packets 0 bytes 0 drop # handle 5\ntcp dport 3306 counter packets 2 bytes 120 accept # handle 6\ncounter packets 31 bytes 1860 # handle 7\n\nAFTER\nip saddr 10.0.10.0/24 tcp dport 22 counter packets 40 bytes 2400 accept # handle 4\nip saddr 10.0.0.0/16 tcp dport 3306 counter packets 3 bytes 180 drop # handle 5\ntcp dport 3306 counter packets 2 bytes 120 accept # handle 6\ncounter packets 31 bytes 1860 # handle 7',
        options: [
          { text: 'Handle 5: its counter rose from 0 to 3 (10.0.30.7 is inside 10.0.0.0/16)', correct: true },
          { text: 'Handle 6', misconception: 'Its counter did not move. Handle 5 matched first, and its drop ended evaluation before handle 6.' },
          { text: 'The chain policy', misconception: 'The packets never reached the end of the chain: handle 7, which counts everything that gets that far, did not move.' },
          { text: 'Handle 4', misconception: 'Handle 4 is for port 22, and its counter is unchanged.' },
        ],
        explanation: 'Three SYNs (the first and two retransmissions) hit handle 5. Its source 10.0.0.0/16 is far wider than intended, which is a typical prefix mistake.',
      },
    ],
  },
  {
    id: 'nftables-persist-safely',
    title: 'Make a rule permanent and apply the file without locking yourself out',
    why: 'A firewall that works now but not after a reboot, or a reload that cuts your own SSH session, turns a small change into an outage.',
    teach: `
There are two copies of a ruleset: the one **in the kernel**, which filters packets now, and the one **in /etc/nftables.conf**, which nftables.service loads at boot.

- \`nft add rule ...\` changes only the kernel copy. It works at once and is gone at the next reboot.
- The file is loaded at boot only if the service is enabled: \`systemctl enable nftables\`.
- The file should start with \`flush ruleset\`. Loading it then **replaces** what's in the kernel instead of adding duplicate tables and keeping stale rules.

To change it safely, especially over SSH:

1. **Edit the file**, placing the rule where it should be in the order.
2. **Check it without applying it**: \`nft -c -f /etc/nftables.conf\`. A syntax error is reported with the line, and nothing changes.
3. **Arrange a way back** if you're remote: \`systemd-run --on-active=120 --unit=fw-rollback nft flush ruleset\` will remove all rules in two minutes unless you cancel it.
4. **Apply** with \`systemctl reload nftables\`. It runs \`nft -f\` as one transaction: if the file fails, the running rules stay as they were. \`restart\` is riskier: it first flushes the ruleset, so a broken file leaves you with no firewall.
5. **Test with a new connection.** Your existing SSH session survives because of the established rule, so it proves nothing.
6. **Cancel the rollback** (\`systemctl stop fw-rollback.timer\`) and check the counters with \`nft list ruleset\`.
`,
    example: {
      problem: 'Yesterday you ran `nft add rule inet filter input ip saddr 10.0.10.40 tcp dport 9100 accept` on srv01. After this morning\'s reboot, monitoring fails again. What happened, and how do you fix it for good?',
      steps: [
        '`nft add rule` changed only the running ruleset. At boot, nftables.service loaded /etc/nftables.conf, which never contained the rule.',
        'Add the rule to /etc/nftables.conf in the input chain, above the final log rule.',
        'Run `nft -c -f /etc/nftables.conf`: no output means the file is valid.',
        'Apply it with `systemctl reload nftables`, then test from 10.0.10.40 and check that the rule\'s counter goes up.',
      ],
      answer: 'The rule existed only in the kernel. Put it in /etc/nftables.conf, check with `nft -c -f`, and apply with `systemctl reload nftables`.',
    },
    drills: [
      {
        id: 'nftables-persist-safely-d1', kind: 'text', level: 'beginner', concepts: ['fw.persistence'], learn: ['lesson/nftables/skills', 'lesson/nftables/internals'],
        prompt: 'Type the command that checks /etc/nftables.conf for errors without loading anything into the kernel.',
        accept: ['nft -c -f /etc/nftables.conf', /^(sudo\s+)?nft\s+(-c\s+-f|-cf|-c\s+--file|--check\s+(-f|--file))\s+\/etc\/nftables\.conf$/], placeholder: 'command',
        explanation: '-c (--check) parses and validates the file and loads nothing. With -f it reads the file you name.',
      },
      {
        id: 'nftables-persist-safely-d2', kind: 'single', level: 'intermediate', concepts: ['fw.persistence', 'svc.systemd'], learn: ['lesson/nftables/skills', 'lesson/nftables/deploy'],
        prompt: 'After a reboot, `nft list ruleset` on srv01 prints nothing at all, although /etc/nftables.conf is complete and valid. What is the most likely cause?',
        options: [
          { text: 'nftables.service is not enabled, so nothing loaded the file at boot', correct: true },
          { text: 'The file lacks flush ruleset at the top', misconception: 'flush ruleset only affects what happens when the file is loaded. Here the file was not loaded at all.' },
          { text: 'The kernel does not support nftables', misconception: 'Debian 12\'s kernel supports it, and the ruleset worked before the reboot when it was loaded by hand.' },
        ],
        explanation: '`systemctl enable nftables` makes the service load /etc/nftables.conf at every boot. `systemctl is-enabled nftables` shows the current state.',
      },
      {
        id: 'nftables-persist-safely-d3', kind: 'single', level: 'intermediate', concepts: ['fw.persistence'], learn: ['lesson/nftables/skills', 'lesson/nftables/config'],
        prompt: 'Why should /etc/nftables.conf begin with `flush ruleset`?',
        options: [
          { text: 'So that loading the file replaces the running ruleset instead of adding duplicate tables and keeping stale rules', correct: true },
          { text: 'So that the rules are saved permanently', misconception: 'Rules are permanent because they are in the file and the service loads it at boot. flush ruleset deletes; it does not save.' },
          { text: 'Because nft refuses to load a file without it', misconception: 'A file without it loads fine. That is the problem: it adds to what is already there.' },
        ],
        explanation: 'The flush and the new rules are applied in the same transaction, so there is no moment without a firewall, and nothing old survives the reload.',
      },
      {
        id: 'nftables-persist-safely-d4', kind: 'order', level: 'advanced', concepts: ['fw.persistence', 'ops.recovery'], learn: ['lesson/nftables/skills', 'lesson/nftables/deploy'],
        prompt: 'You are changing srv01\'s firewall over SSH. Put the steps in a safe order.',
        items: [
          'Edit /etc/nftables.conf',
          'Check it with nft -c -f /etc/nftables.conf',
          'Right before applying, schedule a two-minute rollback with systemd-run',
          'Apply the file',
          'Open a new SSH session to prove access still works',
          'Cancel the rollback timer',
        ],
        explanation: 'Check before you apply, arm the rollback before the risky step, test with a new connection (the old one survives by state), and cancel the rollback only once access is proven.',
      },
    ],
  },
];

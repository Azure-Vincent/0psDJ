// Primers for the service and operations lessons: SSH, firewalls (nftables,
// pfSense), systemd, network configuration and safe recovery. Plain language,
// each idea with an example from the lab.

import type { Primer } from '../types';

export const SSH_PRIMER: Primer = {
  oneLiner: '**SSH** gives you an encrypted remote shell on another machine. Things happen in a fixed order: your client first checks that it reached the right server (that\'s the **host key**), then you prove who you are, usually with a **key pair** instead of a password, and finally the server decides whether you may log in.',
  analogy: `
Think of walking into an office building. Before anything else, you check you're at the right building: the nameplate has to match the one you noted on your first visit (that's the **host key**, kept in known_hosts). Only then does the guard look at your badge (your key or password) and compare it with the list of people who are allowed in (authorized_keys, AllowUsers).

What about a key pair? Picture a padlock and its key. You hand a copy of the open padlock (the **public key**) to every server you use, and only your private key can open those padlocks. If you lose a copy of the padlock, no harm is done. If you lose the private key, that's a different story.`,
  ideas: [
    {
      title: 'A connection goes through layers, one after another',
      explain: 'An SSH connection is built up in steps: name resolution → TCP to port 22 → version exchange and key exchange (this is where encryption starts) → the **host key** check → **user authentication** → authorisation → your shell. Why does that matter to you? Each layer has its own error message, so the message you get tells you where to look.',
      example: 'Here\'s how to read the common ones. "Could not resolve hostname" is DNS. "Connection refused" means nothing is listening on port 22. "Host key verification failed" means the server\'s identity changed. "Permission denied (publickey)" is an authentication problem.',
    },
    {
      title: 'Host keys are what protect you from impostors',
      explain: 'The first time you connect, ssh shows you the server\'s key fingerprint and stores it in ~/.ssh/known_hosts. From then on, if the server presents a different key, you get a loud warning. There are two possible explanations: maybe the server was reinstalled, or maybe someone is sitting in the middle of your connection.',
      example: 'Say srv01 is reinstalled and gets new host keys. The next time alice runs `ssh srv01`, it refuses with "REMOTE HOST IDENTIFICATION HAS CHANGED". She confirms with the admin that the reinstall really happened, and only then removes the old entry: `ssh-keygen -R srv01.corp.lab`.',
    },
    {
      title: 'Logging in with a key: authorized_keys',
      explain: 'You create a key pair with `ssh-keygen`. The public half then goes into ~/.ssh/authorized_keys on the server, and `ssh-copy-id` does that for you. There\'s one condition to know about: sshd only accepts the key if the home directory, ~/.ssh and the file itself are not writable by others.',
      example: 'Here\'s alice on ws01 logging in to srv01 without a password:\n```\n$ ssh -o BatchMode=yes alice@srv01.corp.lab hostname\nsrv01\n```\nThe command ran and printed the hostname with no password prompt, so the key was accepted. If ~/.ssh on srv01 were group-writable, sshd would ignore the key and ask for a password instead (or refuse).',
    },
    {
      title: 'sshd_config decides what is allowed',
      explain: 'On the server, /etc/ssh/sshd_config sets the port, `PasswordAuthentication`, `PermitRootLogin` and `AllowUsers`/`AllowGroups`. Always test the file with `sshd -t` before you reload. Why? A syntax error stops sshd from restarting.',
      example: 'Let\'s harden srv01. Set `PasswordAuthentication no` and `PermitRootLogin no`, then run `sshd -t && systemctl reload ssh`. Your existing sessions stay open through the reload, so you can fix a mistake before you log out.',
    },
  ],
  walkthrough: {
    title: 'What happens when alice runs "ssh srv01"',
    steps: [
      { label: 'Resolve the name and connect', detail: 'The short name srv01 becomes srv01.corp.lab (that\'s the search domain at work), which resolves to 10.0.20.10. Then comes the TCP handshake to port 22.' },
      { label: 'Versions and key exchange', detail: 'Both sides send their "SSH-2.0-OpenSSH_9.2" banners, agree on which algorithms to use and create session keys. From this point on, everything is encrypted.' },
      { label: 'The host key check', detail: 'srv01 proves that it holds its host key, and ssh compares that key with the line for srv01.corp.lab in ~/.ssh/known_hosts. They match, so we continue.' },
      { label: 'User authentication', detail: 'ssh offers alice\'s public key. sshd finds it in /home/alice/.ssh/authorized_keys and asks for a signature, which only her private key can produce.' },
      { label: 'The session', detail: 'sshd checks that the account is allowed in (AllowUsers, and the shell exists), PAM opens the session, and alice gets her shell. The log on srv01 records the login.', show: 'sshd[427]: Accepted publickey for alice from 10.0.10.25 port 53862 ssh2: ED25519 SHA256:...' },
    ],
  },
  misconceptions: [
    { myth: '"Permission denied" means my password is wrong.', truth: 'What it means is that none of the methods you offered was accepted. The list in parentheses shows what the server allows, and the server log (`journalctl -u ssh`) tells you why, e.g. bad permissions on authorized_keys or a user who isn\'t in AllowUsers.' },
    { myth: 'I can always get past the host key warning by deleting known_hosts.', truth: 'Delete the entry only after you\'ve confirmed that the server really changed. If you skip that step, you may be logging in to an impostor.' },
    { myth: 'If I restart sshd, everybody gets kicked out.', truth: 'Existing sessions are separate processes, so they survive a reload or a restart. A config error is another matter: it can stop new logins, so test with `sshd -t` first.' },
  ],
  checks: [
    { q: 'Which file on the server lists the public keys that are allowed to log in as alice?', a: 'It\'s /home/alice/.ssh/authorized_keys' },
    { q: 'ssh tells you "Connection refused". Which layer failed?', a: 'The TCP layer: the server answered, but nothing listens on that port (sshd is stopped, or it\'s on another port).' },
    { q: 'Which command validates sshd_config before you reload?', a: 'That\'s `sshd -t`' },
    { q: 'Why does ssh complain when a server\'s host key changes?', a: 'Because it can\'t tell a reinstalled server apart from an impostor who is intercepting the connection.' },
  ],
};

export const NFTABLES_PRIMER: Primer = {
  oneLiner: 'A Linux firewall (**nftables**) checks every packet against ordered rules. Those rules sit in **chains**, and each chain is attached to a point in the kernel. The first rule that makes a decision wins, the chain\'s **policy** applies if no rule does, and connection tracking lets replies through automatically.',
  analogy: `
Picture the security checkpoints in a building. **input** is the checkpoint at the front door (traffic for this machine). **forward** is a checkpoint in a corridor that people only walk through (traffic routed through this machine). **output** is the exit (traffic this machine starts).

Each checkpoint has a list of rules that's read from top to bottom, plus a default for anyone the list doesn't cover: "nobody else gets in" (**policy drop**). And when a visitor's badge is stamped at entry, they can leave and come back during the visit without being checked again (**ct state established**).`,
  ideas: [
    {
      title: 'Tables, chains, hooks and policies',
      explain: 'Rules live in **chains**, and chains live inside **tables**. A base chain is attached to a **hook** (input, forward, output, prerouting or postrouting). It also has a **policy**, which is what gets used when no rule decides.',
      example: 'Here\'s srv01\'s ruleset, as printed by `nft list ruleset`. Notice the hook and the policy on the first line of the chain, then the rules in order:\n```\nchain input {\n  type filter hook input priority filter; policy drop;\n  ct state established,related accept\n  iif "lo" accept\n  meta l4proto icmp accept\n  tcp dport 22 accept\n  tcp dport { 80, 443 } accept\n}\n```',
    },
    {
      title: 'Rules are read in order, and the first verdict wins',
      explain: '`accept`, `drop` and `reject` are verdicts: each one ends the evaluation for that packet. So the order matters. If you put a broad rule above a narrow one, the narrow one never gets to decide anything, and it\'s useless.',
      example: 'Suppose `tcp dport 22 drop` were inserted above `tcp dport 22 accept`. SSH would be blocked, because the drop matches first. To see rule handles and positions, use `nft -a list chain inet filter input`.',
    },
    {
      title: 'Stateful filtering: allow the start, and the replies follow',
      explain: 'Connection tracking remembers the connections you\'ve allowed. The rule `ct state established,related accept` then lets their replies through, along with related ICMP errors. That\'s why you only write rules for the **first** packet of a connection.',
      example: 'srv01 starts an `apt update` to the Internet, which is fine because output is allowed. The answers come back in **input**, where no rule mentions port 80 from outside. They pass anyway. Why? They belong to a connection that\'s already "established".',
    },
    {
      title: 'Drop versus reject, and making rules persistent',
      explain: '**drop** discards the packet silently, so clients wait until they time out. **reject** answers with an error, so clients see "refused" or "no route to host" at once. There\'s a second thing to know: rules you type with `nft add` live only in memory. To survive a reboot, they have to be saved in /etc/nftables.conf, and the service has to be enabled.',
      example: 'If you open port 8080 with `nft add rule inet filter input tcp dport 8080 accept`, it works until the next reboot. To make it permanent, add the line to /etc/nftables.conf and run `systemctl enable nftables`.',
    },
  ],
  walkthrough: {
    title: 'Following a web request to srv01 through its firewall',
    steps: [
      { label: 'The SYN arrives on eth0', detail: 'It comes from ws01: 10.0.10.25 → 10.0.20.10:443. The packet is addressed to this machine, so it goes through the **input** chain.' },
      { label: 'Rule 1: is it established?', detail: 'No. This is a new connection, so we carry on down the list.' },
      { label: 'Rules 2–5', detail: 'It isn\'t loopback, it isn\'t ICMP and it isn\'t port 22. We carry on.' },
      { label: 'tcp dport { 80, 443 } accept', detail: 'This one matches, so the packet is accepted. conntrack creates an entry for the connection.' },
      { label: 'Every later packet', detail: 'These match rule 1 (established) and are accepted immediately. What about a packet to port 25? It would match nothing and hit **policy drop**, so the client times out.' },
    ],
  },
  misconceptions: [
    { myth: 'I need to write rules for the replies too.', truth: 'You don\'t. With `ct state established,related accept` in place, the replies of allowed connections pass automatically.' },
    { myth: 'If `nft list ruleset` shows my rule, it will still be there after a reboot.', truth: 'Only if the rule is in /etc/nftables.conf and the nftables service is enabled. Changes made at runtime are lost.' },
    { myth: 'Policy drop on input also blocks the traffic that is routed through a router.', truth: 'Routed traffic goes through the **forward** chain. The input chain only sees packets addressed to the machine itself.' },
  ],
  checks: [
    { q: 'Which chain sees the packets that rtr01 routes from ws01 to srv01?', a: 'The forward chain on rtr01.' },
    { q: 'A port is blocked by "policy drop". What does the client see?', a: 'A timeout, because no answer comes back.' },
    { q: 'What does `ct state established,related accept` save you from writing?', a: 'Rules for reply traffic and for related ICMP errors.' },
    { q: 'How do you make an nftables change permanent on Debian?', a: 'Put it in /etc/nftables.conf (you can check the file with `nft -c -f`), and make sure the nftables service is enabled.' },
  ],
};

export const PFSENSE_PRIMER: Primer = {
  oneLiner: '**pfSense** is a firewall appliance. You configure interfaces, rules and NAT in a web interface, and it saves everything in one file (**config.xml**). It then turns that file into **pf** rules, which filter traffic as it **enters** each interface, and the first match wins.',
  analogy: `
Picture a gatehouse with one guard per gate (WAN, LAN, DMZ). Each guard has their own list, and only checks people **coming in through their gate**. Someone who leaves through a gate isn't checked again there. The first rule on the list that matches is the one that decides. Anyone who isn't explicitly allowed is turned away and noted in the log book (that's the **default deny**).

The web interface is the office where you edit the lists. Your edits are only drafts until you press **Apply Changes**, and that's the moment the new lists are handed to the guards.`,
  ideas: [
    {
      title: 'Rules belong to the interface where the traffic enters',
      explain: 'A rule on the DMZ tab controls what the DMZ machines may open. A rule on WAN controls what the Internet may open. You don\'t write rules for the replies: they pass automatically, because the firewall keeps state.',
      example: 'Say you want to stop dmz01 from reaching the inside. The block goes on the **DMZ** tab ("DMZ net → INTERNAL_NETS"), not on LAN. Can the office still reach dmz01? Yes. That connection starts on LAN, and the replies that leave through the DMZ belong to its state.',
    },
    {
      title: 'Order matters: the first match wins',
      explain: 'Put the narrow exceptions first, then the block, then the broad pass. Anything that isn\'t passed by a rule hits the **default deny**, which is logged.',
      example: 'Here are fw01\'s DMZ rules, in order:\n```\n1 pass  TCP/UDP DMZ net → 10.0.10.53 port 53   (DNS to ns1)\n2 block any     DMZ net → INTERNAL_NETS (logged)\n3 pass  any     DMZ net → any            (Internet)\n```\nRule 1 is the narrow exception, which is why it sits above the block. Swap 1 and 2 and dmz01 loses DNS.',
    },
    {
      title: 'Aliases give names to groups of addresses and ports',
      explain: 'An alias is a name for a set of values: INTERNAL_NETS = 10.0.0.0/16, WEB_PORTS = 80, 443. With aliases, your rules read like the policy they implement, and changing an address means editing one alias.',
      example: 'On the console, `pfctl -t INTERNAL_NETS -T show` prints 10.0.0.0/16. That tells you the alias became a pf **table**.',
    },
    {
      title: 'A port forward translates, and a rule must still allow it',
      explain: 'A port forward rewrites connections made to the WAN address so that they go to an inside server, and it does this **before** filtering. That\'s why the WAN rule has to allow the **translated** destination. The "Add associated filter rule" option creates that rule for you.',
      example: 'Take the forward WAN TCP WEB_PORTS → DMZ_WEB (172.16.50.10). Its associated WAN rule is "pass TCP any → DMZ_WEB port WEB_PORTS". If you delete that rule, customers time out, even though `pfctl -sn` still shows the forward.',
    },
    {
      title: 'Saved is not the same as applied',
      explain: 'Saving a page writes config.xml, and that\'s all it does. It\'s **Apply Changes** that generates /tmp/rules.debug and loads it. And if loading fails? pf keeps the previous rules, and the log tells you why.',
      example: 'You add a rule and test straight away: nothing has changed. The yellow banner says "The changes must be applied". Once you press Apply, `pfctl -sr` shows the new line.',
    },
  ],
  walkthrough: {
    title: 'A customer on the Internet opens the portal',
    intro: 'ext01 (203.0.113.80) opens http://portal.corp.lab/. That name resolves to fw01\'s WAN address, 203.0.113.10. Let\'s follow the packet.',
    steps: [
      { label: 'The SYN arrives on WAN (vtnet0)', detail: 'The packet is 203.0.113.80:50000 → 203.0.113.10:80.' },
      { label: 'Port forward (rdr)', detail: 'The forward for WEB_PORTS matches, so the destination is rewritten to 172.16.50.10:80.' },
      { label: 'The WAN rules', detail: '"Block private networks" doesn\'t match, because the source is public. "pass TCP any → DMZ_WEB port WEB_PORTS" does match the translated packet, so it\'s passed and a state is created.' },
      { label: 'Out through the DMZ interface', detail: 'Routing sends the packet out of vtnet2 to dmz01. No rule on the DMZ tab is checked here, because rules apply on the way **in**.' },
      { label: 'The reply', detail: 'dmz01 answers with 172.16.50.10:80 → 203.0.113.80. The reply matches the state, is translated back so that it comes from 203.0.113.10, and leaves on WAN. `pfctl -ss` shows the translated state.', show: 'all tcp 172.16.50.10:80 (203.0.113.10:80) <- 203.0.113.80:50000       ESTABLISHED:ESTABLISHED' },
    ],
  },
  misconceptions: [
    { myth: 'To block traffic going **to** the DMZ, I add a rule on the DMZ tab.', truth: 'The DMZ tab filters traffic coming **from** the DMZ machines. Traffic going to the DMZ is filtered at the place where it enters the firewall: on LAN or on WAN.' },
    { myth: 'A port forward is all I need to publish a server.', truth: 'A port forward only translates. Without a pass rule for the translated address, the default deny drops the traffic.' },
    { myth: '"LAN net" means everything behind the LAN interface.', truth: 'It only covers the LAN interface\'s own subnet. Networks that are routed to the firewall through LAN (the office behind rtr01) need an alias.' },
  ],
  checks: [
    { q: 'On which tab do you put a rule that lets the DMZ query ns1?', a: 'On the DMZ tab, because that traffic enters fw01 on the DMZ interface.' },
    { q: 'The portal works from the office but not from the Internet, and pfctl -sn shows the rdr. What do you look for?', a: 'A WAN pass rule to the translated address (DMZ_WEB, WEB_PORTS). The firewall log will show the default deny.' },
    { q: 'You saved a rule, but nothing changed. Why?', a: 'The change was saved but not applied. Click Apply Changes (or run /etc/rc.filter_configure).' },
    { q: 'Where does pfSense store its whole configuration?', a: 'In /conf/config.xml (/cf/conf/config.xml).' },
  ],
};

export const SYSTEMD_PRIMER: Primer = {
  oneLiner: '**systemd** starts and supervises the services on a Linux machine. Each service is a **unit** that you can start, stop, enable at boot and inspect. Its messages go to the **journal**, and that\'s the first place to look when a service fails.',
  analogy: `
Think of a theatre stage manager who holds a script for every actor (the **unit file**). The manager knows who has to be on stage before whom (dependencies), calls each actor at curtain-up if they're on tonight's list (**enabled**), notices when one walks off stage (a failure), and writes everything down in the logbook (the **journal**).

Two words are easy to mix up here. "Started" means on stage right now. "Enabled" means on tonight's list. They're independent of each other: an actor can be on stage now and still not be on the list for the next performance.`,
  ideas: [
    {
      title: 'Active versus enabled',
      explain: 'These are two separate things. **active** = running now. **enabled** = will be started at boot. `systemctl start` changes the first and `systemctl enable` changes the second. If you want both at once, `enable --now` does that.',
      example: 'On srv01, `systemctl status nginx` shows you both. Look for "enabled" on the Loaded line and "active (running)" on the Active line:\n```\nLoaded: loaded (/lib/systemd/system/nginx.service; enabled; preset: enabled)\nActive: active (running) since Mon 2026-10-19 07:58:06 UTC; 37min ago\n```',
    },
    {
      title: 'The journal tells you why',
      explain: '`journalctl -u <unit>` shows you a service\'s messages, including the error that made it fail. A few options narrow it down: `-b` limits the output to this boot, `-n 20` gives you the last lines, and `-f` follows the log live.',
      example: 'After a failed restart of nginx, `journalctl -u nginx -n 5` shows the configuration error, with the file and the line number. `systemctl status` on its own only says "failed".',
    },
    {
      title: 'Test the configuration before you restart',
      explain: 'Most daemons can check their own configuration: `nginx -t`, `sshd -t`, `named-checkconf`, `nft -c -f`. Use them, because a restart with a broken file stops a service that was working.',
      example: 'Take `nginx -t && systemctl reload nginx`. The reload only happens if the test passes, and because it\'s a `reload`, existing connections are kept.',
    },
    {
      title: 'Files and permissions matter',
      explain: 'A service runs as a specific user and reads specific files. So a wrong owner or mode, a full disk or a missing directory can make a service fail even when its configuration is correct.',
      example: 'Here are two cases. sshd refuses a user\'s key if ~/.ssh is writable by the group. And nginx can\'t read a certificate key that\'s owned by root with mode 600 if it was told to read it as www-data.',
    },
  ],
  walkthrough: {
    title: 'nginx does not come back after a configuration change',
    steps: [
      { label: 'See the state', detail: '`systemctl status nginx` → "failed (Result: exit-code)". So the service is down.' },
      { label: 'Read why', detail: 'Run `journalctl -u nginx -n 20`. The error names the file and the line, for example an unknown directive at /etc/nginx/sites-enabled/default:12.' },
      { label: 'Fix and test', detail: 'Correct the line, then run `nginx -t` again until it says "syntax is ok" and "test is successful".' },
      { label: 'Start and verify', detail: 'Run `systemctl start nginx`. Then check the listener (`ss -tlnp | grep :80`) and make a real request (`curl -I http://localhost/`).' },
      { label: 'Make sure it survives a reboot', detail: '`systemctl is-enabled nginx` → enabled. If it had said "disabled", the service would be down again after the next restart.' },
    ],
  },
  misconceptions: [
    { myth: 'If a service is running now, it will run after a reboot.', truth: 'Only if it\'s **enabled**. A service that was started by hand and never enabled disappears at the next boot.' },
    { myth: '`systemctl status` shows me all the details I need.', truth: 'It only shows the last few log lines. For the full error, go to `journalctl -u <unit>`.' },
    { myth: 'A restart is the safe way to apply a change.', truth: 'A restart stops the service first. If the configuration is broken, the service doesn\'t come back. Test first, and prefer a reload when the service supports it.' },
  ],
  checks: [
    { q: 'Which command both enables a service and starts it?', a: '`systemctl enable --now <unit>`' },
    { q: 'Where do you look to find out why a unit failed?', a: 'In `journalctl -u <unit>` (and `systemctl status <unit>` gives you the summary).' },
    { q: 'nginx is running, but after a reboot it\'s down. What is the likely cause?', a: 'It isn\'t enabled, so it doesn\'t start at boot (`systemctl is-enabled nginx` → disabled).' },
    { q: 'What does `nginx -t` do?', a: 'It tests the configuration without changing the running service.' },
  ],
};

export const NETOPS_PRIMER: Primer = {
  oneLiner: 'On a Linux server, the network configuration lives in **files** (on Debian, /etc/network/interfaces and /etc/resolv.conf). Commands like `ip addr add` only change the running state. So the routine is: change the file, apply it carefully, and verify layer by layer.',
  analogy: `
Compare rearranging the furniture in a rented flat with changing the floor plan. \`ip addr add\` moves the furniture today: it works until someone resets the flat (a reboot). The file is the floor plan, and it's what everyone goes back to after a reset.

Changing the network of a remote machine is like changing the locks while you're standing outside. Do it in a way that lets you back in if it goes wrong (console access, a timed rollback).`,
  ideas: [
    {
      title: 'Runtime versus persistent configuration',
      explain: '`ip addr`, `ip route` and `ip link` change the kernel right now. ifupdown, on the other hand, reads /etc/network/interfaces at boot (or when you run `ifup`). So a fix that you only make at runtime is lost at the next reboot.',
      example: 'Say srv01 is missing its default route. Adding it with `ip route add default via 10.0.20.1` brings srv01 back now. But without `gateway 10.0.20.1` in /etc/network/interfaces as well, it breaks again at the next reboot.',
    },
    {
      title: 'Know which tool manages the interface',
      explain: 'Debian servers often use ifupdown, desktops use NetworkManager, and Ubuntu uses netplan with systemd-networkd. This matters because if you edit the files of a tool that isn\'t in charge, nothing changes.',
      example: 'Before you edit anything, run `systemctl status networking NetworkManager systemd-networkd`. It shows you which one is active.',
    },
    {
      title: 'Verify from the bottom up',
      explain: 'Work your way upwards: link → address → route → gateway reachable → DNS → the service. Each check is a single command, and each one rules out a layer.',
      example: 'On ws01, that looks like this: `ip -br addr` (10.0.10.25/24), `ip route` (default via 10.0.10.1), `ping -c 2 10.0.10.1`, `dig +short srv01.corp.lab` (10.0.20.10), and finally `nc -zv srv01.corp.lab 22`.',
    },
    {
      title: 'Plan a way back before you change a remote machine',
      explain: 'Keep a copy of the file, use a console when you can, and keep your SSH session open while you test a new one. Why so careful? If you apply a wrong address over SSH, you cut the branch you\'re sitting on.',
      example: 'Run `cp /etc/network/interfaces /root/interfaces.bak` before you edit. If things go wrong, `cp /root/interfaces.bak /etc/network/interfaces && systemctl restart networking` from the hypervisor console restores it.',
    },
  ],
  walkthrough: {
    title: 'Moving srv01\'s gateway safely',
    steps: [
      { label: 'Record the working state', detail: 'Save the output of `ip -br addr; ip route; cat /etc/resolv.conf` to a file, and make a backup of /etc/network/interfaces.' },
      { label: 'Edit the file', detail: 'In the eth0 stanza, change `gateway 10.0.20.1` to the new address.' },
      { label: 'Apply on the console', detail: 'Run `ifdown eth0 && ifup eth0` (or `systemctl restart networking`). Do it from a console rather than over SSH.' },
      { label: 'Verify layer by layer', detail: '`ip route` shows the new default. Then `ping` the gateway, reach a host on another subnet, and resolve a name.' },
      { label: 'The reboot test', detail: 'Restart once during the change window. After a reboot, the file is the only source of truth, so this proves the change is complete.' },
    ],
  },
  misconceptions: [
    { myth: 'It works now, so the fix is done.', truth: 'Fixes made at runtime disappear at reboot. Check that the configuration file contains the change too.' },
    { myth: 'Restarting networking over SSH is fine if the change is small.', truth: 'Even a typo can take the interface down, and your session goes with it. Use a console or a timed rollback.' },
    { myth: '/etc/resolv.conf is always edited by hand.', truth: 'DHCP clients, NetworkManager or systemd-resolved may rewrite it. Find out who owns the file before you edit it.' },
  ],
  checks: [
    { q: 'On Debian with ifupdown, which file holds the static interface configuration?', a: '/etc/network/interfaces (and the files in /etc/network/interfaces.d/).' },
    { q: 'You fixed a route with `ip route add`. What else do you have to do?', a: 'Add it to the persistent configuration (e.g. a gateway line or an `up ip route add …` line in /etc/network/interfaces).' },
    { q: 'List the bottom-up checks you run after a network change.', a: 'Link, address, routes, a ping to the gateway, a remote host, DNS, then the service itself.' },
    { q: 'Why keep your SSH session open while you test a new one?', a: 'Because if the change breaks access, the session you already have lets you revert it.' },
  ],
};

export const RECOVERY_PRIMER: Primer = {
  oneLiner: 'Recovering infrastructure safely means **finding the cause before changing anything**, then making the smallest fix that addresses it, then verifying from a client\'s point of view, and finally proving that it still works **after a reboot**. Throughout, you keep a record of what you did.',
  analogy: `
Think of a doctor in an emergency room. The first job is to stabilise and observe: what are the symptoms, since when, what changed? Next comes the diagnosis, with tests that rule causes in or out. Then the doctor treats the cause, not the symptom (a painkiller hides the fever, but it doesn't cure the infection). After that, they check that the patient really is better, and write it all in the chart.

"Restart everything" is the painkiller. Sometimes it helps, but often it hides the evidence.`,
  ideas: [
    {
      title: 'Start with what changed',
      explain: 'Most outages follow a change: an update, a configuration edit, a reboot, a certificate that expired. So before you guess, ask people, and check the logs and the change records.',
      example: 'Put two statements side by side: "SSH to srv01 broke on Monday" and "srv01 was rebooted Sunday night for updates". Together they point to something that was only configured at runtime, or to a service that isn\'t enabled.',
    },
    {
      title: 'Follow the dependency chain',
      explain: 'A service that users see depends on a chain: name resolution, the network path, the firewall, the service running and listening, authentication, authorisation. Test the chain in that order, and stop at the first broken link.',
      example: 'The web page is down from ws01. Let\'s walk the chain: `dig` (DNS ok) → `ping` (path ok) → `nc -zv srv01 80` (timed out) → on srv01 `ss -tlnp` (nginx listening) → `nft list ruleset` (port 80 rule missing). So the cause is the firewall, not nginx.',
    },
    {
      title: 'Make the smallest fix, then verify from the client',
      explain: 'Change one thing, then test exactly what the user does. It\'s tempting to turn off a firewall or give everyone admin rights. That "works", but it creates a new problem.',
      example: 'Restore the single missing rule, `tcp dport { 80, 443 } accept`, instead of setting the policy to accept. Then run the user\'s own request from ws01: `curl -I http://srv01.corp.lab/`.',
    },
    {
      title: 'The reboot test and the record',
      explain: 'A fix is only complete when it survives a restart. Then write down the symptom, the evidence, the cause, the fix and the verification. The next person (or you) will need it.',
      example: 'After the fix, run `systemctl is-enabled nftables` and reboot srv01 in the window. The ticket note reads: "port 80 rule missing from /etc/nftables.conf after CHG-1234; restored; verified from ws01 before and after reboot".',
    },
  ],
  walkthrough: {
    title: 'Ticket: "the intranet site is down"',
    steps: [
      { label: 'Reproduce it', detail: 'From ws01, run `curl -I http://srv01.corp.lab/`. It answers "Connection timed out". Note the exact message.' },
      { label: 'Narrow it down', detail: 'The name resolves (dig), srv01 answers ping, and port 22 works, but port 80 times out. That points to a filtering problem specific to port 80.' },
      { label: 'Confirm on the server', detail: 'nginx is active and listening on 0.0.0.0:80 (`ss -tlnp`). The input chain has no rule for port 80 (`nft list ruleset`). And the change log says the firewall template was updated yesterday.' },
      { label: 'Make the minimal fix', detail: 'Add the rule back in /etc/nftables.conf, check the file with `nft -c -f /etc/nftables.conf`, then reload nftables.' },
      { label: 'Verify and record', detail: 'curl from ws01 now returns 200. Do the reboot test in the window. Then record the cause, the fix and the evidence in the ticket.' },
    ],
  },
  misconceptions: [
    { myth: 'Rebooting is a good first step.', truth: 'A reboot destroys evidence (runtime state, logs held in memory), and it may make things worse (a disabled service stays down). Look first.' },
    { myth: 'If it works again, the problem is solved.', truth: 'Only if you know why. If you don\'t, the problem returns, often at a worse time.' },
    { myth: 'Turning off the firewall is a valid temporary fix.', truth: 'It removes all protection, and it hides the real cause. Fix the specific rule instead.' },
  ],
  checks: [
    { q: 'What is the first question you ask about a new outage?', a: 'What changed (and when did it start)?' },
    { q: 'Why test from the client, and not only on the server?', a: 'The user experiences the whole path (DNS, network, firewall), while the server may look fine when you check it locally.' },
    { q: 'What proves that a fix is complete?', a: 'It still works after a restart of the affected machines (that\'s the reboot test).' },
    { q: 'Name three things that a good incident record contains.', a: 'The symptom, the evidence, the root cause, the fix, and how it was verified (plus prevention).' },
  ],
};

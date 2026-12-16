import type { Skill } from '../types';

// Core skills of the SSH lesson. Lab: alice on ws01 (10.0.10.25) logs in to srv01.corp.lab
// (10.0.20.10, Debian 12, OpenSSH 9.2, unit ssh.service, log in journalctl -u ssh).

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'ssh-failing-layer',
    title: 'Name the failing layer from the client\'s error message',
    why: 'Most "SSH is broken" tickets are not about SSH at all. The first line the client prints tells you whether to look at DNS, the network, a firewall, sshd or the account, and saves you from restarting things at random.',
    teach: `
A connection goes through its stages in a fixed order: name resolution, routing, the TCP handshake to port 22, the SSH banner and key exchange, the host key check, and finally user authentication. Each stage fails with its own message, because each one is reported by a different mechanism.

1. **Could not resolve hostname**: the name never became an address. No packet was sent to the server, so look at /etc/hosts, resolv.conf and DNS.
2. **Network is unreachable**: the client has no route to the address. Again nothing left the client.
3. **Connection timed out**: the SYN got no answer at all, and the client gave up after retrying (around two minutes on Linux). Something dropped it: a firewall drop rule, a missing route back, or a host that is down.
4. **Connection refused**: the host answered the SYN with a TCP reset (RST). The network path works. Nothing listens on that address and port, or a rule rejects with a TCP reset. It fails at once.
5. **No route to host**: an ICMP unreachable or administratively-prohibited message came back (often a reject rule), or ARP for the next hop failed.
6. **kex_exchange_identification** or **Unable to negotiate**: TCP worked and SSH started, but the banner or the algorithm negotiation failed.
7. **REMOTE HOST IDENTIFICATION HAS CHANGED**: the host key differs from the one in known_hosts.
8. **Permission denied**: everything up to authentication worked. The login itself was refused, and the reason is in the server's log.

Read the message, place it in this list, and start your checks at that layer. Everything before it has already been proved to work.
`,
    example: {
      problem: 'alice runs `ssh srv01.corp.lab` on ws01 and immediately gets:\n```\nssh: connect to host srv01.corp.lab port 22: Connection refused\n```\nWhich layer failed, and what do you check first?',
      steps: [
        'The message names a host and a port, so the client already had an address: name resolution worked.',
        '"Refused" means a TCP reset came back. Something on srv01 (or a reject rule) answered, so routing in both directions works.',
        'A firewall drop rule cannot be the cause: a drop sends nothing back, which would give a timeout instead.',
        'So the service layer is next: on srv01, `systemctl status ssh` shows whether sshd runs, and `ss -tlnp` shows which address and port it listens on.',
      ],
      answer: 'The service layer: srv01 answered with a reset, so nothing listens on port 22 there (or a reject rule sends resets). Check `systemctl status ssh` and `ss -tlnp` on srv01.',
    },
    drills: [
      {
        id: 'ssh-failing-layer-d1', kind: 'single', level: 'beginner', concepts: ['dns.resolution'], learn: ['lesson/ssh/skills', 'lesson/ssh/troubleshoot'],
        prompt: '`ssh srv01.corp.lab` prints `ssh: Could not resolve hostname srv01.corp.lab: Name or service not known`. Where do you start?',
        options: [
          { text: 'Name resolution on ws01: /etc/hosts, resolv.conf and the DNS server', correct: true },
          { text: 'The firewall on srv01', misconception: 'Resolution comes before any connection. No packet was ever sent to srv01, so its firewall played no part.' },
          { text: 'sshd\'s configuration on srv01', misconception: 'sshd was never contacted: the client could not even turn the name into an address.' },
          { text: 'alice\'s key pair', misconception: 'Keys are only used during user authentication, many steps after name resolution.' },
        ],
        explanation: 'The client could not turn the name into an address, so nothing after step 1 happened. Check with `getent hosts srv01.corp.lab` and `dig srv01.corp.lab`.',
      },
      {
        id: 'ssh-failing-layer-d2', kind: 'multi', level: 'beginner', concepts: ['tcp.handshake'], learn: ['lesson/ssh/skills', 'lesson/ssh/internals'],
        prompt: 'Which of these client messages mean that a TCP connection to port 22 was never established? Select all that apply.',
        options: [
          { text: 'Connection timed out', correct: true },
          { text: 'Connection refused', correct: true },
          { text: 'No route to host', correct: true },
          { text: 'Permission denied (publickey)', misconception: 'Authentication runs inside the encrypted transport, so TCP, the key exchange and the host key check all worked.' },
          { text: 'WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!', misconception: 'The host key arrives during the key exchange, which needs a working TCP connection.' },
          { text: 'Unable to negotiate with 10.0.20.10 port 22: no matching key exchange method found', misconception: 'Negotiation happens after the TCP handshake and the banner exchange, so TCP worked.' },
        ],
        explanation: 'Timeout (no answer), refused (RST) and no route to host (ICMP error or ARP failure) all stop at or before the handshake. The other three can only happen once TCP and SSH have started.',
      },
      {
        id: 'ssh-failing-layer-d3', kind: 'text', level: 'intermediate', concepts: ['svc.listening'], learn: ['lesson/ssh/skills', 'lesson/ssh/troubleshoot'],
        prompt: 'systemctl says ssh.service is active, but clients get "Connection refused". Type the command you run on srv01 to list listening TCP sockets with numeric addresses and ports and the owning process.',
        accept: ['ss -tlnp', /^(sudo\s+)?ss\s+-(?=[a-z]*t)(?=[a-z]*l)(?=[a-z]*n)(?=[a-z]*p)[tlnp]{4}$/, /^(sudo\s+)?ss(?=.*\s-t(\s|$))(?=.*\s-l(\s|$))(?=.*\s-n(\s|$))(?=.*\s-p(\s|$))(\s+-[tlnp]){4}$/], placeholder: 'command',
        explanation: '`ss -tlnp` lists TCP (-t) listening (-l) sockets with numbers instead of names (-n) and the process (-p). It shows whether sshd bound 0.0.0.0:22, only 127.0.0.1, or another port.',
      },
      {
        id: 'ssh-failing-layer-d4', kind: 'single', level: 'advanced', concepts: ['tcp.handshake', 'svc.listening'], learn: ['lesson/ssh/skills', 'lesson/ssh/troubleshoot'],
        prompt: '`ssh srv01` fails with `kex_exchange_identification: Connection closed by remote host`. What does that tell you?',
        options: [
          { text: 'TCP to port 22 worked, but the peer closed before sending an SSH banner: something other than sshd is on the port, or sshd is refusing new connections (for example MaxStartups)', correct: true },
          { text: 'A firewall drop rule on srv01 blocks port 22', misconception: 'A drop gives a timeout. Here a connection was opened and then closed by the other side.' },
          { text: 'alice\'s password is wrong', misconception: 'No credential was sent: identification strings are exchanged before the key exchange and long before authentication.' },
          { text: 'srv01.corp.lab does not resolve', misconception: 'Without an address the client could not have connected at all; it would say "Could not resolve hostname".' },
        ],
        explanation: 'The banner exchange is the first SSH step after TCP. A close at that point means whatever answers on port 22 would not start an SSH session: it is not sshd, or sshd dropped the connection before its banner (MaxStartups, a host access rule). `nc srv01 22` shows whether an `SSH-2.0-` banner appears; `ss -tlnp` on srv01 shows which process owns the port.',
      },
    ],
  },
  {
    id: 'ssh-login-refused',
    title: 'Find why a login was refused from the client message and the server log',
    why: 'A refused login always looks the same on the client. To fix the right thing (a password, an account, a list, a file mode) you have to read the reason sshd wrote in its own log.',
    teach: `
When you see **Permission denied**, the network, sshd, the key exchange and the host key are all fine. The server refused the login. The client is told as little as possible on purpose, so that an attacker can't learn which part was wrong.

1. **Read the list in parentheses.** \`Permission denied (publickey,password)\` lists the methods the server still allows for this connection. If it says only \`(publickey)\`, passwords are not offered at all, and the client never asks for one.
2. **Notice whether a password was tried.** \`Permission denied, please try again.\` is printed after a password was rejected.
3. **Read the server's log.** On Debian 12 that's \`journalctl -u ssh\` (the unit is ssh.service; on RHEL it's sshd). Each cause writes its own line:
   - \`Failed password for alice from 10.0.10.25 ...\`: the account exists and the password was wrong.
   - \`Failed password for invalid user bob ...\` or \`Invalid user bob from ...\`: there is no account bob on this server.
   - \`User carol from 10.0.10.25 not allowed because not listed in AllowUsers\`: an authorization list (AllowUsers, AllowGroups, DenyUsers) excludes her.
   - \`Authentication refused: bad ownership or modes for directory /home/alice/.ssh\`: StrictModes refused an unsafe directory or file.
4. **On the client, \`ssh -v\` shows what it tried.** \`Offering public key\` lines show which keys went to the server; \`Server accepts key\` shows one was accepted.

Put the two halves together: the client tells you which method failed, and the server log tells you why.
`,
    example: {
      problem: 'bob types his password three times and finally sees `Permission denied (publickey,password).` On srv01, `journalctl -u ssh -n 5` shows:\n```\nsshd[2402]: Failed password for invalid user bob from 10.0.10.25 port 51602 ssh2\n```\nWhat is wrong?',
      steps: [
        'The list says publickey and password are both offered, and bob was prompted, so password logins are allowed for this connection.',
        'The client gives no reason, so the server log is the place to look.',
        'The line says **invalid user bob**: sshd found no account called bob on srv01. A wrong password for an existing account would say `Failed password for bob` without "invalid user".',
        'So no password could ever work. Check the account with `getent passwd bob`: it is missing, or bob typed the wrong user name.',
      ],
      answer: 'There is no account bob on srv01. Create the account (or have bob use the right user name); the password is not the problem.',
    },
    drills: [
      {
        id: 'ssh-login-refused-d1', kind: 'text', level: 'beginner', concepts: ['logs.journal'], learn: ['lesson/ssh/skills', 'lesson/ssh/troubleshoot'],
        prompt: 'On Debian 12, what unit name do you give to `journalctl -u` to read sshd\'s messages?',
        accept: ['ssh', 'ssh.service'], placeholder: 'unit name',
        explanation: 'Debian calls the unit ssh.service (RHEL calls it sshd.service), so the command is `journalctl -u ssh`.',
      },
      {
        id: 'ssh-login-refused-d2', kind: 'single', level: 'beginner', concepts: ['ssh.authz', 'logs.journal'], learn: ['lesson/ssh/skills', 'lesson/ssh/config'],
        prompt: 'carol cannot log in. The journal on srv01 shows the line below. What is the fix, if carol should have access?',
        exhibit: 'sshd[2310]: User carol from 10.0.10.25 not allowed because not listed in AllowUsers',
        options: [
          { text: 'Add carol to the AllowUsers line (or use an AllowGroups group she is in), check with sshd -t and reload', correct: true },
          { text: 'Reset carol\'s password', misconception: 'The log names the AllowUsers list. Her password is never what stops her.' },
          { text: 'chmod 700 /home/carol/.ssh', misconception: 'A permission problem logs "bad ownership or modes", not "not allowed".' },
          { text: 'Restart sshd', misconception: 'sshd is running and doing exactly what its configuration says. A restart changes nothing.' },
        ],
        explanation: 'AllowUsers is a list of who may log in at all. Anyone not on it is refused, however correct the credential. Add her, then `sshd -t && systemctl reload ssh`.',
      },
      {
        id: 'ssh-login-refused-d3', kind: 'single', level: 'intermediate', concepts: ['ssh.userauth'], learn: ['lesson/ssh/skills', 'lesson/ssh/internals'],
        prompt: 'alice runs `ssh -v alice@srv01.corp.lab` and the end of the output is shown below. What does it tell you?',
        exhibit: 'debug1: Authentications that can continue: publickey\ndebug1: Offering public key: /home/alice/.ssh/id_ed25519 ED25519 SHA256:4yQgPFwJgftWQvdxEtpEZvzMfqVBR2pLS4x5kFYF9wY\ndebug1: Authentications that can continue: publickey\ndebug1: No more authentication methods to try.\nalice@srv01.corp.lab: Permission denied (publickey).',
        options: [
          { text: 'The client offered its key and the server did not accept it: read srv01\'s log for the reason (key not in authorized_keys, unsafe permissions, an access list)', correct: true },
          { text: 'The client could not load its private key', misconception: 'The client only needs the private key once the server accepts the offer ("Server accepts key"). Here the server answered with the "can continue" list again, so it refused the key before loading mattered.' },
          { text: 'The server does not allow public-key logins', misconception: '"Authentications that can continue: publickey" shows publickey is exactly what the server allows.' },
          { text: 'A firewall is dropping the connection', misconception: 'The client is talking to sshd and receiving answers, so the network path works.' },
        ],
        explanation: 'The server answered the offer with the same "can continue" list instead of "Server accepts key", so it rejected that key. Why it did is only written on the server: `journalctl -u ssh`.',
      },
      {
        id: 'ssh-login-refused-d4', kind: 'single', level: 'intermediate', concepts: ['ssh.userauth', 'logs.journal'], learn: ['lesson/ssh/skills', 'lesson/ssh/troubleshoot'],
        prompt: 'Which server log line means the account exists and the password typed for it was wrong?',
        options: [
          { text: 'Failed password for alice from 10.0.10.25 port 51514 ssh2', correct: true },
          { text: 'Failed password for invalid user alise from 10.0.10.25 port 51514 ssh2', misconception: '"invalid user" means there is no such account; here the user name was mistyped.' },
          { text: 'User alice from 10.0.10.25 not allowed because not listed in AllowUsers', misconception: 'That is an authorization list refusing the account, whatever the password.' },
          { text: 'Accepted publickey for alice from 10.0.10.25 port 51514 ssh2', misconception: 'That line records a successful key login.' },
        ],
        explanation: 'sshd writes "Failed password for USER" for a real account with a wrong password, and adds "invalid user" when the account does not exist.',
      },
    ],
  },
  {
    id: 'ssh-effective-config',
    title: 'Predict the effective sshd setting and confirm it with sshd -T',
    why: 'Hardening, exceptions for one network and most "my change did nothing" tickets depend on how sshd reads its files. Reading a setting off the page is often wrong; predicting it correctly is not.',
    teach: `
sshd builds its configuration with four rules. Apply them in this order:

1. **Read the lines in the order sshd reads them.** Debian's /etc/ssh/sshd_config starts with \`Include /etc/ssh/sshd_config.d/*.conf\`, so the drop-in files are read **first**, in name order, then the rest of the main file.
2. **Skip comments.** A line that starts with # does nothing. \`#PasswordAuthentication yes\` only documents a default.
3. **The first value wins.** For each keyword, the first uncommented occurrence is used and later ones are ignored. (A few list keywords, such as Port, ListenAddress and AllowUsers, add up instead.) A keyword that never appears keeps its compiled default: PasswordAuthentication yes, PubkeyAuthentication yes, PermitRootLogin prohibit-password (keys only).
4. **A Match block runs to the next Match line or the end of the file.** Its settings apply only to connections that match it, and for those connections they override the global value. Indentation means nothing to sshd, so a line placed after a Match block belongs to that block.

Then check rather than trust your reading:
- \`sshd -t\` tests the syntax and prints nothing when the files are valid.
- \`sshd -T\` prints the effective global configuration.
- \`sshd -T -C user=alice,addr=10.0.10.25\` prints it for one connection, with Match blocks applied.

Only after that, \`systemctl reload ssh\`: running sessions keep going, and new connections use the new configuration.
`,
    example: {
      problem: 'srv01 has these files. May bob log in with a password from 10.0.10.25? And from 10.0.30.7?\n```\n# /etc/ssh/sshd_config.d/10-hardening.conf\nPasswordAuthentication no\n\n# /etc/ssh/sshd_config\nInclude /etc/ssh/sshd_config.d/*.conf\n#PermitRootLogin prohibit-password\nPasswordAuthentication yes\nMatch Address 10.0.30.0/24\n    PasswordAuthentication yes\n```',
      steps: [
        'The Include is the first line, so the drop-in is read first: the first global PasswordAuthentication is **no**.',
        'The later `PasswordAuthentication yes` in the main file is a second occurrence, so it is ignored.',
        'The Match block applies only to 10.0.30.0/24, and for those connections it sets PasswordAuthentication **yes**.',
        '10.0.10.25 is not in 10.0.30.0/24, so it gets the global value, no. 10.0.30.7 is inside it, so it gets yes.',
        'Confirm with `sshd -T -C user=bob,addr=10.0.10.25 | grep passwordauthentication`, then the same with addr=10.0.30.7.',
      ],
      answer: 'From 10.0.10.25 no (the drop-in\'s value wins); from 10.0.30.7 yes (the Match block overrides it for that network).',
    },
    drills: [
      {
        id: 'ssh-effective-config-d1', kind: 'single', level: 'beginner', concepts: ['ssh.config'], learn: ['lesson/ssh/skills', 'lesson/ssh/config'],
        prompt: 'An sshd_config with no Include and no Match blocks has `PermitRootLogin no` on line 12 and `PermitRootLogin yes` on line 40. What is the effective value?',
        options: [
          { text: 'no', correct: true },
          { text: 'yes', misconception: 'sshd keeps the first value it reads for a keyword; later lines do not override it.' },
          { text: 'sshd refuses to start because of the duplicate', misconception: 'A repeated keyword is not an error. The second occurrence is silently ignored, which is what makes it dangerous.' },
        ],
        explanation: 'First value wins: line 12 is read first, so root logins are refused. `sshd -T | grep permitrootlogin` would show it.',
      },
      {
        id: 'ssh-effective-config-d2', kind: 'single', level: 'beginner', concepts: ['ssh.config'], learn: ['lesson/ssh/skills', 'lesson/ssh/config'],
        prompt: 'The only line about passwords in any sshd file is `#PasswordAuthentication no`. Are password logins allowed?',
        options: [
          { text: 'Yes: the line is a comment, so the compiled default (yes) applies', correct: true },
          { text: 'No: the line sets it to no', misconception: 'A line that starts with # is a comment. It configures nothing.' },
          { text: 'Only for root', misconception: 'PasswordAuthentication is not about root. Root is governed by PermitRootLogin.' },
        ],
        explanation: 'Commented lines in the shipped file show defaults; they do not set them. To disable passwords, write an uncommented `PasswordAuthentication no`, ideally in a drop-in.',
      },
      {
        id: 'ssh-effective-config-d3', kind: 'text', level: 'intermediate', concepts: ['ssh.config', 'svc.systemd'], learn: ['lesson/ssh/skills', 'lesson/ssh/config'],
        prompt: 'Type the command that checks sshd\'s configuration files for errors without starting, stopping or reloading anything.',
        accept: ['sshd -t', /^(sudo\s+)?(\/usr\/sbin\/)?sshd\s+-t$/], placeholder: 'command',
        explanation: '`sshd -t` parses the whole configuration and exits non-zero with the file and line of any error. Debian\'s unit runs the same test before it starts sshd.',
      },
      {
        id: 'ssh-effective-config-d4', kind: 'single', level: 'advanced', concepts: ['ssh.config'], learn: ['lesson/ssh/skills', 'lesson/ssh/config'],
        prompt: 'The end of sshd_config is shown below (no other file sets these keywords). Can root log in **with a key** from 10.0.10.25?',
        exhibit: 'PasswordAuthentication no\nMatch Address 10.0.30.0/24\n    PasswordAuthentication yes\nPermitRootLogin no',
        options: [
          { text: 'Yes: PermitRootLogin no is inside the Match block, so for 10.0.10.25 the default prohibit-password applies, which allows keys', correct: true },
          { text: 'No: PermitRootLogin no applies to every connection', misconception: 'A Match block lasts until the next Match or the end of the file. The last line belongs to the block, whatever its indentation.' },
          { text: 'No: PasswordAuthentication no blocks key logins as well', misconception: 'PasswordAuthentication only controls the password method. Keys are governed by PubkeyAuthentication.' },
        ],
        explanation: 'This is the classic misplaced global setting. Move PermitRootLogin above the Match block, then check with `sshd -T -C user=root,addr=10.0.10.25 | grep permitrootlogin`.',
      },
      {
        id: 'ssh-effective-config-d5', kind: 'order', level: 'intermediate', concepts: ['ssh.config', 'svc.systemd'], learn: ['lesson/ssh/skills', 'lesson/ssh/deploy'],
        prompt: 'You are logged in to srv01 over SSH and want to disable password logins. Put the steps in a safe order.',
        items: [
          'Write PasswordAuthentication no in a drop-in under /etc/ssh/sshd_config.d/',
          'Run sshd -t to check the configuration',
          'Run systemctl reload ssh',
          'Open a new session to prove you can still log in',
          'Only then log out of your original session',
        ],
        explanation: 'sshd -t catches errors before they matter, reload keeps existing sessions, and only a new connection proves the new configuration works. Until it has, your original session is your way back in, so you close it last.',
      },
    ],
  },
  {
    id: 'ssh-key-files',
    title: 'Check the files and permissions a key login depends on',
    why: 'Key logins fail silently on the client side when one file is in the wrong place or has the wrong mode. Knowing exactly which file must be where, with which permissions, turns a guessing game into a two-minute check.',
    teach: `
A key login involves one file on each machine.

**On the client**, the private key (for example \`~/.ssh/id_ed25519\`) must be readable only by you. If its mode is wider, ssh prints \`WARNING: UNPROTECTED PRIVATE KEY FILE!\` and \`Permissions 0644 for '/home/alice/.ssh/id_ed25519' are too open.\`, then ignores the key. Fix it with \`chmod 600\`. The .pub file may be world-readable.

**On the server**, the public key must be one line in \`~/.ssh/authorized_keys\` of the **account you log in as**. If alice logs in as deploy, her key goes into deploy's file, not hers. \`ssh-copy-id deploy@srv01\` puts it there.

**StrictModes** (on by default) makes sshd check that file before using it. The home directory, ~/.ssh and authorized_keys must be owned by the user (or root) and must not be writable by group or others. The reason: anyone who could write there could add their own key and log in as that user.

How to read a mode: three digits for owner, group and others, each the sum of read 4, write 2 and execute 1. A 2 (or 3, 6, 7) in the group or others digit means writable by them, and sshd refuses. Safe values:
- home directory: 755, 750 or 700
- ~/.ssh: 700
- authorized_keys: 600

On **Windows Server**, members of Administrators are matched by \`Match Group administrators\`, and their keys must be in \`C:\\ProgramData\\ssh\\administrators_authorized_keys\` (with only Administrators and SYSTEM allowed), not in their profile.

When the server refuses, the client still only says "Permission denied (publickey)". The journal line tells you which file is the problem.
`,
    example: {
      problem: 'carol\'s key login fails. On srv01 you find:\n```\n$ journalctl -u ssh -n 2\nsshd[2310]: Authentication refused: bad ownership or modes for directory /home/carol/.ssh\n$ ls -ld /home/carol/.ssh\ndrwxrwxr-x 2 carol carol 4096 Oct 19 09:02 /home/carol/.ssh\n```\nWhat is the fix?',
      steps: [
        'The log names the directory /home/carol/.ssh, so the key itself is not the issue.',
        'drwxrwxr-x is mode 775. The group digit is 7 (read, write, execute), so the group can write there.',
        'StrictModes refuses a directory that others could use to plant a key, so sshd ignores authorized_keys.',
        'Remove the group and other permissions: `chmod 700 /home/carol/.ssh`. The owner is already carol, so no chown is needed.',
      ],
      answer: '`chmod 700 /home/carol/.ssh`. Do not turn StrictModes off: that would remove the protection instead of fixing the mode.',
    },
    drills: [
      {
        id: 'ssh-key-files-d1', kind: 'text', level: 'beginner', concepts: ['linux.permissions'], learn: ['lesson/ssh/skills', 'lesson/ssh/config'],
        prompt: 'Type the octal mode for ~/.ssh that gives the owner full access and nobody else any access.',
        accept: ['700', '0700'], placeholder: 'mode',
        explanation: 'Owner read + write + execute = 4 + 2 + 1 = 7; group 0; others 0. So 700.',
      },
      {
        id: 'ssh-key-files-d2', kind: 'single', level: 'beginner', concepts: ['linux.permissions', 'ssh.authorized-keys'], learn: ['lesson/ssh/skills', 'lesson/ssh/config'],
        prompt: 'authorized_keys is owned by its user. With StrictModes yes, which mode makes sshd refuse to use it?',
        options: [
          { text: '664', correct: true },
          { text: '600', misconception: 'Only the owner can read and write. That is the recommended mode.' },
          { text: '644', misconception: 'Group and others can read but not write. Reading a public key list is harmless, so sshd accepts it.' },
          { text: '400', misconception: 'Read-only for the owner is stricter than needed, and sshd accepts it.' },
        ],
        explanation: 'In 664 the group digit is 6 (read + write), so group members could add a key. StrictModes refuses any file that group or others can write.',
      },
      {
        id: 'ssh-key-files-d3', kind: 'single', level: 'intermediate', concepts: ['linux.permissions'], learn: ['lesson/ssh/skills', 'lesson/ssh/troubleshoot'],
        prompt: 'When alice connects, ssh prints `Permissions 0644 for \'/home/alice/.ssh/id_ed25519\' are too open.` What do you do?',
        options: [
          { text: 'On ws01: chmod 600 ~/.ssh/id_ed25519', correct: true },
          { text: 'On srv01: chmod 600 ~/.ssh/authorized_keys', misconception: 'The message comes from the client about its own private key. The server never saw it.' },
          { text: 'On srv01: set StrictModes no', misconception: 'StrictModes is a server setting; this check is done by the ssh client on the private key.' },
          { text: 'Generate a new key pair', misconception: 'The key is fine. Only its file mode is wrong, and a new key created with the same mode would fail the same way.' },
        ],
        explanation: 'A private key readable by others is no longer private, so the client refuses to use it. Mode 600 restores it.',
      },
      {
        id: 'ssh-key-files-d4', kind: 'text', level: 'intermediate', concepts: ['ssh.authorized-keys'], learn: ['lesson/ssh/skills', 'lesson/ssh/what'],
        prompt: 'alice wants to run `ssh deploy@srv01.corp.lab` with her key. Give the full path of the file on srv01 that must contain her public key (deploy\'s home is /home/deploy).',
        accept: ['/home/deploy/.ssh/authorized_keys', '~deploy/.ssh/authorized_keys'], placeholder: 'path',
        explanation: 'sshd looks in the authorized_keys of the account being logged in to, deploy, not of the person typing. `ssh-copy-id deploy@srv01.corp.lab` appends the key there.',
      },
      {
        id: 'ssh-key-files-d5', kind: 'single', level: 'advanced', concepts: ['ssh.authorized-keys'], learn: ['lesson/ssh/skills', 'lesson/ssh/deploy'],
        prompt: 'On a Windows Server with OpenSSH, alice (a member of Administrators) put her key in C:\\Users\\alice\\.ssh\\authorized_keys and gets "Permission denied (publickey)". The default sshd_config is in use. What is the fix?',
        options: [
          { text: 'Put the key in C:\\ProgramData\\ssh\\administrators_authorized_keys and restrict that file to Administrators and SYSTEM', correct: true },
          { text: 'Restart the sshd service so it reads her profile', misconception: 'sshd reads keys at each login. For administrators the default configuration never looks in the profile.' },
          { text: 'Remove alice from Administrators', misconception: 'That would make the profile file count, but it takes away rights she needs. Use the file meant for administrators.' },
          { text: 'Set PasswordAuthentication yes', misconception: 'That allows passwords instead of fixing the key login.' },
        ],
        explanation: 'The default Windows sshd_config ends with `Match Group administrators` pointing AuthorizedKeysFile at administrators_authorized_keys. If other principals can write that file, sshd ignores it.',
      },
    ],
  },
  {
    id: 'ssh-hostkey-change',
    title: 'Handle a changed host key without trusting an attacker',
    why: 'Deleting the known_hosts line makes the warning go away whether the server was rebuilt or someone is intercepting you. Checking first is what makes the host key worth having.',
    teach: `
The server's **host key** proves it's the same machine you talked to before. Your client stores the public half in \`~/.ssh/known_hosts\`. When the key the server presents differs from the stored one, the client stops with **REMOTE HOST IDENTIFICATION HAS CHANGED** and refuses to send anything else.

Three different things produce that warning: the server was reinstalled or got new keys; the name now points to a **different machine** (a wrong DNS record or a reused address); or someone in the middle is answering in its place. The warning cannot tell them apart, so you have to.

1. **Read the warning.** It prints the fingerprint the server presented (\`SHA256:...\`) and the line that holds the old key (\`Offending ED25519 key in /home/alice/.ssh/known_hosts:3\`).
2. **Check the address.** \`getent hosts srv01.corp.lab\` should give the address you expect (10.0.20.10). A different address means you're talking to another machine: fix the name, not known_hosts.
3. **Get the real fingerprint by a channel you trust**: the server's console (\`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub\`), the change record of the rebuild, or published fingerprints.
4. **Compare.** If they match, the change is legitimate: remove the old entry with \`ssh-keygen -R srv01.corp.lab\` and connect again, accepting the new key. If they don't match, stop and don't log in: treat it as a possible interception.

The same check applies to the first connection, when the client asks "Are you sure you want to continue connecting?". Typing yes without comparing the fingerprint trusts whoever answered.
`,
    example: {
      problem: 'Monday morning, `ssh srv01.corp.lab` prints the warning below. The change log says srv01 was reinstalled on Saturday.\n```\nWARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\n...\nThe fingerprint for the ED25519 key sent by the remote host is\nSHA256:YYUWcycRPwFdoA8Iq2JSp28CvBA67hlB45ITKLNx/oE.\nOffending ED25519 key in /home/alice/.ssh/known_hosts:3\nHost key verification failed.\n```',
      steps: [
        '`getent hosts srv01.corp.lab` returns 10.0.20.10, srv01\'s usual address, so DNS is not sending you elsewhere.',
        'A reinstall generates new host keys, which explains a change, but an attacker would produce the same warning. So verify.',
        'On srv01\'s console, `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` prints `256 SHA256:YYUWcycRPwFdoA8Iq2JSp28CvBA67hlB45ITKLNx/oE root@srv01 (ED25519)`.',
        'The fingerprints match, so the new key is srv01\'s. Run `ssh-keygen -R srv01.corp.lab` and connect again, answering yes.',
      ],
      answer: 'The change is the reinstall: the fingerprint matches the console. Remove the old entry with `ssh-keygen -R srv01.corp.lab` and reconnect.',
    },
    drills: [
      {
        id: 'ssh-hostkey-change-d1', kind: 'single', level: 'beginner', concepts: ['ssh.hostkeys'], learn: ['lesson/ssh/skills', 'lesson/ssh/internals'],
        prompt: 'Where is the private host key that srv01 proves itself with, and where is the copy alice\'s client compares it with?',
        options: [
          { text: 'Private key in /etc/ssh/ssh_host_*_key on srv01; compared with ~/.ssh/known_hosts on ws01', correct: true },
          { text: 'Private key in ~/.ssh/id_ed25519 on ws01; compared with ~/.ssh/authorized_keys on srv01', misconception: 'Those are alice\'s user key files. They prove who alice is, not which server she reached.' },
          { text: 'Both in ~/.ssh/known_hosts on ws01', misconception: 'known_hosts only holds public keys. The server\'s private key never leaves the server.' },
        ],
        explanation: 'The server signs the exchange hash with its private host key; the client checks the signature and compares the public key with its known_hosts entry.',
      },
      {
        id: 'ssh-hostkey-change-d2', kind: 'text', level: 'beginner', concepts: ['ssh.hostkeys'], learn: ['lesson/ssh/skills', 'lesson/ssh/internals'],
        prompt: 'You have verified that srv01.corp.lab\'s new host key is genuine. Type the command that removes the old entry for that name from your known_hosts.',
        accept: ['ssh-keygen -R srv01.corp.lab', /^ssh-keygen\s+(-f\s+\S+\s+)?-R\s+srv01\.corp\.lab(\s+-f\s+\S+)?$/], placeholder: 'command',
        explanation: '`ssh-keygen -R NAME` deletes the lines for that name (it also works when known_hosts stores names hashed). Then connect again and accept the new key.',
      },
      {
        id: 'ssh-hostkey-change-d3', kind: 'text', level: 'intermediate', concepts: ['ssh.hostkeys'], learn: ['lesson/ssh/skills', 'lesson/ssh/deploy'],
        prompt: 'On srv01\'s console, type the command that prints the fingerprint of its ED25519 host key, so you can compare it with the one in the warning.',
        accept: ['ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub', /^(sudo\s+)?ssh-keygen\s+(-lf|-l\s+-f)\s+\/etc\/ssh\/ssh_host_ed25519_key(\.pub)?$/], placeholder: 'command',
        explanation: '`ssh-keygen -lf FILE` prints the key size, the SHA256 fingerprint and the comment. The console is a trusted channel because it does not go over the network path you are checking.',
      },
      {
        id: 'ssh-hostkey-change-d4', kind: 'single', level: 'advanced', concepts: ['ssh.hostkeys', 'dns.resolution'], learn: ['lesson/ssh/skills', 'lesson/ssh/troubleshoot'],
        prompt: 'alice gets the host key warning for srv01.corp.lab. Nobody has changed srv01. `getent hosts srv01.corp.lab` on ws01 returns 10.0.20.11; srv01 is 10.0.20.10. What do you do?',
        options: [
          { text: 'Fix the DNS record (or hosts entry) that points srv01.corp.lab at 10.0.20.11, and leave known_hosts alone', correct: true },
          { text: 'Run ssh-keygen -R srv01.corp.lab and accept the new key', misconception: 'The key belongs to whatever machine has 10.0.20.11. Accepting it trusts the wrong host.' },
          { text: 'Reinstall srv01\'s host keys', misconception: 'srv01 was never contacted: the name resolves to a different address.' },
        ],
        explanation: 'The warning is right: you are talking to a different machine. The fault is name resolution, so correct the record and the warning disappears without touching known_hosts.',
      },
      {
        id: 'ssh-hostkey-change-d5', kind: 'order', level: 'intermediate', concepts: ['ssh.hostkeys'], learn: ['lesson/ssh/skills', 'lesson/ssh/internals'],
        prompt: 'Put the steps for handling a changed host key in order.',
        items: [
          'Read the warning and note the fingerprint it prints',
          'Get the server\'s fingerprint from its console or the change record',
          'Compare the two fingerprints',
          'Only if they match: ssh-keygen -R srv01.corp.lab',
          'Connect again and accept the new key',
        ],
        explanation: 'You need both fingerprints before you can compare, you only remove the old entry once the comparison proves the new key is genuine, and the new key can only be accepted once the old entry is gone.',
      },
    ],
  },
];

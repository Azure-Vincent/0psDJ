// File sharing with SMB (Samba). Examples follow the lab: fs01 (10.0.20.60)
// runs smbd with [office] (/srv/office, read-write for the staff group) and
// [software] (read-only); ws01 uses smbclient, win01 maps drives with net use.
// The sandbox and the tickets run there. Windows file servers, AD member
// servers and RHEL are noted.

import type { Assessment, Lesson, Primer, ServiceGuide } from '../types';

// --- Operate & recover guide ---------------------------------------------------------

export const SMB_GUIDE: ServiceGuide = {
  purpose:
    'SMB (Server Message Block, also called CIFS in its old version) is the file-sharing protocol of Windows, and Samba implements it on Linux. A server offers **shares** (named folders); clients connect over TCP 445, **log on** with a user name and password, and then use files in the share. Every Windows computer can map a share as a drive letter; Linux and macOS clients connect as well. Unlike NFS, the user is authenticated by password (or Kerberos), and the server then acts as that user\'s own account.',
  architecture: [
    { q: 'What does it accomplish?', a: 'Shared folders for Windows, macOS and Linux clients, with per-user authentication, per-share access lists and the server\'s file permissions.' },
    { q: 'How does it work internally?', a: 'A connection goes through four steps: **negotiate** (agree on a dialect: SMB 2.1, 3.0, 3.1.1), **session setup** (authenticate the user: NTLMv2 against Samba\'s password database, or Kerberos in a domain), **tree connect** (open a share: it must exist, its path must exist, the user must be allowed), then **file operations** (create, read, write, close), each checked against the share\'s settings and the Unix permissions of the account.' },
    { q: 'Which protocols does it use?', a: 'SMB2/SMB3 directly over TCP 445. NetBIOS over TCP (137-139, nmbd) is the legacy transport and browsing service; SMB1 is disabled by default in current Samba and Windows (WannaCry used SMB1).' },
    { q: 'Which ports and transport?', a: 'TCP 445 (TCP 139 only for old NetBIOS clients). Firewalls must allow 445 from the client networks; it should never be reachable from the Internet.' },
    { q: 'Which processes and OS components implement it?', a: 'Samba: `smbd` (file service, one child process per client), `nmbd` (NetBIOS names), `winbindd` (domain members). Windows: the Server service (LanmanServer) and Workstation service (LanmanWorkstation) on clients.' },
    { q: 'Which other services does it depend on?', a: 'DNS (or NetBIOS) for the server name, the network path and firewall to 445, Samba\'s user database (standalone) or the AD domain (member server, Kerberos, winbind), the Unix accounts and groups the users map to, and synchronized clocks for Kerberos.' },
    { q: 'How do requests travel?', a: 'dana on win01 runs net use O: \\\\fs01\\office → TCP 445 to fs01 → negotiate SMB 3.1.1 → session setup as WORKGROUP\\dana (NTLMv2, checked against passdb.tdb, mapped to the Unix user dana) → tree connect to office (valid users = @staff: is dana in staff?) → the drive appears; each file she saves is created on fs01 by smbd running as dana, with the share\'s create mask and force group.' },
    { q: 'How do authentication and authorisation work?', a: '**Authentication**: a standalone Samba server keeps its own password hashes (smbpasswd -a), separate from /etc/shadow; an AD member server asks the domain controllers. **Authorisation** has two layers: the share (valid users, read only / write list, guest ok) and the file system (owner, group, mode of each file and directory, as the user\'s Unix account).' },
    { q: 'How does it start at boot?', a: '`smbd.service` (and nmbd.service) start from multi-user.target. smbd re-reads smb.conf for new connections and periodically, so share changes need no restart; users and group membership are looked up at logon.' },
    { q: 'What happens if it terminates unexpectedly?', a: 'Clients lose open files and mapped drives show as disconnected (red X on Windows); unsaved data in open documents can be lost. Windows reconnects persistent mappings when the server is back.' },
  ],
  ports: [
    { port: '445', proto: 'TCP', purpose: 'SMB2/SMB3 (direct hosting): everything a modern client needs' },
    { port: '139', proto: 'TCP', purpose: 'SMB over NetBIOS session service (legacy clients)' },
    { port: '137-138', proto: 'UDP', purpose: 'NetBIOS name service and datagrams (nmbd, network browsing)' },
    { port: '2049', proto: 'TCP', purpose: 'NFS, the Unix alternative on the same server' },
  ],
  processes: [
    { name: 'smbd', platform: 'Linux (Samba, smbd.service)', role: 'Serves shares: one child process per client connection, running as the logged-on user for file access' },
    { name: 'nmbd', platform: 'Linux (Samba)', role: 'NetBIOS name service and browsing (not needed for DNS and \\\\fs01\\share)' },
    { name: 'winbindd', platform: 'Linux (Samba AD member)', role: 'Maps domain users and groups to Unix IDs and checks domain logons' },
    { name: 'LanmanServer / LanmanWorkstation', platform: 'Windows', role: 'The SMB server and client services' },
  ],
  dependencies: {
    title: 'What "dana opens \\\\fs01\\office" depends on (top needs everything below it)',
    caption: 'Each step has its own error: connect (53), logon (1326), share (5 / 67), file (access denied).',
    rows: [
      { label: 'Client', nodes: [{ id: 'cli', label: 'net use / smbclient', sub: 'credentials', kind: 'service' }] },
      { label: 'Path', nodes: [{ id: 'dns', label: 'DNS', sub: 'fs01.corp.lab', kind: 'network' }, { id: 'fw', label: 'fs01 firewall', sub: 'tcp dport 445', kind: 'network' }] },
      { label: 'Logon', nodes: [{ id: 'smbd', label: 'smbd', sub: 'smbd.service', kind: 'service' }, { id: 'pdb', label: 'passdb.tdb', sub: 'smbpasswd -a', kind: 'data' }] },
      { label: 'Share', nodes: [{ id: 'conf', label: 'smb.conf [office]', sub: 'valid users, read only', kind: 'data' }, { id: 'grp', label: 'Unix group staff', sub: 'id dana', kind: 'os' }] },
      { label: 'Files', nodes: [{ id: 'perm', label: '/srv/office', sub: 'root:staff 0770', kind: 'os' }] },
    ],
    edges: [['cli', 'dns'], ['cli', 'fw'], ['fw', 'smbd'], ['smbd', 'pdb'], ['pdb', 'conf'], ['conf', 'grp'], ['grp', 'perm']],
  },
  sequence: {
    title: 'win01 maps \\\\fs01\\office as O:',
    caption: 'SMB 3.1.1 over TCP 445, NTLMv2 against Samba\'s password database. Where each ticket breaks the exchange is noted.',
    lanes: [{ id: 'c', label: 'win01', sub: 'net use (dana)' }, { id: 's', label: 'fs01', sub: 'smbd' }],
    steps: [
      { from: 'c', to: 's', label: 'TCP SYN to 10.0.20.60:445', note: 'Dropped → "System error 53: The network path was not found" (smbclient: NT_STATUS_IO_TIMEOUT).' },
      { from: 'c', to: 's', label: 'Negotiate Protocol Request (SMB 2.02 … 3.1.1)' },
      { from: 's', to: 'c', label: 'Negotiate Protocol Response (3.1.1)' },
      { from: 'c', to: 's', label: 'Session Setup (NTLMv2, WORKGROUP\\dana)', note: 'User not in passdb or wrong password → STATUS_LOGON_FAILURE ("System error 1326"). The server log tells NO_SUCH_USER from WRONG_PASSWORD.' },
      { from: 's', to: 'c', label: 'Session Setup Response (success)' },
      { from: 'c', to: 's', label: 'Tree Connect \\\\fs01\\office', note: 'Not in valid users → STATUS_ACCESS_DENIED (5). Share or its path missing → STATUS_BAD_NETWORK_NAME (67).' },
      { from: 's', to: 'c', label: 'Tree Connect Response: O: is mapped' },
      { from: 'c', to: 's', label: 'Create \\report.docx (write)', note: 'Share read only, or Unix permissions deny dana → STATUS_ACCESS_DENIED on the file.' },
    ],
  },
  files: [
    { path: '/etc/samba/smb.conf', platform: 'Samba server', kind: 'config', perms: 'root:root 0644', contains: '[global] settings and one section per share (path, valid users, read only, force group, masks).', accessed: 'At start and for new connections when changed.', problems: 'Shares default to read-only; typos are ignored; paths are case-sensitive.' },
    { path: '/var/lib/samba/private/passdb.tdb', platform: 'Samba standalone server', kind: 'auth', perms: 'root:root 0600', contains: 'Samba users and their NT password hashes (smbpasswd -a, pdbedit).', accessed: 'At each logon.', problems: 'A Unix account without an entry here cannot log on over SMB.' },
    { path: '/var/log/samba/log.CLIENT, log.smbd', platform: 'Samba server', kind: 'log', perms: 'root:adm 0644', contains: 'Per-client log (log file = /var/log/samba/log.%m): failed logons (auth_audit, with NO_SUCH_USER / WRONG_PASSWORD), refused shares, missing paths.', accessed: 'Written by smbd as clients connect.', problems: 'At the default log level 0 most refusals are not logged: raise log level (1-3) while troubleshooting.' },
    { path: 'Windows: net use / Get-SmbMapping; Event Viewer > SMBClient', platform: 'Windows client', kind: 'log', contains: 'Mapped drives and SMB client errors.', accessed: 'On connection.', problems: 'Windows shows only the system error number; the server log says why.' },
  ],
  management: [
    {
      platform: 'Linux client',
      tasks: [
        { task: 'Which shares does the server offer?', command: 'smbclient -L fs01 -U alice', explain: 'Tests DNS, port 445 and the logon in one go.', sim: true },
        { task: 'Use a share', command: 'smbclient //fs01/office -U alice -c "ls; get budget-2025.txt"', explain: 'Tests the tree connect and file access.', sim: true },
        { task: 'Write test', command: 'smbclient //fs01/office -U alice -c "put /etc/hostname test.txt"', explain: 'Writes need both a writable share and Unix permissions.', sim: true },
        { task: 'Mount a share', command: 'mount -t cifs //fs01/office /mnt/office -o credentials=/root/.smbcred,uid=alice', explain: 'cifs-utils mounts SMB shares; the credentials file holds username= and password=. Not simulated.' },
      ],
    },
    {
      platform: 'Samba server (fs01)',
      tasks: [
        { task: 'Check the configuration', command: 'testparm -s', explain: 'Unknown parameters and the effective share settings.', sim: true },
        { task: 'Samba users', command: 'pdbedit -L\nsmbpasswd -a carol', explain: 'Who can log on; add a user with a Samba password.', sim: true },
        { task: 'Who is connected?', command: 'smbstatus', explain: 'Sessions and connected shares (win01\'s mapped drives).', sim: true },
        { task: 'Why was someone refused?', command: 'tail /var/log/samba/log.ws01', explain: 'The per-client log names the failed step.', sim: true },
        { task: 'Group membership and directory permissions', command: 'id dana\nls -ld /srv/office', explain: 'The second layer of authorisation.', sim: true },
      ],
    },
    {
      platform: 'Windows client',
      tasks: [
        { task: 'Map and list drives', command: 'net use O: \\\\fs01\\office /user:dana *\nnet use', explain: 'The system error number identifies the failing step.', sim: true },
        { task: 'Is 445 reachable?', command: 'Test-NetConnection fs01 -Port 445', explain: 'TcpTestSucceeded : True means the network path and firewall are fine.', sim: true },
      ],
    },
    {
      platform: 'Windows Server (file server)',
      tasks: [
        { task: 'Shares', command: 'New-SmbShare -Name Office -Path D:\\Office -FullAccess "CORP\\Staff"\nGet-SmbShare\nGet-SmbShareAccess Office', explain: 'Share permissions plus NTFS permissions: the more restrictive wins, like Samba\'s two layers.' },
      ],
    },
  ],
  actions: [
    { action: 'smbpasswd -a USER', when: 'A new user must use SMB on a standalone Samba server.', effect: 'The user can log on with that password.', risk: 'The Samba password is separate from the Unix one: tell the user which is which.' },
    { action: 'Edit smb.conf, testparm -s', when: 'Changing a share.', effect: 'New connections use the new settings (no restart needed; smbcontrol all reload-config applies at once).', risk: 'Existing sessions keep the old share settings until they reconnect.' },
    { action: 'systemctl restart smbd', when: 'After [global] changes such as interfaces or protocol versions.', effect: 'Restarts the service.', risk: 'Every client loses its open files.' },
  ],
  workflow: [
    { question: 'Can the client reach port 445?', why: 'Nothing else can work if TCP 445 is not reachable. A timeout and "refused" point to different causes (firewall versus smbd).', command: 'smbclient -L fs01 -U alice\nTest-NetConnection fs01 -Port 445', healthy: 'The share list, or TcpTestSucceeded : True', broken: 'NT_STATUS_IO_TIMEOUT (dropped), NT_STATUS_CONNECTION_REFUSED (smbd down), system error 53.', next: 'Then the logon.', sim: true },
    { question: 'Does the logon work?', why: 'Samba keeps its own password database. A Unix account without a Samba password, or a disabled entry, fails at logon.', command: 'smbclient -L fs01 -U carol\ntail /var/log/samba/log.ws01', healthy: 'The share list', broken: 'session setup failed: NT_STATUS_LOGON_FAILURE; the log says NO_SUCH_USER (smbpasswd -a missing) or WRONG_PASSWORD.', next: 'Then the share.', sim: true },
    { question: 'Does the share let this user in?', why: 'After logon, the share\'s own rules (valid users, path) decide whether this user may open it.', command: 'smbclient //fs01/office -U dana -c ls\ntestparm -s\nid dana', healthy: 'The directory listing', broken: 'NT_STATUS_ACCESS_DENIED (valid users / group), NT_STATUS_BAD_NETWORK_NAME (no such share, or its path is missing).', next: 'Then writing.', sim: true },
    { question: 'Can the user write?', why: 'Writing needs both a writable share (read only is the default) and Unix permissions that let the account write.', command: 'smbclient //fs01/office -U dana -c "put /etc/hostname t.txt"\nls -ld /srv/office', healthy: 'putting file /etc/hostname as \\t.txt', broken: 'NT_STATUS_ACCESS_DENIED opening remote file: read only share (default!) or Unix permissions.', next: 'Fix the layer that refuses, test again as the real user.', sim: true },
  ],
  failures: [
    { symptom: 'NT_STATUS_LOGON_FAILURE / System error 1326 for one user', causes: ['No Samba password (smbpasswd -a never run)', 'Wrong password', 'Account disabled (smbpasswd -d)'], diagnose: ['pdbedit -L', 'The Auth: line in /var/log/samba/log.CLIENT'], fix: 'smbpasswd -a USER (or -e to enable).', verify: 'smbclient -L SERVER -U USER lists the shares.' },
    { symptom: 'Access is denied (5) / tree connect NT_STATUS_ACCESS_DENIED', causes: ['User not in the share\'s valid users (missing group)', 'Guest session on a share without guest ok', 'The directory cannot be entered by the user'], diagnose: ['testparm -s', 'id USER', 'The share log line "not permitted to access this share"'], fix: 'Fix the group membership (usermod -aG) rather than opening the share.', verify: 'The tree connect succeeds as that user.' },
    { symptom: 'The network name cannot be found (67) / NT_STATUS_BAD_NETWORK_NAME', causes: ['The share name is wrong', 'The share\'s path does not exist (typo, case)'], diagnose: ['smbclient -L SERVER', 'canonicalize_connect_path in the log', 'ls -ld PATH'], fix: 'Correct the path in smb.conf.', verify: 'The share lists its files.' },
    { symptom: 'Users can read but not write', causes: ['The share is read-only (default)', 'Unix permissions or ownership deny the user'], diagnose: ['testparm -s', 'ls -ld on the server'], fix: 'read only = no on the share, and correct group/mode on the directory.', verify: 'A write test as the real account.' },
  ],
  verification: [
    { check: 'Configuration valid', command: 'testparm -s', expect: 'Loaded services file OK. and no Unknown parameter lines' },
    { check: 'Listening', command: 'ss -tlnp', expect: 'smbd on 0.0.0.0:445' },
    { check: 'Logon and share', command: 'smbclient //fs01/office -U alice -c ls', expect: 'The share\'s files' },
    { check: 'Write test', command: 'smbclient //fs01/office -U alice -c "put /etc/hostname t.txt"', expect: 'putting file ... and the file on the server owned by the user, with the share\'s group' },
  ],
  refIds: ['smbclient', 'smbpasswd', 'testparm', 'file:smb-conf', 'net-use', 'ss', 'nft'],
};

// --- Lesson -------------------------------------------------------------------------

export const SMB_LESSON: Lesson = {
  id: 'smb',
  moduleId: 'F',
  title: 'File sharing (SMB and Samba)',
  level: 'intermediate',
  summary: 'Here you\'ll follow an SMB connection from TCP 445 through logon and share to file access. We\'ll look at how Samba keeps its own users and shares, why shares are read-only by default, and how Windows error numbers and Samba\'s log let you tell which step failed.',
  concepts: ['files.smb', 'linux.permissions', 'fw.path'],

  what: `
**SMB** (Server Message Block) is the file-sharing protocol of Windows, and **Samba** is the software that implements it on Linux. A server offers **shares**, which are named folders such as \\\\fs01\\office. People often use a share through a mapped drive letter such as O:. macOS and Linux clients can connect too.

How is this different from [NFS](#/lesson/nfs/what)? NFS trusts the user numbers a client sends. SMB doesn't: it makes each user **log on**. After that, Samba checks access twice. Once against the share's settings in smb.conf, and once against the Linux file permissions of the account. All of it runs over TCP port 445.

### The pieces
- **smb.conf** on the server: it has one section per share, and each section says the path, who may use the share, and whether it's read-only or writable.
- **Samba users**: a standalone server keeps its own password database, which you fill with \`smbpasswd -a\`. In a domain, the domain controllers check the passwords instead.
- **The Unix side**: every Samba user is also a Unix account on the server, and file access is checked with that account's normal permissions.
- **Clients**: on Windows you use \`net use\` and Explorer, and on Linux you use \`smbclient\` (and \`mount -t cifs\`).

> Lab: **fs01** (10.0.20.60) runs Samba next to its NFS server. It has two shares: [office] is /srv/office (read-write for the Unix group staff), and [software] is /srv/software (read-only). alice and dana have Samba passwords. **ws01** uses smbclient, and **win01** maps drives with \`net use\`. Here's what the sandbox simulates: smb.conf share options, \`smbpasswd\`, \`pdbedit\`, the SMB2 connection steps with their NT_STATUS and Windows system errors, per-client logs, \`testparm\`, \`smbstatus\`. And here's what it doesn't simulate: Kerberos and AD membership (NTLMv2 only), signing and encryption, interactive smbclient (-c only), mount.cifs, NetBIOS (nmbd).

:::practice
Q: Which two layers both have to allow a user to write a file through Samba?
A: The **share** in smb.conf (it must be writable for that user) and the **Unix permissions** of the folder for the user's Unix account.
Q: Which TCP port must be reachable for SMB from Windows 10 clients?
A: Port **445**.
:::

`,

  internals: `
### 1. Four steps, four kinds of error
Every SMB access goes through the same four steps, and each step has its own typical error:
| Step | What is checked | Typical error (smbclient / Windows) |
|---|---|---|
| Connect | name, route, firewall, smbd listening on 445 | NT_STATUS_IO_TIMEOUT, NT_STATUS_CONNECTION_REFUSED / **53** |
| Session setup | user and password (Samba's passdb or the domain) | NT_STATUS_LOGON_FAILURE / **1326** |
| Tree connect | share exists, path exists, valid users, guest | NT_STATUS_BAD_NETWORK_NAME / **67**, NT_STATUS_ACCESS_DENIED / **5** |
| File operation | share writable, Unix permissions of the account | NT_STATUS_ACCESS_DENIED opening remote file |

You can test the steps one at a time. \`smbclient -L server\` stops after session setup. \`smbclient //server/share -c ls\` goes one step further and adds the tree connect. A \`put\` tests writing. That is the whole troubleshooting method: run them in order and see where it stops.

:::practice
Q: \`smbclient //fs01/accounts -U dana\` fails with NT_STATUS_BAD_NETWORK_NAME. Which step failed?
A: It's the **tree connect**: the share name doesn't exist (or its path is missing).
Q: \`smbclient -L fs01 -U dana\` lists shares fine, but writing a file fails. Which steps have you proved, and which is left?
A: You've proved that connect and session setup (logon) work. What remains is the **file operation**: whether the share is writable and whether the Unix permissions allow dana.
:::

### 2. Samba's own users
Why can't a standalone Samba server use /etc/shadow? Because SMB clients never send the password itself. They only send an NTLM response computed from the password's hash. To check that response, Samba has to store NT hashes of its own, and it keeps them in **passdb.tdb**.

Two commands manage that database. \`smbpasswd -a carol\` adds carol (the Unix account must exist already), and \`pdbedit -L\` lists who can log on.

Here's the trap. A Unix user who is missing from that database gets exactly the same error as someone who typed a wrong password. Only the server log tells the two apart:
\`\`\`
Auth: [SMB2,(null)] user [WORKGROUP]\\[carol] ... status [NT_STATUS_NO_SUCH_USER] ...
\`\`\`
It's different on an **AD member server** (security = ads, winbind). There the domain controllers check passwords with Kerberos, so you don't need local Samba passwords.

:::practice
Q: A new user frank was created with useradd and can log on over SSH, but SMB logons fail. Which command is missing?
A: \`smbpasswd -a frank\` is missing. Samba keeps its own password database and can't use /etc/shadow.
Q: Which command lists the users who can log on to a standalone Samba server?
A: That's \`pdbedit -L\`.
:::

### 3. Shares
Here's the section for the office share in smb.conf:
\`\`\`
[office]
   path = /srv/office
   valid users = @staff
   read only = no
   force group = staff
   create mask = 0660
   directory mask = 0770
\`\`\`
- **valid users**: the names and @groups that are allowed to connect. If the line is missing, everybody who can log on may connect.
- **read only** defaults to **yes**. So a share is read-only unless it says \`read only = no\` (or \`writable = yes\`). If you need exceptions, **write list** names them.
- **force group** makes new files belong to the group. **create mask** / **directory mask** limit the modes of new files and directories (Samba starts from 0666 / 0777).
- A path that doesn't exist makes the share unusable, and remember that Linux paths are **case-sensitive**. The client gets NT_STATUS_BAD_NETWORK_NAME, as if the share didn't exist at all.

smbd reads smb.conf again for new connections, so you don't need a restart after changing a share. To see what Samba understood, run \`testparm -s\`. Note that it only prints non-default values, so if you see no "read only = No" line, the share is read-only.

:::practice
Q: A share has \`path = /srv/Scans\` but the directory is /srv/scans. What do clients see?
A: They see **NT_STATUS_BAD_NETWORK_NAME**, as if the share didn't exist. Linux paths are case-sensitive.
Q: You add \`read only = no\` to a share. Do you need to restart smbd?
A: **No.** smbd re-reads smb.conf for new connections. You can check what Samba understood with \`testparm -s\`.
:::

### 4. Two layers of authorisation
Say the share allows a write. What happens next? smbd performs the write **as the user's Unix account**, so the directory must allow that user too (through its owner, group and mode).

The share can only restrict further. It can never grant what the file system refuses. If you know Windows, this is the same idea as share permissions plus NTFS permissions.

:::practice
Q: A share says \`read only = no\`, but the directory is owned by root with mode 755. Can user erin write?
A: **No.** smbd writes as erin's Unix account, and the file system refuses. The share can't grant what the file system denies.
Q: Which Windows concept is this the same as?
A: **Share permissions plus NTFS permissions**: both have to allow the access.
:::

### 5. SMB compared with NFS
Now that you've seen both protocols, here they are side by side:
| | NFS (sec=sys) | SMB |
|---|---|---|
| Who is the user? | the number the client sends | authenticated by password / Kerberos |
| Access control | client list + Unix permissions | users/groups per share + Unix permissions |
| Typical clients | Linux/Unix servers | Windows, macOS, Linux desktops |
| Port | 2049 | 445 |

:::practice
Q: Which protocol authenticates the user with a password or Kerberos by default, and which simply trusts a number sent by the client?
A: **SMB** authenticates the user. **NFS with sec=sys** trusts the UID the client sends.
Q: Which ports do the two protocols use?
A: NFSv4 uses TCP **2049**, and SMB2/3 uses TCP **445**.
:::

### 6. Security
A few rules cover most of it:
- Never expose 445 to the Internet.
- Keep SMB1 disabled (server min protocol = SMB2_10 or higher).
- Avoid guest access. In particular, \`map to guest = bad user\` silently turns unknown users into guests.
- Where you can't trust the network, require signing or encryption (\`server signing\`, \`smb encrypt\`).
- Limit shares to groups.

:::practice
Q: Why is \`map to guest = bad user\` risky?
A: It silently turns logons with **unknown user names** into guest sessions. So mistyped or made-up users get guest access instead of an error.
Q: Which setting keeps SMB1 off on a Samba server?
A: \`server min protocol = SMB2_10\` (or higher).
:::

`,

  deployment: [
    {
      id: 'debian',
      platform: 'Debian 12 / Ubuntu (Samba standalone server)',
      summary: 'Share /srv/office with the staff group. Steps marked simulated can be tried in the sandbox (fs01 already runs this setup).',
      prerequisites: ['The directory and the Unix group: groupadd staff; mkdir /srv/office; chown root:staff /srv/office; chmod 0770 /srv/office.', 'Users as Unix accounts (they need no shell: -s /usr/sbin/nologin).'],
      steps: [
        { title: 'Install Samba', command: 'sudo apt install -y samba smbclient\nsystemctl status smbd', what: 'smbd, nmbd, testparm, smbpasswd, pdbedit.', why: 'smbclient tests the server from the command line.', expected: 'Active: active (running)' },
        { title: 'Define the share', command: '[office]\n   path = /srv/office\n   valid users = @staff\n   read only = no\n   force group = staff\n   create mask = 0660\n   directory mask = 0770', what: 'At the end of /etc/samba/smb.conf.', why: 'Only staff; read-write; files stay group-owned and closed to others.', expected: '' },
        { title: 'Check it', command: 'testparm -s', what: 'Validate and show what Samba understood.', why: 'Typos are ignored silently otherwise.', expected: '[office]\n\tpath = /srv/office\n\tread only = No\n\tvalid users = @staff', simulated: true },
        { title: 'Give users a Samba password', command: 'smbpasswd -a carol\npdbedit -L', what: 'Add each user to Samba\'s database.', why: 'The Unix password is not used for SMB logons.', expected: 'Added user carol.', simulated: true },
        { title: 'Firewall', command: 'nft list ruleset', what: 'Allow TCP 445 from the client networks only.', why: 'SMB must never be reachable from the Internet.', expected: 'ip saddr 10.0.0.0/16 tcp dport 445 accept', simulated: true },
        { title: 'Test from a client', command: 'smbclient //fs01/office -U alice -c "ls; put /etc/hostname test.txt"', what: 'Logon, share and write in one go.', why: 'Proves every layer as a real user.', expected: 'putting file /etc/hostname as \\test.txt (2.0 kb/s) (average 2.0 kb/s)', simulated: true },
      ],
    },
    {
      id: 'rhel',
      platform: 'RHEL 9',
      summary: 'Same smb.conf; package samba; firewalld service samba; SELinux needs the share directory labelled for Samba.',
      prerequisites: ['dnf install samba samba-client'],
      steps: [
        { title: 'Firewall and SELinux', command: 'sudo firewall-cmd --permanent --add-service=samba && sudo firewall-cmd --reload\nsudo semanage fcontext -a -t samba_share_t "/srv/office(/.*)?" && sudo restorecon -R /srv/office\nsudo systemctl enable --now smb', what: 'Open 445, label the directory, start smb.service.', why: 'Without the samba_share_t label SELinux denies smbd access, which looks like a permission problem.', expected: 'success' },
      ],
    },
    {
      id: 'windows',
      platform: 'Windows Server (file server)',
      summary: 'Windows Server shares folders natively (File and Storage Services). Share permissions and NTFS permissions both apply, the more restrictive wins; domain groups grant access.',
      prerequisites: ['A domain or local groups for access.'],
      steps: [
        { title: 'Create the share', command: 'New-SmbShare -Name Office -Path D:\\Office -ChangeAccess "CORP\\Staff"\nicacls D:\\Office /grant "CORP\\Staff:(OI)(CI)M"', what: 'Share permission Change plus NTFS Modify for the group.', why: 'Both layers must allow writing.', expected: '' },
        { title: 'Map it on clients', command: 'net use O: \\\\fs01\\office /persistent:yes', what: 'Or a Group Policy drive map.', why: 'Users get the same drive letter everywhere.', expected: 'The command completed successfully.' },
      ],
    },
  ],

  configIntro: `
With Samba, all the configuration is on the server. There are three places to know:
- **/etc/samba/smb.conf**: it has a [global] section (server role, logging, protocols, guest mapping) and then one section per share.
- **Samba's user database** (passdb.tdb, which you manage with smbpasswd/pdbedit). This one only applies on a standalone server.
- **Unix accounts, groups and directory permissions**: these are the second layer, and they're checked for every file.

After every edit, check your work with \`testparm -s\`.
`,

  configFiles: [
    { platform: 'Samba (Debian / Ubuntu / RHEL)', items: [
      { path: '/etc/samba/smb.conf', purpose: 'Global settings and shares.' },
      { path: '/var/lib/samba/private/passdb.tdb', purpose: 'Samba users and password hashes (smbpasswd -a).' },
      { path: '/var/log/samba/log.%m', purpose: 'Per-client logs (log level decides the detail).' },
    ] },
    { platform: 'Windows', items: [
      { path: 'Get-SmbShare / Get-SmbShareAccess; folder Properties > Security', purpose: 'Share and NTFS permissions.' },
    ] },
  ],

  directives: [
    { name: 'path', compiledDefault: '(none)', recommended: 'An existing directory with the right group', explanation: 'The directory the share exposes.', security: 'Never share / or system directories.' },
    { name: 'valid users', compiledDefault: '(everyone who can log on)', recommended: '@group', explanation: 'Who may connect to the share.', security: 'Without it, every Samba user can open the share (file permissions still apply).' },
    { name: 'read only / writable / write list', compiledDefault: 'read only = yes', recommended: 'read only = no only where needed', explanation: 'Whether the share allows writes, and for whom.', security: 'Read-only shares limit what a compromised account or ransomware can encrypt.' },
    { name: 'force group, create mask, directory mask', compiledDefault: '(none), 0744, 0755', recommended: 'force group = the share group, 0660 / 0770', explanation: 'Ownership and modes of new files.', security: 'Keeps new files closed to others.' },
    { name: 'guest ok / map to guest', compiledDefault: 'no / never', recommended: 'no / never', explanation: 'Access without a password; turning unknown users into guests.', security: 'Guest access is unauthenticated and blocked by current Windows clients.' },
    { name: 'server min protocol', compiledDefault: 'SMB2_02', recommended: 'SMB2_10 or SMB3', explanation: 'Oldest dialect accepted.', security: 'Never re-enable SMB1 (NT1).' },
  ],

  operateIntro: `
### Before you change a share
- Edit smb.conf and run \`testparm -s\`. Then test as a real user from a client (\`smbclient ... -c "put ..."\`), because that's the only test that covers every step.
- A new user needs two things: \`useradd\` **and** \`smbpasswd -a\`. After that, add them to the share's group with \`usermod -aG\`.
- While you're troubleshooting, raise \`log level\` (2 is enough). The per-client log then names the step that fails.

:::practice
Q: List the three commands that make a new user able to use a group share on a standalone Samba server.
A: You need \`useradd NAME\` (the Unix account), \`smbpasswd -a NAME\` (the Samba password), and \`usermod -aG GROUP NAME\` (membership of the share's group).
Q: Which command shows what Samba understood from smb.conf after your edit?
A: That's \`testparm -s\`.
:::

`,
  troubleshootingIntro: `
### Connect, log on, open the share, use the file
Every SMB access goes through four steps, in this order, and each one fails in its own way. Your job is to find the first step that fails.

1. **Connect.** Can the client reach TCP port 445? Try \`smbclient -L fs01\` or \`Test-NetConnection fs01 -Port 445\`. If you get a timeout, a firewall is dropping the connection. If you get "refused", smbd isn't running.
2. **Log on.** "session setup failed" (Windows error 1326) means the user name or password was rejected. \`pdbedit -L\` lists the users Samba knows, and remember that a Unix account alone isn't enough. To find out why the logon failed, read the "Auth:" line in /var/log/samba/log.CLIENT.
3. **Open the share.** "tree connect failed" (Windows error 5 or 67) means the logon worked, but either this user may not use this share or the share's folder doesn't exist. Three commands help here: \`testparm -s\` shows the effective settings (valid users, path), \`id USER\` shows the user's groups, and \`ls -ld PATH\` shows whether the folder exists.
4. **Use the file.** "ACCESS_DENIED opening remote file" means one of two things: the share is read-only (which is Samba's default), or the Linux permissions don't allow this account to write.

Windows only shows you a number (53, 1326, 5, 67). The server's log tells you why, so read it.

:::practice
Q: \`net use\` reports System error 1326. Which step failed, and where is the reason?
A: Step 2, **log on**: the user name or password was rejected. The server's per-client log ("Auth:" line) says why, and \`pdbedit -L\` shows whether Samba knows the user.
Q: \`smbclient -L fs01\` times out from a client. Which step failed, and what is the likely cause?
A: Step 1, **connect**: a firewall is dropping TCP 445 (a refused connection would mean smbd isn't running).
:::

`,

  errorMap: [
    { message: 'do_connect: Connection to fs01 failed (Error NT_STATUS_IO_TIMEOUT)', layer: 'Network / firewall', meaning: 'No answer on TCP 445.', firstCheck: 'nft list ruleset on the server; Test-NetConnection -Port 445' },
    { message: 'do_connect: Connection to fs01 failed (Error NT_STATUS_CONNECTION_REFUSED)', layer: 'Service', meaning: 'smbd does not listen.', firstCheck: 'systemctl status smbd; ss -tlnp' },
    { message: 'session setup failed: NT_STATUS_LOGON_FAILURE', layer: 'Authentication', meaning: 'Wrong password or user unknown to Samba.', firstCheck: 'pdbedit -L; Auth: line in /var/log/samba/log.CLIENT' },
    { message: 'System error 1326 has occurred. The user name or password is incorrect.', layer: 'Authentication', meaning: 'Same, seen from Windows.', firstCheck: 'The server log' },
    { message: 'tree connect failed: NT_STATUS_ACCESS_DENIED / System error 5', layer: 'Share authorisation', meaning: 'The share refuses this user.', firstCheck: 'testparm -s (valid users); id USER' },
    { message: 'tree connect failed: NT_STATUS_BAD_NETWORK_NAME / System error 67', layer: 'Share definition', meaning: 'No such share, or its path does not exist.', firstCheck: 'smbclient -L; canonicalize_connect_path in the log; ls -ld PATH' },
    { message: 'NT_STATUS_ACCESS_DENIED opening remote file \\x', layer: 'Share or file system', meaning: 'Write refused: read only share, or Unix permissions.', firstCheck: 'testparm -s; ls -ld on the server' },
    { message: 'System error 53 has occurred. The network path was not found.', layer: 'Name / network', meaning: 'The client could not reach SMB on that name.', firstCheck: 'Resolve-DnsName fs01; Test-NetConnection fs01 -Port 445' },
  ],

  scenarioIds: ['smb-new-user', 'smb-valid-users', 'smb-share-path', 'smb-read-only'],
  assessmentId: 'smb',
  references: [
    { title: 'smb.conf(5) manual page (Samba)', url: 'https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html' },
    { title: 'Samba Wiki: Setting up Samba as a Standalone Server', url: 'https://wiki.samba.org/index.php/Setting_up_Samba_as_a_Standalone_Server' },
    { title: 'smbclient(1) manual page', url: 'https://www.samba.org/samba/docs/current/man-html/smbclient.1.html' },
    { title: 'Microsoft Learn: SMB overview (Windows Server)', url: 'https://learn.microsoft.com/windows-server/storage/file-server/file-server-smb-overview' },
    { title: 'Microsoft Learn: net use', url: 'https://learn.microsoft.com/windows-server/administration/windows-commands/net-use' },
    { title: 'Red Hat: Using Samba as a server (RHEL 9)', url: 'https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/configuring_and_using_network_file_services/assembly_using-samba-as-a-server_configuring-and-using-network-file-services' },
  ],
  guide: SMB_GUIDE,
};

// --- Primer -------------------------------------------------------------------------

export const SMB_PRIMER: Primer = {
  oneLiner: 'A file server offers **shares** (\\\\fs01\\office). A client connects on TCP 445, **logs on** with a user name and password, opens the share, and from then on reads and writes files there as that user. **Samba** is the SMB server for Linux.',
  analogy: `
Picture a company archive with a reception desk. At the door (port 445) you show your badge. The desk checks it against **its own visitor list**, not the HR database. That's why a new employee who was never added to the desk's list is turned away, and they get the same message as someone with a forged badge.

Next you ask for a room (the share). The room has a list of departments that are allowed in, and some rooms are "reading only" unless a sign says otherwise. Once you're inside, each drawer still has its own lock (Unix permissions). The room rules can only restrict. They can never open a locked drawer.`,
  ideas: [
    {
      title: 'Four steps: connect, log on, open the share, use files',
      explain: 'Each step fails with its own error. That\'s useful, because it means the message tells you where to look.',
      example: `You can test them in order. \`smbclient -L fs01 -U alice\` tests connect and logon, \`smbclient //fs01/office -U alice -c ls\` adds the share, and \`-c "put /etc/hostname t.txt"\` tests writing.`,
    },
    {
      title: 'Samba has its own users',
      explain: `A Unix account isn't enough on its own. \`smbpasswd -a\` gives it a Samba password, and \`pdbedit -L\` lists who can log on.`,
      example: 'Take carol. She exists on fs01 (id carol) but she isn\'t in pdbedit -L, so every logon fails with NT_STATUS_LOGON_FAILURE.',
    },
    {
      title: 'Shares decide who and whether to write',
      explain: `\`valid users = @staff\` limits who may open the share. As for writing, a share is read-only unless it says \`read only = no\`.`,
      example: 'On fs01, [office] has valid users = @staff and read only = no, while [software] is read-only.',
    },
    {
      title: 'Then the Unix permissions apply',
      explain: 'On the server, smbd works as the user\'s Unix account. So the directory\'s owner, group and mode must allow the access as well.',
      example: '/srv/office is root:staff 0770, so dana can write there because she is in the staff group.',
    },
  ],
  walkthrough: {
    title: 'dana maps \\\\fs01\\office on win01',
    steps: [
      { label: 'Connect', detail: `dana runs \`net use O: \\\\fs01\\office /user:dana\`, which connects to fs01 on TCP 445.` },
      { label: 'Log on', detail: 'Samba checks dana\'s password against its own database (smbpasswd), then maps her to the Unix user dana.' },
      { label: 'Open the share', detail: `[office] allows @staff. On fs01, \`id dana\` lists staff, so the tree connect succeeds.` },
      { label: 'Use files', detail: 'She saves a file. smbd creates it as dana, with group staff (force group) and mode 0660 (create mask).' },
      { label: 'Visible on the server', detail: `On fs01, \`smbstatus\` shows her session and \`ls -l /srv/office\` shows the file.` },
    ],
  },
  misconceptions: [
    { myth: 'A Linux user can log on to Samba with the Linux password.', truth: 'A standalone Samba server has its own password database, and you add users to it with smbpasswd -a.' },
    { myth: 'If the share is writable, everyone in it can write.', truth: 'The Unix permissions of the directory have to allow the user too.' },
    { myth: 'A new share is writable unless restricted.', truth: 'It\'s the other way round: Samba shares are read-only by default.' },
    { myth: '"Access is denied" means a wrong password.', truth: 'A wrong password is error 1326. Error 5 means you logged on, but the share refused you.' },
  ],
  checks: [
    { q: 'Which TCP port does SMB use?', a: '445' },
    { q: 'A user exists on the Samba server but every SMB logon fails. What do you check first?', a: 'Run pdbedit -L to see whether the user has a Samba password (smbpasswd -a).' },
    { q: 'What is a share\'s default for read only?', a: 'The default is yes: a share is read-only unless it says read only = no.' },
    { q: 'Windows says System error 67. Which step failed?', a: 'The tree connect failed: the share or its path doesn\'t exist.' },
  ],
};

// --- Assessment -------------------------------------------------------------------------

export const SMB_ASSESSMENT: Assessment = {
  id: 'smb',
  title: 'SMB and Samba knowledge check',
  questions: [
    {
      id: 'smb-q-steps',
      kind: 'order',
      level: 'beginner',
      learn: ['lesson/smb/internals'],
      prompt: 'Order the steps of an SMB connection.',
      items: ['TCP connection to port 445', 'Negotiate the SMB dialect', 'Session setup (log on)', 'Tree connect (open the share)', 'Create / read / write files'],
      concepts: ['files.smb'],
      explanation: 'Connect → negotiate → authenticate → share → file operations; each step has its own errors.',
    },
    {
      id: 'smb-q-passdb',
      kind: 'single',
      level: 'beginner',
      learn: ['lesson/smb/internals'],
      prompt: 'carol was created on the Samba server with useradd and passwd. Her SMB logons fail; the server log says NT_STATUS_NO_SUCH_USER. What is missing?',
      options: [
        { text: 'smbpasswd -a carol', correct: true },
        { text: 'Adding carol to valid users', misconception: 'valid users is checked at the tree connect, after a successful logon.' },
        { text: 'read only = no', misconception: 'That concerns writes after the share is open.' },
        { text: 'Restarting smbd', misconception: 'The user database is read at each logon; it lacks carol.' },
      ],
      concepts: ['files.smb'],
      explanation: 'A standalone Samba server checks passwords against its own database; Unix passwords are not used.',
    },
    {
      id: 'smb-q-errors',
      kind: 'single',
      level: 'intermediate',
      learn: ['lesson/smb/troubleshoot'],
      prompt: 'net use O: \\\\fs01\\office /user:dana gives "System error 5: Access is denied." What does that tell you?',
      options: [
        { text: 'The logon worked; the share refused dana (valid users, group membership)', correct: true },
        { text: 'The password is wrong', misconception: 'A wrong password gives error 1326.' },
        { text: 'Port 445 is blocked', misconception: 'That gives error 53 (network path not found).' },
        { text: 'The share does not exist', misconception: 'That gives error 67.' },
      ],
      concepts: ['files.smb'],
      explanation: 'Error 5 comes after session setup: the share (or its directory) refuses this user.',
    },
    {
      id: 'smb-q-readonly',
      kind: 'single',
      level: 'intermediate',
      learn: ['lesson/smb/internals'],
      prompt: 'A new share has path = /srv/scans and valid users = scanner. /srv/scans is owned by scanner with mode 750. The scanner can list but not upload. Why?',
      options: [
        { text: 'The share is read-only: Samba\'s default is read only = yes', correct: true },
        { text: 'The Unix permissions deny scanner', misconception: 'scanner owns the directory with rwx.' },
        { text: 'scanner has no Samba password', misconception: 'Then it could not list either.' },
      ],
      concepts: ['files.smb'],
      explanation: 'Writes need both the share (read only = no) and the file system to allow them.',
    },
    {
      id: 'smb-q-port',
      kind: 'text',
      level: 'beginner',
      learn: ['lesson/smb/internals'],
      prompt: 'Which TCP port must a firewall allow for SMB2/SMB3?',
      accept: ['445'],
      placeholder: 'port',
      concepts: ['files.smb'],
      explanation: 'Direct SMB hosting uses TCP 445 (139 only for NetBIOS-era clients).',
    },
    {
      id: 'smb-q-secure',
      kind: 'multi',
      level: 'advanced',
      learn: ['lesson/smb/internals'],
      prompt: 'Which settings make a Samba file server safer? (choose all that apply)',
      options: [
        { text: 'valid users = @group on each share', correct: true },
        { text: 'server min protocol = SMB2_10 (no SMB1)', correct: true },
        { text: 'Allowing TCP 445 only from the internal client networks', correct: true },
        { text: 'map to guest = bad user', misconception: 'That turns unknown users into guests instead of refusing them.' },
      ],
      concepts: ['files.smb'],
      explanation: 'Limit who can connect (firewall, valid users), keep old protocols off, and never fall back to guest.',
    },
  ],
};

import type { Skill } from '../types';

// Core skills of the SMB lesson. Lab: fs01 (10.0.20.60) runs Samba as a standalone server with
// [office] (/srv/office, root:staff 0770, valid users = @staff, read only = no, force group = staff,
// create mask 0660, directory mask 0770) and [software] (read-only). alice and dana have Samba
// passwords; ws01 uses smbclient, win01 maps drives with net use.

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'smb-locate-step',
    title: 'Name the step that failed from an SMB error',
    why: 'Windows only shows a number and smbclient only shows an NT_STATUS code. Each one belongs to exactly one step of the connection, which tells you where to look before you touch anything.',
    teach: `
Every SMB access goes through the same steps, in order:

1. **Connect**: TCP to port 445 (name resolution, route, firewall, smbd listening).
2. **Session setup**: the logon. The user name and password are checked against Samba's password database (or the domain).
3. **Tree connect**: opening the share. The share must exist, its path must exist, and the user must be allowed (valid users).
4. **File operation**: reading or writing a file. The share must allow it (read only) and so must the Unix permissions of the user's account.

Each step has its own errors:

| Step | smbclient | Windows |
|---|---|---|
| Connect | NT_STATUS_IO_TIMEOUT (dropped), NT_STATUS_CONNECTION_REFUSED (nothing listening) | 53 |
| Session setup | NT_STATUS_LOGON_FAILURE | 1326 |
| Tree connect | NT_STATUS_BAD_NETWORK_NAME / NT_STATUS_ACCESS_DENIED | 67 / 5 |
| File operation | NT_STATUS_ACCESS_DENIED opening remote file | access denied on the file |

To use the table, ask two questions. Which step does this message belong to? Then, because the steps run in order, **every step before it worked**. Error 5 proves that the network and the password are fine, so changing the password is pointless.

Watch the two meanings of "access denied". At tree connect it means the share refused this user. During a file operation it means the share is read-only or the Unix permissions refuse the write. The text around it ("tree connect failed" versus "opening remote file") tells them apart.

Where the client only gives a number, the server's per-client log (/var/log/samba/log.CLIENT) gives the reason.
`,
    example: {
      problem: 'dana runs this on win01:\n```\nC:\\> net use O: \\\\fs01\\offices /user:dana *\nSystem error 67 has occurred.\nThe network name cannot be found.\n```\nWhich step failed, and what do you check?',
      steps: [
        'Error 67 belongs to the tree connect: the share or its path could not be found.',
        'Because the steps run in order, connect (445 reachable) and session setup (dana\'s password) both worked.',
        'Look at the share name: dana asked for "offices". The lab share is [office].',
        'Confirm with `smbclient -L fs01 -U dana`, which lists the real share names. If the name had been right, the next check would be the share\'s path on fs01 (`ls -ld`).',
      ],
      answer: 'The tree connect failed: there is no share called "offices". The network and logon are fine. She should map \\\\fs01\\office.',
    },
    drills: [
      {
        id: 'smb-locate-step-d1', kind: 'single', level: 'beginner', concepts: ['files.smb'], learn: ['lesson/smb/skills', 'lesson/smb/internals'],
        prompt: '`smbclient -L fs01 -U erin` prints `session setup failed: NT_STATUS_LOGON_FAILURE`. Which step failed?',
        options: [
          { text: 'Session setup: the user name or password was rejected', correct: true },
          { text: 'Connect: port 445 is blocked', misconception: 'Session setup only happens after a TCP connection to 445 succeeded.' },
          { text: 'Tree connect: erin may not use the share', misconception: '-L does not open any share, and this message is about the logon.' },
        ],
        explanation: 'LOGON_FAILURE is the session setup step. The server log\'s "Auth:" line tells you whether erin is unknown to Samba or typed a wrong password.',
      },
      {
        id: 'smb-locate-step-d2', kind: 'text', level: 'beginner', concepts: ['files.smb'], learn: ['lesson/smb/skills', 'lesson/smb/troubleshoot'],
        prompt: 'Which Windows **system error number** does `net use` show when the user name or password is rejected?',
        accept: ['1326'], placeholder: 'number',
        explanation: '1326, "The user name or password is incorrect", is the Windows face of NT_STATUS_LOGON_FAILURE at session setup.',
      },
      {
        id: 'smb-locate-step-d3', kind: 'multi', level: 'intermediate', concepts: ['files.smb'], learn: ['lesson/smb/skills', 'lesson/smb/internals'],
        prompt: 'Which of these errors prove that the user\'s **logon succeeded**? Select all that apply.',
        options: [
          { text: 'System error 5: Access is denied (from net use)', correct: true },
          { text: 'tree connect failed: NT_STATUS_BAD_NETWORK_NAME', correct: true },
          { text: 'NT_STATUS_ACCESS_DENIED opening remote file \\report.txt', correct: true },
          { text: 'System error 1326', misconception: '1326 is the logon itself failing.' },
          { text: 'System error 53: The network path was not found', misconception: '53 means the client never reached SMB on that name, so no logon was attempted.' },
        ],
        explanation: 'Tree connect and file operations happen only after a successful session setup, so any error from those steps proves the password was accepted.',
      },
      {
        id: 'smb-locate-step-d4', kind: 'single', level: 'intermediate', concepts: ['files.smb', 'fw.path'], learn: ['lesson/smb/skills', 'lesson/smb/troubleshoot'],
        prompt: 'From a new subnet, `smbclient -L fs01 -U alice` waits and then prints `NT_STATUS_IO_TIMEOUT`. From ws01 the same command works. What is the likely cause?',
        options: [
          { text: 'A firewall drops TCP 445 from the new subnet', correct: true },
          { text: 'smbd is not running on fs01', misconception: 'Then ws01 would fail too, and the error would be CONNECTION_REFUSED, not a timeout.' },
          { text: 'alice has no Samba password', misconception: 'That fails at session setup with LOGON_FAILURE, after the connection succeeds. And it works from ws01.' },
        ],
        explanation: 'A timeout means no answer to the TCP connection. It works from ws01, so smbd is up; something on the path from the new subnet (usually fs01\'s input rules) drops 445.',
      },
    ],
  },
  {
    id: 'smb-test-steps',
    title: 'Test each SMB step from the command line with smbclient',
    why: 'Mapping a drive in Explorer tests everything at once and reports little. smbclient lets you stop after a chosen step, so the first command that fails names the broken layer.',
    teach: `
\`smbclient\` can be told to go only so far, which turns it into a step-by-step tester. Run these in order and stop at the first that fails:

1. **Connect and log on**: \`smbclient -L fs01 -U alice\`. It connects to 445, logs on as alice, and lists the shares. It never opens a share, so a success here proves steps 1 and 2.
2. **Open the share**: \`smbclient //fs01/office -U alice -c ls\`. \`-c\` runs commands non-interactively; \`ls\` lists the share's top directory, which needs a successful tree connect (and permission to read the directory).
3. **Write**: \`smbclient //fs01/office -U alice -c "put /etc/hostname test.txt"\`. \`put LOCAL REMOTE\` uploads a file, which tests the share's read only setting and the Unix permissions together.

Two details to get right. The share is written \`//server/share\` with forward slashes (Windows uses backslashes, \`\\\\fs01\\office\`). And \`-U\` names the user; without it smbclient uses your local user name, which may not be a Samba user at all.

From Windows, \`Test-NetConnection fs01 -Port 445\` checks step 1 on its own (TcpTestSucceeded : True), and \`net use O: \\\\fs01\\office /user:dana\` runs steps 1 to 3.

Always test as the **real user** who has the problem. Testing as another account proves that account works, nothing more.
`,
    example: {
      problem: 'dana says she "can\'t use the office share". You run these from ws01. Which step is broken?\n```\n$ smbclient -L fs01 -U dana\n        Sharename       Type      Comment\n        office          Disk      \n        software        Disk      \n$ smbclient //fs01/office -U dana -c ls\ntree connect failed: NT_STATUS_ACCESS_DENIED\n```',
      steps: [
        'The first command listed the shares, so connect and logon work for dana.',
        'The second command fails at "tree connect": the share refuses dana.',
        'For [office] that means valid users = @staff: is dana in staff? Check `id dana` on fs01 and `testparm -s` for the share.',
        'A write test is not needed yet: you can\'t write in a share you can\'t open.',
      ],
      answer: 'The tree connect: the share refuses dana, most likely because she isn\'t in the staff group named by valid users.',
    },
    drills: [
      {
        id: 'smb-test-steps-d1', kind: 'text', level: 'beginner', concepts: ['files.smb'], learn: ['lesson/smb/skills', 'lesson/smb/operate'],
        prompt: 'On ws01, type the smbclient command that **lists the shares** on fs01 while logging on as **dana**.',
        accept: [
          'smbclient -L fs01 -U dana',
          /^smbclient\s+(-L\s+(\/\/)?(fs01|fs01\.corp\.lab|10\.0\.20\.60)\s+-U\s+dana|-U\s+dana\s+-L\s+(\/\/)?(fs01|fs01\.corp\.lab|10\.0\.20\.60))$/i,
        ],
        placeholder: 'command',
        explanation: '`smbclient -L fs01 -U dana` connects, logs on as dana and lists the shares. Success proves the connect and session setup steps.',
      },
      {
        id: 'smb-test-steps-d2', kind: 'text', level: 'intermediate', concepts: ['files.smb'], learn: ['lesson/smb/skills', 'lesson/smb/operate'],
        prompt: 'Type the smbclient command that opens the **office** share on fs01 as **alice** and runs `ls` in it, without an interactive session.',
        accept: [
          'smbclient //fs01/office -U alice -c ls',
          /^smbclient\s+\/\/(fs01|fs01\.corp\.lab|10\.0\.20\.60)\/office\s+(-U\s+alice\s+-c\s+("ls"|'ls'|ls)|-c\s+("ls"|'ls'|ls)\s+-U\s+alice)$/i,
        ],
        placeholder: 'command',
        explanation: 'The share is written //fs01/office, -U alice sets the user and -c ls runs one command. If it lists files, the tree connect works.',
      },
      {
        id: 'smb-test-steps-d3', kind: 'single', level: 'intermediate', concepts: ['files.smb'], learn: ['lesson/smb/skills', 'lesson/smb/internals'],
        prompt: 'You changed `read only` on [office] and want to prove alice can now write. Which test proves it?',
        options: [
          { text: '`smbclient //fs01/office -U alice -c "put /etc/hostname t.txt"`', correct: true },
          { text: '`smbclient -L fs01 -U alice`', misconception: '-L stops after listing shares. It never opens [office], let alone writes to it.' },
          { text: '`smbclient //fs01/office -U alice -c ls`', misconception: 'ls proves the share opens and can be read. Writing is a separate check.' },
          { text: '`testparm -s`', misconception: 'testparm shows what Samba understood from smb.conf. It does not test the Unix permissions or alice\'s account.' },
        ],
        explanation: 'Only an actual write as alice exercises the share\'s read only setting and the Unix permissions of her account together.',
      },
      {
        id: 'smb-test-steps-d4', kind: 'order', level: 'intermediate', concepts: ['files.smb', 'fw.path'], learn: ['lesson/smb/skills', 'lesson/smb/troubleshoot'],
        prompt: 'Put these tests in the order that checks one more SMB step each time.',
        items: [
          'Test-NetConnection fs01 -Port 445',
          'smbclient -L fs01 -U dana',
          'smbclient //fs01/office -U dana -c ls',
          'smbclient //fs01/office -U dana -c "put /etc/hostname t.txt"',
        ],
        explanation: 'TCP reachability, then logon, then the share, then a write. The first failure is the broken step.',
      },
    ],
  },
  {
    id: 'smb-read-share',
    title: 'Read a share definition: who may connect, who may write, and how new files look',
    why: 'Most Samba tickets are answered by reading one smb.conf section correctly. You need to fill in the defaults Samba uses for every line that isn\'t there.',
    teach: `
Read a share section line by line, and supply the default for anything missing:

\`\`\`
[office]
   path = /srv/office
   valid users = @staff
   read only = no
   force group = staff
   create mask = 0660
   directory mask = 0770
\`\`\`

1. **path**: the directory exposed. If it doesn't exist (Linux paths are case-sensitive), clients get NT_STATUS_BAD_NETWORK_NAME as if the share didn't exist.
2. **valid users**: names, and groups with \`@\`, allowed to connect. **No line** means everyone who can log on may connect.
3. **read only**: the default is **yes**. Only \`read only = no\` (or its synonym \`writable = yes\`) makes the share writable. **write list** names users or @groups that may write even when the share is read-only.
4. **force group**: new files and directories get this group, whatever the user's primary group is.
5. **create mask / directory mask**: Samba starts from 0666 for a new file and 0777 for a new directory, then keeps only the bits the mask allows (a bitwise AND). With create mask 0660: 0666 AND 0660 = **0660**.

The owner of a new file is always the user who created it, because smbd works as that user's Unix account.

\`testparm -s\` prints what Samba understood, but only **non-default** values. So no "read only = No" line in its output means the share is read-only.
`,
    example: {
      problem: 'dana (in group staff) saves report.docx into [office] as shown above. Who owns the new file on fs01, which group does it have, and what mode?',
      steps: [
        'Owner: smbd creates the file as dana\'s Unix account, so the owner is **dana**.',
        'Group: `force group = staff` sets the group to **staff**, regardless of dana\'s primary group.',
        'Mode: Samba starts from 0666 and applies `create mask = 0660`. 0666 AND 0660 keeps rw for owner and group and removes the "other" bits: **0660**.',
        'Check on fs01 with `ls -l /srv/office/report.docx`: `-rw-rw---- 1 dana staff …`.',
      ],
      answer: 'dana:staff, mode 0660 (rw-rw----): readable and writable by the staff group, closed to everyone else.',
    },
    drills: [
      {
        id: 'smb-read-share-d1', kind: 'single', level: 'beginner', concepts: ['files.smb'], learn: ['lesson/smb/skills', 'lesson/smb/internals'],
        prompt: 'A share is defined with only `path = /srv/forms` and `valid users = @staff`. Can staff members write in it (Unix permissions allowing)?',
        options: [
          { text: 'No: read only defaults to yes', correct: true },
          { text: 'Yes: valid users grants full access to the group', misconception: 'valid users only decides who may connect. Writing is decided by read only (and write list).' },
          { text: 'Yes: shares are writable unless read only = yes is set', misconception: 'It is the other way round. A Samba share is read-only unless it says read only = no.' },
        ],
        explanation: 'Without read only = no (or writable = yes, or a write list), every user gets read access only.',
      },
      {
        id: 'smb-read-share-d2', kind: 'text', level: 'intermediate', concepts: ['files.smb', 'linux.permissions'], learn: ['lesson/smb/skills', 'lesson/smb/internals'],
        prompt: 'A share has `create mask = 0640`. What mode does a new file created through it get? (Samba starts from 0666.)',
        accept: ['0640', '640', 'rw-r-----', '-rw-r-----'], placeholder: 'mode',
        explanation: '0666 AND 0640: owner rw (6 AND 6 = 6), group r (6 AND 4 = 4), other none (6 AND 0 = 0). So 0640.',
      },
      {
        id: 'smb-read-share-d3', kind: 'multi', level: 'intermediate', concepts: ['files.smb'], learn: ['lesson/smb/skills', 'lesson/smb/internals'],
        prompt: 'Read this share. Which statements are true (assuming the Unix permissions allow everything)? Select all that apply.',
        exhibit: '[scans]\n   path = /srv/scans\n   valid users = @staff scanner\n   read only = yes\n   write list = scanner',
        options: [
          { text: 'The user scanner can upload files', correct: true },
          { text: 'Members of staff can open the share and read files', correct: true },
          { text: 'Members of staff can upload files', misconception: 'The share is read-only and only scanner is in the write list.' },
          { text: 'Any user with a Samba password can open the share', misconception: 'valid users limits connections to the staff group and the user scanner.' },
        ],
        explanation: 'valid users decides who connects (staff and scanner). read only = yes makes it read-only for all of them, except that write list gives scanner write access.',
      },
      {
        id: 'smb-read-share-d4', kind: 'single', level: 'advanced', concepts: ['files.smb'], learn: ['lesson/smb/skills', 'lesson/smb/config'],
        prompt: 'You run `testparm -s`. The [global] section sets neither `read only` nor `valid users`, and the [reports] section shows only `path = /srv/reports`. What does that tell you about the share?',
        options: [
          { text: 'It is read-only and open to every user who can log on, because testparm hides default values', correct: true },
          { text: 'Nothing: testparm failed to read the other lines', misconception: 'testparm -s prints only settings that differ from the defaults. Missing lines mean defaults apply.' },
          { text: 'It is writable, because no read only line restricts it', misconception: 'The default for read only is yes. A writable share would show "read only = No".' },
        ],
        explanation: 'Only non-default values appear. No read only line means read only = yes, and no valid users line means anyone who logs on may connect.',
      },
    ],
  },
  {
    id: 'smb-two-layers',
    title: 'Decide whether a write succeeds through both layers of authorisation',
    why: 'Samba checks the share and then the file system. Most "I can open it but can\'t save" tickets are one layer allowing what the other refuses.',
    teach: `
After a successful logon and tree connect, a write must pass **two** independent layers:

1. **The share layer** (smb.conf): is the share writable for this user? \`read only = no\`, \`writable = yes\`, or the user is in \`write list\`.
2. **The file system layer** (Unix permissions): smbd performs the write **as the user's Unix account**, so the directory's owner, group and mode must allow that account to write. Work it out the ordinary way: owner bits if the user owns it, group bits if the user is in its group (check with \`id USER\`), otherwise the "other" bits.

Both must say yes. The share can only **restrict** further: it can never grant what the file system refuses. A writable share on a root-owned 755 directory still refuses every user but root.

When it fails, the client sees the same message from either layer: NT_STATUS_ACCESS_DENIED opening remote file. So check both: \`testparm -s\` for the share, \`ls -ld\` and \`id USER\` on the server for the file system.

On Windows file servers the model is the same: share permissions and NTFS permissions both apply, and the more restrictive wins.

One timing detail: Samba looks up a user's groups at **logon**. If you add someone to a group, their existing session keeps the old list until they reconnect.
`,
    example: {
      problem: 'A new share for developers. Members of dev can open it but nobody can save. What\'s wrong?\n```\n[projects]\n   path = /srv/projects\n   valid users = @dev\n   read only = no\n\nfs01$ ls -ld /srv/projects\ndrwxr-x--- 2 root dev 4096 Nov  3 10:12 /srv/projects\n```',
      steps: [
        'Share layer: `read only = no`, and dev members are valid users. The share allows writing.',
        'File system layer: owner root (rwx), group dev (r-x), other (---).',
        'A dev member who isn\'t root falls into the group bits: r-x, so they can list and read but not create files.',
        'Fix the file system layer: `chmod 0770 /srv/projects` (group rwx). Add `force group = dev` and a create mask so new files stay group-writable.',
      ],
      answer: 'The share allows writes but the directory gives group dev only r-x. Give the group write permission (mode 0770).',
    },
    drills: [
      {
        id: 'smb-two-layers-d1', kind: 'single', level: 'beginner', concepts: ['files.smb', 'linux.permissions'], learn: ['lesson/smb/skills', 'lesson/smb/internals'],
        prompt: 'dana is in staff. [office] has `read only = no` and `valid users = @staff`; /srv/office is root:staff 0770. Can she create a file?',
        options: [
          { text: 'Yes: the share is writable and the group bits give staff rwx', correct: true },
          { text: 'No: the directory belongs to root', misconception: 'Ownership by root does not matter here: dana gets the group bits (rwx) through staff.' },
          { text: 'No: valid users only grants read access', misconception: 'valid users decides who may connect. Writing comes from read only = no plus the Unix permissions.' },
        ],
        explanation: 'Both layers allow it: the share is writable, and dana, as a member of staff, has rwx on the directory.',
      },
      {
        id: 'smb-two-layers-d2', kind: 'single', level: 'intermediate', concepts: ['files.smb', 'linux.permissions'], learn: ['lesson/smb/skills', 'lesson/smb/internals'],
        prompt: 'A share has no `read only` line. Its directory is mode 0777. Can users write?',
        options: [
          { text: 'No: the share layer refuses, because read only defaults to yes', correct: true },
          { text: 'Yes: 0777 lets everyone write', misconception: 'The file system allows it, but the share layer is checked too, and it is read-only by default.' },
        ],
        explanation: 'Both layers must allow a write. Here the share refuses it, and the client sees NT_STATUS_ACCESS_DENIED opening the remote file. (0777 is far too open anyway.)',
      },
      {
        id: 'smb-two-layers-d3', kind: 'text', level: 'intermediate', concepts: ['files.smb', 'linux.permissions'], learn: ['lesson/smb/skills', 'lesson/smb/troubleshoot'],
        prompt: 'On fs01, type the command that shows which groups **erin** belongs to, so you can see whether she gets the group bits on /srv/office.',
        accept: ['id erin', /^(sudo\s+)?(id|groups)\s+erin$/], placeholder: 'command',
        explanation: '`id erin` (or `groups erin`) lists her groups. If staff is not among them, she falls into the "other" bits, and the valid users = @staff check refuses her too.',
      },
      {
        id: 'smb-two-layers-d4', kind: 'single', level: 'advanced', concepts: ['files.smb'], learn: ['lesson/smb/skills', 'lesson/smb/operate'],
        prompt: 'dana got error 5 on [office], so you ran `usermod -aG staff dana` on fs01. She still has \\\\fs01\\software mapped from earlier, and her retry of `net use O: \\\\fs01\\office` still gets error 5. After she signs out and back in, it works. Why?',
        options: [
          { text: 'Samba looks up group membership at logon, so only a new session sees staff', correct: true },
          { text: 'usermod changes take effect only after smbd restarts', misconception: 'No restart is needed. A new logon picks up the new membership; restarting would only force everyone to reconnect.' },
          { text: 'She also needs smbpasswd -a again', misconception: 'Her Samba password is unchanged and her logon already worked: error 5 comes after a successful logon.' },
        ],
        explanation: 'The group list is fixed when the session is set up. Disconnecting and connecting again (a new session setup) gives her the staff membership.',
      },
    ],
  },
  {
    id: 'smb-onboard-user',
    title: 'Give a new user working access to a share on a standalone Samba server',
    why: 'Adding a user is the most frequent Samba task, and missing one of its three parts produces an error that looks like something else.',
    teach: `
On a standalone Samba server, a working user needs three things, each checked at a different step:

1. **A Unix account** (\`useradd -s /usr/sbin/nologin NAME\`). smbd acts as this account for every file, so it must exist. It needs no shell and no Unix password.
2. **A Samba password** (\`smbpasswd -a NAME\`). SMB clients send an NTLM response computed from the password's hash, never the password itself, so Samba can't use /etc/shadow. It keeps its own NT hashes in passdb.tdb. This is checked at **session setup**.
3. **Membership of the share's group** (\`usermod -aG staff NAME\`). This is checked at the **tree connect** (valid users = @staff) and again by the directory's group permissions.

Then test as that user: \`smbclient //fs01/office -U NAME -c "put /etc/hostname t.txt"\`.

When a logon fails, the client can't tell you why: an unknown user and a wrong password both give NT_STATUS_LOGON_FAILURE (1326). The server's per-client log can:

\`\`\`
Auth: [SMB2,(null)] user [WORKGROUP]\\[carol] ... status [NT_STATUS_NO_SUCH_USER] ...
\`\`\`

- **NT_STATUS_NO_SUCH_USER**: no passdb entry. Run \`smbpasswd -a\`.
- **NT_STATUS_WRONG_PASSWORD**: the entry exists; the password typed doesn't match. Reset it with \`smbpasswd NAME\` if needed.

\`pdbedit -L\` lists everyone who has a passdb entry.
`,
    example: {
      problem: 'gina joined the staff team. An admin ran `useradd -s /usr/sbin/nologin gina` and `usermod -aG staff gina` on fs01. gina\'s `net use` gives System error 1326, and the log says:\n```\nAuth: [SMB2,(null)] user [WORKGROUP]\\[gina] ... status [NT_STATUS_NO_SUCH_USER]\n```\nWhat\'s missing?',
      steps: [
        '1326 is a session setup failure: the logon was refused.',
        'The log names the reason: NO_SUCH_USER. Samba has no entry for gina in its own database.',
        'The Unix account and the group are in place, but those are checked later (file access, tree connect).',
        'Run `smbpasswd -a gina` and set her Samba password; `pdbedit -L` now lists her.',
        'Test with `smbclient //fs01/office -U gina -c "put /etc/hostname t.txt"`.',
      ],
      answer: 'gina has no Samba password. smbpasswd -a gina adds her to passdb; the account and group were already right.',
    },
    drills: [
      {
        id: 'smb-onboard-user-d1', kind: 'order', level: 'beginner', concepts: ['files.smb'], learn: ['lesson/smb/skills', 'lesson/smb/operate'],
        prompt: 'henry is new and must be able to log on to fs01 over SMB. Put the steps in the order they have to happen.',
        items: [
          'useradd -s /usr/sbin/nologin henry',
          'smbpasswd -a henry',
          'smbclient -L fs01 -U henry',
        ],
        explanation: 'smbpasswd -a needs an existing Unix account, so useradd comes first. The logon can only be tested once the passdb entry exists. (Adding henry to staff for the share is a separate step after useradd.)',
      },
      {
        id: 'smb-onboard-user-d2', kind: 'text', level: 'beginner', concepts: ['files.smb'], learn: ['lesson/smb/skills', 'lesson/smb/internals'],
        prompt: 'The Unix account ivan already exists on fs01. Type the command that adds him to Samba\'s password database.',
        accept: ['smbpasswd -a ivan', /^(sudo\s+)?smbpasswd\s+-a\s+ivan$/], placeholder: 'command',
        explanation: '`smbpasswd -a ivan` creates his passdb entry and asks for the Samba password.',
      },
      {
        id: 'smb-onboard-user-d3', kind: 'single', level: 'intermediate', concepts: ['files.smb'], learn: ['lesson/smb/skills', 'lesson/smb/troubleshoot'],
        prompt: 'carol is listed by `pdbedit -L`, but her logon fails. The server log shows `status [NT_STATUS_WRONG_PASSWORD]`. What do you do?',
        options: [
          { text: 'Have her retry with her Samba password, or reset it with `smbpasswd carol`', correct: true },
          { text: 'Run `smbpasswd -a carol` because she is missing from passdb', misconception: 'pdbedit -L lists her, and the log would say NO_SUCH_USER if she were missing.' },
          { text: 'Add her to the staff group', misconception: 'Group membership is checked at the tree connect, after a successful logon. Her logon itself fails.' },
        ],
        explanation: 'WRONG_PASSWORD means the entry exists and the password typed doesn\'t match it. Often the user typed her Unix password, which Samba doesn\'t use.',
      },
      {
        id: 'smb-onboard-user-d4', kind: 'multi', level: 'intermediate', concepts: ['files.smb', 'linux.permissions'], learn: ['lesson/smb/skills', 'lesson/smb/operate'],
        prompt: 'What does a new user need to write to [office] on fs01 (valid users = @staff, /srv/office root:staff 0770)? Select all that apply.',
        options: [
          { text: 'A Unix account on fs01', correct: true },
          { text: 'An entry in Samba\'s password database (smbpasswd -a)', correct: true },
          { text: 'Membership of the staff group', correct: true },
          { text: 'A login shell such as /bin/bash', misconception: 'smbd only needs the account\'s identity. A nologin shell is fine and safer.' },
          { text: 'A Unix password set with passwd', misconception: 'Samba checks its own password database, not /etc/shadow.' },
        ],
        explanation: 'The account is the identity for file access, the passdb entry is checked at logon, and staff membership passes both valid users and the directory\'s group bits.',
      },
    ],
  },
];

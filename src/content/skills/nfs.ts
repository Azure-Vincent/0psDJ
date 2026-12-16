import type { Skill } from '../types';

// Core skills of the NFS lesson. Lab: fs01 (10.0.20.60) exports /srv/projects (rw to 10.0.10.0/24
// and 10.0.20.0/24) and /srv/software (ro to 10.0.0.0/16). ws01 mounts /srv/projects on
// /mnt/projects and srv01 mounts /srv/software on /opt/software, both from /etc/fstab. alice is
// uid 1000 on fs01 and ws01.

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'nfs-read-exports',
    title: 'Read an export line and say which clients get what access',
    why: 'Every "access denied by server" and every unexpected read-only share starts with the export table. You need to read it the way nfsd does.',
    teach: `
Each line of /etc/exports has the same shape: a directory, then one or more **client entries**, each with its own options in brackets.

\`\`\`
/srv/projects  10.0.10.0/24(rw,sync,no_subtree_check) 10.0.20.0/24(rw,sync,no_subtree_check)
\`\`\`

Read it in four steps:

1. **The directory** on the server that is shared.
2. **Each client entry**: a network (10.0.10.0/24), an address, a host name (resolved by the server), a wildcard (\`*.corp.lab\`) or \`*\` for everyone. A client that matches **no** entry may not mount at all: it gets "access denied by server".
3. **The options for that client**, attached to it with **no space**. A space splits them off: \`host (rw)\` means "host with default options, and everyone else rw".
4. **Fill in the defaults** for anything not written: **ro** (read-only) and **root_squash** (client root becomes nobody). sec=sys is the default too, so users are identified by the numbers the client sends.

Then remember which copy is in force. The kernel doesn't read /etc/exports; it uses the **export table**, which \`exportfs -ra\` loads from the file. \`exportfs -v\` prints that table with every option spelled out, defaults included, so it's the most reliable thing to read:

\`\`\`
/srv/projects  10.0.10.0/24(sync,wdelay,hide,no_subtree_check,sec=sys,rw,secure,root_squash,no_all_squash)
\`\`\`

If /etc/exports and \`exportfs -v\` disagree, clients get what \`exportfs -v\` says.
`,
    example: {
      problem: 'fs01\'s /etc/exports is below, and `exportfs -ra` has been run. What may **ws01 (10.0.10.25)**, **srv01 (10.0.20.10)** and **dev01 (10.0.30.20)** do with each export?\n```\n/srv/projects  10.0.10.0/24(rw,sync,no_subtree_check) 10.0.20.0/24(rw,sync,no_subtree_check)\n/srv/software  10.0.0.0/16(ro,sync,no_subtree_check)\n```',
      steps: [
        '/srv/projects lists two networks. 10.0.10.25 is in 10.0.10.0/24 and 10.0.20.10 is in 10.0.20.0/24, so ws01 and srv01 both mount it **rw**.',
        'dev01 is 10.0.30.20, which is in neither network, so it gets **no access** to /srv/projects ("access denied by server").',
        '/srv/software lists 10.0.0.0/16, which covers 10.0.0.0 to 10.0.255.255: all three hosts match, **read-only**.',
        'No squash option is written, so the default root_squash applies to every entry: root on any of these clients is nobody on fs01.',
      ],
      answer: 'ws01 and srv01: /srv/projects rw and /srv/software ro. dev01: /srv/software ro only. Root is squashed everywhere.',
    },
    drills: [
      {
        id: 'nfs-read-exports-d1', kind: 'single', level: 'beginner', concepts: ['files.nfs', 'net.cidr'], learn: ['lesson/nfs/skills', 'lesson/nfs/internals'],
        prompt: 'fs01 exports `/srv/software  10.0.0.0/16(ro,sync,no_subtree_check)`. A new host at **10.0.40.15** mounts it. What does it get?',
        options: [
          { text: 'A read-only mount', correct: true },
          { text: '"access denied by server"', misconception: '10.0.0.0/16 covers every address from 10.0.0.0 to 10.0.255.255, so 10.0.40.15 is listed.' },
          { text: 'A read-write mount, because ro only applies to root', misconception: 'ro applies to every user from that client. Squashing is the option that treats root specially.' },
        ],
        explanation: 'The client matches the 10.0.0.0/16 entry, and that entry says ro, so it can mount and read but not write.',
      },
      {
        id: 'nfs-read-exports-d2', kind: 'single', level: 'beginner', concepts: ['files.nfs'], learn: ['lesson/nfs/skills', 'lesson/nfs/internals'],
        prompt: 'An export reads `/srv/archive  10.0.20.0/24(sync,no_subtree_check)`. srv01 is in that network. Can a user on srv01 write there (assuming the file permissions allow it)?',
        options: [
          { text: 'No: without rw the export defaults to ro', correct: true },
          { text: 'Yes: rw is the default', misconception: 'The default is the opposite. An export is read-only unless rw is written for that client.' },
          { text: 'No: sync makes the export read-only', misconception: 'sync is about when the server confirms writes (after they are on disk). It does not forbid writing.' },
        ],
        explanation: 'Unwritten options take their defaults, and the default is ro. Users would get "Read-only file system".',
      },
      {
        id: 'nfs-read-exports-d3', kind: 'text', level: 'intermediate', concepts: ['files.nfs'], learn: ['lesson/nfs/skills', 'lesson/nfs/deploy'],
        prompt: 'Write the /etc/exports line that shares **/srv/scratch** read-write with **10.0.10.0/24 only**, keeping root squashed. (Add `sync,no_subtree_check` if you like.)',
        accept: [
          '/srv/scratch 10.0.10.0/24(rw,sync,no_subtree_check)',
          /^\/srv\/scratch\s+10\.0\.10\.0\/(24|255\.255\.255\.0)\((?!.*no_root_squash)(?!.*\bro\b)(rw|rw,[a-z_,=0-9]+|[a-z_,=0-9]+,rw|[a-z_,=0-9]+,rw,[a-z_,=0-9]+)\)$/,
        ],
        placeholder: 'exports line',
        explanation: 'Directory, then the client with its options attached and no space: `/srv/scratch 10.0.10.0/24(rw,sync,no_subtree_check)`. root_squash is the default, so you leave it out (or write it).',
      },
      {
        id: 'nfs-read-exports-d4', kind: 'multi', level: 'intermediate', concepts: ['files.nfs'], learn: ['lesson/nfs/skills', 'lesson/nfs/operate'],
        prompt: '`exportfs -v` on fs01 prints the line below. Which statements are true for clients in 10.0.10.0/24? Select all that apply.',
        exhibit: '/srv/projects  10.0.10.0/24(sync,wdelay,hide,no_subtree_check,sec=sys,rw,secure,root_squash,no_all_squash)',
        options: [
          { text: 'They may mount it read-write', correct: true },
          { text: 'root on those clients is treated as nobody', correct: true },
          { text: 'Users are identified by Kerberos tickets', misconception: 'sec=sys means the server trusts the UID and GID the client sends. Kerberos would show sec=krb5, krb5i or krb5p.' },
          { text: 'Every user is mapped to one anonymous account', misconception: 'That is all_squash. no_all_squash means ordinary users keep their own UIDs.' },
        ],
        explanation: 'rw allows writing, root_squash maps uid 0 to nobody, sec=sys trusts client UIDs, and no_all_squash leaves other users as themselves.',
      },
    ],
  },
  {
    id: 'nfs-mount-fstab',
    title: 'Write an NFS mount and prove that it is really mounted',
    why: 'A share that silently failed to mount looks like an empty directory, and programs then write onto the client\'s own disk. You need to write the mount correctly and check it rather than assume it.',
    teach: `
To mount by hand: \`mount -t nfs4 SERVER:/PATH DIR\`. The client connects to TCP 2049, asks for the export, and attaches it on DIR. Whatever was in DIR before is hidden until \`umount\`.

To mount at every boot, add one line to /etc/fstab. It has six fields:

1. **Source**: \`fs01.corp.lab:/srv/projects\` (server, colon, exported path).
2. **Mount point**: \`/mnt/projects\` (must exist).
3. **Type**: \`nfs4\`.
4. **Options**: \`defaults,_netdev\`. \`_netdev\` tells systemd the mount needs the network, so it's ordered after the network is up. Add \`nofail\` for a share the machine can boot without, and \`ro\` if the client should never write.
5. **dump**: 0.
6. **pass** (fsck order): 0, because the client never checks a network file system.

At boot, systemd turns each line into a **.mount unit** named after the mount point: drop the leading slash and replace the other slashes with dashes. /mnt/projects becomes **mnt-projects.mount**. That name is what you give to \`journalctl -u\` to see why a boot-time mount failed.

After editing fstab, run \`mount -a\` now: it mounts every line not yet mounted and prints the error if one fails. Then prove it:

- \`mount -t nfs4\` lists active NFS mounts. No line for your directory means it isn't mounted.
- \`df -h DIR\` shows the server's file system and size, not the client's root disk.

Never take "the directory exists" or "it is empty" as evidence either way.
`,
    example: {
      problem: 'After a reboot, `ls /mnt/projects` on ws01 is empty and alice says "the share has been wiped". What do you run, and what do you conclude from this output?\n```\n$ mount -t nfs4\n$ df -h /mnt/projects\nFilesystem      Size  Used Avail Use% Mounted on\n/dev/vda1        20G  6.1G   13G  33% /\n```',
      steps: [
        '`mount -t nfs4` printed nothing, so there is no active NFS mount on this machine.',
        '`df -h /mnt/projects` shows /dev/vda1 mounted on /: the directory belongs to ws01\'s own root disk.',
        'So alice is looking at the empty local directory under the mount point, not at fs01\'s data. Nothing was wiped.',
        'Find out why the boot mount failed: `journalctl -b -u mnt-projects.mount`, then `mount -a` to retry and read the error.',
      ],
      answer: 'The share isn\'t mounted: /mnt/projects is a local, empty directory on ws01\'s root disk. Check mnt-projects.mount\'s log and fix the cause, then mount -a.',
    },
    drills: [
      {
        id: 'nfs-mount-fstab-d1', kind: 'text', level: 'beginner', concepts: ['files.nfs', 'svc.systemd'], learn: ['lesson/nfs/skills', 'lesson/nfs/internals'],
        prompt: 'srv01 mounts fs01\'s /srv/software on **/opt/software** from fstab. What is the name of the systemd unit for that mount?',
        accept: ['opt-software.mount'], placeholder: 'unit name',
        explanation: 'Drop the leading slash and turn the remaining slashes into dashes: /opt/software → opt-software, plus the .mount suffix.',
      },
      {
        id: 'nfs-mount-fstab-d2', kind: 'text', level: 'intermediate', concepts: ['files.nfs'], learn: ['lesson/nfs/skills', 'lesson/nfs/deploy'],
        prompt: 'Write srv01\'s /etc/fstab line that mounts **fs01.corp.lab:/srv/software** on **/opt/software** as NFSv4, waiting for the network.',
        accept: [
          'fs01.corp.lab:/srv/software /opt/software nfs4 defaults,_netdev 0 0',
          /^(fs01\.corp\.lab|fs01|10\.0\.20\.60):\/srv\/software\s+\/opt\/software\s+nfs4\s+(?=\S*_netdev)[a-z_,=0-9]+(\s+0\s+0)?$/,
        ],
        placeholder: 'fstab line',
        explanation: 'Source, mount point, type nfs4, options including _netdev (defaults,_netdev, optionally with ro or nofail), then 0 0 for dump and pass.',
      },
      {
        id: 'nfs-mount-fstab-d3', kind: 'text', level: 'intermediate', concepts: ['files.nfs'], learn: ['lesson/nfs/skills', 'lesson/nfs/internals'],
        prompt: 'Type the command that mounts **fs01.corp.lab:/srv/projects** on **/mnt/projects** by hand, as NFSv4.',
        accept: [
          'mount -t nfs4 fs01.corp.lab:/srv/projects /mnt/projects',
          /^(sudo\s+)?mount\s+-t\s+nfs4\s+(-o\s+\S+\s+)?(fs01\.corp\.lab|fs01|10\.0\.20\.60):\/srv\/projects\s+\/mnt\/projects$/,
          /^(sudo\s+)?mount\.nfs4\s+(fs01\.corp\.lab|fs01|10\.0\.20\.60):\/srv\/projects\s+\/mnt\/projects$/,
        ],
        placeholder: 'command',
        explanation: '`mount -t nfs4 SERVER:/PATH DIR`: the source is the server and exported path joined by a colon, then the local mount point.',
      },
      {
        id: 'nfs-mount-fstab-d4', kind: 'single', level: 'advanced', concepts: ['files.nfs'], learn: ['lesson/nfs/skills', 'lesson/nfs/troubleshoot'],
        prompt: 'A nightly backup job on a client writes into /mnt/backup, an fstab NFS mount. One night fs01 was unreachable at boot. The job reported success, but the client\'s root disk is now full. What happened, and what would have caught it?',
        options: [
          { text: 'The mount failed, so the job wrote into the local directory; the job should check `mount -t nfs4` (or use a mount-dependent unit) before writing', correct: true },
          { text: 'NFS cached the writes locally until fs01 returned', misconception: 'NFS clients don\'t spool whole files to local disk. With no mount, there is no NFS involved at all.' },
          { text: 'root_squash redirected root\'s writes to the client\'s disk', misconception: 'Squashing changes which user the server sees. It never redirects data anywhere.' },
        ],
        explanation: 'A failed mount leaves an ordinary local directory behind. Anything that writes there fills the client\'s own disk. Checking that the mount is active before writing (or ordering the job after the .mount unit) prevents it.',
      },
    ],
  },
  {
    id: 'nfs-error-layer',
    title: 'Map an NFS error message to the layer that failed',
    why: 'NFS has distinct messages for the network, the service, the export table and the file permissions. Reading the message first saves you checking the wrong machine.',
    teach: `
Think of the layers in the order a request meets them, and learn the message each one produces:

| Message | Layer | Why |
|---|---|---|
| mount.nfs4: Connection timed out | path or server firewall | SYNs to 2049 got no answer: something dropped them |
| mount.nfs4: Connection refused | server service | the server answered with a reset: nothing listens on 2049 |
| access denied by server while mounting | export table | nfsd answered and said no: this client isn't in the loaded table |
| reason given by server: No such file or directory | export table | no export with that path |
| Permission denied (on a mounted share) | identity and mode bits | the mapped UID may not do this |
| Read-only file system | export or mount options | ro export for this client, or a ro mount |
| Stale file handle | export table | the server no longer exports what the client has mounted |

Two habits make this reliable:

1. **Note whether the mount succeeded.** The first four happen while mounting. The rest happen on a share that is mounted, so the network and the client list were fine at mount time.
2. **Separate "no answer" from "an answer that says no".** A timeout means you never reached nfsd. Refused means you reached the host but not nfsd. Access denied means nfsd itself refused you, so the network is fine.

\`showmount -e\` is a special case: it uses rpcbind (111) and mountd, which NFSv4 mounts don't need. "clnt_create: RPC: Timed out" from showmount can appear while NFSv4 mounts work perfectly, if only 2049 is allowed through the firewall.
`,
    example: {
      problem: 'dev01 (10.0.30.20) runs `mount -a` and gets:\n```\nmount.nfs4: access denied by server while mounting fs01.corp.lab:/srv/projects\n```\nThe admin says "I already added 10.0.30.0/24 to /etc/exports". Which layer is it, and what do you check?',
      steps: [
        '"access denied by server" is an answer from nfsd, so the network path and port 2049 work.',
        'The answer is about whether this client is allowed: the export table layer.',
        'The admin edited /etc/exports, but nfsd uses the loaded table. Run `exportfs -v` on fs01 and look for 10.0.30.0/24 under /srv/projects.',
        'If it\'s missing, run `exportfs -ra` to load the file, check `exportfs -v` again, then `mount -a` on dev01.',
      ],
      answer: 'The export table: dev01 is not in the table nfsd is using. Compare exportfs -v with /etc/exports and load the file with exportfs -ra.',
    },
    drills: [
      {
        id: 'nfs-error-layer-d1', kind: 'single', level: 'beginner', concepts: ['files.nfs', 'fw.path'], learn: ['lesson/nfs/skills', 'lesson/nfs/troubleshoot'],
        prompt: 'A new client\'s mount hangs for a long time, then fails with `mount.nfs4: Connection timed out`. Where is the problem most likely?',
        options: [
          { text: 'The network path or fs01\'s firewall drops TCP 2049', correct: true },
          { text: 'The client is missing from the export list', misconception: 'That gives an immediate "access denied by server", because nfsd answers.' },
          { text: 'nfsd is not running on fs01', misconception: 'A host with no listener replies with a reset at once: "Connection refused", not a timeout.' },
        ],
        explanation: 'A timeout means nobody answered. Check fs01\'s input rules for 2049 from the client\'s network, and capture on fs01 to see whether the SYNs arrive.',
      },
      {
        id: 'nfs-error-layer-d2', kind: 'single', level: 'beginner', concepts: ['files.nfs'], learn: ['lesson/nfs/skills', 'lesson/nfs/troubleshoot'],
        prompt: 'On srv01, `cp tool.tar.gz /opt/software/` fails with "Read-only file system". The share is fs01\'s /srv/software. What is the cause?',
        options: [
          { text: 'The export is ro for srv01\'s network (or the mount used ro)', correct: true },
          { text: 'srv01\'s root is squashed to nobody', misconception: 'Squashing leads to "Permission denied" when nobody lacks the rights. "Read-only file system" is about the export or mount options.' },
          { text: 'The UIDs on srv01 and fs01 differ', misconception: 'A UID mismatch also shows up as "Permission denied", not as a read-only file system.' },
        ],
        explanation: '/srv/software is exported ro to 10.0.0.0/16. That is by design: software repositories are read-only for clients.',
      },
      {
        id: 'nfs-error-layer-d3', kind: 'multi', level: 'intermediate', concepts: ['files.nfs'], learn: ['lesson/nfs/skills', 'lesson/nfs/internals'],
        prompt: 'Which of these messages mean the share was **never mounted**? Select all that apply.',
        options: [
          { text: 'mount.nfs4: Connection timed out', correct: true },
          { text: 'mount.nfs4: access denied by server while mounting', correct: true },
          { text: 'mount.nfs4: Connection refused', correct: true },
          { text: 'touch: cannot touch \'/mnt/projects/x\': Permission denied', misconception: 'touch reached the server through an existing mount. This is an identity or mode-bit problem on a mounted share.' },
          { text: 'Stale file handle', misconception: 'A stale handle means the client still has a mount the server no longer exports. The mount existed.' },
        ],
        explanation: 'The three mount.nfs4 errors come from the mount attempt itself. Permission denied and stale handles happen on shares that were already mounted.',
      },
      {
        id: 'nfs-error-layer-d4', kind: 'single', level: 'advanced', concepts: ['files.nfs', 'fw.path'], learn: ['lesson/nfs/skills', 'lesson/nfs/troubleshoot'],
        prompt: 'From ws01, `showmount -e fs01` fails with `clnt_create: RPC: Timed out`, yet /mnt/projects is mounted and alice works normally. What explains both?',
        options: [
          { text: 'fs01\'s firewall allows 2049 but not 111: NFSv4 mounts only need 2049, showmount needs rpcbind', correct: true },
          { text: 'nfsd has crashed, and alice is working from a local cache', misconception: 'Writes and reads go to the server on every access. If nfsd were down, a hard mount would hang.' },
          { text: 'ws01 is missing from the export table', misconception: 'Then the mount would be refused with "access denied by server", and alice could not work.' },
        ],
        explanation: 'NFSv4 runs entirely over TCP 2049. showmount uses the older RPC services (rpcbind on 111 and mountd), so it fails if only 2049 is open. Open 111 and mountd if you want showmount to work.',
      },
    ],
  },
  {
    id: 'nfs-effective-identity',
    title: 'Work out which user the server sees for a request',
    why: 'Most NFS "Permission denied" problems are not about the mode bits at all but about which UID reaches the server. Get the identity right and the permission check becomes ordinary Linux.',
    teach: `
With the default security (sec=sys), the client sends the caller's **UID and GID numbers** with each request. The server never sees names. Work out the effective identity like this:

1. **Start from the number on the client**: \`id USER\` there, not on the server.
2. **Apply squashing** from the export options:
   - **root_squash** (the default): uid 0 becomes the anonymous ID, 65534 (nobody). Other users are unchanged.
   - **all_squash** with **anonuid=N,anongid=N**: every user, root included, becomes N.
   - **no_root_squash**: root stays 0, which makes client root root on the share.
3. **Look up that number on the server**, not the name. \`ls -ln\` shows owners as numbers, so you compare like with like.
4. **Run the normal permission check**: is the number the owner? Is the GID the file's group (or one of the caller's groups)? Otherwise the "other" bits apply.

Why do names mislead? Each host turns numbers into names with its **own** /etc/passwd. If alice is 1000 on fs01 and 1001 on srv01, srv01's alice arrives as 1001, a stranger to files owned by 1000. And srv01's \`ls -l\` shows those files as owned by "1000" (or by whoever is 1000 on srv01). Files created through the share by a squashed user are owned by 65534 on the server.

The fix for mismatches is to align the numbers (a central directory with sssd, or usermod -u on the odd host), not to loosen permissions.
`,
    example: {
      problem: 'On srv01, alice cannot save into /mnt/projects (fs01:/srv/projects, exported rw). What does fs01 see?\n```\nsrv01$ id alice\nuid=1001(alice) gid=1001(alice) groups=1001(alice)\nfs01$ ls -lnd /srv/projects\ndrwxrwxr-x 2 1000 1000 4096 Oct 19 08:40 /srv/projects\n```',
      steps: [
        'Start from the client: alice on srv01 is uid 1001, gid 1001.',
        'Squashing: she isn\'t root and there is no all_squash, so the number stays 1001.',
        'On fs01 the directory is owned by uid 1000, group 1000, mode 775.',
        'Permission check for 1001: not the owner (1000), not in group 1000, so the "other" bits apply: r-x. No write.',
        'Fix: give alice the same UID on srv01 as on fs01 (1000), then re-own her local files.',
      ],
      answer: 'fs01 sees uid 1001, which is neither the owner nor in the group, so only r-x applies. Align alice\'s UID to 1000 on srv01.',
    },
    drills: [
      {
        id: 'nfs-effective-identity-d1', kind: 'text', level: 'beginner', concepts: ['files.nfs', 'linux.permissions'], learn: ['lesson/nfs/skills', 'lesson/nfs/internals'],
        prompt: 'The export has default options and the target directory on fs01 has mode 777, so any user may create files in it. root on ws01 creates a file there. Which **numeric UID** owns the new file on fs01?',
        accept: ['65534'], placeholder: 'uid',
        explanation: 'root_squash is the default, so uid 0 is mapped to the anonymous ID 65534 (nobody), and the file is created with that owner.',
      },
      {
        id: 'nfs-effective-identity-d2', kind: 'text', level: 'intermediate', concepts: ['files.nfs', 'linux.permissions'], learn: ['lesson/nfs/skills', 'lesson/nfs/internals'],
        prompt: 'An export uses `rw,all_squash,anonuid=5000,anongid=5000`. bob (uid 1002) creates a file through it. Which **numeric UID** owns the file on the server?',
        accept: ['5000'], placeholder: 'uid',
        explanation: 'all_squash maps every user, not only root, to anonuid. bob\'s 1002 becomes 5000.',
      },
      {
        id: 'nfs-effective-identity-d3', kind: 'single', level: 'intermediate', concepts: ['files.nfs', 'linux.permissions'], learn: ['lesson/nfs/skills', 'lesson/nfs/internals'],
        prompt: 'On fs01, /srv/projects is owned by alice (uid 1000) with mode 775. On a badly built client, **bob** has uid **1000**. bob saves a file to the share. What happens?',
        options: [
          { text: 'The write succeeds and fs01 records the file as owned by alice', correct: true },
          { text: 'Permission denied, because bob is not alice', misconception: 'The server never sees the name. It sees uid 1000, which is the owner.' },
          { text: 'The write succeeds and the file is owned by nobody', misconception: 'Only root is squashed by default. bob is not root, so his number is passed through.' },
        ],
        explanation: 'With sec=sys the server trusts the number. uid 1000 owns the directory, so the write is allowed and the file belongs to 1000, which fs01 shows as alice. This is why UIDs must be consistent, and why sec=sys trusts the clients completely.',
      },
      {
        id: 'nfs-effective-identity-d4', kind: 'multi', level: 'intermediate', concepts: ['files.nfs', 'linux.permissions'], learn: ['lesson/nfs/skills', 'lesson/nfs/troubleshoot'],
        prompt: 'You suspect a UID mismatch for tom between a client and fs01. Which outputs give you the numbers you need to compare? Select all that apply.',
        options: [
          { text: '`id tom` on the client', correct: true },
          { text: '`ls -ln` of the directory on fs01', correct: true },
          { text: '`ls -l` of the directory on the client', misconception: 'ls -l translates numbers into names with the client\'s own passwd file, which is exactly what hides the mismatch.' },
          { text: '`showmount -e fs01`', misconception: 'That lists exports and client networks. It says nothing about users.' },
        ],
        explanation: 'Compare the number the client sends (id on the client) with the numeric owner on the server (ls -ln). Names can look identical while the numbers differ.',
      },
    ],
  },
  {
    id: 'nfs-four-gates',
    title: 'Predict whether an NFS access succeeds by passing it through the four gates',
    why: 'Before you change an export or a permission, you should be able to say what will happen and which message you\'d see. It also tells you which single fix is enough.',
    teach: `
Every access to an NFS share passes four gates, in order. Stop at the first one that fails: that's the message the user sees.

1. **Mounted?** Is the share mounted on the client (\`mount -t nfs4\`)? If not, the user is in a local directory, and the mount error (timed out, refused, access denied) says why.
2. **Allowed?** Is the client's address covered by an entry in the **loaded** export table (\`exportfs -v\`)? This is checked when mounting.
3. **Who am I?** Take the client's UID and GID, apply squashing (root → 65534 with root_squash, everyone → anonuid with all_squash).
4. **May I?** First, is the export (or the mount) **ro**? A write then fails with "Read-only file system" whoever you are. Otherwise, run the ordinary owner / group / other check for the effective identity against the directory's mode on the server. Failure is "Permission denied".

Two points prevent the usual mistakes:

- Gate 4 is evaluated **on the server** with the server's ownership. The client's view of names doesn't count.
- A fix at the wrong gate either does nothing or opens too much. Making a directory 777 to fix a UID mismatch works, but lets every user on every client write. Adding no_root_squash to fix a root job hands client root the whole share. Fix the gate that actually failed.
`,
    example: {
      problem: 'A root cron job on srv01 must write a nightly report into fs01:/srv/projects (mounted on srv01 at /mnt/projects). The export is `10.0.20.0/24(rw,sync,no_subtree_check)`, and /srv/projects is alice:alice (1000:1000) mode 775. Predict the result.',
      steps: [
        'Gate 1: srv01 has the share mounted (assume `mount -t nfs4` shows it). Pass.',
        'Gate 2: srv01 is 10.0.20.10, inside 10.0.20.0/24. Pass.',
        'Gate 3: the job runs as uid 0. No squash option is written, so root_squash applies: the server sees 65534.',
        'Gate 4: the export is rw, so no read-only error. 65534 is not the owner (1000) or in the group (1000), so "other" applies: r-x. Write refused.',
        'Result: "Permission denied". The fix belongs at gate 3 or 4: run the job as a user who may write, or give it a directory that uid 65534 may write to. Not no_root_squash.',
      ],
      answer: 'It fails with Permission denied at gate 4, because root is squashed to 65534 and "other" has no write permission on /srv/projects.',
    },
    drills: [
      {
        id: 'nfs-four-gates-d1', kind: 'order', level: 'beginner', concepts: ['files.nfs'], learn: ['lesson/nfs/skills', 'lesson/nfs/troubleshoot'],
        prompt: 'Put the four gates of an NFS write in the order the request meets them.',
        items: [
          'The share is mounted on the client',
          'The client is in the loaded export table',
          'The UID is mapped (squashing applied)',
          'The export mode and the directory permissions allow the write',
        ],
        explanation: 'Mounted, allowed, identity, permission. The first gate that fails decides the message the user sees.',
      },
      {
        id: 'nfs-four-gates-d2', kind: 'single', level: 'intermediate', concepts: ['files.nfs', 'linux.permissions'], learn: ['lesson/nfs/skills', 'lesson/nfs/internals'],
        prompt: 'bob (uid 1002, groups: bob only, same UID on both hosts) on ws01 tries to save into /mnt/projects. On fs01, /srv/projects is alice:alice (1000:1000), mode 775, exported rw to ws01\'s network. What does bob get?',
        options: [
          { text: 'Permission denied: he is "other", which has r-x only', correct: true },
          { text: 'Read-only file system', misconception: 'The export is rw. The read-only error only appears for an ro export or mount.' },
          { text: 'The write succeeds, because the share is exported rw', misconception: 'rw only means writing is not forbidden by the export. The directory\'s own permissions still apply to bob\'s UID.' },
        ],
        explanation: 'Gates 1 to 3 pass and bob stays 1002. On fs01 he is neither owner nor in group 1000, so the "other" bits (r-x) apply and the write is refused.',
      },
      {
        id: 'nfs-four-gates-d3', kind: 'single', level: 'intermediate', concepts: ['files.nfs'], learn: ['lesson/nfs/skills', 'lesson/nfs/internals'],
        prompt: 'root on srv01 tries to copy a file into /opt/software (fs01:/srv/software, exported `10.0.0.0/16(ro,...)`). /srv/software is root:root 755 on fs01. Which message appears?',
        options: [
          { text: 'Read-only file system', correct: true },
          { text: 'Permission denied, because root is squashed to nobody', misconception: 'Squashing would matter for the mode-bit check, but the read-only export refuses every write before that.' },
          { text: 'access denied by server', misconception: 'That is a mount-time refusal. srv01 is in 10.0.0.0/16 and has the share mounted.' },
        ],
        explanation: 'At gate 4 the ro export refuses the write outright, whoever the user is, so the message is "Read-only file system".',
      },
      {
        id: 'nfs-four-gates-d4', kind: 'single', level: 'advanced', concepts: ['files.nfs', 'linux.permissions'], learn: ['lesson/nfs/skills', 'lesson/nfs/troubleshoot'],
        prompt: 'On srv01, alice is uid 1001; on fs01 she is 1000 and owns /srv/projects (mode 775). Someone proposes `chmod 777 /srv/projects` on fs01. Why is that the wrong fix?',
        options: [
          { text: 'It fixes the symptom at gate 4 while the fault is at gate 3, and lets every user from every client write', correct: true },
          { text: 'It doesn\'t work: NFS ignores mode bits for non-root users', misconception: 'NFS does enforce mode bits. 777 would let uid 1001 write, which is exactly why it is too broad.' },
          { text: 'It needs exportfs -ra to take effect', misconception: 'Mode changes on the server apply at once. exportfs -ra only reloads /etc/exports.' },
        ],
        explanation: 'The fault is the identity: srv01 sends 1001 for alice. Aligning her UID fixes it for her alone; 777 opens the directory to everyone, and her files would still be owned by the wrong number.',
      },
    ],
  },
];

import type { Skill } from '../types';

// Core skills of the directory services and RADIUS lesson. Lab: dc01 (10.0.20.5) is the DC of
// ad.corp.lab (LDAP 389, LDAPS 636, certificate for dc01.ad.corp.lab); svc-ldap and svc-radius
// live in OU=Service Accounts; Network-Admins has alice as member; srv01's phone book binds as
// svc-ldap; rad01 (10.0.20.65) runs FreeRADIUS 3.2.1; rtr01 is the NAS (source 10.0.20.1,
// pam_radius_auth, break-glass account netadmin).

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'identity-read-dn',
    title: 'Read a DN and choose the base and scope that find an entry',
    why: 'Every LDAP configuration asks for a base DN, a bind DN and a scope. If you can read where an entry sits in the tree, you can tell why a search finds it or misses it.',
    teach: `
A **DN** (distinguished name) is the full path of an entry in the directory tree. It is a list of names separated by commas, with the entry's own name first.

1. **Split it at the commas.** Each part is a relative name (RDN) such as \`CN=Bob Keller\`. The first part is the entry itself; each later part is one level further up.
2. **Read it right to left to walk down the tree.** The DC= parts are the domain (ad.corp.lab becomes DC=ad,DC=corp,DC=lab, the root of the tree). OU= parts are organisational units you created. CN= parts are objects or built-in containers such as CN=Users.
3. **The parent** of an entry is its DN with the first RDN removed. CN=Bob Keller,CN=Users,DC=ad,DC=corp,DC=lab sits directly in CN=Users,DC=ad,DC=corp,DC=lab.
4. **Count the levels** between the search base and the entry, because the scope decides how far down a search goes:
   - **base**: only the base entry itself;
   - **one**: only the direct children of the base (one level down), not the base;
   - **sub**: the base and everything below it, at any depth (the default);
   - **children**: everything below the base, but not the base.
5. A search can only find an entry whose DN **ends with** the base DN. A base in another branch never finds it, however wide the scope.

The domain root with scope sub finds everything, which is why it is the usual BASE. A narrower base (one OU) with scope one is how you list exactly the entries in that OU.
`,
    example: {
      problem: 'Where in the tree is **CN=svc-radius,OU=Service Accounts,DC=ad,DC=corp,DC=lab**, and which of these searches return it: (a) base DC=ad,DC=corp,DC=lab, scope one; (b) base OU=Service Accounts,DC=ad,DC=corp,DC=lab, scope one; (c) base CN=Users,DC=ad,DC=corp,DC=lab, scope sub?',
      steps: [
        'Right to left: domain ad.corp.lab (DC=ad,DC=corp,DC=lab), then the OU Service Accounts, then the object svc-radius.',
        'Its parent is OU=Service Accounts,DC=ad,DC=corp,DC=lab. It is two levels below the domain root.',
        '(a) scope one from the root returns only direct children of the root, such as the OU itself and CN=Users. svc-radius is two levels down: not returned.',
        '(b) scope one from the OU returns its direct children: svc-radius is one of them. Returned.',
        '(c) the DN does not end with CN=Users,DC=ad,DC=corp,DC=lab, so it is in another branch: not returned, whatever the scope.',
      ],
      answer: 'It sits directly in OU=Service Accounts under the domain root. Only search (b) returns it.',
    },
    drills: [
      {
        id: 'identity-read-dn-d1', kind: 'text', level: 'beginner', concepts: ['id.ldap'], learn: ['lesson/identity/skills', 'lesson/identity/internals'],
        prompt: 'What is the DN of the root of the domain **sales.example.com**?',
        accept: ['DC=sales,DC=example,DC=com', /^dc=sales,\s*dc=example,\s*dc=com$/i], placeholder: 'DN',
        explanation: 'Each label of the domain name becomes one DC= component, in the same order: DC=sales,DC=example,DC=com.',
      },
      {
        id: 'identity-read-dn-d2', kind: 'text', level: 'beginner', concepts: ['id.ldap'], learn: ['lesson/identity/skills', 'lesson/identity/internals'],
        prompt: 'What is the DN of the container that directly holds **CN=svc-ldap,OU=Service Accounts,DC=ad,DC=corp,DC=lab**?',
        accept: ['OU=Service Accounts,DC=ad,DC=corp,DC=lab', /^ou=service accounts,\s*dc=ad,\s*dc=corp,\s*dc=lab$/i], placeholder: 'DN',
        explanation: 'Remove the first RDN (CN=svc-ldap) and what remains is the parent: OU=Service Accounts,DC=ad,DC=corp,DC=lab.',
      },
      {
        id: 'identity-read-dn-d3', kind: 'single', level: 'intermediate', concepts: ['id.ldap'], learn: ['lesson/identity/skills', 'lesson/identity/internals'],
        prompt: 'You search with base `OU=Service Accounts,DC=ad,DC=corp,DC=lab`, scope **one**, filter `(objectClass=user)`. Which entries come back?',
        options: [
          { text: 'svc-ldap and svc-radius, but not the OU itself', correct: true },
          { text: 'The OU, svc-ldap and svc-radius', misconception: 'Scope one returns only the children of the base. And the OU is not a user object anyway.' },
          { text: 'Every user in the domain', misconception: 'The base limits the search to the OU. Users in CN=Users are in another branch.' },
          { text: 'Nothing: scope one only returns the base entry', misconception: 'That is scope base. one returns the entries directly below the base.' },
        ],
        explanation: 'Scope one lists the direct children of the base that match the filter: the two service accounts.',
      },
      {
        id: 'identity-read-dn-d4', kind: 'multi', level: 'intermediate', concepts: ['id.ldap'], learn: ['lesson/identity/skills', 'lesson/identity/internals'],
        prompt: 'Which searches can return **CN=Bob Keller,CN=Users,DC=ad,DC=corp,DC=lab** (given a filter that matches Bob)? Select all that apply.',
        options: [
          { text: 'Base DC=ad,DC=corp,DC=lab, scope sub', correct: true },
          { text: 'Base CN=Users,DC=ad,DC=corp,DC=lab, scope one', correct: true },
          { text: 'Base CN=Bob Keller,CN=Users,DC=ad,DC=corp,DC=lab, scope base', correct: true },
          { text: 'Base DC=ad,DC=corp,DC=lab, scope one', misconception: 'Bob is two levels below the root (inside CN=Users). Scope one stops at the root\'s direct children.' },
          { text: 'Base CN=Users,DC=ad,DC=corp,DC=lab, scope base', misconception: 'Scope base returns only CN=Users itself, never its children.' },
        ],
        explanation: 'sub from the root reaches every depth; one from CN=Users reaches its direct children; base on Bob\'s own DN returns exactly him.',
      },
    ],
  },
  {
    id: 'identity-ldap-filter',
    title: 'Write and read LDAP search filters for Active Directory',
    why: 'Applications, FreeRADIUS and your own checks all find people with filters. A filter that uses the wrong attribute or a missing bracket returns nothing, often without an error.',
    teach: `
An LDAP filter (RFC 4515) is written in **prefix** form, and every piece sits in its own brackets.

1. **A simple test**: \`(attribute=value)\`. \`(sAMAccountName=bob)\` finds the entry whose login name is bob.
2. **Presence**: \`(mail=*)\` means "has a mail attribute, any value".
3. **Substring**: \`(displayName=Bob*)\` matches values starting with Bob.
4. **AND**: \`(&(A)(B))\`: the operator comes first, then the tests, all inside one pair of brackets.
5. **OR**: \`(|(A)(B))\`.
6. **NOT**: \`(!(A))\`, which takes exactly one test. \`(&(objectClass=user)(!(mail=*)))\` finds users **without** a mail address.

Use the right attributes for the directory. AD names the login **sAMAccountName**; OpenLDAP examples use uid, which AD users don't have filled in, so \`(uid=bob)\` against AD returns nothing, with no error. Group membership is in **memberOf**, and its values are full DNs: you must write \`(memberOf=CN=Network-Admins,CN=Users,DC=ad,DC=corp,DC=lab)\`, not the group's short name.

Count the brackets. Each opening bracket needs its closing one; a filter that doesn't balance fails at the client with **"Bad search filter (-7)"** before anything is sent.

On the shell command line, put the filter in **single quotes**, so the shell does not interpret \`&\`, \`|\`, \`!\` or \`*\`.
`,
    example: {
      problem: 'You need the mail addresses of everyone in Network-Admins who has one. Write the filter and the ldapsearch command as svc-ldap on srv01.',
      steps: [
        'Three conditions, all required: a user object, a member of the group, and a mail attribute. That is an AND: `(&(…)(…)(…))`.',
        'User object: `(objectClass=user)`. Member of the group: memberOf holds DNs, so `(memberOf=CN=Network-Admins,CN=Users,DC=ad,DC=corp,DC=lab)`. Has mail: `(mail=*)`.',
        'Together: `(&(objectClass=user)(memberOf=CN=Network-Admins,CN=Users,DC=ad,DC=corp,DC=lab)(mail=*))`. Count: four opening and four closing brackets.',
        'The command: `ldapsearch -x -LLL -D \'CN=svc-ldap,OU=Service Accounts,DC=ad,DC=corp,DC=lab\' -y /etc/phonebook/bind.pw \'(&(objectClass=user)(memberOf=CN=Network-Admins,CN=Users,DC=ad,DC=corp,DC=lab)(mail=*))\' mail`. BASE comes from /etc/ldap/ldap.conf, and only the mail attribute is returned.',
      ],
      answer: '(&(objectClass=user)(memberOf=CN=Network-Admins,CN=Users,DC=ad,DC=corp,DC=lab)(mail=*)), in single quotes, asking for the attribute mail.',
    },
    drills: [
      {
        id: 'identity-ldap-filter-d1', kind: 'single', level: 'beginner', concepts: ['id.ldap'], learn: ['lesson/identity/skills', 'lesson/identity/internals'],
        prompt: 'What does the filter `(|(sAMAccountName=alice)(sAMAccountName=bob))` match?',
        options: [
          { text: 'The entries whose login name is alice or bob', correct: true },
          { text: 'An entry whose login name is both alice and bob', misconception: '| is OR. AND is written with &.' },
          { text: 'Every entry except alice and bob', misconception: 'Excluding needs ! (NOT). | combines alternatives.' },
        ],
        explanation: 'The | operator matches an entry if any of its tests is true, so both alice\'s and bob\'s entries are returned.',
      },
      {
        id: 'identity-ldap-filter-d2', kind: 'text', level: 'intermediate', concepts: ['id.ldap'], learn: ['lesson/identity/skills', 'lesson/identity/internals'],
        prompt: 'Write a filter for **user objects that have no mail attribute**.',
        accept: [
          '(&(objectClass=user)(!(mail=*)))',
          /^\(&\(objectclass=user\)\(!\(mail=\*\)\)\)$/i,
          /^\(&\(!\(mail=\*\)\)\(objectclass=user\)\)$/i,
        ],
        placeholder: 'filter',
        explanation: 'AND of two tests: objectClass=user, and NOT (has mail). Presence is (mail=*), and ! takes that one test in its own brackets.',
      },
      {
        id: 'identity-ldap-filter-d3', kind: 'single', level: 'intermediate', concepts: ['id.ldap'], learn: ['lesson/identity/skills', 'lesson/identity/internals'],
        prompt: 'A script copied from an OpenLDAP tutorial searches AD with `(uid=bob)` and gets no entries and no error. Bob exists. Why?',
        options: [
          { text: 'AD keeps the login name in sAMAccountName; uid is not filled in for AD users', correct: true },
          { text: 'The bind failed', misconception: 'A failed bind gives an error (for example 49, Invalid credentials), not an empty result.' },
          { text: 'The filter needs a wildcard: (uid=bob*)', misconception: 'The attribute is empty on AD users, so no value can match, with or without a wildcard.' },
          { text: 'AD refuses filters without objectClass', misconception: 'A single test is a valid filter. The search ran and found nothing.' },
        ],
        explanation: 'Use (sAMAccountName=bob) against AD. A search that matches nothing returns no entries and success, so the mistake is silent.',
      },
      {
        id: 'identity-ldap-filter-d4', kind: 'single', level: 'beginner', concepts: ['id.ldap'], learn: ['lesson/identity/skills', 'lesson/identity/troubleshoot'],
        prompt: 'ldapsearch with the filter `(&(objectClass=user)(sAMAccountName=bob)` fails at once. Which error do you expect?',
        options: [
          { text: 'Bad search filter (-7)', correct: true },
          { text: 'No such object (32)', misconception: 'That is about the base DN, and it comes from the server. This filter never reaches the server.' },
          { text: 'Operations error (1)', misconception: 'That is AD refusing an anonymous search, which needs a valid filter to be sent first.' },
          { text: 'An empty result', misconception: 'An empty result needs a valid filter. This one is missing its final closing bracket.' },
        ],
        explanation: 'Three opening brackets, two closing. The client rejects the unbalanced filter with -7 before sending anything.',
      },
      {
        id: 'identity-ldap-filter-d5', kind: 'single', level: 'advanced', concepts: ['id.ldap'], learn: ['lesson/identity/skills', 'lesson/identity/internals'],
        prompt: 'Why does `(memberOf=Network-Admins)` not find alice, although she is in that group?',
        options: [
          { text: 'memberOf holds the groups\' full DNs, so the value must be CN=Network-Admins,CN=Users,DC=ad,DC=corp,DC=lab', correct: true },
          { text: 'memberOf can only be read by administrators', misconception: 'The service account reads memberOf: the lab\'s RADIUS policy depends on it. The problem is the value written in the filter.' },
          { text: 'Group names are case-sensitive', misconception: 'The match fails because a short name is not a DN, whatever its case.' },
        ],
        explanation: 'memberOf is a DN-valued attribute: an equality test compares whole DNs. Write the group\'s full DN.',
      },
    ],
  },
  {
    id: 'identity-ldap-errors',
    title: 'Diagnose an LDAP bind or search failure from its error and data code',
    why: 'An application that cannot read the directory only says "lookup failed". The LDAP error number and AD\'s data code tell you whether it is TLS, the account, the bind or the base DN.',
    teach: `
Reproduce the application's step by hand, as its own account, and read two things: the **error name and number**, and the **additional info** line under it.

1. **Can't contact LDAP server (-1)**: nothing LDAP happened yet. TCP, DNS or TLS failed. The additional info names it: "certificate verify failed (unable to get local issuer certificate)" (the CA is not trusted), "hostname does not match CN in peer certificate" (connect by the name in the certificate, dc01.ad.corp.lab), "could not load CA certificate file" (the path in TLS_CACERT is wrong).
2. **Strong(er) authentication required (8)**: a simple bind over plain ldap:// while the DC requires signing. Use ldaps:// or StartTLS with -ZZ.
3. **Invalid credentials (49)**: the bind reached AD and was refused. The **data** code in "AcceptSecurityContext error, data XXX" gives the reason: **52e** wrong password (or unknown user), **775** locked out, **533** disabled, **532** password expired.
4. **Operations error (1)** with 000004DC: a search without a bind. ldapwhoami prints "anonymous" in that case.
5. **No such object (32)**: the base DN doesn't exist. "Matched DN" shows the deepest part that does.

For a lockout (775), the right password no longer helps: AD refuses every bind until the account is unlocked. Find out **who keeps sending the wrong password** first: event **4740** on the DC names the calling computer. Fix every stored copy of the password, then unlock, then test. In the other order, the next attempt with the old password locks the account again within minutes.
`,
    example: {
      problem: 'The phone book on srv01 stopped working after svc-ldap\'s password was rotated last night. By hand:\n```\n$ ldapwhoami -x -D \'CN=svc-ldap,OU=Service Accounts,DC=ad,DC=corp,DC=lab\' -y /etc/phonebook/bind.pw\nldap_bind: Invalid credentials (49)\n\tadditional info: 80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 775, v4563\n```\nWhat happened and how do you fix it?',
      steps: [
        'Error 49 means the bind reached AD and was refused, so TLS and the connection are fine.',
        'data 775 means the account is locked out. Any password, old or new, is refused now.',
        'The likely source: bind.pw still holds the old password, and every lookup counted as a bad password until the threshold (5). Event 4740 on dc01 confirms the calling computer (srv01).',
        'Fix in this order: write the new password into /etc/phonebook/bind.pw (and any other place that uses svc-ldap), then `Unlock-ADAccount svc-ldap` on the DC, then run ldapwhoami again: it prints u:CORP\\svc-ldap. Check that BadLogonCount stays 0.',
      ],
      answer: 'The account is locked out (775) because the phone book kept using the old password. Update bind.pw first, then unlock, then test.',
    },
    drills: [
      {
        id: 'identity-ldap-errors-d1', kind: 'text', level: 'beginner', concepts: ['id.ldap'], learn: ['lesson/identity/skills', 'lesson/identity/troubleshoot'],
        prompt: 'Which AD data code in an "Invalid credentials (49)" error means the account is **disabled**?',
        accept: ['533'], placeholder: 'code',
        explanation: '52e wrong password, 775 locked out, 533 disabled, 532 password expired. A disabled account must be enabled in AD; no password change helps.',
      },
      {
        id: 'identity-ldap-errors-d2', kind: 'single', level: 'intermediate', concepts: ['id.ldap', 'tls.pki'], learn: ['lesson/identity/skills', 'lesson/identity/internals'],
        prompt: '`ldapwhoami -x -H ldaps://dc01 -D … -W` fails with `Can\'t contact LDAP server (-1)` and `hostname does not match CN in peer certificate`. `ldaps://dc01.ad.corp.lab` works. What do you change?',
        options: [
          { text: 'Use the full name dc01.ad.corp.lab, which is the name in the certificate', correct: true },
          { text: 'Set TLS_REQCERT never in ldap.conf', misconception: 'That turns off certificate checking, so anyone can pretend to be the DC and collect the passwords.' },
          { text: 'Install the internal root CA', misconception: 'The CA is trusted: the full name works. The error is about the name, not the issuer.' },
          { text: 'Reset the service account\'s password', misconception: 'Code -1 means the TLS handshake failed before any bind was sent.' },
        ],
        explanation: 'The client checks that the name in the URI is in the certificate. The short name dc01 is not, so use the FQDN.',
      },
      {
        id: 'identity-ldap-errors-d3', kind: 'single', level: 'intermediate', concepts: ['id.ldap'], learn: ['lesson/identity/skills', 'lesson/identity/troubleshoot'],
        prompt: 'A new application searches with base `OU=Staff,DC=ad,DC=corp,DC=lab` and gets `No such object (32)` with `Matched DN: DC=ad,DC=corp,DC=lab`. What is wrong?',
        options: [
          { text: 'There is no OU=Staff under the domain root; the base must name a container that exists, such as CN=Users', correct: true },
          { text: 'The DC requires LDAP signing', misconception: 'That refuses the bind with Strong(er) authentication required (8). Here the bind worked and the search ran.' },
          { text: 'The filter matches no one', misconception: 'A filter with no matches returns an empty result, not error 32.' },
          { text: 'The search was anonymous', misconception: 'An anonymous search gives Operations error (1), 000004DC.' },
        ],
        explanation: 'Matched DN is the deepest part of the base that exists: the domain root. OU=Staff is not there; the lab\'s users are in CN=Users.',
      },
      {
        id: 'identity-ldap-errors-d4', kind: 'order', level: 'intermediate', concepts: ['id.ldap'], learn: ['lesson/identity/skills', 'lesson/identity/operate'],
        prompt: 'svc-radius is locked out (data 775) after a password rotation. Put the recovery steps in order.',
        items: [
          'Read event 4740 on dc01 to find the computer sending the bad password',
          'Put the new password into mods-enabled/ldap on rad01 and restart freeradius',
          'Unlock-ADAccount svc-radius on dc01',
          'Test the bind with ldapwhoami as svc-radius',
          'Check that BadLogonCount stays 0',
        ],
        explanation: 'Find the source, fix every stored copy, and only then unlock. Unlocking first lets the old password lock the account again.',
      },
      {
        id: 'identity-ldap-errors-d5', kind: 'single', level: 'beginner', concepts: ['id.ldap'], learn: ['lesson/identity/skills', 'lesson/identity/internals'],
        prompt: 'A script\'s `ldapwhoami -x` prints `anonymous`. What does that tell you?',
        options: [
          { text: 'It bound without a DN and password, so AD will refuse its searches', correct: true },
          { text: 'It bound successfully as the service account', misconception: 'A successful bind as svc-ldap prints u:CORP\\svc-ldap. anonymous means no name was given.' },
          { text: 'The DC is unreachable', misconception: 'Then ldapwhoami would fail with Can\'t contact LDAP server (-1). It got an answer.' },
        ],
        explanation: 'Without -D and -y (or -W), the bind is anonymous. AD only answers the rootDSE then, and searches fail with Operations error (1).',
      },
    ],
  },
  {
    id: 'identity-radius-trace',
    title: 'Trace a RADIUS login and find the step that refused it',
    why: 'A refused login on a router looks the same to the user whatever the cause. The NAS log, radius.log and radtest together tell you whether the NAS, the secret, the directory or the policy said no.',
    teach: `
Follow the request in the order FreeRADIUS handles it in the lab, and look for the first step that failed.

1. **Client lookup.** The server matches the packet's **source address** against clients.conf. Unknown address: "Ignoring request … from unknown client", **no reply**, and the NAS logs "failed to respond". The source address is the NAS's interface towards the server: on the NAS, \`ip route get 10.0.20.65\` shows it after **src**.
2. **Shared secret.** A wrong secret drops requests that carry a Message-Authenticator. Without one (pam_radius_auth) the password decrypts to garbage, the user bind fails, AD counts a bad password, and the NAS logs "failed verification".
3. **LDAP connection.** ldap errors before "Login incorrect" (Can't contact LDAP server, certificate verify failed, data 52e for svc-radius) mean the server could not use the directory at all. Many users fail at once.
4. **Policy.** "Login incorrect: [dana]" with **no** ldap error, and radtest showing Reply-Message "Not a member of Network-Admins": the authorize file refused her before any password check.
5. **User bind.** "Login incorrect (ldap: Bind as user failed)": the user's password was wrong, or the account is locked out (look at the data code in the ldap error before it).

Separate the NAS from the server with **radtest** on rad01: \`radtest USER PASSWORD localhost 0 testing123\` uses the localhost client. If radtest is accepted and the router fails, the problem is on the NAS side (client entry, firewall, secret). Remember that every failed test with a real user counts against that user in AD.

Changes to **clients.conf** need \`systemctl restart freeradius\`, because clients are read only at start. The authorize policy file is re-read on reload (HUP). Not every module re-reads its configuration on HUP, so after changing a module such as ldap, restart to be sure.
`,
    example: {
      problem: 'dana says she cannot log in to rtr01 although her password works on her PC. radius.log on rad01 shows:\n```\nAuth: (41) Login incorrect: [dana] (from client rtr01 port 0 cli 10.0.10.31)\n```\nThere is no ldap error before it. What refused her, and what is the fix?',
      steps: [
        'The request reached the server and was matched to client rtr01, so the source address and the client entry are fine.',
        'There is no ldap error before the line, so the LDAP connection and the service bind worked.',
        'A plain "Login incorrect" with no reason in brackets is the policy. To confirm without the router: `radtest dana \'…\' localhost 0 testing123` returns Access-Reject with Reply-Message "Not a member of Network-Admins".',
        'Her password is fine (authentication); she is not allowed (authorisation). If she should have access, add her to the security group Network-Admins in AD. No RADIUS change or restart is needed, because memberOf is read at every login.',
      ],
      answer: 'The group policy refused her: she is not a member of Network-Admins. Add her to that security group if she should log in to routers.',
    },
    drills: [
      {
        id: 'identity-radius-trace-d1', kind: 'text', level: 'beginner', concepts: ['id.radius', 'fw.path'], learn: ['lesson/identity/skills', 'lesson/identity/operate'],
        prompt: 'A new router rtr02 should use rad01. On rtr02, `ip route get 10.0.20.65` prints `10.0.20.65 via 10.0.30.1 dev eth1 src 10.0.30.2`. Which address goes into **ipaddr** of its clients.conf entry?',
        accept: ['10.0.30.2', '10.0.30.2/32'], placeholder: 'a.b.c.d',
        explanation: 'rad01 recognises a client by the source address of its packets, which is the src address of the route towards rad01: 10.0.30.2. The gateway 10.0.30.1 only forwards the packets.',
      },
      {
        id: 'identity-radius-trace-d2', kind: 'single', level: 'intermediate', concepts: ['id.radius', 'id.ldap'], learn: ['lesson/identity/skills', 'lesson/identity/troubleshoot'],
        prompt: 'radius.log shows an ldap error ending in `data 775` for alice\'s DN, then `Login incorrect (ldap: Bind as user failed): [alice] (from client rtr01 …)`. What is the cause?',
        options: [
          { text: 'alice\'s AD account is locked out', correct: true },
          { text: 'alice is not in Network-Admins', misconception: 'A policy refusal comes before the user bind and logs no ldap error. Here the bind as alice was attempted and refused.' },
          { text: 'rad01 does not trust the DC\'s certificate', misconception: 'Then the connection would fail with Can\'t contact LDAP server (-1), before any bind as alice.' },
          { text: 'rtr01 is missing from clients.conf', misconception: 'The log names client rtr01, so the request was accepted from a known client.' },
        ],
        explanation: '775 is AD\'s locked-out code. Find who sent the bad passwords (event 4740; a wrong shared secret on a NAS can do it), fix that, then unlock her.',
      },
      {
        id: 'identity-radius-trace-d3', kind: 'text', level: 'intermediate', concepts: ['id.radius'], learn: ['lesson/identity/skills', 'lesson/identity/operate'],
        prompt: 'On rad01, type the radtest command that tests user **alice** with the password **Office-Corp-2026** through the localhost client (NAS port 0, secret testing123).',
        accept: [
          "radtest alice 'Office-Corp-2026' localhost 0 testing123",
          /^radtest\s+alice\s+('office-corp-2026'|"office-corp-2026"|office-corp-2026)\s+(localhost|127\.0\.0\.1)\s+0\s+testing123$/i,
        ],
        placeholder: 'command',
        explanation: 'radtest USER PASSWORD SERVER NAS-PORT SECRET. It prints Received Access-Accept or Access-Reject, and radius.log gives the reason for a reject.',
      },
      {
        id: 'identity-radius-trace-d4', kind: 'multi', level: 'intermediate', concepts: ['id.radius'], learn: ['lesson/identity/skills', 'lesson/identity/config'],
        prompt: 'Which of these changes take effect only after `systemctl restart freeradius` (a reload is not enough)? Select all that apply.',
        options: [
          { text: 'Adding a client section for a new NAS to clients.conf', correct: true },
          { text: 'Changing the secret of rtr01 in clients.conf', correct: true },
          { text: 'Changing the Reply-Message in mods-config/files/authorize', misconception: 'The policy files are re-read on reload (HUP).' },
          { text: 'Adding dana to Network-Admins in AD', misconception: 'That needs no change on rad01 at all: memberOf is read from AD at every login.' },
        ],
        explanation: 'clients.conf is read only at start, so any client change needs a restart (check with freeradius -XC first). The authorize policy file is re-read on reload (HUP), and group membership is read from AD at every login.',
      },
      {
        id: 'identity-radius-trace-d5', kind: 'single', level: 'advanced', concepts: ['id.radius'], learn: ['lesson/identity/skills', 'lesson/identity/troubleshoot'],
        prompt: 'Since a change window last night, every login on rtr01 fails, rtr01 logs `failed verification: The shared secret is probably incorrect`, and several users are now locked out in AD. radtest on rad01 works. What happened?',
        options: [
          { text: 'The secret was changed on one side only; the server decrypts every password to garbage, and AD counts each attempt as a bad password', correct: true },
          { text: 'rtr01 sends from an address that is not in clients.conf', misconception: 'An unknown client gets no reply at all ("failed to respond"). Here rtr01 received a reply it could not verify.' },
          { text: 'The users\' passwords expired overnight', misconception: 'Expired passwords give data 532 per user. They would not make rtr01 fail to verify the replies.' },
          { text: 'rad01 lost its LDAP connection', misconception: 'radtest on rad01 still works, so LDAP and the policy are fine.' },
        ],
        explanation: 'Put the same secret in /etc/pam_radius_auth.conf and clients.conf (restart freeradius if clients.conf changed), then unlock the users who were locked out.',
      },
    ],
  },
  {
    id: 'identity-nas-pam',
    title: 'Predict a NAS login from its PAM stack and RADIUS server list',
    why: 'The PAM configuration decides whether the break-glass account still works when RADIUS is down, and how long every login waits. Getting it wrong can lock everyone out of the network.',
    teach: `
On rtr01, sshd asks PAM, and /etc/pam.d/sshd starts with:
\`\`\`
auth       sufficient   pam_radius_auth.so
@include common-auth
\`\`\`
Predict a login by running each line in turn.

1. **pam_radius_auth** asks the servers in /etc/pam_radius_auth.conf, **in order**, each line being \`server[:port] secret [timeout]\`. A server that does not answer costs its **whole timeout** before the next one is tried.
2. **sufficient** means: if RADIUS **accepts**, the login succeeds at once and the rest of the stack is skipped. If RADIUS **rejects or no server answers**, PAM carries on with the next line. (With **required** instead, a RADIUS failure makes the whole login fail, even if a later line succeeds.)
3. **common-auth** runs **pam_unix**, the local password check.

So the outcome depends on who the user is:

- A **RADIUS user** such as alice has a local account **without a password** (sshd needs her uid, home and shell). She gets in only through RADIUS. If RADIUS rejects her or is down, pam_unix fails too.
- The **break-glass** account netadmin has a local password and is not allowed by the RADIUS policy. RADIUS rejects it (or doesn't answer), the stack continues, and pam_unix accepts the local password.

That is why the order and the word sufficient matter. Keep one RADIUS line per real server, a short timeout (3 s), no example servers left in, and the file mode 600, because the secret lets anyone forge answers.
`,
    example: {
      problem: 'rad01 is stopped for maintenance. /etc/pam_radius_auth.conf on rtr01 has one line: `10.0.20.65  SECRET  3`. What happens when alice and when netadmin log in?',
      steps: [
        'For both, pam_radius_auth sends to 10.0.20.65 and waits 3 s. No answer: it logs "RADIUS server 10.0.20.65 failed to respond" and returns failure.',
        'The line is sufficient, so a failure does not end the stack: PAM goes on to common-auth (pam_unix).',
        'alice has no local password, so pam_unix fails: alice is refused.',
        'netadmin has a local password, so pam_unix accepts it: netadmin gets in after the 3-second wait.',
      ],
      answer: 'alice is refused; netadmin logs in after about 3 seconds. That is the break-glass path working as designed.',
    },
    drills: [
      {
        id: 'identity-nas-pam-d1', kind: 'single', level: 'beginner', concepts: ['id.radius'], learn: ['lesson/identity/skills', 'lesson/identity/internals'],
        prompt: 'rad01 is up. netadmin logs in to rtr01 with its correct local password. RADIUS rejects netadmin (it is not in Network-Admins). What happens?',
        options: [
          { text: 'The login succeeds: the reject lets PAM go on to pam_unix, which accepts the local password', correct: true },
          { text: 'The login fails because RADIUS rejected it', misconception: 'sufficient only ends the stack on success. A reject falls through to the next line.' },
          { text: 'The login fails because RADIUS is up and local accounts are only used when it is down', misconception: 'PAM does not know why RADIUS failed. A reject and a timeout both continue to pam_unix.' },
        ],
        explanation: 'With sufficient, only an accept short-cuts the stack. Anything else continues to the local password check.',
      },
      {
        id: 'identity-nas-pam-d2', kind: 'text', level: 'intermediate', concepts: ['id.radius'], learn: ['lesson/identity/skills', 'lesson/identity/config'],
        prompt: 'pam_radius_auth.conf on a NAS lists three servers, each with timeout 3. The first two are retired servers that no longer answer; the third is rad01. About how many seconds does every RADIUS login wait before rad01 is even asked?',
        exhibit: '10.0.20.98      old-secret    3\n10.0.20.99      old-secret    3\n10.0.20.65      SECRET        3',
        accept: ['6', '6 s', '6s', '6 seconds', 'six'], placeholder: 'seconds',
        explanation: 'Servers are tried in order and each silent one costs its timeout: 3 + 3 = 6 seconds. Remove the retired servers from the file.',
      },
      {
        id: 'identity-nas-pam-d3', kind: 'single', level: 'intermediate', concepts: ['id.radius'], learn: ['lesson/identity/skills', 'lesson/identity/operate'],
        prompt: 'rad01 is down. alice, a RADIUS user with a passwordless local account on rtr01, tries to log in with her correct AD password. What happens?',
        options: [
          { text: 'She is refused after the RADIUS timeout: pam_unix has no local password for her', correct: true },
          { text: 'She gets in, because PAM falls back to local accounts', misconception: 'The fallback is to local passwords. alice has none, so pam_unix cannot accept her.' },
          { text: 'rtr01 checks her password against AD directly', misconception: 'rtr01 is not in the domain. Its only way to check AD passwords is through RADIUS.' },
        ],
        explanation: 'While RADIUS is down only accounts with a local password work. That is why the break-glass account exists.',
      },
      {
        id: 'identity-nas-pam-d4', kind: 'text', level: 'beginner', concepts: ['id.radius', 'linux.permissions'], learn: ['lesson/identity/skills', 'lesson/identity/config'],
        prompt: 'Which octal file mode should /etc/pam_radius_auth.conf have (owner root)?',
        accept: ['600', '0600', '-rw-------', 'rw-------'], placeholder: 'mode',
        explanation: '600: root may read and write, nobody else may read. The file holds the shared secret, and anyone who knows it can forge RADIUS answers.',
      },
    ],
  },
];

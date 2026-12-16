import type { Skill } from '../types';

// Core skills of the TLS lesson. Lab: srv01 serves https://www.corp.lab/ with nginx (www is a CNAME for srv01).
// PKI: Corp Lab Root CA -> Corp Lab Issuing CA 1 -> www.corp.lab (SAN www.corp.lab, srv01.corp.lab), valid
// Jun 2 2026 to Jul 4 2027. Files: /etc/ssl/certs/www.corp.lab.crt (full chain), /etc/ssl/private/www.corp.lab.key.
// ext01 (203.0.113.80) has a certificate from a public CA.

/** An `openssl x509` command with exactly these options, in any order (each a regex fragment). */
function x509Command(...opts: string[]): RegExp {
  const ahead = opts.map((o) => `(?=(.*\\s)?${o}(\\s|$))`).join('');
  const one = `(${opts.join('|')})`;
  return new RegExp(`^(sudo\\s+)?openssl\\s+x509\\s+${ahead}${one}(\\s+${one}){${opts.length - 1}}$`, 'i');
}

const CERT = '-in\\s+\\/etc\\/ssl\\/certs\\/www\\.corp\\.lab\\.crt';

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'tls-map-error',
    title: 'Name the failed check from a TLS client error',
    why: 'TLS errors are precise. Reading which of the four checks failed tells you at once whether to look at the chain, the dates, the name or the key, instead of trying fixes at random.',
    teach: `
A client asks four questions about the server's certificate, and each has its own error. Map the message to the question before you do anything else.

1. **Can I build a chain to a root I trust?** Fails as \`unable to get local issuer certificate\` (OpenSSL error **20**), or \`self-signed certificate\` (**18**) / \`self-signed certificate in certificate chain\` (**19**). Causes: the server didn't send the intermediate, or the client doesn't trust the root.
2. **Is every certificate within its validity period?** Fails as \`certificate has expired\` (**10**) or \`certificate is not yet valid\` (**9**). Causes: the certificate really expired, or the **client's** clock is wrong.
3. **Does the certificate cover the name I asked for?** Fails as \`no alternative certificate subject name matches target host name\`. Cause: the name typed is not in the subjectAltName.
4. **Does the server own the private key?** In practice this fails on the server: nginx refuses to load a certificate whose key doesn't match (\`key values mismatch\`), so clients keep getting the old certificate or nothing.

curl reports all certificate failures as exit code **(60)**. Two errors are not certificate problems at all:
- \`(35) ... wrong version number\`: the client spoke TLS to a port that speaks plain HTTP (often \`ssl\` missing from \`listen\`).
- \`400 The plain HTTP request was sent to HTTPS port\`: the reverse, plain HTTP to a TLS port.

And if TCP never connects (refused, timeout), TLS never started: that is a listener, firewall or routing problem.
`,
    example: {
      problem: 'From ws01:\n```\n$ curl -I https://srv01.corp.lab:8443/\ncurl: (35) OpenSSL/3.0.11: error:0A00010B:SSL routines::wrong version number\n```',
      steps: [
        'Exit code 35 with "wrong version number" is not one of the certificate errors (those are 60).',
        'It means the bytes that came back were not a TLS handshake: the server answered the ClientHello in plain HTTP.',
        'So port 8443 on srv01 is a plain-HTTP listener: in nginx, a `listen 8443;` without `ssl`.',
        'Fix: `listen 8443 ssl;` with ssl_certificate and ssl_certificate_key, then `nginx -t` and reload. Or use http:// if the port is meant to be plain.',
      ],
      answer: 'A protocol mismatch, not a certificate problem: the port speaks plain HTTP. Add `ssl` to the listen directive (or use http://).',
    },
    drills: [
      {
        id: 'tls-map-error-d1', kind: 'single', level: 'beginner', concepts: ['tls.pki'], learn: ['lesson/tls/skills', 'lesson/tls/what'],
        prompt: 'curl reports `SSL certificate problem: certificate is not yet valid`. Which check failed?',
        options: [
          { text: 'The validity period', correct: true },
          { text: 'The chain to a trusted root', misconception: 'Chain failures read "unable to get local issuer certificate" or "self-signed certificate".' },
          { text: 'The host name', misconception: 'Name failures read "no alternative certificate subject name matches target host name".' },
        ],
        explanation: '"Not yet valid" means the current time, by the client\'s clock, is before the certificate\'s Not Before date. Check the client\'s clock first.',
      },
      {
        id: 'tls-map-error-d2', kind: 'text', level: 'beginner', concepts: ['tls.pki'], learn: ['lesson/tls/skills', 'lesson/tls/troubleshoot'],
        prompt: 'Which OpenSSL verify error **number** means "certificate has expired"?',
        accept: ['10', 'error 10', 'num=10'], placeholder: 'number',
        explanation: 'Error 10 is "certificate has expired" and 9 is "certificate is not yet valid". The depth of the error says which certificate in the chain it was.',
      },
      {
        id: 'tls-map-error-d3', kind: 'single', level: 'intermediate', concepts: ['tls.pki', 'tcp.handshake'], learn: ['lesson/tls/skills', 'lesson/tls/troubleshoot'],
        prompt: 'A browser opening `http://www.corp.lab:443/` gets `400 Bad Request: The plain HTTP request was sent to HTTPS port`. What is wrong?',
        options: [
          { text: 'The client spoke plain HTTP to a TLS port; it should use https://', correct: true },
          { text: 'nginx is missing `ssl` on its listen line', misconception: 'That gives the reverse error ("wrong version number" when a client speaks TLS to it). Here nginx expected TLS and got plain HTTP.' },
          { text: 'The certificate does not cover www.corp.lab', misconception: 'No certificate was checked: no TLS handshake happened, because the client sent a plain HTTP request.' },
        ],
        explanation: 'nginx expected a ClientHello on port 443 and received an HTTP request instead, so it answered with this 400 page. Use https:// for that port.',
      },
      {
        id: 'tls-map-error-d4', kind: 'multi', level: 'intermediate', concepts: ['tls.pki'], learn: ['lesson/tls/skills', 'lesson/tls/troubleshoot'],
        prompt: 'curl fails with `(60) SSL certificate problem: unable to get local issuer certificate`. Which causes fit this error? Select all that apply.',
        options: [
          { text: 'The server sends its certificate without the intermediate', correct: true },
          { text: 'The client does not have the root CA in its trust store', correct: true },
          { text: 'The certificate expired yesterday', misconception: 'Expiry has its own error, "certificate has expired" (10).' },
          { text: 'The URL uses a name that is not in the subjectAltName', misconception: 'A name mismatch reads "no alternative certificate subject name matches target host name".' },
        ],
        explanation: 'Error 20 means the client could not climb from the certificates it has to a trusted root. Either a link in the chain is missing (the intermediate) or the top is not trusted (the root).',
      },
    ],
  },
  {
    id: 'tls-match-name',
    title: 'Decide whether a certificate covers a name and is in date',
    why: 'Before you deploy or blame a certificate, you need to read it: which names it covers, whether a wildcard matches, and whether it is valid at the time the client checks it.',
    teach: `
Print the parts you need with \`openssl x509\`:
\`\`\`
openssl x509 -noout -ext subjectAltName -in FILE
openssl x509 -noout -dates -in FILE
\`\`\`
For a server, read what it actually serves with \`openssl s_client -connect HOST:443 -servername HOST </dev/null | openssl x509 -noout -ext subjectAltName -dates\`.

Then apply the rules:

1. **Only the subjectAltName (SAN) counts.** When a SAN is present, modern clients ignore the CN. A certificate with CN = www.corp.lab and no matching SAN entry fails for www.corp.lab.
2. **Match the name exactly**, ignoring case. www.corp.lab and srv01.corp.lab are different names, even if DNS points them at the same host.
3. **A wildcard matches exactly one label**, in the leftmost position. \`*.corp.lab\` matches www.corp.lab, not corp.lab (no label) and not a.b.corp.lab (two labels).
4. **IP addresses need IP: entries.** \`https://10.0.20.10/\` fails against a certificate that lists only DNS names.
5. **Dates are checked with the client's clock.** Valid means Not Before ≤ now ≤ Not After, for every certificate in the chain.

Note on SNI: the client sends the name it wants in the ClientHello, and the server uses it to choose which certificate to send. If the SNI matches no server block, nginx sends the default server's certificate, which then fails the name check.
`,
    example: {
      problem: 'srv01\'s certificate shows:\n```\nSubject: CN = www.corp.lab\nValidity  Not Before: Jun  2 09:14:00 2026 GMT   Not After : Jul  4 09:14:00 2027 GMT\nX509v3 Subject Alternative Name: DNS:www.corp.lab, DNS:srv01.corp.lab\n```\nA user opens **https://intranet.corp.lab/**, which is another CNAME for srv01. Does the name check pass?',
      steps: [
        'Read the SAN: www.corp.lab and srv01.corp.lab. These are the only names that count.',
        'intranet.corp.lab is not in the list, and there is no wildcard.',
        'That it is a CNAME for srv01 doesn\'t matter: the client checks the name it typed, not the name DNS resolves it to.',
        'The dates are not the problem: Jun 2026 to Jul 2027.',
      ],
      answer: 'No. curl reports "no alternative certificate subject name matches target host name". Add DNS:intranet.corp.lab to a new certificate, or use a listed name.',
    },
    drills: [
      {
        id: 'tls-match-name-d1', kind: 'multi', level: 'beginner', concepts: ['tls.pki'], learn: ['lesson/tls/skills', 'lesson/tls/internals'],
        prompt: 'A certificate has `subjectAltName = DNS:*.corp.lab`. Which names does it cover? Select all that apply.',
        options: [
          { text: 'www.corp.lab', correct: true },
          { text: 'srv01.corp.lab', correct: true },
          { text: 'corp.lab', misconception: 'The wildcard must match one label. corp.lab has no label in that position.' },
          { text: 'mail.dev.corp.lab', misconception: 'A wildcard matches exactly one label. mail.dev is two labels.' },
        ],
        explanation: '*.corp.lab matches any single label followed by .corp.lab, so www and srv01 match; the bare domain and deeper names do not.',
      },
      {
        id: 'tls-match-name-d2', kind: 'single', level: 'intermediate', concepts: ['tls.pki'], learn: ['lesson/tls/skills', 'lesson/tls/internals'],
        prompt: 'A certificate has CN = shop.corp.lab and `subjectAltName = DNS:www.corp.lab`. Does `curl https://shop.corp.lab/` accept the name?',
        options: [
          { text: 'No: a SAN is present, so the CN is ignored and shop.corp.lab is not in the SAN', correct: true },
          { text: 'Yes: the CN matches', misconception: 'Modern clients only fall back to the CN when there is no SAN at all. Here there is one.' },
          { text: 'Yes: clients accept either the CN or any SAN entry', misconception: 'Clients match against the SAN. The CN is ignored when a SAN exists.' },
        ],
        explanation: 'Only the subjectAltName counts when it is present. The certificate covers www.corp.lab and nothing else.',
      },
      {
        id: 'tls-match-name-d3', kind: 'text', level: 'intermediate', concepts: ['tls.pki'], learn: ['lesson/tls/skills', 'lesson/tls/troubleshoot'],
        prompt: 'Type the openssl command that prints only the subjectAltName extension of **/etc/ssl/certs/www.corp.lab.crt**.',
        accept: [
          'openssl x509 -noout -ext subjectAltName -in /etc/ssl/certs/www.corp.lab.crt',
          x509Command('-noout', '-ext\\s+subjectaltname', CERT),
        ], placeholder: 'command',
        explanation: '`openssl x509 -noout -ext subjectAltName -in FILE` reads the certificate, suppresses the PEM output (-noout) and prints only that extension.',
      },
      {
        id: 'tls-match-name-d4', kind: 'single', level: 'intermediate', concepts: ['tls.pki'], learn: ['lesson/tls/skills', 'lesson/tls/internals'],
        prompt: 'A client\'s clock reads **Aug 1 2027**. It connects to www.corp.lab, whose certificate is valid from Jun 2 2026 to Jul 4 2027. What does it report?',
        options: [
          { text: 'certificate has expired', correct: true },
          { text: 'certificate is not yet valid', misconception: '"Not yet valid" means the clock is before Not Before. Aug 2027 is after Not After.' },
          { text: 'Nothing: validity is checked against the server\'s clock', misconception: 'The client verifies the certificate, with its own clock.' },
        ],
        explanation: 'Aug 1 2027 is after the Not After date of Jul 4 2027, so by this client\'s clock the certificate has expired (error 10). If the real date is earlier, the client\'s clock is the fault.',
      },
      {
        id: 'tls-match-name-d5', kind: 'single', level: 'advanced', concepts: ['tls.pki'], learn: ['lesson/tls/skills', 'lesson/tls/internals'],
        prompt: 'A monitoring check connects to `https://10.0.20.10/` and fails the name check, while `https://srv01.corp.lab/` works. What must the certificate contain for the IP URL to pass?',
        options: [
          { text: 'An IP:10.0.20.10 entry in the subjectAltName', correct: true },
          { text: 'A DNS:10.0.20.10 entry in the subjectAltName', misconception: 'IP addresses are matched against IP: entries only. A DNS entry containing an address does not count.' },
          { text: 'CN = 10.0.20.10', misconception: 'With a SAN present, the CN is ignored for matching.' },
        ],
        explanation: 'Clients compare an address in the URL with IP: entries in the SAN. Usually the better fix is to point the check at a name the certificate already lists.',
      },
    ],
  },
  {
    id: 'tls-read-chain',
    title: 'Read openssl s_client output to tell a missing intermediate from an untrusted root',
    why: 'Both faults give the same curl error, but one is fixed on the server and the other on every client. Reading the chain decides who has to act.',
    teach: `
Run \`openssl s_client -connect HOST:443 -servername HOST </dev/null\` and read two parts.

1. **Certificate chain**: what the server sent. Each entry shows a subject (\`s:\`) and an issuer (\`i:\`). Entry 0 is the server's own certificate; each next one should be the issuer of the one before it. Count them: one entry means no intermediate was sent.
2. **The depth lines**: the verification, from the top of the chain down. \`verify error:num=20\` at a depth says the issuer of that certificate could not be found. Depth 0 is the server's own certificate.
3. **Decide by the last \`i:\` line**, the issuer of the last certificate sent:
   - It names a **root** CA (one that signs itself, such as Corp Lab Root CA). The server sent everything it should. If error 20 remains, **this client doesn't trust the root**. Fix: install the root on the client.
   - It names an **intermediate** CA (Corp Lab Issuing CA 1). The server stopped too early. **The intermediate is missing**. Fix: on the server, make ssl_certificate the full chain (leaf, then intermediates).
4. **Never expect the root to be sent**. A root sent by the server would prove nothing, because anyone can make one; the client must already have it.

This also explains "works in my browser, fails in curl": browsers often have the intermediate cached from another site, so they can complete a chain the server didn't send.
`,
    example: {
      problem: 'From ws01:\n```\n$ openssl s_client -connect www.corp.lab:443 -servername www.corp.lab </dev/null\ndepth=0 CN = www.corp.lab\nverify error:num=20:unable to get local issuer certificate\nverify return:1\ndepth=0 CN = www.corp.lab\nverify error:num=21:unable to verify the first certificate\nverify return:1\n---\nCertificate chain\n 0 s:CN = www.corp.lab\n   i:C = US, O = Corp Lab, CN = Corp Lab Issuing CA 1\n---\n```',
      steps: [
        'Count the chain entries: only entry 0, the server\'s own certificate. No intermediate was sent.',
        'The last `i:` line names Corp Lab Issuing CA 1, which is an intermediate, not the root.',
        'The error is 20 (then 21) at depth 0: the client could not find the issuer of the leaf. That fits a missing intermediate.',
        'Fix on srv01: build the full chain (`cat cert.pem chain.pem > fullchain`), point ssl_certificate at it, `nginx -t`, reload, and repeat this test.',
      ],
      answer: 'The server does not send the intermediate. Fix ssl_certificate on srv01 to contain the leaf followed by Corp Lab Issuing CA 1.',
    },
    drills: [
      {
        id: 'tls-read-chain-d1', kind: 'single', level: 'beginner', concepts: ['tls.pki'], learn: ['lesson/tls/skills', 'lesson/tls/internals'],
        prompt: 'In s_client\'s "Certificate chain" section, what is entry **0**?',
        options: [
          { text: 'The server\'s own (leaf) certificate', correct: true },
          { text: 'The root CA certificate', misconception: 'The root is at the top of the chain and is normally not sent at all. Entry 0 is the bottom: the server\'s certificate.' },
          { text: 'The intermediate CA certificate', misconception: 'Intermediates follow the leaf, as entry 1 and up.' },
        ],
        explanation: 'The server sends its own certificate first, then the intermediates in order. Depth 0 in the verify lines refers to the same certificate.',
      },
      {
        id: 'tls-read-chain-d2', kind: 'single', level: 'intermediate', concepts: ['tls.pki'], learn: ['lesson/tls/skills', 'lesson/tls/troubleshoot'],
        prompt: 'A contractor\'s laptop gets this from www.corp.lab. Who has to fix what?',
        exhibit: 'depth=1 C = US, O = Corp Lab, CN = Corp Lab Issuing CA 1\nverify error:num=20:unable to get local issuer certificate\nverify return:1\ndepth=0 CN = www.corp.lab\nverify return:1\n---\nCertificate chain\n 0 s:CN = www.corp.lab\n   i:C = US, O = Corp Lab, CN = Corp Lab Issuing CA 1\n 1 s:C = US, O = Corp Lab, CN = Corp Lab Issuing CA 1\n   i:C = US, O = Corp Lab, CN = Corp Lab Root CA',
        options: [
          { text: 'The laptop must trust Corp Lab Root CA', correct: true },
          { text: 'srv01 must send the intermediate', misconception: 'It already does: entry 1 is Corp Lab Issuing CA 1. The chain ends at an issuer that is the root.' },
          { text: 'srv01 must send the root as well', misconception: 'A root sent by the server proves nothing, so clients must already have it. Sending it would not make the laptop trust it.' },
        ],
        explanation: 'The last issuer is Corp Lab Root CA, so the server sent the full chain. Error 20 at depth 1 means the laptop cannot find that root in its trust store.',
      },
      {
        id: 'tls-read-chain-d3', kind: 'text', level: 'intermediate', concepts: ['tls.pki'], learn: ['lesson/tls/skills', 'lesson/tls/troubleshoot'],
        prompt: 'Type the openssl command that connects to **www.corp.lab** on port 443 with SNI for www.corp.lab and shows the chain it serves. (Feed it `</dev/null` so it exits.)',
        accept: [
          'openssl s_client -connect www.corp.lab:443 -servername www.corp.lab </dev/null',
          /^openssl\s+s_client(?=.*\s-connect\s+www\.corp\.lab:443(\s|<|$))(\s+(-connect\s+www\.corp\.lab:443|-servername\s+www\.corp\.lab|-showcerts))+(\s*<\s*\/dev\/null)?$/i,
        ], placeholder: 'command',
        explanation: '`openssl s_client -connect HOST:443 -servername HOST` performs the handshake, sends SNI, prints the chain and the verify result. `</dev/null` makes it exit after the handshake.',
      },
      {
        id: 'tls-read-chain-d4', kind: 'single', level: 'advanced', concepts: ['tls.pki'], learn: ['lesson/tls/skills', 'lesson/tls/troubleshoot'],
        prompt: 'After a renewal, users say "the site works in Firefox", but every script using curl fails with "unable to get local issuer certificate". s_client lists one certificate in the chain. What happened?',
        options: [
          { text: 'The new ssl_certificate file contains only the leaf; browsers fill in the intermediate from their cache', correct: true },
          { text: 'The scripts\' servers lost the root CA', misconception: 'The servers running the scripts did not change. One entry in s_client\'s chain shows the server stopped sending the intermediate.' },
          { text: 'curl does not support the new certificate\'s key type', misconception: 'That would give a handshake error, not a chain error. The chain has only one certificate.' },
        ],
        explanation: 'A leaf-only chain fails on clean clients at depth 0, while browsers that cached the intermediate keep working. Rebuild the file as leaf plus intermediate and reload nginx.',
      },
    ],
  },
  {
    id: 'tls-deploy-check',
    title: 'Install a renewed certificate safely and prove what is served',
    why: 'A renewal that goes wrong takes a site down or leaves the old certificate running until it expires. Following a fixed sequence catches the broken file before clients do.',
    teach: `
nginx reads ssl_certificate and ssl_certificate_key **only at start and reload** and keeps them in memory. That one fact shapes the procedure.

1. **Build the full chain**: leaf first, then intermediates: \`cat cert.pem chain.pem > fullchain.pem\`. Never redirect into one of the input files: the shell truncates the target before cat reads it, and the leaf is lost. \`grep -c BEGIN fullchain.pem\` should count 2 for the lab's chain.
2. **Check the chain**: \`openssl verify -untrusted chain.pem cert.pem\` should print \`cert.pem: OK\`. This needs the root in the machine's trust store; otherwise name it with \`-CAfile root.pem\`.
3. **Check that the key matches**: the certificate's public key and the private key must belong together. For an RSA key, compare
   \`openssl x509 -noout -modulus -in CERT | openssl md5\` with \`openssl rsa -noout -modulus -in KEY | openssl md5\`. The hashes must be equal.
4. **Install** the files (key mode 0600 or 0640 in /etc/ssl/private/).
5. **Test the configuration**: \`nginx -t\`. It loads the files and fails on a missing file or a key mismatch.
6. **Reload, not restart**: \`systemctl reload nginx\`. If the new files are broken the reload fails and the **old certificate keeps being served**. A restart with broken files stops nginx.
7. **Verify from outside**: \`openssl s_client -connect HOST:443 -servername HOST </dev/null\`, and check the dates of what is served. Files on disk and the copy in memory can differ; only this test shows what clients get.
`,
    example: {
      problem: 'You renewed www.corp.lab, copied the new certificate to /etc/ssl/certs/www.corp.lab.crt, and ran `systemctl reload nginx`. The reload printed nothing, but s_client still shows the old expiry date, and `nginx -t` now prints:\n```\nnginx: [emerg] SSL_CTX_use_PrivateKey("/etc/ssl/private/www.corp.lab.key") failed (SSL: error:05800074:x509 certificate routines::key values mismatch)\nnginx: configuration file /etc/nginx/nginx.conf test failed\n```',
      steps: [
        'The error is a key mismatch: the private key file does not belong to the new certificate. The renewal created a new key, and the old key file is still in place.',
        'Because this was a reload, nginx rejected the new configuration and kept the old certificate in memory. The site is still up, with the old certificate.',
        'Install the new key that was generated with the new CSR, and confirm with the modulus comparison that the hashes match.',
        'Run `nginx -t`, then `systemctl reload nginx`, then check from outside with s_client that the new expiry date is served.',
      ],
      answer: 'Install the matching new key, check the moduli, `nginx -t`, reload, and verify the served certificate with s_client.',
    },
    drills: [
      {
        id: 'tls-deploy-check-d1', kind: 'order', level: 'beginner', concepts: ['tls.pki'], learn: ['lesson/tls/skills', 'lesson/tls/deploy'],
        prompt: 'Put the steps for deploying a renewed certificate on srv01 in order.',
        items: [
          'Concatenate the leaf and the intermediate into one full-chain file',
          'Compare the modulus hashes of the full-chain file and the key',
          'Run nginx -t',
          'Run systemctl reload nginx',
          'Check the served certificate with openssl s_client',
        ],
        explanation: 'Build the file, check that it pairs with the key, let nginx validate it, apply it with a reload (which keeps the old one on failure), then verify what clients actually see.',
      },
      {
        id: 'tls-deploy-check-d2', kind: 'text', level: 'intermediate', concepts: ['tls.pki'], learn: ['lesson/tls/skills', 'lesson/tls/troubleshoot'],
        prompt: 'Type the openssl command that prints only the expiry (notAfter) date of **/etc/ssl/certs/www.corp.lab.crt**.',
        accept: [
          'openssl x509 -noout -enddate -in /etc/ssl/certs/www.corp.lab.crt',
          x509Command('-noout', '-enddate', CERT),
        ], placeholder: 'command',
        explanation: '`-enddate` prints `notAfter=...` only (`-dates` prints both dates). Compare it with what s_client shows the server serving.',
      },
      {
        id: 'tls-deploy-check-d3', kind: 'single', level: 'intermediate', concepts: ['tls.pki'], learn: ['lesson/tls/skills', 'lesson/tls/deploy'],
        prompt: 'You run `cat cert.pem chain.pem > cert.pem`. What does cert.pem contain afterwards?',
        options: [
          { text: 'At most the intermediate: the leaf is lost', correct: true },
          { text: 'The leaf followed by the intermediate, as intended', misconception: 'The shell truncates cert.pem when it sets up the redirection, before cat runs, so cat never reads the leaf.' },
          { text: 'Two copies of the leaf', misconception: 'cat never sees the leaf at all. The redirection emptied cert.pem first.' },
        ],
        explanation: 'The `>` redirection truncates the target before the command starts. Write to a new file (`> fullchain.pem`) instead.',
      },
      {
        id: 'tls-deploy-check-d4', kind: 'single', level: 'advanced', concepts: ['tls.pki', 'svc.systemd'], learn: ['lesson/tls/skills', 'lesson/tls/internals'],
        prompt: 'The new certificate and key on srv01 do not match. Which command takes the site **down**?',
        options: [
          { text: 'systemctl restart nginx', correct: true },
          { text: 'systemctl reload nginx', misconception: 'A failed reload leaves the running nginx with its old configuration and old certificate. The site stays up.' },
          { text: 'nginx -t', misconception: 'nginx -t only tests the configuration. It reports the mismatch and changes nothing in the running server.' },
        ],
        explanation: 'A restart stops nginx and starts it with the new files; the key mismatch makes the start fail, so nothing listens on 443. That is why you test first and reload.',
      },
    ],
  },
  {
    id: 'tls-locate',
    title: 'Decide whether a TLS failure is on the client, the server or the network',
    why: 'The same site can fail for one user and work for everyone else. Deciding which side is at fault first stops you from changing a server that is working.',
    teach: `
Ask three questions in order.

1. **Did TLS start at all?** If TCP fails (\`Connection refused\`, a timeout), TLS never began: check the listener (\`ss -tlnp\`), firewalls and routing. If TCP connects and the connection closes after a few TLS packets, it is almost always a certificate or protocol problem, not a port filter. One special case: a handshake that stalls after the ClientHello on one network path only can be an MTU problem, because the server's certificate message fills full-size packets.
2. **Do all clients fail, or some?**
   - **All clients**: the server is at fault (expired certificate, missing intermediate, wrong certificate for the name, wrong listener).
   - **Some clients**: the server is probably fine. Compare what differs on the failing clients: their **trust store** (missing internal root), their **clock** (all certificates look expired or not yet valid), or an **application with its own store** (Firefox, Java, Python virtual environments with certifi) on an otherwise fixed machine.
3. **Fix on the right side.**
   - Trust a root on Debian: copy the PEM file with a **.crt** name into /usr/local/share/ca-certificates/ and run \`update-ca-certificates\`, which rebuilds /etc/ssl/certs/ca-certificates.crt. Check the root's fingerprint against one published out of band first.
   - Clock: \`timedatectl\`, then fix time synchronisation.
   - Never "fix" with \`curl -k\`: it skips chain and name checks, so any on-path attacker can impersonate the server.
`,
    example: {
      problem: 'Every HTTPS request from a newly installed VM fails: `certificate is not yet valid` for www.corp.lab, and the same for a public site on ext01. Other machines reach both sites without errors.',
      steps: [
        'Other clients succeed, so the servers are fine: look at this VM.',
        'Two unrelated certificates from two different CAs fail the same way, so the cause is common to everything this VM checks.',
        '"Not yet valid" means the VM thinks the current time is before the certificates\' Not Before dates: its clock is behind.',
        'Check `timedatectl` and fix time synchronisation (NTP). Do not touch the servers.',
      ],
      answer: 'The VM\'s clock is wrong. Fix its time synchronisation; the certificates are fine.',
    },
    drills: [
      {
        id: 'tls-locate-d1', kind: 'single', level: 'beginner', concepts: ['tls.pki', 'tcp.handshake'], learn: ['lesson/tls/skills', 'lesson/tls/troubleshoot'],
        prompt: '`curl -v https://www.corp.lab/` prints `Failed to connect to www.corp.lab port 443 ... Connection refused`. Where do you look?',
        options: [
          { text: 'At the listener on srv01: is nginx running and listening on 443?', correct: true },
          { text: 'At the certificate chain', misconception: 'No TLS happened: TCP was refused before any certificate was sent.' },
          { text: 'At the client\'s trust store', misconception: 'The trust store is only used once the server sends a certificate. The TCP connection never opened.' },
        ],
        explanation: 'Connection refused means nothing listens on that port (TCP RST). Check `ss -tlnp` on srv01 and whether nginx is running.',
      },
      {
        id: 'tls-locate-d2', kind: 'single', level: 'intermediate', concepts: ['tls.pki'], learn: ['lesson/tls/skills', 'lesson/tls/troubleshoot'],
        prompt: 'On one Debian server, `curl https://www.corp.lab/` works, but a Java application on the same server fails with a certificate path error for the same URL. What is the most likely cause?',
        options: [
          { text: 'Java uses its own trust store, which does not contain Corp Lab Root CA', correct: true },
          { text: 'srv01 does not send the intermediate', misconception: 'curl on the same machine succeeds, so the chain the server sends is complete enough to verify.' },
          { text: 'The server\'s clock is wrong', misconception: 'curl on the same server checks the same dates with the same clock and succeeds.' },
        ],
        explanation: 'Same machine, same server, one client fails: the difference is the client\'s trust store. Java keeps its own (cacerts), so the root must be imported there too.',
      },
      {
        id: 'tls-locate-d3', kind: 'text', level: 'intermediate', concepts: ['tls.pki'], learn: ['lesson/tls/skills', 'lesson/tls/deploy'],
        prompt: 'You copied `corp-lab-root-ca.crt` into /usr/local/share/ca-certificates/ on a Debian client. Which command adds it to the system trust bundle?',
        accept: ['update-ca-certificates', 'sudo update-ca-certificates'], placeholder: 'command',
        explanation: '`update-ca-certificates` rebuilds /etc/ssl/certs/ca-certificates.crt from the distribution roots and every .crt file under /usr/local/share/ca-certificates/.',
      },
      {
        id: 'tls-locate-d4', kind: 'single', level: 'advanced', concepts: ['tls.pki', 'net.mtu'], learn: ['lesson/tls/skills', 'lesson/tls/troubleshoot'],
        prompt: 'From branch offices behind a new VPN, `curl https://www.corp.lab/` hangs and ends with `(28) SSL connection timeout`, while `curl -I http://www.corp.lab/` works at once. In the head office HTTPS works. What do you test next?',
        options: [
          { text: 'The path MTU over the VPN, with ping -M do and decreasing sizes', correct: true },
          { text: 'The certificate\'s subjectAltName', misconception: 'A name problem gives a (60) error at once, not a timeout, and it would affect the head office too.' },
          { text: 'The branch clients\' clocks', misconception: 'A wrong clock gives "expired" or "not yet valid" immediately. A timeout means the handshake never completed.' },
        ],
        explanation: 'Small requests work and the handshake stalls on one path only. The server\'s certificate message fills full-size packets, which the VPN path may not carry: the MTU signature.',
      },
    ],
  },
];

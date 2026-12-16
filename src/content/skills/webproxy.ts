import type { Skill } from '../types';

// Core skills of the reverse proxy lesson. Lab: srv01 10.0.20.10 runs nginx 1.22.1 (Debian 12)
// and serves apps.corp.lab (a CNAME for srv01); location /inventory/ is proxied to the inventory
// API on dock01 10.0.20.40:8000 with proxy_pass http://dock01.corp.lab:8000/ and
// proxy_connect_timeout 5s. Clients: ws01 10.0.10.25. DNS: ns1 10.0.10.53.

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'webproxy-pick-location',
    title: 'Pick the server block and location nginx uses for a request',
    why: 'Before you can explain any answer from a proxy, you need to know which part of the configuration handled the request. A request handled by the wrong block or location is the cause of many "wrong site" and "404 behind the proxy" tickets.',
    teach: `
nginx makes two choices for every request, in this order.

**First, the server block.**
1. Keep only the blocks whose \`listen\` matches the address and port the connection arrived on.
2. Among those, compare the request's **Host** header with each block's \`server_name\`. The block whose name matches answers.
3. If no name matches, the block marked \`default_server\` on that \`listen\` line answers. If none is marked, the **first** block for that port does.

That fallback is why a request for a name you never configured still gets an answer: it lands on the default block, which is often the plain intranet site.

**Then, the location inside that block.**
4. If there is an exact location (\`location = /health\`) equal to the URI, it wins immediately.
5. Otherwise nginx compares the URI with every prefix location and keeps the **longest** prefix that matches the start of the URI. \`location /inventory/\` beats \`location /\` for \`/inventory/items\`.
6. A prefix is compared character by character, including slashes. \`location /api/\` does not match \`/apiary\`, because the fifth character of \`/apiary\` is "a", not "/".
7. Only the path counts. The query string (after \`?\`) plays no part in choosing a location.

Real nginx also has regex locations (\`~\`), checked after the prefixes. The lab does not use them, so stick to exact and prefix matching here.
`,
    example: {
      problem: 'srv01 has these two blocks on port 80. Which block and which location handle `curl http://apps.corp.lab/inventory/items?page=2`?\n```\nserver {\n    listen 80 default_server;\n    server_name srv01.corp.lab;\n    location / { root /var/www/intranet; }\n}\nserver {\n    listen 80;\n    server_name apps.corp.lab;\n    location / { return 404; }\n    location /inventory/ { proxy_pass http://dock01.corp.lab:8000/; }\n    location = /inventory/health { return 200 "proxy ok"; }\n}\n```',
      steps: [
        'Both blocks listen on port 80. The Host header is `apps.corp.lab`, which matches the second block\'s server_name. So the second block answers, not the default one.',
        'The URI is `/inventory/items`. The query string `?page=2` is ignored for matching.',
        'Exact location `= /inventory/health` is not equal to `/inventory/items`, so it does not apply.',
        'Prefixes that match: `/` and `/inventory/`. The longest is `/inventory/`.',
        'So `location /inventory/` handles it, and the request is proxied to dock01.',
      ],
      answer: 'The apps.corp.lab block, location /inventory/: the request goes to the inventory API.',
    },
    drills: [
      {
        id: 'webproxy-pick-location-d1', kind: 'single', level: 'beginner', concepts: ['web.proxy'], learn: ['lesson/webproxy/skills', 'lesson/webproxy/internals'],
        prompt: 'Using the two blocks from the worked example, which block answers `curl http://10.0.20.10/` (the Host header is `10.0.20.10`)?',
        options: [
          { text: 'The srv01.corp.lab block, because it is the default_server for port 80', correct: true },
          { text: 'The apps.corp.lab block, because it is the last one defined', misconception: 'When no server_name matches, the block marked default_server answers. Order only matters when no block is marked.' },
          { text: 'Neither: nginx refuses requests with an unknown Host', misconception: 'nginx always picks a block for the port. An unknown name goes to the default server.' },
        ],
        explanation: 'No server_name equals 10.0.20.10, so nginx falls back to the default_server on port 80, srv01.corp.lab.',
      },
      {
        id: 'webproxy-pick-location-d2', kind: 'single', level: 'beginner', concepts: ['web.proxy'], learn: ['lesson/webproxy/skills', 'lesson/webproxy/internals'],
        prompt: 'In the apps.corp.lab block from the worked example, which location handles `/inventory/health`?',
        options: [
          { text: 'location = /inventory/health', correct: true },
          { text: 'location /inventory/', misconception: '/inventory/ matches as a prefix, but an exact location equal to the URI wins before prefixes are compared.' },
          { text: 'location /', misconception: '/ matches everything, but it is the shortest prefix and an exact match exists.' },
        ],
        explanation: 'An exact location that equals the URI is used immediately. So nginx answers "proxy ok" itself, and the API is not contacted.',
      },
      {
        id: 'webproxy-pick-location-d3', kind: 'text', level: 'intermediate', concepts: ['web.proxy'], learn: ['lesson/webproxy/skills'],
        prompt: 'A block has `location /`, `location /wiki/` and `location /wiki/files/`. Which location handles `/wiki/files/report.pdf?download=1`? Type it as it appears after the word location.',
        accept: ['/wiki/files/', 'location /wiki/files/'], placeholder: '/...',
        explanation: 'All three prefixes match the start of /wiki/files/report.pdf. The longest, /wiki/files/, wins. The query string plays no part.',
      },
      {
        id: 'webproxy-pick-location-d4', kind: 'single', level: 'intermediate', concepts: ['web.proxy'], learn: ['lesson/webproxy/skills', 'lesson/webproxy/internals'],
        prompt: 'A block has `location /` (static files) and `location /inventory/` (proxied). A user types `http://apps.corp.lab/inventory-old/list`. Where does the request go?',
        options: [
          { text: 'location /, so nginx looks for a static file', correct: true },
          { text: 'location /inventory/, so it is proxied to the API', misconception: 'The prefix is compared character by character. After "/inventory" the URI has "-", not "/", so /inventory/ does not match.' },
          { text: 'It is rejected with 400 Bad Request', misconception: 'Any URI starting with / matches location /, so there is always a handler.' },
        ],
        explanation: 'Only location / matches. That is why the trailing slash in a prefix location matters: without it, /inventory would also catch /inventory-old.',
      },
    ],
  },
  {
    id: 'webproxy-uri-rule',
    title: 'Work out the path the backend receives through proxy_pass',
    why: 'A missing or extra slash in proxy_pass is the most common reason everything behind a proxy returns 404. You need to predict the forwarded path before you change the line, not after.',
    teach: `
\`proxy_pass\` forwards a request, but the backend may not receive the same path the client asked for. One question decides it: does the URL in proxy_pass have a **URI part**? The URI part is anything after the host and port, even a single \`/\`.

1. Find the matched location prefix, for example \`/inventory/\`.
2. Look at proxy_pass. \`http://dock01:8000\` has **no** URI part. \`http://dock01:8000/\` has the URI part \`/\`. \`http://dock01:8000/api/\` has \`/api/\`.
3. **No URI part:** the original URI goes through **unchanged**. \`/inventory/health\` arrives as \`/inventory/health\`.
4. **With a URI part:** nginx cuts the matched prefix off the front of the URI and puts the URI part in its place. It is a plain text replacement: \`/inventory/\` + \`health\` becomes \`/\` + \`health\` = \`/health\`.
5. The **query string** is appended unchanged in both cases. \`/inventory/health?full=1\` becomes \`/health?full=1\`.

Because step 4 is plain text replacement, the slashes must line up. If the location ends in \`/\` and the URI part does not (or the other way round), you get paths like \`/apiitems\` or \`//items\`, which the backend does not know.

To check your prediction on a live system, read the backend's own access log: it shows the path that really arrived.
`,
    example: {
      problem: 'The API serves `/health` and `/items`. The configuration is `location /inventory/ { proxy_pass http://dock01.corp.lab:8000; }`. A user requests `/inventory/items?page=2` and gets the API\'s 404. Why, and what is the fix?',
      steps: [
        'Matched prefix: `/inventory/`.',
        'proxy_pass `http://dock01.corp.lab:8000` ends after the port: no URI part.',
        'So the URI goes through unchanged: the API receives `/inventory/items?page=2`.',
        'The API only knows `/items`, so it answers 404 with its own body.',
        'Add the URI part `/`: `proxy_pass http://dock01.corp.lab:8000/;`. Now `/inventory/` is replaced by `/` and the API receives `/items?page=2`.',
      ],
      answer: 'Without a URI part the API receives /inventory/items?page=2, which it does not know. Adding the trailing slash makes it receive /items?page=2.',
    },
    drills: [
      {
        id: 'webproxy-uri-rule-d1', kind: 'text', level: 'beginner', concepts: ['web.proxy'], learn: ['lesson/webproxy/skills', 'lesson/webproxy/internals'],
        prompt: '`location /grafana/ { proxy_pass http://mon01:3000; }`. Which path does the backend receive for `/grafana/d/home`?',
        accept: ['/grafana/d/home'], placeholder: '/...',
        explanation: 'proxy_pass has no URI part (nothing after :3000), so the original URI is passed unchanged.',
      },
      {
        id: 'webproxy-uri-rule-d2', kind: 'text', level: 'beginner', concepts: ['web.proxy'], learn: ['lesson/webproxy/skills', 'lesson/webproxy/internals'],
        prompt: '`location /wiki/ { proxy_pass http://10.0.20.41:9000/; }`. Which path does the backend receive for `/wiki/Main_Page?action=edit`?',
        accept: ['/Main_Page?action=edit'], placeholder: '/...',
        explanation: 'The URI part is "/", so the prefix /wiki/ is replaced by "/". The query string is kept: /Main_Page?action=edit.',
      },
      {
        id: 'webproxy-uri-rule-d3', kind: 'text', level: 'intermediate', concepts: ['web.proxy'], learn: ['lesson/webproxy/skills'],
        prompt: '`location /inventory/ { proxy_pass http://dock01.corp.lab:8000/v2/; }`. Which path does the API receive for `/inventory/items/7`?',
        accept: ['/v2/items/7'], placeholder: '/...',
        explanation: 'The prefix /inventory/ is replaced by the URI part /v2/, so /inventory/items/7 becomes /v2/items/7.',
      },
      {
        id: 'webproxy-uri-rule-d4', kind: 'text', level: 'advanced', concepts: ['web.proxy'], learn: ['lesson/webproxy/skills'],
        prompt: 'Someone wrote `location /inventory/ { proxy_pass http://dock01.corp.lab:8000/api; }` (no slash after api). Which path does the API receive for `/inventory/items`?',
        accept: ['/apiitems'], placeholder: '/...',
        explanation: 'The replacement is plain text: the prefix "/inventory/" is replaced by "/api", leaving "items" glued on, so /apiitems. The fix is to make both end in a slash: proxy_pass http://dock01.corp.lab:8000/api/.',
      },
      {
        id: 'webproxy-uri-rule-d5', kind: 'single', level: 'intermediate', concepts: ['web.proxy'], learn: ['lesson/webproxy/skills', 'lesson/webproxy/troubleshoot'],
        prompt: 'An application expects requests at `/shop/...` exactly as users send them. Which line fits `location /shop/`?',
        options: [
          { text: 'proxy_pass http://app02:8080;', correct: true },
          { text: 'proxy_pass http://app02:8080/;', misconception: 'The trailing "/" is a URI part, so /shop/ would be replaced by / and the application would receive /cart instead of /shop/cart.' },
          { text: 'proxy_pass http://app02:8080/shop;', misconception: 'The prefix "/shop/" would be replaced by "/shop", so /shop/cart becomes /shopcart.' },
        ],
        explanation: 'With no URI part the path is passed unchanged, which is what an application that already knows its /shop/ prefix needs.',
      },
    ],
  },
  {
    id: 'webproxy-read-error-log',
    title: 'Read a 502 or 504 and its error.log line to say which hop failed',
    why: 'A 502 or 504 is the proxy reporting on its own connection to the backend. The error.log line names the exact cause and the upstream address it tried, which sends you straight to the right machine and the right check.',
    teach: `
For every proxied request nginx opens a **new TCP connection from the proxy host** to the upstream. When that connection fails, nginx answers the client with its own error page and writes one line to \`/var/log/nginx/error.log\`. Read three parts of that line.

1. **The reason**, which is a system error number and its text:
   - \`(111: Connection refused)\` **while connecting**: the backend host answered the SYN with a RST. Nothing listens on that port. Client sees **502** at once.
   - \`(110: Connection timed out) while connecting\`: the SYNs got no answer until \`proxy_connect_timeout\` ran out. Usually a firewall drops them. Client sees **504**.
   - \`(110: Connection timed out) while reading response header\`: the connection worked, but the application took longer than \`proxy_read_timeout\`. Client sees **504**. The application is slow, not unreachable.
   - \`(113: No route to host)\`: an ICMP unreachable came back, from a router without a route or a firewall that rejects. **502**.
   - \`SSL_do_handshake() failed ... wrong version number\`: proxy_pass says \`https://\` but the backend speaks plain HTTP. **502**.
   - \`no live upstreams\`: every server of an upstream group is marked failed. **502** without trying.
2. **\`upstream:\`**: the exact URL nginx tried, with the resolved address and port. Compare it with where the application really listens.
3. **\`client:\`, \`request:\`, \`host:\`**: who asked for what, so you can match the line to the user's report.

Then test the same hop the same way nginx does: from the proxy host, \`nc -zv\` or \`curl\` to the address in \`upstream:\`.
`,
    example: {
      problem: 'Users get 504 after 5 seconds on `http://apps.corp.lab/inventory/`. error.log on srv01:\n```\n[error] 433#433: *12 upstream timed out (110: Connection timed out) while connecting to upstream, client: 10.0.10.25, server: apps.corp.lab, request: "GET /inventory/ HTTP/1.1", upstream: "http://10.0.20.40:8000/", host: "apps.corp.lab"\n```\nWhat failed and what do you check?',
      steps: [
        'The reason is 110 **while connecting**: the TCP connection to the upstream never completed. The application was never reached.',
        'The 5 seconds match `proxy_connect_timeout 5s` in the lab configuration.',
        '`upstream: "http://10.0.20.40:8000/"`: nginx tried dock01, port 8000, which is the right address and port.',
        'SYNs that get no answer at all point to a firewall dropping them. The proxy connects from 10.0.20.10, not from the user\'s address.',
        'From srv01: `nc -zv -w 3 10.0.20.40 8000` times out. On dock01, check that the firewall allows 10.0.20.10 to port 8000.',
      ],
      answer: 'The proxy\'s own connection to 10.0.20.40:8000 timed out: something drops srv01\'s SYNs, most likely dock01\'s firewall not allowing 10.0.20.10.',
    },
    drills: [
      {
        id: 'webproxy-read-error-log-d1', kind: 'single', level: 'beginner', concepts: ['web.proxy', 'tcp.handshake'], learn: ['lesson/webproxy/skills', 'lesson/webproxy/internals'],
        prompt: 'error.log shows `connect() failed (111: Connection refused) while connecting to upstream ... upstream: "http://10.0.20.40:8000/"`. What did the user see, and when?',
        options: [
          { text: '502 Bad Gateway, immediately', correct: true },
          { text: '504 Gateway Time-out, after proxy_connect_timeout', misconception: 'A refusal is an immediate RST, so nginx does not wait. Timeouts (110) produce 504.' },
          { text: 'The application\'s own 404 page', misconception: 'The connection was refused, so the application never received the request.' },
        ],
        explanation: '111 means the backend host rejected the SYN: nothing listens on 8000. nginx gives up at once with 502.',
      },
      {
        id: 'webproxy-read-error-log-d2', kind: 'text', level: 'intermediate', concepts: ['web.proxy', 'fw.path'], learn: ['lesson/webproxy/skills', 'lesson/webproxy/config'],
        prompt: 'With the lab block (`proxy_connect_timeout 5s`), dock01\'s firewall starts dropping SYNs from srv01. After how many seconds does the user get the 504?',
        accept: ['5', '5s', '5 s', 'five', '5 seconds'], placeholder: 'seconds',
        explanation: 'nginx waits proxy_connect_timeout for the TCP connection, here 5 s, then answers 504. With the default of 60 s the user would wait a full minute.',
      },
      {
        id: 'webproxy-read-error-log-d3', kind: 'single', level: 'intermediate', concepts: ['web.proxy'], learn: ['lesson/webproxy/skills', 'lesson/webproxy/troubleshoot'],
        prompt: 'error.log shows `upstream timed out (110: Connection timed out) while reading response header from upstream`. Where is the problem?',
        options: [
          { text: 'In the backend application: it accepted the connection but answered too slowly', correct: true },
          { text: 'In a firewall that drops the proxy\'s SYNs', misconception: 'A dropped SYN times out "while connecting". "While reading response header" means the connection was established.' },
          { text: 'In nginx\'s listen directive', misconception: 'The request reached nginx and nginx reached the backend. The client-side hop is fine.' },
        ],
        explanation: 'The phase in the message tells you how far nginx got. Reading the response header comes after a successful connect, so the backend is slow: check its logs and load.',
      },
      {
        id: 'webproxy-read-error-log-d4', kind: 'single', level: 'intermediate', concepts: ['web.proxy', 'tls.pki'], learn: ['lesson/webproxy/skills', 'lesson/webproxy/troubleshoot'],
        prompt: 'After a change, every request gets 502 and error.log says `SSL_do_handshake() failed (SSL: error:0A00010B:SSL routines::wrong version number) while SSL handshaking to upstream`. What changed?',
        options: [
          { text: 'proxy_pass was changed to https:// while the backend still speaks plain HTTP', correct: true },
          { text: 'The certificate the users see on apps.corp.lab expired', misconception: 'The message is about the handshake **to upstream**, from nginx to the backend, not the users\' connection.' },
          { text: 'The backend\'s port is closed', misconception: 'A closed port gives 111 Connection refused. Here a TCP connection existed and the TLS handshake failed on it.' },
        ],
        explanation: 'nginx sent a TLS ClientHello and got plain HTTP back, which OpenSSL reports as "wrong version number". Use http:// to that backend, or enable TLS on it.',
      },
      {
        id: 'webproxy-read-error-log-d5', kind: 'text', level: 'advanced', concepts: ['web.proxy', 'tcp.handshake'], learn: ['lesson/webproxy/skills', 'lesson/webproxy/troubleshoot'],
        prompt: 'error.log shows a refusal with `upstream: "http://10.0.20.40:8080/health"`. The API really listens on 8000. Type the `nc` command you would run **on srv01** to confirm the port nginx tried is closed.',
        accept: [/^nc\s+(-zv|-vz|-z\s+-v|-v\s+-z)(\s+-w\s*\d+)?\s+10\.0\.20\.40\s+8080$/, /^nc\s+(-zvw\s*\d+|-vzw\s*\d+|-w\s*\d+\s+-zv|-w\s*\d+\s+-vz)\s+10\.0\.20\.40\s+8080$/], placeholder: 'command',
        explanation: '`nc -zv 10.0.20.40 8080` from the proxy host repeats nginx\'s connection attempt. "Connection refused" confirms the port in proxy_pass is wrong; `nc -zv 10.0.20.40 8000` should succeed.',
      },
    ],
  },
  {
    id: 'webproxy-headers',
    title: 'Predict the Host and X-Forwarded-For headers the backend receives',
    why: 'Applications build links, redirects and access rules from these headers. When the application sends users to an internal address, or logs every request as coming from the proxy, the cause is in how the proxy sets them.',
    teach: `
The proxy does not forward the client's request as it is. It builds a **new** request on its own connection, and it decides the headers.

1. **Host by default.** Without any \`proxy_set_header Host\`, nginx sends \`$proxy_host\`: the host (and port, when not the default for the scheme) written in proxy_pass. For \`proxy_pass http://dock01.corp.lab:8000/\` that is \`dock01.corp.lab:8000\`. For \`proxy_pass http://inventory/\` pointing at an upstream group, it is the group name, \`inventory\`.
2. **Host as the user typed it.** \`proxy_set_header Host $host;\` sends the name from the client's request, \`apps.corp.lab\`. Applications that build absolute links from the Host header need this, or their pages send users to an internal name and port they cannot reach.
3. **The client's address.** The backend's TCP connection comes from the proxy, so its own logs show 10.0.20.10 for every request. \`proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\` adds the client's address. If the request already carried an X-Forwarded-For header, nginx appends the client's address to it after a comma; otherwise the header holds only the client's address.
4. **The scheme.** \`X-Forwarded-Proto $scheme\` says whether the client used http or https, so the application can build correct links when TLS ends at the proxy.
5. **Trust.** Anyone can send an X-Forwarded-For header. The backend should believe it only on connections from the proxy, and only the entry the proxy itself added, which is the **last** one. That is also why the backend's firewall should allow only the proxy.
`,
    example: {
      problem: 'With the lab block (it sets `Host $host` and `X-Forwarded-For $proxy_add_x_forwarded_for`), ws01 (10.0.10.25) sends:\n```\nGET /inventory/items HTTP/1.1\nHost: apps.corp.lab\nX-Forwarded-For: 192.0.2.99\n```\nWhat Host, X-Forwarded-For and source address does the API on dock01 see?',
      steps: [
        'Host: the block sets `Host $host`, so the API sees **apps.corp.lab**.',
        'X-Forwarded-For: the client already sent one (192.0.2.99). `$proxy_add_x_forwarded_for` appends the address nginx saw on the connection: **192.0.2.99, 10.0.10.25**.',
        'Source address of the TCP connection: nginx connects from srv01, so **10.0.20.10**.',
        'The only entry nginx vouches for is the last one, 10.0.10.25. 192.0.2.99 is whatever ws01 chose to write.',
      ],
      answer: 'Host apps.corp.lab, X-Forwarded-For "192.0.2.99, 10.0.10.25", connection from 10.0.20.10. Only 10.0.10.25 is trustworthy.',
    },
    drills: [
      {
        id: 'webproxy-headers-d1', kind: 'text', level: 'beginner', concepts: ['web.proxy'], learn: ['lesson/webproxy/skills', 'lesson/webproxy/internals'],
        prompt: 'A location has `proxy_pass http://dock01.corp.lab:8000/;` and **no** proxy_set_header lines. What Host header does the API receive?',
        accept: ['dock01.corp.lab:8000', 'host: dock01.corp.lab:8000'], placeholder: 'host[:port]',
        explanation: 'By default nginx sends $proxy_host, the host and port from proxy_pass: dock01.corp.lab:8000.',
      },
      {
        id: 'webproxy-headers-d2', kind: 'single', level: 'beginner', concepts: ['web.proxy'], learn: ['lesson/webproxy/skills', 'lesson/webproxy/config'],
        prompt: 'The API\'s access log shows every request coming from 10.0.20.10. Why?',
        options: [
          { text: 'That is srv01, the proxy: it opens its own connection to the API for every request', correct: true },
          { text: 'NAT on rtr01 rewrites the clients\' addresses', misconception: 'srv01 and dock01 are on the same server network, and the connection to dock01 starts at srv01 anyway.' },
          { text: 'The clients are misconfigured with srv01\'s address', misconception: 'Clients have their own addresses. The backend sees the proxy because the proxy is its client.' },
        ],
        explanation: 'A reverse proxy is the backend\'s client. The real client\'s address only reaches the backend in X-Forwarded-For, if the proxy sets it.',
      },
      {
        id: 'webproxy-headers-d3', kind: 'text', level: 'intermediate', concepts: ['web.proxy'], learn: ['lesson/webproxy/skills', 'lesson/webproxy/config'],
        prompt: 'The location has no proxy_set_header lines. The inventory application builds absolute links from the Host header, so its pages link to `http://dock01.corp.lab:8000/home`, which users cannot reach. Type the directive line that fixes it.',
        accept: [/^proxy_set_header\s+host\s+\$host\s*;?$/i, /^proxy_set_header\s+host\s+\$http_host\s*;?$/i], placeholder: 'nginx directive',
        explanation: '`proxy_set_header Host $host;` passes the name the user used (apps.corp.lab), so the application builds its links with that name instead of $proxy_host.',
      },
      {
        id: 'webproxy-headers-d4', kind: 'text', level: 'advanced', concepts: ['web.proxy'], learn: ['lesson/webproxy/skills'],
        prompt: 'The location sets `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`. A client at 10.0.30.25 sends a request that already contains `X-Forwarded-For: 10.0.20.40`. What value does the backend receive?',
        accept: ['10.0.20.40, 10.0.30.25', '10.0.20.40,10.0.30.25'], placeholder: 'header value',
        explanation: '$proxy_add_x_forwarded_for is the incoming header with the client\'s address appended after a comma. The first entry is the client\'s own claim; only the last, 10.0.30.25, was added by nginx.',
      },
    ],
  },
  {
    id: 'webproxy-test-hops',
    title: 'Test each hop of a proxied request and tell who answered',
    why: 'A request through a proxy has two connections and two possible authors of the answer. Testing from the wrong machine, or blaming nginx for the application\'s error, sends you to the wrong fix.',
    teach: `
Treat a proxied request as two trips: client to proxy, then proxy to backend. Test them separately, from where each one starts.

1. **Client to proxy.** From the client: \`curl -i http://apps.corp.lab/inventory/health\`. "Couldn't connect" or a timeout means the first trip fails: nginx is down, listens elsewhere, or a firewall in front of srv01 blocks it. The backend is not involved yet.
2. **Who answered?** If you got an HTTP response, read the status **and the body**. nginx's own errors are a small HTML page ending in \`<center>nginx/1.22.1</center>\`, with a matching error.log line. The application's errors carry its own body (JSON for the inventory API). nginx replaces the \`Server:\` header on everything it relays, so that header proves nothing.
3. **Proxy to backend.** On srv01: \`curl -i http://dock01.corp.lab:8000/health\` or \`nc -zv 10.0.20.40 8000\`. Testing from your desktop proves nothing about this trip: the backend's firewall sees a different source address.
4. **The configuration as loaded.** nginx resolves upstream names when it **starts or reloads** and keeps those addresses. \`nginx -t\` validates the file, including resolving those names; a name that does not resolve fails with \`host not found in upstream\`. A failed reload keeps the old configuration running; a failed start leaves nothing listening for any site.
5. **What arrived.** The backend's own log shows the path and Host it received, which may differ from what the client sent.
`,
    example: {
      problem: 'A user reports "the inventory app says page not found". From ws01:\n```\n$ curl -i http://apps.corp.lab/inventory/items\nHTTP/1.1 404 Not Found\nServer: nginx/1.22.1\nContent-Type: application/json\n\n{"detail":"Not found."}\n```\nWhich hop answered, and where do you look next?',
      steps: [
        'An HTTP response came back, so client to proxy works.',
        'The status is 404 and the body is JSON in the API\'s format, not nginx\'s HTML page. The **API** produced it.',
        '`Server: nginx/1.22.1` is there because nginx rewrites that header on relayed answers. It does not mean nginx made the 404.',
        'So proxy to backend works too, and the API received a path it does not know.',
        'Next: the API\'s log on dock01 for the path that arrived, then the proxy_pass URI rule (probably the trailing slash).',
      ],
      answer: 'The API answered 404; both hops work. Check the path the API received and the proxy_pass URI part.',
    },
    drills: [
      {
        id: 'webproxy-test-hops-d1', kind: 'single', level: 'beginner', concepts: ['web.proxy', 'svc.listening'], learn: ['lesson/webproxy/skills', 'lesson/webproxy/troubleshoot'],
        prompt: 'From ws01, `curl -i http://apps.corp.lab/inventory/health` fails at once: curl reports that the connection to apps.corp.lab port 80 was **refused**. Which hop is broken?',
        options: [
          { text: 'Client to proxy: nothing listens on srv01 port 80', correct: true },
          { text: 'Proxy to backend: the API on dock01 is down', misconception: 'Then nginx would accept the connection and answer 502. Here the connection to srv01 itself was refused.' },
          { text: 'Neither: the API returned an error', misconception: 'No HTTP response arrived at all, so no application answered.' },
        ],
        explanation: 'A refusal on port 80 of srv01 means nginx is not running or not listening there (check systemctl status nginx and ss -tlnp on srv01).',
      },
      {
        id: 'webproxy-test-hops-d2', kind: 'single', level: 'intermediate', concepts: ['web.proxy', 'fw.path'], learn: ['lesson/webproxy/skills', 'lesson/webproxy/troubleshoot'],
        prompt: 'Users get 504 through the proxy. You run `curl http://dock01.corp.lab:8000/health` on **your desktop** in the office network and it works. What have you proved?',
        options: [
          { text: 'Only that the API answers your desktop; the proxy\'s own connection from 10.0.20.10 is still untested', correct: true },
          { text: 'That the backend is fine, so the fault must be in nginx', misconception: 'The backend\'s firewall decides by source address. Your desktop and srv01 are different sources, so one can pass while the other is dropped.' },
          { text: 'That the proxy_pass URI is wrong', misconception: 'A wrong path gives the application\'s 404, not a 504.' },
        ],
        explanation: 'Repeat the test from srv01, where the second connection really starts. A firewall that allows the office network but not the proxy is the classic cause of this 504.',
      },
      {
        id: 'webproxy-test-hops-d3', kind: 'text', level: 'intermediate', concepts: ['web.proxy', 'svc.systemd'], learn: ['lesson/webproxy/skills', 'lesson/webproxy/operate'],
        prompt: 'You edited nginx.conf on srv01. Type one command line that validates the configuration and reloads nginx only if the check passes.',
        accept: [/^(sudo\s+)?nginx\s+-t\s*&&\s*(sudo\s+)?systemctl\s+reload\s+nginx(\.service)?$/, /^(sudo\s+)?nginx\s+-t\s*&&\s*(sudo\s+)?nginx\s+-s\s+reload$/], placeholder: 'command',
        explanation: '`nginx -t && systemctl reload nginx`: && runs the reload only if nginx -t exits successfully. Reload keeps the old workers if anything goes wrong, so other sites stay up.',
      },
      {
        id: 'webproxy-test-hops-d4', kind: 'single', level: 'advanced', concepts: ['web.proxy', 'dns.resolution'], learn: ['lesson/webproxy/skills', 'lesson/webproxy/internals'],
        prompt: 'dock01 was moved to a new address on Monday and ns1 was updated at once. On Wednesday, the proxy still sends requests to the old address. No one has touched nginx. What explains it?',
        options: [
          { text: 'nginx resolved dock01.corp.lab when it last started or reloaded, and keeps that address until the next reload', correct: true },
          { text: 'ns1 still has the old record cached', misconception: 'ns1 was updated on Monday, and `dig dock01.corp.lab` returns the new address. The old address is not coming from DNS.' },
          { text: 'srv01\'s ARP cache still holds dock01\'s old MAC', misconception: 'ARP entries age out within minutes. The old IP address nginx uses comes from its own load-time resolution.' },
        ],
        explanation: 'Upstream names in proxy_pass are resolved once at load. `nginx -t && systemctl reload nginx` makes nginx look the name up again.',
      },
    ],
  },
];

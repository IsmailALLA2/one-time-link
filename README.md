# One-time link

Send a password, a note or a file through a link that opens once and then deletes itself.

Passwords sent by chat or email stay there for years, for anyone who later gets into the account. A one-time link leaves nothing behind: once it has been opened, it is useless.

![The writing screen, with a login and two files ready to send. Beside it, a field of dots shows the encrypted noise the server receives.](docs/1-write.png)

## What it does

- **Opens once.** The first person to open the link gets the secret. After that, it no longer exists.
- **Expires by itself.** If nobody opens it, it is deleted after 1 hour, 1 day or 7 days.
- **Carries text and files together**, up to 25 MB per link.
- **Keeps the server blind.** Everything is encrypted in your browser. The server never gets the content, the file names or the key.
- **Shares safely in Slack.** The link goes in Slack and a short code goes another way. Neither one opens the secret alone.
- **Shows you what it does.** The dots on the page are your message, really encrypted, updated as you type.

## How it works

### 1. You write, and your browser locks it

Your browser creates a random key and encrypts everything with it before anything is sent. The server receives only the locked data.

### 2. You send the link

![The link is ready. The Slack message and its separate code are shown, and the dots now form a keyhole.](docs/2-locked.png)

The key is inside the link itself, after the `#`. Browsers never send that part of a link to a server. When you share in Slack, part of the key is left out of the link and becomes the code.

### 3. It opens once

![The recipient sees the text and files. The field of dots is empty, because the server has deleted its copy.](docs/3-unlocked.png)

The recipient's browser proves that it has the key, without revealing it. The server hands over the locked data and deletes it in the same step, and the browser unlocks it. A wrong code opens nothing and deletes nothing.

```mermaid
sequenceDiagram
    participant A as Your browser
    participant S as Server
    participant B as Recipient's browser
    A->>A: Create a key and encrypt
    A->>S: Locked data, without the key
    A->>B: Link with the key inside, sent by you
    B->>S: Proof of having the key
    S->>B: Locked data
    Note over S: Deleted for good
    B->>B: Decrypt with the key
```

## Under the hood

| | |
| --- | --- |
| **Encryption** | AES-256-GCM, with a new random key for every link |
| **Hidden length** | Every text-only message has the same size, so a PIN looks like a long letter |
| **Proof of the key** | A one-way fingerprint of the key; the server stores only a hash of it |
| **Slack code** | 96 random bits of the key, far too many to guess |
| **Deletion** | The database overwrites the data instead of only marking it as deleted |
| **Received files** | Only ever downloaded, never run on the page |
| **Dependencies** | None. Node.js and its built-in SQLite do everything |

## What it cannot protect against

- **A hacked or dishonest server.** It could serve a changed page that steals new secrets, so use a copy run by someone you trust.
- **Someone who gets the full link first.** They can open it. The real recipient then finds it already used and knows to change the password.
- **A connection that drops while opening.** The server has already deleted its copy, so the sender has to send it again.
- **Harmful files.** The server cannot read files, so it cannot scan them.
- **Curiosity in Slack.** Someone with only the Slack message can check whether the link was opened, but not what was in it.
- **Being open to everyone.** There is no login and no limit per visitor. Anyone running a public copy needs to add both in front of it.

The tests cover the main promises above, but the code has not had a professional security audit.

## License

[MIT](LICENSE)

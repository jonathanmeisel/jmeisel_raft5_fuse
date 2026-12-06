# Public links

A public link lets anyone with a URL read one folder in the web app,
without an account. Making links needs the `links` capability.

## Make a link

```sh
raft5fs link create photos/2024 --expires 7d --app https://app.example.com
```

| Option | Meaning |
|---|---|
| `--expires <TIME>` | When the link stops working: days, hours or minutes, such as `7d`, `12h` or `30m`. By default it never expires. |
| `--name <NAME>` | The name the folder shows as to visitors. Default: the folder's own name. |
| `--app <URL>` | The web app's address, to print the whole link. Without it, only the part after the address is printed. |

In the web app: the folder's menu → **Sharing** → **Share publicly**.

## See and revoke links

```sh
raft5fs link list                         # the links you made, with each URL while you can still change its folder
raft5fs grants photos/2024                # a folder's shares, links included
raft5fs revoke photos/2024 link-abcdefghijkl
```

In the web app: **Public links** in the account menu lists your links. A
folder's **Sharing** list shows its links as "Public link", with **Show
link** for those who may make links.

## How links work

Each link is an account of its own, named `link-` and 12 letters. Its
password is a random secret in the URL's fragment (after `#`), which
browsers never send to a server.

- **The URL is the credential.** Whoever it is forwarded to can read the
  folder until the link expires or is revoked. Links are read-only.
- **Revoking.** Anyone who can change the folder can revoke its link, as
  for a person: the folder gets a new key, and the servers delete the
  link's account. Deleting the folder ends its links too.
- **Copying again.** Anyone who can change the folder can also show its
  links again. The link's secret is kept in the folder's list of who it
  is shared with, which is sealed under the folder's key and which the
  servers give to anyone who can change the folder. So a writer that you
  later remove from the folder may still have its links: revoke the links
  too if that matters.
- **Expiry.** An expired link can't log in, and an open visit stops
  within seconds. But it keeps its share until someone revokes it, and the
  folder isn't given a new key until then. Someone who kept the link and
  later got hold of the raw store could read what was there when it
  expired. Revoke expired links.
- **Visitors** see the one folder, read-only, and can download it as a
  ZIP. The link leaves the address bar at once, and the visitor's browser
  keeps nothing: reloading the page needs the link again.
- **Admins** see each link under the user who made it (`raft5fs admin
  users`), and can delete it like any account.
- Each link's note, which reminds its maker which folder it is for, is
  sealed so that only its maker can read it. But anyone could have sealed
  it, so a server could show its maker a wrong note.

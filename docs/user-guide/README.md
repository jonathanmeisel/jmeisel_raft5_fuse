# User guide

This guide covers everything a user of raft5fs can do. Each task shows the
command-line way (`raft5fs ...`) and, where there is one, the web app's
way.

1. [Getting started](getting-started.md): install the client, enroll,
   choose a password, set up more devices.
2. [The native client](native-client.md): mount on Linux, serve over
   WebDAV, mount at login, use an Android phone.
3. [The web app](web-app.md): log in, upload, view, edit and download.
4. [Files, folders and volumes](files-and-volumes.md): what your root
   shows, what you can make there, and what is not supported.
5. [Sharing](sharing.md): share a folder, groups and labels, revoke,
   re-seal after a revoke.
6. [Trusting keys](trust.md): safety codes, what is "pending",
   invitations and introducers.
7. [Public links](public-links.md): read-only access for anyone with a
   URL.
8. [History](history.md): snapshots, a file's versions, a folder's
   activity, restoring.
9. [Storage and ownership](storage.md): quotas, folder size limits,
   giving a volume to someone else.
10. [Search](search.md): search by words, meaning, photo content and
    filters; how indexing runs.
11. [Managing users](managing-users.md): for accounts with the `admin`
    capability.
12. [Command reference](commands.md): every `raft5fs` command and option.
13. [Troubleshooting](troubleshooting.md): error messages and what they
    mean.

## What the servers know about you

Everything you store is encrypted on your device. The servers can't read
file contents or names, and never see your password. They do see the
shape of the tree, sizes, times, who shares with whom, and who reads and
writes what, and when. The [threat model](../architecture/threat-model.md)
gives the full list.

Two rules follow from this design:

- **A forgotten password can't be recovered.** Nothing on the servers can
  open your keys without it. An admin can let you enroll again, but you
  get a new key, and everything has to be shared with you again.
- **Check safety codes with the people you share with**, unless an
  invitation or an introducer already vouches for them. This is what
  stops a server from reading what you share. See [Trusting keys](trust.md).

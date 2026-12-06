# The web app

The web app is the filesystem in a browser, with nothing to install. It
runs the same client code as the native client, compiled to WebAssembly,
so files are sealed and opened in the browser, and the servers see no
more than they see from a native device. Your administrator gives you its
address (for example `https://app.example.com`).

It needs a current browser. Searching by meaning needs WebAssembly SIMD:
Chrome or Edge 91, Firefox 89, Safari 16.4, or later.

**Bookmark the `https://` address and always open it from there.** The
first visit to a site typed without `https://` isn't protected; see
[Hosting the web app](../admin/web-app-hosting.md#what-the-web-app-trusts).

## Log in and enroll

- **Filesystem**: where one app serves several clusters, choose which.
  An invitation picks the right one by itself.
- **User name** and **Password**: your account.
- **Stay logged in on this device for 7 days**: keeps the account's
  unlock keys in this browser, encrypted under a key that the browser
  won't export. Anyone who can use this browser profile can open your
  account until then. Use it only on devices that only you use. Logging
  out ends it in this browser; changing your password, from any device,
  ends it everywhere within seconds.
- **Enroll with an invitation**: paste the invitation, choose a password
  (at least 12 characters), and type it again. Opening an invitation link
  fills this in. See [Getting started](getting-started.md#enroll).

The address bar keeps where you are after `#` (for example
`#/photos/2024`), which browsers never send to a server. Back and Forward
move between folders.

## The screen

- **The header** has the folder button, the search box and the account
  menu (your initial and name).
- **The folder button** opens a menu about the open folder:
  - how it is shared: with whom, by public link, or through which folder
    above it. In a folder that you only read, it says who shared it.
    **Sharing** opens the sharing panel.
  - how much it holds, as last measured, and its size limit.
  - **Show deleted**: also show, greyed out, what this folder's snapshots
    hold that it doesn't hold now. A deleted item's menu has **Restore**,
    **Open** and **Download**. An item that was moved has **Go to where
    it is now**.
  - **View**: **List**, **Grid** or **Two panels**, and **Show details**
    (the details pane, not on phones).
- On a phone, a button beside the folder button opens the folder tree.
- Folders shared with someone show a person mark; folders with a public
  link show a chain mark. Only those who can change a volume see the
  marks on its folders.
- A folder's size shows in the size column once measured.

## Files and folders

Right-click (or long-press) an item, or the empty space, for its menu.

| Task | How |
|---|---|
| Make a volume | In the root, add a new folder. Needs the `volumes` capability. |
| Make a folder or an empty file | **Add** menu → new folder or new file. |
| Upload files | Drag them onto the window, or **Add** → upload. |
| Upload a folder | Drag it in, or **Add** → **Upload folder**. Its shape is kept. If some files are already there, one question covers all of them: **Skip existing**, **Replace all**, or **Cancel upload**. A new folder that wouldn't fit in the quota or folder limit is refused before anything is stored. |
| Rename, copy, cut, paste, delete | The item's menu. |
| Download a file | The item's menu → **Download**. |
| Download a folder, or several items | **Download as ZIP**. The ZIP is stored uncompressed and streamed, so its size isn't limited by memory. What can't be read is listed in `DOWNLOAD-ERRORS.txt` inside it. |
| Open a file | Double-click. |
| See a file's versions | **History** in its menu. See [History](history.md). |
| See a folder's recent changes | **History** in its menu. |
| Share a folder | **Sharing** in its menu. See [Sharing](sharing.md). |
| More folder settings | **More** in its menu: **Size limit**, and for a volume **Show as**, **Transfer ownership** and **Search indexing**. |

Closing the tab during an upload asks first, because the upload would be
lost.

## Viewing files

Double-click opens images, text, video, audio and PDFs in the viewer.
**Open in new tab** shows the file in a tab of its own.

- Video, audio, PDFs and downloads stream a range at a time through a
  service worker, so playback starts at once and downloads go straight to
  disk. Where service workers aren't available (Firefox private windows,
  for example), files are decrypted whole into memory, with size limits.
- A file's type comes from its extension. For a file whose extension says
  nothing, it comes from its first bytes, for pictures, video, audio and
  PDFs only. No file can open as a web page. SVG files are never shown,
  because they can carry scripts.
- A picture named as one type but holding another (a JPEG named `.heic`)
  shows as what it holds. One that the browser can't decode (HEIC outside
  Safari) says so, and offers **Download**.
- Thumbnails show for images (including the preview inside RAW photos)
  and text files up to 20 MB.

## Editing text

Text files up to 1 MB can be edited where you can change the file:

1. Open the file, then choose **Edit**.
2. Change the text.
3. Choose **Save**, or press Ctrl+S. **Cancel** asks before it discards
   changes.

The file keeps its byte order mark and its line ends (LF or CRLF). If
someone else saved the file after you opened it, saving asks first;
**Save anyway** replaces their version. Earlier versions stay in
[History](history.md) for as long as the snapshots keep them.

Not editable: files that aren't valid UTF-8, text cut short at 1 MB,
versions opened from History, and files opened through a public link.

## The account menu

| Item | What it does | Who sees it |
|---|---|---|
| **My safety code** | Your fingerprint, to read to people who share with you. | Everyone |
| **People** | Whose keys you trust, and how each was checked; mark introducers. See [Trusting keys](trust.md). | Everyone |
| **Shared with me** | What others share with you, including shares from people not checked yet. | Everyone |
| **Users** | Invite, change capabilities and quotas, re-enroll, remove; orphaned folders. See [Managing users](managing-users.md). | `admin` capability |
| **Public links** | The links you made. See [Public links](public-links.md). | `links` capability |
| **Keep search data on this device** | Keep downloaded search indexes, sealed to the account. Turn off on a borrowed computer. | Everyone |
| **Log out** | Ends the session in this tab and forgets a stay-logged-in device. | Everyone |

The menu also shows how much your volumes hold, and your quota.

## Banners and notices

- **A volume offered to you**: a banner to **Accept** or **Decline** it.
  See [Storage and ownership](storage.md#giving-a-volume-to-someone-else).
- **New shares**: the app looks for new shares every minute, and when the
  tab comes back into view.
- **"The servers handed back something older"**: shown after a restore
  from a backup, or if a server is misbehaving. Use the button beside it
  only after your administrator tells you that the filesystem was
  restored. See [History](history.md#after-a-restore-from-backup).

## What the web app doesn't do

- It doesn't index for search or make photo vectors. A file you upload is
  found once a native device's next pass has indexed it.
- It doesn't re-seal folders after a revoke. A native device that can
  write the folder does it.
- It can't change your password. Use `raft5fs passwd`.

## Several tabs and devices

Each tab keeps up to date with saves in the account's other tabs. Your
trusted keys are the same on every device and browser (see
[Trusting keys](trust.md#pins-on-every-device)).

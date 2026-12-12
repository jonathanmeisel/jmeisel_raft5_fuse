// The whole app, as two people use it: enrol, log in, make a volume,
// upload and download (one file large enough for object storage), share
// with a fingerprint, trust, read as the other user, and revoke, which
// leaves a prune for native devices.
import { test as base, expect } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

const test = base;

const invites = () =>
  JSON.parse(readFileSync(new URL("../config/local/invites.json", import.meta.url)));
const PASSWORD = "correct horse battery staple";
const localFsId = () =>
  JSON.parse(readFileSync(new URL("../config/local/config.json", import.meta.url)))
    .filesystems.find((f) => f.name === "local").fsId;
const SLOW = { timeout: 60_000 };
/// web_dev's port for new invitations: three after its native port.
const REISSUE = "http://127.0.0.1:27163";
/// web_dev's native port, for the CLI.
const NATIVE = "http://127.0.0.1:27160";
/// A 1x1 PNG.
const fixture = (name) => readFileSync(new URL(`fixtures/${name}`, import.meta.url));
const WEBM = fixture("clip.webm");
const PDF = fixture("page.pdf");

/// Uploads the video and the PDF into the folder open in `page`.
async function uploadMedia(page) {
  await page.locator("input[type=file]").setInputFiles([
    { name: "clip.webm", mimeType: "video/webm", buffer: WEBM },
    { name: "page.pdf", mimeType: "application/pdf", buffer: PDF },
  ]);
  await expect(item(page, "clip.webm")).toBeVisible(SLOW);
  await expect(item(page, "page.pdf")).toBeVisible(SLOW);
  await expect(page.getByText(/Uploading/)).toHaveCount(0, SLOW);
}

/// Opens the video in the viewer, checks it plays and seeks, and gives its
/// source URL.
async function playsVideo(page) {
  await item(page, "clip.webm").dblclick();
  const video = page.getByRole("dialog").locator("video");
  await expect(video).toBeVisible(SLOW);
  await expect.poll(() => video.evaluate((v) => v.readyState), SLOW).toBeGreaterThanOrEqual(2);
  const at = await video.evaluate(
    (v) =>
      new Promise((resolve) => {
        v.pause();
        v.addEventListener("seeked", () => resolve(v.currentTime), { once: true });
        v.currentTime = 2;
      }),
  );
  expect(at).toBeCloseTo(2, 0);
  const src = await video.getAttribute("src");
  await page.getByRole("button", { name: "Close" }).click();
  return src;
}

/// Opens the PDF in the viewer, checks it comes as a PDF, and gives its
/// frame's source URL.
async function showsPdf(page) {
  await item(page, "page.pdf").dblclick();
  const frame = page.getByRole("dialog").locator("iframe");
  await expect(frame).toBeVisible(SLOW);
  const src = await frame.getAttribute("src");
  // A stream says its type; a blob: URL can't be fetched under the CSP,
  // and the viewer typed it the same way.
  if (!src.startsWith("blob:")) {
    const type = await page.evaluate(async (url) => (await fetch(url)).headers.get("content-type"), src);
    expect(type).toBe("application/pdf");
  }
  await page.getByRole("button", { name: "Close" }).click();
  return src;
}

const PNG = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
  "base64",
);

/// Enrols `user` through the page, and gives their fingerprint's words.
async function enrol(page, user, { viaLink = false } = {}) {
  if (viaLink) {
    // An invitation link opens the enroll screen with it filled in, and
    // takes the code out of the address bar.
    await page.goto(`/#invite=${encodeURIComponent(invites()[user])}`);
    await expect(page.getByLabel("Invitation")).toHaveValue(invites()[user]);
    expect(new URL(page.url()).hash).toBe("");
  } else {
    await page.goto("/");
    await page.getByRole("link", { name: "Enroll with an invitation" }).click();
    await page.getByLabel("Invitation").fill(invites()[user]);
  }
  await page.getByLabel("New password").fill(PASSWORD);
  await page.getByLabel("Again").fill(PASSWORD);
  await page.getByRole("button", { name: "Enroll" }).click();
  await expect(page.getByText(`Enrolled ${user}`)).toBeVisible(SLOW);
  const words = (await page.locator(".words").innerText()).trim();
  await page.getByRole("button", { name: "Continue to log in" }).click();
  return words;
}

/// The account button in the header.
const accountButton = (page) => page.getByRole("button", { name: /^Account/ });

/// Chooses `item` from the account menu. Some items show only once the
/// account's capabilities have loaded, just after login: open it again
/// until it's there.
async function accountMenu(page, item) {
  const choice = page.getByRole("menuitem", { name: item });
  for (let tries = 0; ; tries++) {
    await accountButton(page).click();
    try {
      await choice.waitFor({ timeout: 2_000 });
      break;
    } catch (e) {
      if (tries === 9) throw e;
      await page.keyboard.press("Escape");
    }
  }
  await choice.click();
}

async function login(page, user, stay = false) {
  // Of the two filesystems, enrolling chose "local" (by the invitation),
  // and the app offers it first from then on.
  await expect(page.getByLabel("Filesystem")).toHaveValue(localFsId());
  await page.getByLabel("User name").fill(user);
  await page.getByLabel("Password").fill(PASSWORD);
  if (stay) await page.getByLabel(/Stay logged in/).check();
  await page.getByRole("button", { name: "Log in" }).click();
  await expect(accountButton(page)).toBeVisible(SLOW);
}

/// Opens the app afresh at `hash`: a whole new page load, not a jump
/// within the page that is already there.
async function visit(page, hash) {
  await page.goto("about:blank");
  await page.goto(`/${hash}`);
}

/// Collects CSP violations and uncaught errors in `page`.
function watch(page) {
  const problems = [];
  page.on("console", (m) => {
    if (m.type() === "error") problems.push(m.text());
  });
  page.on("pageerror", (e) => problems.push(String(e)));
  return problems;
}

/// The item called `name` in the main view (not the folder tree).
const item = (page, name) =>
  page.locator(".wx-filemanager .wx-content, .wx-filemanager [class*=cards], .wx-filemanager [class*=table]")
    .getByText(name, { exact: true })
    .first();

/// How folder `name`'s card is marked as shared: "people", "link", or
/// null for SVAR's plain folder.
async function sharedMark(page, name) {
  const card = page.locator(".wx-item").filter({ has: page.getByText(name, { exact: true }) }).first();
  const src = await card.locator("img").first().getAttribute("src", { timeout: 2_000 }).catch(() => null);
  if (!src) return null;
  const svg = decodeURIComponent(src);
  return svg.includes("<rect") ? "link" : svg.includes("<circle") ? "people" : "?";
}

/// Opens the open folder's menu (its button in the header), and returns it.
async function folderMenu(page) {
  await page.getByRole("button", { name: /^Folder \(/ }).click(SLOW);
  return page.getByRole("menu");
}

/// The open folder's menu item `name`, with the menu opened.
async function folderItem(page, name) {
  const menu = await folderMenu(page);
  return menu.getByRole("menuitem", { name, exact: true });
}

async function addFolder(page, name) {
  await page.getByText("Add New").click();
  await page.getByText("Add new folder").click();
  await page.locator(".wx-modal input").fill(name);
  await page.locator(".wx-modal").getByRole("button", { name: "OK" }).click();
  await expect(item(page, name)).toBeVisible(SLOW);
}

async function open(page, name) {
  await item(page, name).dblclick();
  await expect(page.locator(".wx-filemanager").getByText(name).first()).toBeVisible();
}

async function download(page, name) {
  const [file] = await Promise.all([page.waitForEvent("download", SLOW), menu(page, name, "Download")]);
  return readFileSync(await file.path());
}

/// Opens folder `name`'s Sharing dialog, and chooses `action` in it, if any.
async function sharing(page, name, action) {
  await menu(page, name, "Sharing");
  if (action) await page.getByRole("button", { name: action, exact: true }).click();
}

/// Chooses `option` from More in folder `name`'s menu.
async function more(page, name, option) {
  await menu(page, name, "More");
  await page.getByRole("dialog").getByRole("button", { name: option, exact: true }).click();
}

async function menu(page, name, option) {
  // The first match is the option; a hotkey label can repeat its text.
  const choice = page.getByText(option, { exact: true }).first();
  // A right-click while the list re-renders opens no menu: try again.
  for (let tries = 0; ; tries++) {
    await item(page, name).click({ button: "right" });
    try {
      await choice.waitFor({ timeout: 3_000 });
      break;
    } catch (e) {
      if (tries === 4) throw e;
      await page.keyboard.press("Escape");
    }
  }
  await choice.click();
}

test("two people share a folder, then one revokes", async ({ browser }) => {
  const alice = await (await browser.newContext()).newPage();
  const bob = await (await browser.newContext()).newPage();
  const problems = [...[alice, bob].map(watch)];

  const small = Buffer.from("hello from alice\n");
  const large = randomBytes(12 << 20);
  let aliceWords, bobWords;

  await test.step("both enrol and log in", async () => {
    aliceWords = await enrol(alice, "alice");
    bobWords = await enrol(bob, "bob");
    expect(aliceWords.split(/\s+/).length).toBeGreaterThanOrEqual(12);
    await login(alice, "alice");
    await login(bob, "bob");
  });

  await test.step("alice makes a volume and uploads", async () => {
    await addFolder(alice, "docs");
    expect(await sharedMark(alice, "docs")).toBe(null);
    await open(alice, "docs");
    await alice.locator("input[type=file]").setInputFiles([
      { name: "small.txt", mimeType: "text/plain", buffer: small },
      { name: "large.bin", mimeType: "application/octet-stream", buffer: large },
    ]);
    await expect(item(alice, "small.txt")).toBeVisible(SLOW);
    await expect(item(alice, "large.bin")).toBeVisible(SLOW);
    await expect(alice.getByText(/Uploading/)).toHaveCount(0, SLOW);
  });

  await test.step("and downloads the same bytes", async () => {
    expect((await download(alice, "small.txt")).equals(small)).toBe(true);
    expect((await download(alice, "large.bin")).equals(large)).toBe(true);
  });

  await test.step("paths in the URL open folders and files", async () => {
    // Browsing records the folder, and a fresh visit to it lands there.
    expect(new URL(alice.url()).hash).toBe("#/docs");
    await visit(alice, "#/docs");
    await login(alice, "alice");
    await expect(item(alice, "small.txt")).toBeVisible(SLOW);
    // Back returns to where the app was before.
    await alice.getByText("My files").first().click();
    await expect(item(alice, "docs")).toBeVisible(SLOW);
    await alice.goBack();
    await expect(item(alice, "small.txt")).toBeVisible(SLOW);
    // A file's path opens it.
    await visit(alice, "#/docs/small.txt");
    await login(alice, "alice");
    await expect(alice.getByRole("dialog").locator("pre")).toHaveText(small.toString().trim(), SLOW);
    await alice.getByRole("button", { name: "Close" }).click();
    // A path that isn't there says so, from the root.
    await visit(alice, "#/nowhere");
    await login(alice, "alice");
    await expect(alice.getByText(/There's nothing at \/nowhere/)).toBeVisible(SLOW);
    await expect(item(alice, "docs")).toBeVisible(SLOW);
    await open(alice, "docs");
  });

  await test.step("video and PDFs stream through the service worker", async () => {
    await uploadMedia(alice);
    const video = await playsVideo(alice);
    expect(video).toMatch(/^\/stream\//);
    // A range, as a player asks for one, is exactly those bytes. The
    // viewer closed its stream, so open one again for the check.
    await item(alice, "clip.webm").dblclick();
    const src = await alice.getByRole("dialog").locator("video").getAttribute("src");
    const got = await alice.evaluate(async (url) => {
      const r = await fetch(url, { headers: { Range: "bytes=100-199" } });
      return { status: r.status, range: r.headers.get("content-range"), bytes: [...new Uint8Array(await r.arrayBuffer())] };
    }, src);
    expect(got.status).toBe(206);
    expect(got.range).toBe(`bytes 100-199/${WEBM.length}`);
    expect(Buffer.from(got.bytes).equals(WEBM.subarray(100, 200))).toBe(true);
    await alice.getByRole("button", { name: "Close" }).click();
    // The PDF too, as a PDF.
    const pdf = await showsPdf(alice);
    expect(pdf).toMatch(/^\/stream\//);
  });

  await test.step("images and text get previews, and open in the viewer", async () => {
    await alice.locator("input[type=file]").setInputFiles([
      { name: "dot.png", mimeType: "image/png", buffer: PNG },
    ]);
    await expect(item(alice, "dot.png")).toBeVisible(SLOW);
    // Thumbnails, drawn in the Worker, for dot.png and small.txt; not for
    // large.bin.
    await expect(alice.locator('.fm img[src^="blob:"]')).toHaveCount(2, SLOW);
    await item(alice, "small.txt").dblclick();
    await expect(alice.locator("pre")).toHaveText(small.toString().trim(), SLOW);
    await alice.getByRole("button", { name: "Close" }).click();
    await item(alice, "dot.png").dblclick();
    await expect(alice.getByRole("dialog").locator('img[src^="blob:"]')).toBeVisible(SLOW);
    await alice.getByRole("button", { name: "Close" }).click();
  });

  await test.step("alice renames and deletes", async () => {
    await addFolder(alice, "scratch");
    await menu(alice, "scratch", "Rename");
    await alice.locator(".wx-modal input").fill("renamed");
    await alice.locator(".wx-modal").getByRole("button", { name: "OK" }).click();
    await expect(item(alice, "renamed")).toBeVisible(SLOW);
    await expect(item(alice, "scratch")).toHaveCount(0);
    await menu(alice, "renamed", "Delete");
    await alice.locator(".wx-modal").getByRole("button", { name: "OK" }).click();
    await expect(item(alice, "renamed")).toHaveCount(0, SLOW);
  });

  await test.step("a share needs the right fingerprint", async () => {
    await alice.getByText("My files").first().click();
    await sharing(alice, "docs", "Share with someone");
    await alice.getByLabel("User", { exact: true }).fill("bob");
    await alice.getByRole("button", { name: "Share", exact: true }).click();
    await alice.getByLabel("bob's safety code").fill(aliceWords);
    await alice.getByRole("button", { name: "Share", exact: true }).click();
    await expect(alice.getByText(/don't match the key/)).toBeVisible(SLOW);
    await alice.getByLabel("bob's safety code").fill(bobWords);
    await alice.getByRole("button", { name: "Share", exact: true }).click();
    await expect(alice.getByText(/Shared with bob/)).toBeVisible(SLOW);
    await alice.getByRole("button", { name: "Done" }).click();
    await expect.poll(() => sharedMark(alice, "docs"), SLOW).toBe("people");
  });

  await test.step("a subfolder shows the share it inherits, without revoke", async () => {
    await open(alice, "docs");
    // The folder's menu says whether it is shared, and opens its sharing.
    let shared = await folderItem(alice, "Shared");
    await expect(shared).toBeVisible(SLOW);
    await alice.keyboard.press("Escape");
    await addFolder(alice, "sub");
    // Closing its sharing leaves the open folder as it was.
    await (await folderItem(alice, "Shared")).click();
    await alice.getByRole("button", { name: "Close" }).click();
    await expect(item(alice, "sub")).toBeVisible(SLOW);
    await open(alice, "sub");
    // A folder below a shared one is shared too, and its sharing says how.
    shared = await folderItem(alice, "Shared");
    await expect(shared).toBeVisible(SLOW);
    await shared.click();
    await expect(alice.getByRole("dialog", { name: "Shared with: /docs/sub" })).toBeVisible();
    await expect(alice.getByRole("row").filter({ hasText: "bob" })).toContainText("via docs", SLOW);
    await alice.getByRole("button", { name: "Close" }).click();
    await alice.goBack();
    await expect(item(alice, "sub")).toBeVisible(SLOW);
    await sharing(alice, "sub");
    const row = alice.getByRole("row").filter({ hasText: "bob" });
    await expect(row).toContainText("via docs", SLOW);
    await expect(row.getByRole("button")).toHaveCount(0);
    await alice.getByRole("button", { name: "Close" }).click();
    await alice.getByText("My files").first().click();
  });

  await test.step("bob trusts alice and reads the share", async () => {
    await bob.reload();
    await login(bob, "bob");
    // A share from someone not trusted yet shows as a banner.
    await expect(bob.getByText(/A share needs checking/)).toBeVisible(SLOW);
    await bob.getByRole("button", { name: "Review" }).click();
    await expect(bob.getByText(/docs.*from alice/)).toBeVisible(SLOW);
    await bob.getByRole("button", { name: "Trust…" }).click();
    await bob.getByLabel("Their safety code").fill(aliceWords);
    await bob.getByRole("button", { name: "Trust", exact: true }).click();
    await expect(bob.getByText(/You and alice are verified/)).toBeVisible(SLOW);
    await bob.getByRole("button", { name: "Close" }).click();
    await open(bob, "docs");
    await expect(await folderMenu(bob)).toContainText("Shared with you by alice", SLOW);
    await bob.keyboard.press("Escape");
    expect((await download(bob, "small.txt")).equals(small)).toBe(true);
    // A read-write share, from someone trusted: its text can be edited.
    await item(bob, "small.txt").dblclick();
    await expect(bob.getByRole("dialog").locator("pre")).toHaveText(small.toString().trim(), SLOW);
    await expect(bob.getByRole("dialog").getByRole("button", { name: "Edit" })).toBeVisible(SLOW);
    await bob.getByRole("dialog").getByRole("button", { name: "Close" }).click();
  });

  await test.step("alice revokes; the browser leaves re-sealing to native devices", async () => {
    await sharing(alice, "docs");
    const bobRow = alice.getByRole("row").filter({ hasText: "bob" });
    await expect(bobRow).toContainText("read-write", SLOW);
    await expect(alice.getByRole("row").filter({ hasText: "alice (you)" }).getByRole("button")).toHaveCount(0);
    await bobRow.getByRole("button", { name: "Revoke…" }).click();
    await alice.getByRole("button", { name: "Revoke", exact: true }).click();
    await expect(alice.getByText(/Revoked bob's share/)).toBeVisible(SLOW);
    await alice.getByRole("button", { name: "Close" }).click();
  });

  await test.step("bob can no longer open it", async () => {
    await bob.reload();
    await login(bob, "bob");
    await expect(item(bob, "docs")).toHaveCount(0, SLOW);
  });

  await test.step("a reload logs out, unless alice stays unlocked", async () => {
    await alice.reload();
    await expect(alice.getByRole("button", { name: "Log in" })).toBeVisible(SLOW);
    await login(alice, "alice", true);
    await alice.reload();
    await expect(accountButton(alice)).toBeVisible(SLOW);
    await expect(item(alice, "docs")).toBeVisible(SLOW);
    // A second tab opens the same account too.
    const second = await alice.context().newPage();
    await second.goto("/");
    await expect(accountButton(second)).toBeVisible(SLOW);
    await expect(item(second, "docs")).toBeVisible(SLOW);
    await second.close();
    // Logging out forgets the device.
    await accountMenu(alice, "Log out");
    await alice.reload();
    await expect(alice.getByRole("button", { name: "Log in" })).toBeVisible(SLOW);
  });

  expect(problems.flat()).toEqual([]);
});

test("without a service worker, files open and download whole", async ({ browser }) => {
  const context = await browser.newContext({ serviceWorkers: "block" });
  const carol = await context.newPage();
  const problems = watch(carol);
  await enrol(carol, "carol", { viaLink: true });
  await login(carol, "carol");
  await addFolder(carol, "media");
  await open(carol, "media");
  await uploadMedia(carol);
  expect(await playsVideo(carol)).toMatch(/^blob:/);
  expect(await showsPdf(carol)).toMatch(/^blob:/);
  expect((await download(carol, "page.pdf")).equals(PDF)).toBe(true);
  expect(problems).toEqual([]);
});

test("an admin invites, changes, re-enrolls and removes a user", async ({ browser }) => {
  const erin = await (await browser.newContext()).newPage();
  const dave = await (await browser.newContext()).newPage();
  const problems = [erin, dave].map(watch);
  /// dave's row in erin's Users screen.
  const row = () => erin.getByRole("row").filter({ hasText: "dave" });
  let link;

  /// Enrolls dave in `page` from invitation link `link`.
  async function enrolFrom(page, link) {
    await page.goto("about:blank");
    await page.goto(link);
    expect(new URL(page.url()).hash).toBe("");
    await page.getByLabel("New password").fill(PASSWORD);
    await page.getByLabel("Again").fill(PASSWORD);
    await page.getByRole("button", { name: "Enroll" }).click();
    await expect(page.getByText("Enrolled dave")).toBeVisible(SLOW);
    await page.getByRole("button", { name: "Continue to log in" }).click();
  }

  await test.step("erin, an admin, invites dave", async () => {
    await enrol(erin, "erin");
    await login(erin, "erin");
    await accountMenu(erin, "Users");
    await erin.getByRole("button", { name: "Invite someone" }).click();
    // A name that is taken is refused.
    await erin.getByLabel("Their account name").fill("alice");
    await erin.getByRole("button", { name: "Invite", exact: true }).click();
    await expect(erin.getByText("The name alice is taken")).toBeVisible(SLOW);
    await erin.getByLabel("Their account name").fill("dave");
    await erin.getByRole("button", { name: "Invite", exact: true }).click();
    link = await erin.getByLabel("Link to enroll in this app").inputValue();
    expect(link).toMatch(/^http:\/\/localhost:4173\/#invite=raft5fs-invite/);
    await erin.getByRole("button", { name: "Done" }).click();
    await expect(row()).toContainText("invited", SLOW);
  });

  await test.step("dave enrolls, and may do nothing more", async () => {
    await enrolFrom(dave, link);
    await login(dave, "dave");
    await accountButton(dave).click();
    await expect(dave.getByRole("menuitem", { name: "Shared with me" })).toBeVisible();
    await expect(dave.getByRole("menuitem", { name: "Users" })).toHaveCount(0);
    await dave.keyboard.press("Escape");
    await dave.getByText("Add New").click();
    await dave.getByText("Add new folder").click();
    await dave.locator(".wx-modal input").fill("mine");
    await dave.locator(".wx-modal").getByRole("button", { name: "OK" }).click();
    await expect(dave.getByText("You can't create top-level folders here")).toBeVisible();
  });

  await test.step("erin lets dave make folders; she can't drop her own admin", async () => {
    await erin.getByRole("button", { name: "Close" }).click();
    await accountMenu(erin, "Users");
    await expect(row()).not.toContainText("invited", SLOW);
    await row().getByRole("checkbox", { name: /top-level folders: dave/ }).check();
    await expect(row().getByRole("checkbox", { name: /top-level folders: dave/ })).toBeChecked(SLOW);
    const mine = erin.getByRole("row").filter({ hasText: "erin (you)" });
    await expect(mine.getByRole("checkbox", { name: /Manage users.*: erin/ })).toBeDisabled();
    await expect(mine.getByRole("button", { name: /Re-enroll|Remove/ })).toHaveCount(0);
    // dave picks it up at his next login.
    await dave.reload();
    await login(dave, "dave");
    await addFolder(dave, "mine");
  });

  await test.step("dave enrolls again from a new invitation", async () => {
    await row().getByRole("button", { name: "Re-enroll", exact: true }).click();
    await expect(erin.getByText(/enroll again\?/)).toBeVisible();
    // His folder `mine` would be left with nobody to reach it.
    await expect(erin.getByText(/Only dave can reach one folder or file/)).toBeVisible(SLOW);
    await erin.getByRole("button", { name: "Make an invitation" }).click();
    const again = await erin.getByLabel("Link to enroll in this app").inputValue();
    await erin.getByRole("button", { name: "Done" }).click();
    await enrolFrom(dave, again);
    await login(dave, "dave");
    // His new key has none of what the old one had.
    await expect(item(dave, "mine")).toHaveCount(0, SLOW);
  });

  await test.step("erin deletes dave's old folder, which nobody can reach", async () => {
    await erin.getByRole("button", { name: "Orphaned folders" }).click();
    await expect(erin.getByText(/^Top-level folder #/)).toBeVisible(SLOW);
    await erin.getByRole("button", { name: "Delete…" }).click();
    await erin.getByRole("button", { name: "Delete", exact: true }).click();
    await expect(erin.getByText("every folder and file can be reached by someone")).toBeVisible(SLOW);
    await erin.getByRole("button", { name: "Back" }).click();
  });

  await test.step("erin removes dave", async () => {
    await row().getByRole("button", { name: "Remove", exact: true }).click();
    await erin.getByRole("button", { name: "Remove", exact: true }).click();
    await expect(row()).toHaveCount(0, SLOW);
    await dave.reload();
    await dave.getByLabel("User name").fill("dave");
    await dave.getByLabel("Password").fill(PASSWORD);
    await dave.getByRole("button", { name: "Log in" }).click();
    await expect(dave.getByText(/login refused/)).toBeVisible(SLOW);
  });

  expect(problems.flat()).toEqual([]);
});

test("an invitation makes keys trusted, and introducers vouch for who they check", async ({ browser }) => {
  const wes = await (await browser.newContext()).newPage();
  const xia = await (await browser.newContext()).newPage();
  const yan = await (await browser.newContext()).newPage();
  const zoe = await (await browser.newContext()).newPage();
  const problems = [wes, xia, yan, zoe].map(watch);
  let link;

  /// Checks `user`'s safety code `words` in `page`'s People.
  async function check(page, user, words) {
    await page.getByRole("button", { name: "Check someone's safety code" }).click();
    await page.getByLabel("Their account name").fill(user);
    await page.getByLabel("Their safety code").fill(words);
    await page.getByRole("button", { name: "Check", exact: true }).click();
    await expect(page.locator(".person").filter({ hasText: user })).toContainText("checked", SLOW);
  }

  await test.step("wes, xia and yan check each other; xia trusts whom wes checks", async () => {
    const wesWords = await enrol(wes, "wes");
    const xiaWords = await enrol(xia, "xia");
    const yanWords = await enrol(yan, "yan");
    await login(wes, "wes");
    await login(xia, "xia");
    await login(yan, "yan");
    await accountMenu(wes, "People");
    await check(wes, "xia", xiaWords);
    await check(wes, "yan", yanWords);
    await wes.getByRole("button", { name: "Close" }).click();
    await accountMenu(xia, "People");
    await check(xia, "wes", wesWords);
    await xia.getByRole("checkbox", { name: "Trust people wes checks" }).check();
    await expect(xia.getByRole("checkbox", { name: "Trust people wes checks" })).toBeChecked(SLOW);
    await xia.getByRole("button", { name: "Close" }).click();
    await accountMenu(yan, "People");
    await check(yan, "wes", wesWords);
    await yan.getByRole("button", { name: "Close" }).click();
  });

  await test.step("wes invites zoe, who trusts wes from the invitation", async () => {
    await accountMenu(wes, "Users");
    await wes.getByRole("button", { name: "Invite someone" }).click();
    await wes.getByLabel("Their account name").fill("zoe");
    await wes.getByRole("button", { name: "Invite", exact: true }).click();
    link = await wes.getByLabel("Link to enroll in this app").inputValue();
    expect(decodeURIComponent(link)).toContain("raft5fs-invite:3:");
    await expect(wes.getByText(/trust each other's keys with no safety codes/)).toBeVisible();
    await wes.getByRole("button", { name: "Done" }).click();
    await wes.getByRole("button", { name: "Close" }).click();
    await zoe.goto(link);
    await zoe.getByLabel("New password").fill(PASSWORD);
    await zoe.getByLabel("Again").fill(PASSWORD);
    await zoe.getByRole("button", { name: "Enroll" }).click();
    await expect(zoe.getByText(/Your invitation came from wes/)).toBeVisible(SLOW);
    await zoe.getByRole("button", { name: "Continue to log in" }).click();
    await login(zoe, "zoe");
  });

  await test.step("wes trusts zoe, and shares with her with no safety code", async () => {
    await accountMenu(wes, "People");
    await expect(wes.locator(".person").filter({ hasText: "zoe" })).toContainText("through an invitation", SLOW);
    await wes.getByRole("button", { name: "Close" }).click();
    await addFolder(wes, "for-zoe");
    await sharing(wes, "for-zoe", "Share with someone");
    await wes.getByLabel("User", { exact: true }).fill("zoe");
    await wes.getByRole("button", { name: "Share", exact: true }).click();
    await expect(wes.getByText(/Shared with zoe/)).toBeVisible(SLOW);
    await wes.getByRole("button", { name: "Done" }).click();
  });

  await test.step("xia trusts zoe through wes; yan, who didn't mark wes, doesn't", async () => {
    await accountMenu(xia, "People");
    await expect(xia.locator(".person").filter({ hasText: "zoe" })).toContainText("introduced by wes", SLOW);
    await xia.getByRole("button", { name: "Close" }).click();
    await accountMenu(yan, "People");
    await expect(yan.locator(".person").filter({ hasText: "wes" })).toBeVisible(SLOW);
    await expect(yan.locator(".person").filter({ hasText: "zoe" })).toHaveCount(0);
    await yan.getByRole("button", { name: "Close" }).click();
  });

  expect(problems.flat()).toEqual([]);
});

test("a public link opens a folder for anyone, until a writer revokes it", async ({ browser }) => {
  const frank = await (await browser.newContext()).newPage();
  const gina = await (await browser.newContext()).newPage();
  const visitor = await (await browser.newContext()).newPage();
  const problems = [frank, gina, visitor].map(watch);
  const note = Buffer.from("for everyone\n");
  let link;

  await test.step("frank shares a folder with gina, who trusts him", async () => {
    const frankWords = await enrol(frank, "frank");
    const ginaWords = await enrol(gina, "gina");
    await login(frank, "frank");
    await login(gina, "gina");
    await addFolder(frank, "public");
    await open(frank, "public");
    await frank.locator("input[type=file]").setInputFiles([
      { name: "note.txt", mimeType: "text/plain", buffer: note },
    ]);
    await expect(item(frank, "note.txt")).toBeVisible(SLOW);
    await frank.getByText("My files").first().click();
    await sharing(frank, "public", "Share with someone");
    await frank.getByLabel("User", { exact: true }).fill("gina");
    await frank.getByRole("button", { name: "Share", exact: true }).click();
    await frank.getByLabel("gina's safety code").fill(ginaWords);
    await frank.getByRole("button", { name: "Share", exact: true }).click();
    await frank.getByRole("button", { name: "Done" }).click();
    await gina.reload();
    await login(gina, "gina");
    await accountMenu(gina, "Shared with me");
    await gina.getByRole("button", { name: "Trust…" }).click();
    await gina.getByLabel("Their safety code").fill(frankWords);
    await gina.getByRole("button", { name: "Trust", exact: true }).click();
    await gina.getByRole("button", { name: "Close" }).click();
  });

  await test.step("frank makes a public link", async () => {
    await sharing(frank, "public", "Share publicly");
    await frank.getByRole("button", { name: "Make link" }).click();
    link = await frank.getByLabel("Public link").inputValue();
    expect(link).toMatch(/^http:\/\/localhost:4173\/#link=[\w-]+$/);
    await frank.getByRole("button", { name: "Done" }).click();
    await expect.poll(() => sharedMark(frank, "public"), SLOW).toBe("link");
    await accountMenu(frank, "Public links");
    await expect(frank.getByRole("cell", { name: "/public" })).toBeVisible(SLOW);
    await frank.getByRole("button", { name: "Show link" }).click();
    expect(await frank.locator("#my-link").inputValue()).toBe(link);
    await frank.getByRole("button", { name: "Close" }).click();
  });

  await test.step("anyone opens it, read-only, with nothing kept", async () => {
    await visitor.goto(link);
    await expect(item(visitor, "note.txt")).toBeVisible(SLOW);
    expect(new URL(visitor.url()).hash).not.toContain("link=");
    await expect(visitor.getByRole("button", { name: "Close" })).toBeVisible();
    await expect(accountButton(visitor)).toHaveCount(0);
    await expect(visitor.getByText("Add New")).toHaveCount(0);
    expect((await download(visitor, "note.txt")).equals(note)).toBe(true);
    // A whole folder too, as one ZIP.
    const saving = visitor.waitForEvent("download");
    await visitor.getByRole("button", { name: "Download this folder as a ZIP" }).click();
    const zip = await saving;
    expect(zip.suggestedFilename()).toMatch(/\.zip$/);
    const zipPath = join(mkdtempSync(join(tmpdir(), "link-zip-")), "folder.zip");
    await zip.saveAs(zipPath);
    execFileSync("unzip", ["-tq", zipPath]);
    expect(execFileSync("unzip", ["-Z1", zipPath], { encoding: "utf8" })).toContain("note.txt");
    rmSync(dirname(zipPath), { recursive: true });
    expect(await visitor.evaluate(async () => (await indexedDB.databases()).length)).toBe(0);
  });

  await test.step("gina, who can change the folder, copies it, then revokes it", async () => {
    await sharing(gina, "public");
    const row = gina.getByRole("row").filter({ hasText: "Public link" });
    await row.getByRole("button", { name: "Show link" }).click();
    expect(await gina.locator("#shared-link").inputValue()).toBe(link);
    await row.getByRole("button", { name: "Revoke…" }).click();
    await gina.getByRole("button", { name: "Revoke", exact: true }).click();
    await expect(gina.getByText(/Revoked the public link/)).toBeVisible(SLOW);
    await gina.getByRole("button", { name: "Close" }).click();
  });

  await test.step("and the link no longer works", async () => {
    const again = await (await browser.newContext()).newPage();
    await again.goto(link);
    await expect(again.getByText("This link no longer works.")).toBeVisible(SLOW);
    await accountMenu(frank, "Public links");
    await expect(frank.getByText(/haven't made any public links/)).toBeVisible(SLOW);
    await frank.getByRole("button", { name: "Close" }).click();
  });

  await test.step("gina's revoke sealed frank's grant again, but the folder stays his", async () => {
    await frank.getByText("My files").first().click();
    await open(frank, "public");
    await expect(item(frank, "note.txt")).toBeVisible(SLOW);
    await expect(await folderMenu(frank)).toContainText("Shared", SLOW);
    await expect(frank.getByRole("menu")).not.toContainText("Shared with you by");
    await frank.keyboard.press("Escape");
  });

  expect(problems.flat()).toEqual([]);
});

/// A new invitation for `user`, who enrolled before: what an administrator
/// gives someone who forgot their password (web_dev's reissue port).
async function reissue(user) {
  const reply = await fetch(`${REISSUE}/reissue/${user}`);
  expect(reply.ok).toBe(true);
  return reply.text();
}

/// Enrolls `user` again with `invitation`, from the page they are logged
/// in on, and gives their new fingerprint's words.
async function enrolAgain(page, user, invitation) {
  await accountMenu(page, "Log out");
  await visit(page, `#invite=${encodeURIComponent(invitation)}`);
  await page.getByLabel("New password").fill(PASSWORD);
  await page.getByLabel("Again").fill(PASSWORD);
  await page.getByRole("button", { name: "Enroll" }).click();
  await expect(page.getByText(`Enrolled ${user}`)).toBeVisible(SLOW);
  const words = (await page.locator(".words").innerText()).trim();
  await page.getByRole("button", { name: "Continue to log in" }).click();
  await login(page, user);
  return words;
}

test("trusted keys follow an account, and a changed key needs its new fingerprint", async ({ browser }) => {
  const hank = await (await browser.newContext()).newPage();
  const iris = await (await browser.newContext()).newPage();
  const problems = [hank, iris].map(watch);
  let hankWords, irisWords;

  async function share(page, folder, user, words) {
    await sharing(page, folder, "Share with someone");
    await page.getByLabel("User", { exact: true }).fill(user);
    await page.getByRole("button", { name: "Share", exact: true }).click();
    if (words) {
      await page.getByLabel(`${user}'s safety code`).fill(words);
      await page.getByRole("button", { name: "Share", exact: true }).click();
    }
    await expect(page.getByText(new RegExp(`Shared with ${user}`))).toBeVisible(SLOW);
    await page.getByRole("button", { name: "Done" }).click();
  }

  await test.step("hank shares with iris, who trusts him", async () => {
    hankWords = await enrol(hank, "hank");
    irisWords = await enrol(iris, "iris");
    await login(hank, "hank");
    await login(iris, "iris");
    await addFolder(hank, "team");
    await share(hank, "team", "iris", irisWords);
    await iris.reload();
    await login(iris, "iris");
    await iris.getByRole("button", { name: "Review" }).click();
    await iris.getByRole("button", { name: "Trust…" }).click();
    await iris.getByLabel("Their safety code").fill(hankWords);
    await iris.getByRole("button", { name: "Trust", exact: true }).click();
    await expect(iris.getByText(/You and hank are verified/)).toBeVisible(SLOW);
    await iris.getByRole("button", { name: "Close" }).click();
  });

  await test.step("hank's other browser already trusts iris", async () => {
    const other = await (await browser.newContext()).newPage();
    problems.push(watch(other));
    await other.goto("/");
    // A browser that never enrolled offers the first filesystem.
    await other.getByLabel("Filesystem").selectOption(localFsId());
    await login(other, "hank");
    await addFolder(other, "notes");
    // No fingerprint asked for: the servers' copy of hank's trusted keys.
    await share(other, "notes", "iris", null);
    await other.close();
  });

  await test.step("iris enrolls again; hank shares only by her new fingerprint", async () => {
    const newIris = await enrolAgain(iris, "iris", await reissue("iris"));
    await hank.reload();
    await login(hank, "hank");
    await sharing(hank, "team", "Share with someone");
    await hank.getByLabel("User", { exact: true }).fill("iris");
    await hank.getByRole("button", { name: "Share", exact: true }).click();
    await expect(hank.getByText(/iris's key has changed/)).toBeVisible(SLOW);
    // Her old fingerprint doesn't match her new key.
    await hank.getByLabel("iris's safety code").fill(irisWords);
    await hank.getByRole("button", { name: "Share", exact: true }).click();
    await expect(hank.getByText(/don't match the key/)).toBeVisible(SLOW);
    await hank.getByLabel("iris's safety code").fill(newIris);
    await hank.getByRole("button", { name: "Share", exact: true }).click();
    await expect(hank.getByText(/Shared with iris/)).toBeVisible(SLOW);
    await hank.getByRole("button", { name: "Done" }).click();
    irisWords = newIris;
  });

  await test.step("hank enrolls again; iris trusts him only by his new fingerprint", async () => {
    const newHank = await enrolAgain(hank, "hank", await reissue("hank"));
    await addFolder(hank, "fresh");
    // This browser still trusts iris's new key, and tells the servers.
    await share(hank, "fresh", "iris", null);
    await iris.reload();
    await login(iris, "iris");
    await iris.getByRole("button", { name: "Review" }).click();
    await expect(iris.getByText(/hank's key has changed/)).toBeVisible(SLOW);
    await iris.getByRole("button", { name: "Check new safety code…" }).click();
    await iris.getByLabel("Their safety code").fill(hankWords);
    await iris.getByRole("button", { name: "Trust", exact: true }).click();
    await expect(iris.getByText(/don't match the key/)).toBeVisible(SLOW);
    await iris.getByLabel("Their safety code").fill(newHank);
    await iris.getByRole("button", { name: "Trust", exact: true }).click();
    await expect(iris.getByRole("button", { name: "Check new safety code…" })).toHaveCount(0, SLOW);
    await iris.getByRole("button", { name: "Close" }).click();
    await expect(item(iris, "fresh")).toBeVisible(SLOW);
  });

  expect(problems.flat()).toEqual([]);
});

/// The accounts that web_dev enrolled with old keys, and their public link.
const legacy = () => JSON.parse(readFileSync(new URL("../config/local/legacy.json", import.meta.url), "utf8"));

test("old accounts move to post-quantum keys, and vouched keys ask for a check", async ({ browser }) => {
  // Otto shares old-photos with vera, and through a public link. All of it
  // is from before post-quantum keys. They trust each other's old keys.
  const otto = await (await browser.newContext()).newPage();
  const vera = await (await browser.newContext()).newPage();
  const problems = [otto, vera].map(watch);
  const before = legacy();
  const person = (page, user) => page.locator(".person").filter({ hasText: user });

  async function arrive(page, user) {
    await page.goto("/");
    await page.getByLabel("Filesystem").selectOption(localFsId());
    await login(page, user);
  }
  async function safetyCode(page) {
    await accountMenu(page, "My safety code");
    const words = (await page.locator(".words").innerText()).trim();
    await page.keyboard.press("Escape");
    return words;
  }

  let ottoWords;
  await test.step("otto logs in, has new keys and all his files", async () => {
    await arrive(otto, "otto");
    ottoWords = await safetyCode(otto);
    expect(ottoWords).not.toBe(before.words.otto);
    await open(otto, "old-photos");
    expect((await download(otto, "note.txt")).toString()).toBe("sealed the old way");
    // Vera and the link still have old keys, so old sealing stays allowed.
    const left = cli("otto", ["suite"]);
    expect(left).toContain("lowest suite: 0");
    expect(left).toContain("shared with vera, whose keys are the old kind");
    expect(left).toMatch(/public link link-\S+ has old keys/);
  });

  await test.step("vera sees that otto's new key is only vouched for, and checks it", async () => {
    await arrive(vera, "vera");
    await open(vera, "old-photos");
    expect((await download(vera, "note.txt")).toString()).toBe("sealed the old way");
    expect(cli("vera", ["people"])).toContain("to check in person or on a call: otto");
    await accountMenu(vera, "People");
    await expect(person(vera, "otto")).toContainText("vouched, check in person", SLOW);
    // Only someone she checked herself can introduce others to her.
    await expect(vera.getByRole("checkbox", { name: "Trust people otto checks" })).toHaveCount(0);
    await person(vera, "otto").getByRole("button", { name: "Check safety code…" }).click();
    await vera.getByLabel("Their safety code").fill(before.words.otto);
    await vera.getByRole("button", { name: "Check", exact: true }).click();
    await expect(vera.getByText(/don't match the key/)).toBeVisible(SLOW);
    await vera.getByLabel("Their safety code").fill(ottoWords);
    await vera.getByRole("button", { name: "Check", exact: true }).click();
    await expect(person(vera, "otto")).toContainText("checked", SLOW);
    await expect(person(vera, "otto")).not.toContainText("vouched");
    await vera.getByRole("button", { name: "Close" }).click();
  });

  await test.step("otto seals the folder again from the command line", async () => {
    expect(cli("otto", ["reseal-grants"])).toContain("sealed 1 grants");
    const rotated = cli("otto", ["rotate", "--all"]);
    expect(rotated).toContain("1 public links moved");
    expect(rotated).not.toContain("not all done");
    expect(cli("otto", ["suite", "1"])).toContain("lowest suite: 1; nothing sealed the old way");
  });

  await test.step("the public link still works, at the same address", async () => {
    const visitor = await (await browser.newContext()).newPage();
    problems.push(watch(visitor));
    await visitor.goto(`/#link=${before.link}`);
    await expect(item(visitor, "note.txt")).toBeVisible(SLOW);
    expect((await download(visitor, "note.txt")).toString()).toBe("sealed the old way");
    await visitor.close();
  });

  await test.step("vera's next login finishes her move by itself", async () => {
    await vera.reload();
    await login(vera, "vera");
    await expect.poll(() => cli("vera", ["suite"]), SLOW).toContain("lowest suite: 1");
    await open(vera, "old-photos");
    expect((await download(vera, "note.txt")).toString()).toBe("sealed the old way");
  });

  await test.step("a key change that doesn't check is a warning, and trusts nothing", async () => {
    expect((await fetch(`${REISSUE}/forge/vera`)).ok).toBe(true);
    await otto.reload();
    await login(otto, "otto");
    await accountMenu(otto, "People");
    await expect(person(otto, "vera")).toContainText("key changed", SLOW);
    await expect(person(otto, "vera")).not.toContainText("vouched");
    await expect(person(otto, "vera").getByRole("button", { name: "Check new safety code…" })).toBeVisible();
  });

  expect(problems.flat()).toEqual([]);
});

test("storage, size limits, and giving a folder away", async ({ browser }) => {
  const jack = await (await browser.newContext()).newPage();
  const kim = await (await browser.newContext()).newPage();
  const problems = [jack, kim].map(watch);
  let kimWords;

  /// The storage line in `page`'s account menu.
  async function storageLine(page) {
    await accountButton(page).click();
    const line = page.locator(".storage");
    // Opening the menu asks again; give the answer a moment.
    await line.waitFor({ timeout: 2_000 }).catch(() => {});
    await page.waitForTimeout(300);
    const text = (await line.count()) ? await line.innerText() : "";
    await page.keyboard.press("Escape");
    return text;
  }

  await test.step("jack sees what his folders hold", async () => {
    await enrol(jack, "jack");
    kimWords = await enrol(kim, "kim");
    await login(jack, "jack");
    await login(kim, "kim");
    await addFolder(jack, "proj");
    await open(jack, "proj");
    await jack.locator("input[type=file]").setInputFiles([
      { name: "notes.txt", mimeType: "text/plain", buffer: Buffer.alloc(2000, 97) },
    ]);
    await expect(item(jack, "notes.txt")).toBeVisible(SLOW);
    await expect.poll(() => storageLine(jack), SLOW).toBe("2.0 KB used");
  });

  await test.step("a size limit stops what would go over it", async () => {
    await addFolder(jack, "drop");
    await more(jack, "drop", "Size limit");
    await jack.getByLabel(/Limit, such as/).fill("1K");
    await jack.getByRole("button", { name: "Set limit" }).click();
    await expect(jack.getByText(/of a 1\.0 KB limit/)).toBeVisible(SLOW);
    await jack.getByRole("button", { name: "Close" }).click();
    await open(jack, "drop");
    // The folder's menu says how full it is.
    await expect(await folderMenu(jack)).toContainText(/Holds 0 bytes of its 1\.0 KB limit/, SLOW);
    await jack.keyboard.press("Escape");
    await jack.locator("input[type=file]").setInputFiles([
      { name: "big.bin", mimeType: "application/octet-stream", buffer: Buffer.alloc(2048, 1) },
    ]);
    await expect(jack.getByText(/reached its size limit/)).toBeVisible(SLOW);
    await jack.getByRole("button", { name: "Dismiss" }).click();
    // Refused before anything was made: no empty file left behind.
    await expect(item(jack, "big.bin")).toHaveCount(0);
  });

  await test.step("jack offers proj to kim, who accepts it", async () => {
    await jack.getByText("My files").first().click();
    await expect(item(jack, "proj")).toBeVisible(SLOW);
    // Only to someone who can change it.
    await more(jack, "proj", "Transfer ownership");
    await expect(jack.getByText("Share it with them read-write first", { exact: false })).toBeVisible(SLOW);
    await jack.getByRole("button", { name: "Close" }).click();
    await sharing(jack, "proj", "Share with someone");
    await jack.getByLabel("User", { exact: true }).fill("kim");
    await jack.getByRole("button", { name: "Share", exact: true }).click();
    await jack.getByLabel("kim's safety code").fill(kimWords);
    await jack.getByRole("button", { name: "Share", exact: true }).click();
    await expect(jack.getByText(/Shared with kim/)).toBeVisible(SLOW);
    await jack.getByRole("button", { name: "Done" }).click();
    await more(jack, "proj", "Transfer ownership");
    await expect(jack.getByLabel("Give it to")).toHaveValue("kim", SLOW);
    await jack.getByRole("button", { name: "Offer", exact: true }).click();
    await expect(jack.getByText(/Offered to kim/)).toBeVisible(SLOW);
    await jack.getByRole("button", { name: "Close" }).click();

    await kim.reload();
    await login(kim, "kim");
    await expect(kim.getByText(/jack wants to give you proj/)).toBeVisible(SLOW);
    await kim.getByRole("button", { name: "Accept" }).click();
    await expect(kim.getByText(/wants to give you/)).toHaveCount(0, SLOW);
    await expect.poll(() => storageLine(kim), SLOW).toBe("2.0 KB used");

    // jack sees kim as the owner, whose access nobody can take away.
    await sharing(jack, "proj");
    const kimRow = jack.getByRole("row").filter({ hasText: "kim" });
    await expect(kimRow).toContainText("owner", SLOW);
    await expect(kimRow.getByRole("button", { name: "Revoke…" })).toHaveCount(0);
    await jack.getByRole("button", { name: "Close" }).click();
  });

  await test.step("jack, an admin, gets proj back before removing kim", async () => {
    await accountMenu(jack, "Users");
    await jack.getByRole("button", { name: "Measure storage now" }).click();
    const kimRow = jack.getByRole("row").filter({ hasText: "kim" });
    await expect(kimRow).toContainText("2.0 KB", SLOW);
    await kimRow.getByRole("button", { name: "Remove", exact: true }).click();
    await expect(jack.getByText(/kim owns a top-level folder/)).toBeVisible(SLOW);
    await expect(jack.getByLabel("Who gets proj")).toHaveValue("jack");
    await jack.getByRole("button", { name: "Give" }).click();
    await expect(jack.getByText(/kim owns a top-level folder/)).toHaveCount(0, SLOW);
    await jack.getByRole("button", { name: "Remove", exact: true }).click();
    await expect(kimRow).toHaveCount(0, SLOW);
    // Other tests' users enroll again, which orphans their folders; proj
    // isn't among them.
    await jack.getByRole("button", { name: "Orphaned folders" }).click();
    await expect(jack.getByText("Looking…")).toHaveCount(0, SLOW);
    await expect(jack.getByRole("dialog").getByText("proj", { exact: true })).toHaveCount(0);
  });

  expect(problems.flat()).toEqual([]);
});

test("an idle logout waits for playing media, but not for ever", async ({ browser }) => {
  const lena = await (await browser.newContext()).newPage();
  const problems = watch(lena);
  await lena.clock.install();
  const loggedOut = lena.getByText("Logged out after 30 minutes without use.");

  /// Opens the video, playing on a loop.
  async function play() {
    await item(lena, "clip.webm").dblclick();
    const video = lena.getByRole("dialog").locator("video");
    await expect(video).toBeVisible(SLOW);
    await video.evaluate((v) => {
      v.loop = true;
      v.muted = true;
      return v.play();
    });
    await expect.poll(() => video.evaluate((v) => !v.paused && v.readyState >= 2), SLOW).toBe(true);
    return video;
  }

  await test.step("a playing video keeps the tab logged in", async () => {
    await enrol(lena, "lena");
    await login(lena, "lena");
    await addFolder(lena, "films");
    await open(lena, "films");
    await uploadMedia(lena);
    const video = await play();
    await lena.clock.fastForward("31:00");
    await expect(video).toBeVisible();
    await expect(loggedOut).toHaveCount(0);
    await test.step("and once it's paused, an idle tab logs out", async () => {
      await video.evaluate(
        (v) =>
          new Promise((resolve) => {
            v.addEventListener("pause", resolve, { once: true });
            v.pause();
          }),
      );
      await lena.clock.fastForward("31:00");
      await expect(loggedOut).toBeVisible(SLOW);
    });
  });

  await test.step("nothing keeps it logged in past 12 hours", async () => {
    await login(lena, "lena");
    await open(lena, "films");
    const video = await play();
    await lena.clock.fastForward("11:00:00");
    await expect(video).toBeVisible();
    await expect(loggedOut).toHaveCount(0);
    await lena.clock.fastForward("01:01:00");
    await expect(loggedOut).toBeVisible(SLOW);
  });

  expect(problems).toEqual([]);
});

test("new shares and files show up without a reload", async ({ browser }) => {
  const mona = await (await browser.newContext()).newPage();
  const nils = await (await browser.newContext()).newPage();
  const problems = [mona, nils].map(watch);
  /// What the browser does when someone comes back to the tab.
  const comeBack = (page) => page.evaluate(() => window.dispatchEvent(new Event("focus")));

  const monaWords = await enrol(mona, "mona");
  const nilsWords = await enrol(nils, "nils");
  await login(mona, "mona");
  await login(nils, "nils");
  await addFolder(mona, "gift");
  await sharing(mona, "gift", "Share with someone");
  // A mistyped name says so at once, and can be put right.
  await mona.getByLabel("User", { exact: true }).fill("nilz");
  await mona.getByRole("button", { name: "Share", exact: true }).click();
  await expect(mona.getByText("There's nobody called nilz here")).toBeVisible(SLOW);
  await mona.getByLabel("User", { exact: true }).fill("nils");
  await mona.getByRole("button", { name: "Share", exact: true }).click();
  await mona.getByRole("button", { name: "Change" }).click();
  await expect(mona.getByLabel("User", { exact: true })).toBeEnabled();
  await mona.getByRole("button", { name: "Share", exact: true }).click();
  // A word that isn't one of the code's words says so, and can't go further.
  await mona.getByLabel("nils's safety code").fill("notaword ");
  await expect(mona.getByText(/isn't one of the words/)).toBeVisible();
  await expect(mona.getByRole("button", { name: "Share", exact: true })).toBeDisabled();
  await mona.getByLabel("nils's safety code").fill(nilsWords);
  // While the two are in touch, mona has her own code to hand, and an Esc
  // doesn't lose what she typed.
  await expect(mona.getByRole("dialog").locator(".words")).toHaveText(monaWords);
  await mona.keyboard.press("Escape");
  await expect(mona.getByLabel("nils's safety code")).toHaveValue(nilsWords);
  await mona.getByRole("button", { name: "Share", exact: true }).click();
  await expect(mona.getByText(/Shared with nils/)).toBeVisible(SLOW);
  // What nils needs next is mona's code, not his own.
  await expect(mona.getByText(/nils now needs your safety code/)).toBeVisible();
  await expect(mona.getByRole("dialog").locator(".words")).toHaveText(monaWords);
  await mona.getByRole("button", { name: "Done" }).click();

  // nils is already logged in, and hasn't reloaded.
  await comeBack(nils);
  await expect(nils.getByRole("button", { name: "Review" })).toBeVisible(SLOW);
  await expect(item(nils, "gift")).toBeVisible(SLOW);

  // "Shared with me" lists it, says what it allows, and stays useful after.
  await nils.getByRole("button", { name: "Review" }).click();
  await expect(nils.getByText(/You can already open it/)).toBeVisible(SLOW);
  await nils.getByRole("button", { name: "Trust…" }).click();
  await expect(nils.getByRole("dialog").locator(".words")).toHaveText(nilsWords);
  await nils.getByLabel("Their safety code").fill(monaWords);
  await nils.getByRole("button", { name: "Trust", exact: true }).click();
  await expect(nils.getByText(/You and mona are verified. gift is in My files/)).toBeVisible(SLOW);
  await expect(nils.getByText(/You can add, change and delete files here/)).toBeVisible();
  await nils.getByRole("button", { name: "Close" }).click();

  // People lists who has been checked, and shows their code on request.
  await accountMenu(nils, "People");
  await expect(nils.getByRole("dialog").getByText("mona", { exact: true })).toBeVisible(SLOW);
  await nils.getByRole("button", { name: "Show code" }).click();
  await expect(nils.getByRole("dialog").locator(".words")).toHaveText(monaWords);
  // Forgetting makes her shares read-only again, and checking her again undoes it.
  await nils.getByRole("button", { name: "Forget…" }).click();
  await nils.getByRole("button", { name: "Forget", exact: true }).click();
  await expect(nils.getByText("You haven't checked anyone yet.")).toBeVisible(SLOW);
  await nils.getByRole("button", { name: "Check someone's safety code" }).click();
  await nils.getByLabel("Their account name").fill("mona");
  await nils.getByLabel("Their safety code").fill(monaWords);
  await nils.getByRole("button", { name: "Check", exact: true }).click();
  await expect(nils.getByRole("dialog").getByText("mona", { exact: true })).toBeVisible(SLOW);
  await nils.getByRole("button", { name: "Close" }).click();

  // A file added while nils has the folder open appears there too, and the
  // folder stays open.
  await open(nils, "gift");
  await open(mona, "gift");
  await mona.locator("input[type=file]").setInputFiles([
    { name: "card.txt", mimeType: "text/plain", buffer: Buffer.from("hello") },
  ]);
  await expect(item(mona, "card.txt")).toBeVisible(SLOW);
  await comeBack(nils);
  await expect(item(nils, "card.txt")).toBeVisible(SLOW);
  expect(new URL(nils.url()).hash).toBe("#/gift");

  expect(problems.flat()).toEqual([]);
});

test("a device that saw newer keys says so, and a person can reset it", async ({ page }) => {
  const problems = watch(page);
  await enrol(page, "olga");
  await login(page, "olga");
  await addFolder(page, "kept");

  // Stands in for a rollback, or a restore: this browser remembers more than
  // the servers now have.
  const remember = (names) =>
    page.evaluate(
      ({ names }) =>
        new Promise((resolve, reject) => {
          const opening = indexedDB.open("raft5fs");
          opening.onerror = () => reject(opening.error);
          opening.onsuccess = () => {
            const transaction = opening.result.transaction("blobs", "readwrite");
            const blobs = transaction.objectStore("blobs");
            const keys = blobs.getAllKeys();
            keys.onsuccess = () => {
              const encode = (text) => new TextEncoder().encode(text).buffer;
              const mine = keys.result.filter((key) => key.includes("/olga/"));
              const pins = mine.find((key) => key.includes(".sync."));
              if (!pins) return reject(new Error(`no merge remembered: ${mine}`));
              blobs.put(encode(names.pins), pins);
              const versions = pins.slice(0, pins.indexOf(".sync.")) + ".versions";
              blobs.put(encode(names.versions), versions);
            };
            transaction.oncomplete = () => resolve();
            transaction.onerror = () => reject(transaction.error);
          };
        }),
      { names },
    );
  const inodes = Array.from({ length: 5000 }, (_, ino) => `${ino} 99\n`).join("");
  await expect(async () => remember({ pins: "counter 999\n", versions: inodes })).toPass(SLOW);

  await page.reload();
  await login(page, "olga");
  await open(page, "kept");
  const message = /older than[^]*restored from a backup/;
  await expect(page.getByText(message).first()).toBeVisible(SLOW);
  await expect(page.getByText("raft5fs reset-versions")).toHaveCount(0);

  // The sealed list is older too, and People is where that shows.
  await accountMenu(page, "People");
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText(/trusted keys is change \d+, older than change 999/)).toBeVisible(SLOW);

  await dialog.getByRole("button", { name: "It was restored: reset this device" }).click();
  await login(page, "olga");
  await expect(item(page, "kept")).toBeVisible(SLOW);
  await open(page, "kept");
  await accountMenu(page, "People");
  await expect(page.getByRole("dialog").getByText("You haven't checked anyone yet.")).toBeVisible(SLOW);
  await expect(page.getByRole("dialog").getByText(/older than/)).toHaveCount(0);

  expect(problems).toEqual([]);
});

test("a text file is edited, and saved as it was written", async ({ page }) => {
  const problems = watch(page);
  await enrol(page, "tess");
  await login(page, "tess");
  await addFolder(page, "notes");
  await open(page, "notes");
  const upload = (text) =>
    page.locator("input[type=file]").setInputFiles([
      { name: "list.txt", mimeType: "text/plain", buffer: Buffer.from(text) },
    ]);
  // With a byte order mark and Windows line ends.
  await upload("\ufeffmilk\r\neggs\r\n");
  await expect(item(page, "list.txt")).toBeVisible(SLOW);
  await expect(page.getByText(/Uploading/)).toHaveCount(0, SLOW);

  const dialog = page.getByRole("dialog");
  const box = dialog.getByRole("textbox");
  await item(page, "list.txt").dblclick();
  await expect(dialog.locator("pre")).toContainText("eggs", SLOW);
  await dialog.getByRole("button", { name: "Edit" }).click();
  await box.fill("milk\neggs\nbread\n");
  // Leaving with changes not saved asks first.
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog.getByText("Your changes aren't saved.")).toBeVisible();
  await dialog.getByRole("button", { name: "Keep editing" }).click();
  await box.press("Control+s");
  await expect(dialog.getByText(/^Saved\./)).toBeVisible(SLOW);
  await expect(dialog.locator("pre")).toContainText("bread");
  await dialog.getByRole("button", { name: "Close" }).click();
  expect((await download(page, "list.txt")).toString()).toBe("\ufeffmilk\r\neggs\r\nbread\r\n");

  // Changed by someone else while open: saving asks before replacing it.
  await item(page, "list.txt").dblclick();
  await dialog.getByRole("button", { name: "Edit" }).click();
  await box.fill("mine");
  page.once("dialog", (d) => d.accept());
  await upload("theirs");
  await expect(page.getByText(/Uploading/)).toHaveCount(0, SLOW);
  await dialog.getByRole("button", { name: "Save", exact: true }).click();
  await expect(dialog.getByText(/Someone changed this file/)).toBeVisible(SLOW);
  await dialog.getByRole("button", { name: "Save anyway" }).click();
  await expect(dialog.getByText(/^Saved\./)).toBeVisible(SLOW);
  await dialog.getByRole("button", { name: "Close" }).click();
  expect((await download(page, "list.txt")).toString()).toBe("\ufeffmine");

  // A "\uFFFD" stored in the file is text like any other; bytes that aren't
  // UTF-8 would be lost by saving, so that file can't be edited.
  await page.locator("input[type=file]").setInputFiles([
    { name: "stored.txt", mimeType: "text/plain", buffer: Buffer.from("prot\ufffdg\ufffds") },
    { name: "latin1.txt", mimeType: "text/plain", buffer: Buffer.from([0x70, 0x72, 0x6f, 0x74, 0xe9, 0x67, 0xe9, 0x73]) },
  ]);
  await expect(item(page, "latin1.txt")).toBeVisible(SLOW);
  await expect(page.getByText(/Uploading/)).toHaveCount(0, SLOW);
  await item(page, "stored.txt").dblclick();
  await expect(dialog.getByRole("button", { name: "Edit" })).toBeVisible(SLOW);
  await dialog.getByRole("button", { name: "Close" }).click();
  await item(page, "latin1.txt").dblclick();
  await expect(dialog.locator("pre")).toContainText("prot", SLOW);
  await expect(dialog.getByRole("button", { name: "Download" })).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Edit" })).toHaveCount(0);
  await dialog.getByRole("button", { name: "Close" }).click();
  expect(problems).toEqual([]);
});

test("a folder uploads with its folders, and downloads as a ZIP", async ({ page }) => {
  const problems = watch(page);
  await enrol(page, "pia");
  await login(page, "pia");
  await addFolder(page, "trip");
  await open(page, "trip");

  const local = mkdtempSync(join(tmpdir(), "folder-upload-"));
  mkdirSync(join(local, "photos/day one"), { recursive: true });
  writeFileSync(join(local, "photos/notes.txt"), "first notes");
  writeFileSync(join(local, "photos/day one/a.txt"), "aaa");
  writeFileSync(join(local, "photos/day one/b.txt"), "bbb");

  const upload = async () => {
    const chooser = page.waitForEvent("filechooser");
    await page.getByText("Add New").click();
    await page.getByText("Upload folder").click();
    await (await chooser).setFiles(join(local, "photos"));
  };
  await upload();
  await expect(page.getByText("Uploaded 3 files.")).toBeVisible(SLOW);
  await open(page, "photos");
  await expect(item(page, "notes.txt")).toBeVisible(SLOW);
  await open(page, "day one");
  await expect(item(page, "b.txt")).toBeVisible(SLOW);

  // Again, into the same place: one question, for all of them.
  const backToTrip = async () => {
    await page.getByText("My files").first().click();
    await open(page, "trip");
    await expect(item(page, "photos")).toBeVisible(SLOW);
  };
  await backToTrip();
  writeFileSync(join(local, "photos/notes.txt"), "second notes");
  await upload();
  await page.getByRole("button", { name: "Skip existing" }).click();
  await expect(page.getByText("Uploaded 0 files, skipped 3 that already exist.")).toBeVisible(SLOW);
  await upload();
  await page.getByRole("button", { name: "Replace all" }).click();
  await expect(page.getByText("Uploaded 3 files.")).toBeVisible(SLOW);
  await upload();
  await page.getByRole("button", { name: "Cancel upload" }).click();
  await expect(page.getByText("then stopped, as you asked")).toBeVisible(SLOW);

  // A dropped folder keeps its shape, however many it holds. The reader gives
  // batches of 100, as Chromium's does, and the empty folder stays.
  await page.evaluate(() => {
    const file = (name) => ({
      isFile: true,
      name,
      file: (done) => done(new File([name], name)),
    });
    const dir = (name, entries) => ({
      isDirectory: true,
      name,
      createReader() {
        let at = 0;
        return {
          readEntries(done) {
            done(entries.slice(at, at + 100));
            at += 100;
          },
        };
      },
    });
    const many = Array.from({ length: 150 }, (_, n) => file(`f${n}.txt`));
    const dropped = dir("dropped", [dir("inner", many), dir("hollow", [])]);
    const drop = new DragEvent("drop", { bubbles: true, cancelable: true });
    Object.defineProperty(drop, "dataTransfer", {
      value: { items: [{ kind: "file", webkitGetAsEntry: () => dropped }] },
      configurable: true,
    });
    document.querySelector(".wx-upload-area").dispatchEvent(drop);
  });
  await expect(page.getByText("Uploaded 150 files.")).toBeVisible({ timeout: 90_000 });
  await open(page, "dropped");
  await expect(item(page, "hollow")).toBeVisible(SLOW);
  await expect(item(page, "inner")).toBeVisible(SLOW);
  await backToTrip();

  // The folder's menu gives a ZIP of everything in it, an empty folder too.
  const saved = page.waitForEvent("download");
  await menu(page, "dropped", "Download as ZIP");
  const download = await saved;
  expect(download.suggestedFilename()).toBe("dropped.zip");
  const zip = join(local, "dropped.zip");
  await download.saveAs(zip);
  execFileSync("unzip", ["-tq", zip]);
  const names = execFileSync("unzip", ["-Z1", zip], { encoding: "utf8" }).trim().split("\n");
  expect(names).toHaveLength(153);
  expect(names).toContain("dropped/hollow/");
  expect(execFileSync("unzip", ["-p", zip, "dropped/inner/f149.txt"], { encoding: "utf8" })).toBe("f149.txt");

  // Several selected go in one, with the replaced file's new contents.
  await item(page, "photos").click();
  await item(page, "dropped").click({ modifiers: ["Control"] });
  const savedBoth = page.waitForEvent("download");
  await menu(page, "dropped", "Download as ZIP");
  const both = await savedBoth;
  expect(both.suggestedFilename()).toBe("trip.zip");
  const trip = join(local, "trip.zip");
  await both.saveAs(trip);
  expect(execFileSync("unzip", ["-p", trip, "photos/notes.txt"], { encoding: "utf8" })).toBe("second notes");
  expect(execFileSync("unzip", ["-p", trip, "photos/day one/a.txt"], { encoding: "utf8" })).toBe("aaa");
  expect(execFileSync("unzip", ["-p", trip, "dropped/inner/f7.txt"], { encoding: "utf8" })).toBe("f7.txt");

  // A new folder that wouldn't fit is refused before anything stays.
  await addFolder(page, "tiny");
  await more(page, "tiny", "Size limit");
  await page.getByLabel(/Limit, such as/).fill("1K");
  await page.getByRole("button", { name: "Set limit" }).click();
  await expect(page.getByText(/of a 1\.0 KB limit/)).toBeVisible(SLOW);
  await page.getByRole("button", { name: "Close" }).click();
  await open(page, "tiny");
  mkdirSync(join(local, "large"));
  writeFileSync(join(local, "large/big.bin"), Buffer.alloc(4096, 1));
  const tooBig = page.waitForEvent("filechooser");
  await page.getByText("Add New").click();
  await page.getByText("Upload folder").click();
  await (await tooBig).setFiles(join(local, "large"));
  await expect(page.getByText(/reached its size limit/)).toBeVisible(SLOW);
  await expect(item(page, "large")).toHaveCount(0);

  rmSync(local, { recursive: true });
  expect(problems).toEqual([]);
});

test("shares group into one folder for each student", async ({ browser }) => {
  const rosa = await (await browser.newContext()).newPage();
  const quinn = await (await browser.newContext()).newPage();
  const problems = [rosa, quinn].map(watch);
  const rosaWords = await enrol(rosa, "rosa");
  const quinnWords = await enrol(quinn, "quinn");
  await login(rosa, "rosa");
  await login(quinn, "quinn");
  const comeBack = (page) => page.evaluate(() => window.dispatchEvent(new Event("focus")));

  // The teacher's class is one folder, and what she shares is inside it.
  await addFolder(rosa, "class");
  await open(rosa, "class");
  await addFolder(rosa, "assignments");
  await open(rosa, "assignments");
  await rosa.locator("input[type=file]").setInputFiles([
    { name: "task.txt", mimeType: "text/plain", buffer: Buffer.from("write an essay") },
  ]);
  await expect(item(rosa, "task.txt")).toBeVisible(SLOW);
  await rosa.goBack();
  await expect(item(rosa, "assignments")).toBeVisible(SLOW);
  await addFolder(rosa, "quinn");
  await addFolder(rosa, "someone else");
  await sharing(rosa, "assignments", "Share with someone");
  await rosa.getByLabel("User", { exact: true }).fill("quinn");
  await rosa.getByLabel("What this folder will show up to shared user as").fill("CS101/assignments");
  await rosa.getByLabel("Read-only").check();
  await rosa.getByRole("button", { name: "Share", exact: true }).click();
  await rosa.getByLabel("quinn's safety code").fill(quinnWords);
  await rosa.getByRole("button", { name: "Share", exact: true }).click();
  await expect(rosa.getByText(/Shared with quinn/)).toBeVisible(SLOW);
  await rosa.getByRole("button", { name: "Done" }).click();
  await sharing(rosa, "quinn", "Share with someone");
  await rosa.getByLabel("User", { exact: true }).fill("quinn");
  await rosa.getByLabel("What this folder will show up to shared user as").fill("CS101/quinn");
  await rosa.getByRole("button", { name: "Share", exact: true }).click();
  await expect(rosa.getByText(/Shared with quinn/)).toBeVisible(SLOW);
  await rosa.getByRole("button", { name: "Done" }).click();

  // Until quinn checks who shared them, they stay out of any group.
  await comeBack(quinn);
  await expect(item(quinn, "CS101-assignments")).toBeVisible(SLOW);
  await expect(item(quinn, "CS101-quinn")).toBeVisible(SLOW);
  await accountMenu(quinn, "People");
  await quinn.getByRole("button", { name: "Check someone's safety code" }).click();
  await quinn.getByLabel("Their account name").fill("rosa");
  await quinn.getByLabel("Their safety code").fill(rosaWords);
  await quinn.getByRole("button", { name: "Check", exact: true }).click();
  await expect(quinn.getByRole("dialog").getByText("rosa", { exact: true })).toBeVisible(SLOW);
  await quinn.getByRole("button", { name: "Close" }).click();
  await comeBack(quinn);

  // Then one folder, with those two, and nothing of the rest of the class.
  await expect(item(quinn, "CS101")).toBeVisible(SLOW);
  await expect(item(quinn, "CS101-quinn")).toHaveCount(0);
  await open(quinn, "CS101");
  await expect(item(quinn, "assignments")).toBeVisible(SLOW);
  await expect(item(quinn, "quinn")).toBeVisible(SLOW);
  await expect(item(quinn, "someone else")).toHaveCount(0);
  await expect(item(quinn, "class")).toHaveCount(0);

  // Each share works as itself, and its address names the group.
  await open(quinn, "quinn");
  await expect.poll(() => new URL(quinn.url()).hash).toBe("#/CS101/quinn");
  // Read-write or not, it says who shared it.
  await expect(await folderItem(quinn, "Shared with you by rosa")).toBeVisible(SLOW);
  await quinn.keyboard.press("Escape");
  await quinn.locator("input[type=file]").setInputFiles([
    { name: "essay.txt", mimeType: "text/plain", buffer: Buffer.from("my essay") },
  ]);
  await expect(item(quinn, "essay.txt")).toBeVisible(SLOW);

  // The teacher sees it in the real folder, under its real name.
  await open(rosa, "quinn");
  await expect(item(rosa, "essay.txt")).toBeVisible(SLOW);

  await quinn.getByText("CS101", { exact: true }).first().click();
  await expect.poll(() => sharedMark(quinn, "quinn"), SLOW).toBe("people");
  await open(quinn, "assignments");
  // A reader's says who shared it, but can't open its sharing.
  await expect(await folderMenu(quinn)).toContainText("Shared with you by rosa, read-only", SLOW);
  await expect(quinn.getByRole("menuitem", { name: /Shared with you/ })).toHaveCount(0);
  await quinn.keyboard.press("Escape");
  // Its text opens, but can't be edited.
  await item(quinn, "task.txt").dblclick();
  await expect(quinn.getByRole("dialog").locator("pre")).toHaveText("write an essay", SLOW);
  await expect(quinn.getByRole("dialog").getByRole("button", { name: "Download" })).toBeVisible();
  await expect(quinn.getByRole("dialog").getByRole("button", { name: "Edit" })).toHaveCount(0);
  await quinn.getByRole("dialog").getByRole("button", { name: "Close" }).click();

  // A group is only a place: its menu has no rename or delete, and a folder
  // made in it is a top-level folder of its own.
  await quinn.getByText("My files").first().click();
  await expect(item(quinn, "CS101")).toBeVisible(SLOW);
  await item(quinn, "CS101").click({ button: "right" });
  await expect(quinn.getByText("Download as ZIP", { exact: true }).first()).toBeVisible(SLOW);
  await expect(quinn.getByText("Delete", { exact: true })).toHaveCount(0);
  await expect(quinn.getByText("Rename", { exact: true })).toHaveCount(0);
  await quinn.keyboard.press("Escape");
  await open(quinn, "CS101");
  await addFolder(quinn, "own notes");
  await expect(item(quinn, "own notes")).toBeVisible(SLOW);

  // Someone can show a share their own way. Nobody else is affected.
  await more(quinn, "assignments", "Show as");
  await quinn.getByLabel("What this folder shows up to you as").fill("Reading/CS101 work");
  await quinn.getByRole("button", { name: "Save" }).click();
  await expect(item(quinn, "assignments")).toHaveCount(0);
  await quinn.getByText("My files").first().click();
  await expect(item(quinn, "Reading")).toBeVisible(SLOW);
  await open(quinn, "Reading");
  await expect(item(quinn, "CS101 work")).toBeVisible(SLOW);
  // The last share leaving a group ends it, and the view goes back to the root.
  await more(quinn, "CS101 work", "Show as");
  await quinn.getByLabel("What this folder shows up to you as").fill("CS101 work");
  await quinn.getByRole("button", { name: "Save" }).click();
  await expect(item(quinn, "CS101 work")).toBeVisible(SLOW);
  await expect(item(quinn, "CS101")).toBeVisible(SLOW);
  await expect(item(quinn, "Reading")).toHaveCount(0);
  await rosa.getByText("My files").first().click();
  await open(rosa, "class");
  await expect(item(rosa, "assignments")).toBeVisible(SLOW);

  // Its ZIP holds what shows in it, under the names that show.
  await quinn.getByText("My files").first().click();
  await expect(item(quinn, "CS101")).toBeVisible(SLOW);
  const saving = quinn.waitForEvent("download");
  await menu(quinn, "CS101", "Download as ZIP");
  const zip = await saving;
  const zipPath = join(mkdtempSync(join(tmpdir(), "group-zip-")), "group.zip");
  await zip.saveAs(zipPath);
  expect(execFileSync("unzip", ["-p", zipPath, "CS101/quinn/essay.txt"], { encoding: "utf8" })).toBe("my essay");
  rmSync(dirname(zipPath), { recursive: true });

  expect(problems.flat()).toEqual([]);
});

test("files open as what their bytes say, and RAW photos by their preview", async ({ page }) => {
  const problems = watch(page);
  await enrol(page, "rae");
  await login(page, "rae");
  await addFolder(page, "camera");
  await open(page, "camera");
  const jpeg = fixture("lisbon.jpg");
  const page_ = "<!DOCTYPE html><html><body><h1>not a picture</h1><script>parent.ran = true</script></body></html>";
  await page.locator("input[type=file]").setInputFiles([
    // Some phones save JPEGs with a .heic name.
    { name: "IMG_0001.heic", mimeType: "image/heic", buffer: jpeg },
    { name: "IMG_0002", mimeType: "application/octet-stream", buffer: jpeg },
    { name: "page.jpg", mimeType: "image/jpeg", buffer: Buffer.from(page_) },
    { name: "DSC_0003.dng", mimeType: "image/x-adobe-dng", buffer: fixture("sample.dng") },
  ]);
  await expect(item(page, "DSC_0003.dng")).toBeVisible(SLOW);
  await expect(page.getByText(/Uploading/)).toHaveCount(0, SLOW);
  // Cards for picture names that hold pictures: the JPEG named .heic, and
  // the DNG by its preview. A name that says nothing is checked only when
  // the file is opened.
  await expect(page.locator('.fm img[src^="blob:"]')).toHaveCount(2, SLOW);
  const shown = async (name) => {
    await item(page, name).dblclick();
    const img = page.getByRole("dialog").locator('img[src^="blob:"]');
    await expect(img).toBeVisible(SLOW);
    await expect.poll(() => img.evaluate((i) => i.naturalWidth), SLOW).toBeGreaterThan(0);
    const width = await img.evaluate((i) => i.naturalWidth);
    await page.getByRole("button", { name: "Close" }).click();
    return width;
  };
  expect(await shown("IMG_0001.heic")).toBe(320);
  expect(await shown("IMG_0002")).toBe(320);
  expect(await shown("DSC_0003.dng")).toBe(320);
  // Bytes that aren't a picture never run as a page: the viewer says it
  // can't show them, and Download stays.
  await item(page, "page.jpg").dblclick();
  await expect(page.getByText("This browser can't show this picture.")).toBeVisible(SLOW);
  await expect(page.getByRole("dialog").getByRole("button", { name: "Download" })).toBeVisible();
  expect(await page.evaluate(() => window.ran)).toBeUndefined();
  await page.getByRole("button", { name: "Close" }).click();
  expect(problems.flat()).toEqual([]);
});

test("a file's versions come from the snapshots, and can be put back", async ({ page }) => {
  const problems = watch(page);
  await enrol(page, "sam");
  await login(page, "sam");
  const snapshot = async (name) => {
    const answer = await fetch(`${REISSUE}/snapshot/${name}`);
    expect(answer.status, await answer.text()).toBe(200);
  };
  // Uploading over a file asks first.
  page.on("dialog", (d) => d.accept());
  const put = async (name, text) => {
    await page.locator("input[type=file]").setInputFiles([
      { name, mimeType: "text/plain", buffer: Buffer.from(text) },
    ]);
    await expect(page.getByText(/Uploading/)).toHaveCount(0, SLOW);
  };
  await addFolder(page, "notes");
  await open(page, "notes");
  await addFolder(page, "drafts");
  await put("a.txt", "one");
  await expect(item(page, "a.txt")).toBeVisible(SLOW);
  // Two snapshots of the same version, then a new version in each of two more.
  await snapshot("sam-1");
  await snapshot("sam-2");
  await page.waitForTimeout(1100);
  await put("a.txt", "two!");
  await snapshot("sam-3");
  await page.waitForTimeout(1100);
  await put("a.txt", "three!!");

  // One row for each version, newest first; the one there now is "Now".
  await menu(page, "a.txt", "History");
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText("Now")).toBeVisible(SLOW);
  await expect(dialog.getByRole("button", { name: "Restore…" })).toHaveCount(2);
  await expect(dialog.getByText("4 bytes")).toBeVisible();
  await expect(dialog.getByText("3 bytes")).toBeVisible();

  // Open shows it, and closing goes back to the list.
  await dialog.getByRole("button", { name: "Open" }).nth(1).click();
  await expect(page.getByText("one", { exact: true })).toBeVisible(SLOW);
  await page.getByRole("button", { name: "Close" }).first().click();
  await expect(page.getByRole("dialog").getByText("Now")).toBeVisible(SLOW);

  // Download gives that version.
  const [saved] = await Promise.all([
    page.waitForEvent("download", SLOW),
    page.getByRole("dialog").getByRole("button", { name: "Download" }).nth(1).click(),
  ]);
  expect(readFileSync(await saved.path(), "utf8")).toBe("one");

  // As a copy, beside it, with the current file as it was.
  await page.getByRole("dialog").getByRole("button", { name: "Restore…" }).first().click();
  await page.getByRole("button", { name: "As a copy" }).click();
  await expect(page.getByText(/Restored a\.txt as it was at .*, as a \(as of .*\)\.txt\./)).toBeVisible(SLOW);
  const copy = page.locator(".wx-filemanager").getByText(/^a \(as of .*\)\.txt$/).first();
  await expect(copy).toBeVisible(SLOW);
  expect((await download(page, await copy.textContent())).toString()).toBe("two!");
  expect((await download(page, "a.txt")).toString()).toBe("three!!");

  // Or in place of the current file.
  await menu(page, "a.txt", "History");
  await page.getByRole("dialog").getByRole("button", { name: "Restore…" }).nth(1).click();
  await page.getByRole("button", { name: "Replace the current file" }).click();
  await expect(page.getByText(/Put back a\.txt as it was at/)).toBeVisible(SLOW);
  expect((await download(page, "a.txt")).toString()).toBe("one");

  // A folder's history is its activity, with no versions.
  await menu(page, "drafts", "History");
  await expect(page.getByRole("dialog").getByText("No recent changes")).toBeVisible(SLOW);
  await expect(page.getByRole("tab")).toHaveCount(0);
  await page.getByRole("button", { name: "Close" }).last().click();

  expect(problems).toEqual([]);
});

test("deleted files show when asked, and come back", async ({ page }) => {
  const problems = watch(page);
  await enrol(page, "val");
  await login(page, "val");
  const snapshot = async (name) => {
    const answer = await fetch(`${REISSUE}/snapshot/${name}`);
    expect(answer.status, await answer.text()).toBe(200);
  };
  await addFolder(page, "photos");
  await open(page, "photos");
  // A folder no one else has says so, and its sharing offers to share it.
  await (await folderItem(page, "Not shared")).click();
  await expect(page.getByRole("dialog", { name: "Shared with: /photos" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Share with someone" })).toBeVisible();
  await page.getByRole("button", { name: "Close" }).click();
  await addFolder(page, "trip");
  await page.locator("input[type=file]").setInputFiles([
    { name: "keep.txt", mimeType: "text/plain", buffer: Buffer.from("keep") },
    { name: "lost.txt", mimeType: "text/plain", buffer: Buffer.from("lost") },
  ]);
  await expect(page.getByText(/Uploading/)).toHaveCount(0, SLOW);
  await expect(item(page, "lost.txt")).toBeVisible(SLOW);
  await snapshot("val-1");
  for (const name of ["lost.txt", "trip"]) {
    await menu(page, name, "Delete");
    await page.locator(".wx-modal").getByRole("button", { name: "OK" }).click();
    await expect(item(page, name)).toHaveCount(0, SLOW);
  }

  // Off, nothing deleted shows; on, what the snapshot holds does.
  const toggle = async () =>
    (await folderMenu(page)).getByRole("menuitemcheckbox", { name: "Show deleted" });
  let showDeleted = await toggle();
  await expect(showDeleted).toHaveAttribute("aria-checked", "false");
  await showDeleted.click();
  await expect(item(page, "lost.txt")).toBeVisible(SLOW);
  await expect(item(page, "trip")).toBeVisible();
  // It can't be changed, only restored.
  await menu(page, "lost.txt", "Restore");
  await expect(page.getByText(/Restored lost\.txt, as of /)).toBeVisible(SLOW);
  expect((await download(page, "lost.txt")).toString()).toBe("lost");

  // Off again, the deleted folder goes.
  showDeleted = await toggle();
  await expect(showDeleted).toHaveAttribute("aria-checked", "true");
  await showDeleted.click();
  await expect(item(page, "trip")).toHaveCount(0, SLOW);
  await expect(item(page, "keep.txt")).toBeVisible();

  expect(problems).toEqual([]);
});

test("a folder's activity says who changed what", async ({ browser }) => {
  const tom = await (await browser.newContext()).newPage();
  const uma = await (await browser.newContext()).newPage();
  const problems = [tom, uma].map(watch);
  const tomWords = await enrol(tom, "tom");
  const umaWords = await enrol(uma, "uma");
  await login(tom, "tom");
  await login(uma, "uma");
  const comeBack = (page) => page.evaluate(() => window.dispatchEvent(new Event("focus")));

  // tom shares a folder with uma, who checks him back so she can write.
  await addFolder(tom, "plans");
  await sharing(tom, "plans", "Share with someone");
  await tom.getByLabel("User", { exact: true }).fill("uma");
  await tom.getByRole("button", { name: "Share", exact: true }).click();
  await tom.getByLabel("uma's safety code").fill(umaWords);
  await tom.getByRole("button", { name: "Share", exact: true }).click();
  await expect(tom.getByText(/Shared with uma/)).toBeVisible(SLOW);
  await tom.getByRole("button", { name: "Done" }).click();
  await accountMenu(uma, "People");
  await uma.getByRole("button", { name: "Check someone's safety code" }).click();
  await uma.getByLabel("Their account name").fill("tom");
  await uma.getByLabel("Their safety code").fill(tomWords);
  await uma.getByRole("button", { name: "Check", exact: true }).click();
  await expect(uma.getByRole("dialog").getByText("tom", { exact: true })).toBeVisible(SLOW);
  await uma.getByRole("button", { name: "Close" }).click();
  await comeBack(uma);

  // Each changes something in it.
  await open(tom, "plans");
  await tom.locator("input[type=file]").setInputFiles([
    { name: "list.txt", mimeType: "text/plain", buffer: Buffer.from("eggs") },
  ]);
  await expect(item(tom, "list.txt")).toBeVisible(SLOW);
  await expect(item(uma, "plans")).toBeVisible(SLOW);
  await open(uma, "plans");
  await uma.locator("input[type=file]").setInputFiles([
    { name: "trip.txt", mimeType: "text/plain", buffer: Buffer.from("beach") },
  ]);
  await expect(item(uma, "trip.txt")).toBeVisible(SLOW);
  await menu(uma, "list.txt", "Delete");
  await uma.locator(".wx-modal").getByRole("button", { name: "OK" }).click();
  await expect(item(uma, "list.txt")).toHaveCount(0, SLOW);

  // tom sees who did what, newest first, and the share: both can change
  // the folder, so both see who it is shared with.
  await tom.getByText("My files").first().click();
  await menu(tom, "plans", "History");
  const log = tom.getByRole("dialog");
  const rows = log.getByRole("listitem");
  await expect(rows).toHaveCount(4, SLOW);
  await expect(rows.nth(0)).toContainText("uma deleted list.txt");
  await expect(rows.nth(1)).toContainText("uma created trip.txt");
  await expect(rows.nth(2)).toContainText("tom created list.txt");
  await expect(rows.nth(3)).toContainText("tom shared this folder with uma, can change");

  // A name opens its versions, which show the change too.
  await log.getByRole("button", { name: "trip.txt" }).click();
  await expect(tom.getByRole("dialog").getByText("Now")).toBeVisible(SLOW);
  await expect(tom.getByRole("dialog").getByText(/uma\s+created it/)).toBeVisible(SLOW);
  await tom.getByRole("button", { name: "Close" }).last().click();

  // uma sees the same log.
  await uma.getByText("My files").first().click();
  await menu(uma, "plans", "History");
  await expect(uma.getByRole("dialog").getByRole("listitem")).toHaveCount(4, SLOW);
  await expect(uma.getByRole("dialog").getByText(/tom\s+created/)).toBeVisible();

  expect(problems.flat()).toEqual([]);
});

/// Types `query` in the header's search box and waits for results.
async function search(page, query) {
  // On a phone the box is behind a button.
  const opener = page.getByRole("button", { name: "Open search" });
  if (await opener.isVisible()) await opener.click();
  const box = page.getByRole("searchbox", { name: "Search" });
  await box.fill(query);
  await box.press("Enter");
  return page.getByRole("listbox", { name: "Search results" });
}

/// Searches for `query` until `path` is among the results: indexing runs in
/// the background, a few seconds behind an upload. Each search gets a while
/// to find it: meaning comes after words.
async function searchUntil(page, query, path, timeout = 120_000) {
  const deadline = Date.now() + timeout;
  for (;;) {
    const results = await search(page, query);
    const hit = results.getByRole("option").filter({ hasText: path });
    try {
      await hit.first().waitFor({ timeout: 5_000 });
      return results;
    } catch {}
    if (Date.now() > deadline) throw new Error(`${query} never found ${path}`);
  }
}

/// Runs the CLI as `user` with `args`, and returns what it printed.
/// Needs the CLI built: cargo build -p raft5fs --no-default-features --features index
function cli(user, args) {
  const binary = new URL("../../target/debug/raft5fs", import.meta.url).pathname;
  const config = mkdtempSync(join(tmpdir(), "raft5fs-cli-"));
  try {
    return execFileSync(binary, ["--server", NATIVE, "--insecure-plaintext", "--user", user, ...args], {
      env: { ...process.env, XDG_CONFIG_HOME: config, RAFT5FS_PASSWORD: PASSWORD },
      encoding: "utf8",
      timeout: 60_000,
    });
  } finally {
    rmSync(config, { recursive: true, force: true });
  }
}

/// Indexes `folder` of `user`'s as a desktop does, with the models: the
/// vectors that browsers search by but don't make. Tries again while a
/// browser's pass holds the folder's claim.
/// Needs the CLI built: cargo build -p raft5fs --no-default-features --features index
/// With `compact`, the CLI compacts even a small volume, into a generation.
async function nativeIndex(user, folder, { timeout = 600_000, threads, compact } = {}) {
  const binary = new URL("../../target/debug/raft5fs", import.meta.url).pathname;
  // No profile, and no pins of the tester's own.
  const config = mkdtempSync(join(tmpdir(), "raft5fs-cli-"));
  try {
    const deadline = Date.now() + 120_000;
    for (;;) {
      const out = execFileSync(
        binary,
        ["--server", NATIVE, "--insecure-plaintext", "--user", user, "index", folder],
        {
          env: {
            ...process.env,
            XDG_CONFIG_HOME: config,
            RAFT5FS_PASSWORD: PASSWORD,
            ...(threads ? { CANDLE_NUM_THREADS: String(threads) } : {}),
            ...(compact ? { RAFT5FS_COMPACT_MIN: "1" } : {}),
          },
          encoding: "utf8",
          timeout,
        },
      );
      if (!/skipped:/.test(out)) return out;
      if (Date.now() > deadline) throw new Error(`${folder} stayed claimed: ${out}`);
      await new Promise((resolve) => setTimeout(resolve, 2_000));
    }
  } finally {
    rmSync(config, { recursive: true, force: true });
  }
}

test("files are found by their words and their meaning", async ({ browser }) => {
  // `raft5fs index` may first download its models, and the page reads the
  // index again only a minute after it last did.
  test.setTimeout(300_000);
  const context = await browser.newContext();
  const page = await context.newPage();
  const problems = watch(page);
  await enrol(page, "kai");
  await login(page, "kai");
  await addFolder(page, "notes");
  await open(page, "notes");
  await page.locator("input[type=file]").setInputFiles([
    { name: "taxes.txt", mimeType: "text/plain", buffer: Buffer.from("Keep the receipts for the tax return, due in April.") },
    { name: "minutes.docx", mimeType: "application/octet-stream", buffer: fixture("minutes.docx") },
    { name: "page.pdf", mimeType: "application/pdf", buffer: PDF },
  ]);
  await expect(item(page, "page.pdf")).toBeVisible(SLOW);

  // A desktop indexes the folder: the browser only reads the index.
  await nativeIndex("kai", "notes");
  // Words: in a text file, a Word file, and a PDF.
  await searchUntil(page, "receipts", "notes/taxes.txt");
  await searchUntil(page, "tomatoes basil", "notes/minutes.docx");
  await searchUntil(page, "raft5fs", "notes/page.pdf");
  // Meaning, in another language, with no word in common.
  const results = await searchUntil(page, "Steuererklärung Belege", "notes/taxes.txt");
  await expect(results.getByRole("option").first()).toContainText("notes/taxes.txt");
  await expect(results).toContainText(/notes: \d+ files, indexed .* by kai on /);

  // A result opens the file.
  await results.getByRole("option").filter({ hasText: "notes/taxes.txt" }).click();
  await expect(page.getByText("Keep the receipts for the tax return")).toBeVisible(SLOW);
  await page.keyboard.press("Escape");

  // A search in a folder covers that folder and what is under it; All
  // covers everything.
  await addFolder(page, "april");
  await open(page, "april");
  await page.locator("input[type=file]").setInputFiles([
    { name: "plan.txt", mimeType: "text/plain", buffer: Buffer.from("Sort the receipts by the end of April.") },
  ]);
  await expect(item(page, "plan.txt")).toBeVisible(SLOW);
  await nativeIndex("kai", "notes");
  const inside = await searchUntil(page, "receipts", "notes/april/plan.txt");
  await expect(inside.getByRole("option").filter({ hasText: "notes/taxes.txt" })).toHaveCount(0);
  await page.getByRole("checkbox", { name: "All" }).check();
  await expect(inside.getByRole("option").filter({ hasText: "notes/taxes.txt" })).toBeVisible(SLOW);
  await page.getByRole("checkbox", { name: "All" }).uncheck();

  // What this browser keeps of the index is sealed: no text in the clear.
  const kept = await page.evaluate(async () => {
    const db = await new Promise((resolve, reject) => {
      const r = indexedDB.open("raft5fs");
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    const all = await new Promise((resolve, reject) => {
      const r = db.transaction("search").objectStore("search").getAll();
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    const text = all.map((b) => new TextDecoder("latin1").decode(new Uint8Array(b))).join("");
    return { pieces: all.length, clear: /receipts|tomatoes|taxes\.txt/.test(text) };
  });
  expect(kept.pieces).toBeGreaterThan(0);
  expect(kept.clear).toBe(false);

  // The owner can turn indexing off, which removes the index.
  await page.getByText("My files").first().click();
  await more(page, "notes", "Search indexing");
  await expect(page.getByText(/are indexed for search/)).toBeVisible(SLOW);
  await page.getByRole("button", { name: "Turn off…" }).click();
  await page.getByRole("button", { name: "Turn off and remove the index" }).click();
  await expect(page.getByText(/Indexing for search is off for notes/)).toBeVisible(SLOW);
  await page.getByRole("button", { name: "Close" }).last().click();
  await open(page, "notes");
  const after = await search(page, "receipts");
  await expect(after).toContainText("Indexing is off: notes", SLOW);
  await expect(after).toContainText("Nothing found.");

  expect(problems).toEqual([]);
});

test("a folder shared on its own is searched by whoever it is shared with, and only it", async ({ browser }) => {
  // `raft5fs index` may first download its models.
  test.setTimeout(300_000);
  const owner = await (await browser.newContext()).newPage();
  const guest = await (await browser.newContext()).newPage();
  const problems = watch(owner);
  const ownerWords = await enrol(owner, "opal");
  const guestWords = await enrol(guest, "gus");
  await login(owner, "opal");
  await login(guest, "gus");
  await addFolder(owner, "family");
  await open(owner, "family");
  await owner.locator("input[type=file]").setInputFiles([
    { name: "budget.txt", mimeType: "text/plain", buffer: Buffer.from("The household budget for the whole year.") },
  ]);
  await expect(item(owner, "budget.txt")).toBeVisible(SLOW);
  await addFolder(owner, "recipes");
  await open(owner, "recipes");
  await owner.locator("input[type=file]").setInputFiles([
    { name: "soup.txt", mimeType: "text/plain", buffer: Buffer.from("Tomato soup with basil, for the cold days.") },
  ]);
  await expect(item(owner, "soup.txt")).toBeVisible(SLOW);

  // Only recipes is shared, from inside family.
  await owner.getByText("My files").first().click();
  await open(owner, "family");
  await sharing(owner, "recipes", "Share with someone");
  await owner.getByLabel("User", { exact: true }).fill("gus");
  await owner.getByRole("button", { name: "Share", exact: true }).click();
  await owner.getByLabel("gus's safety code").fill(guestWords);
  await owner.getByRole("button", { name: "Share", exact: true }).click();
  await expect(owner.getByText(/Shared with gus/)).toBeVisible(SLOW);
  await owner.getByRole("button", { name: "Done" }).click();

  // The owner's desktop indexes family: recipes gets an index of its own.
  await nativeIndex("opal", "family");

  // The guest trusts the owner, and searches what was shared.
  await guest.reload();
  await login(guest, "gus");
  await expect(guest.getByText(/A share needs checking/)).toBeVisible(SLOW);
  await guest.getByRole("button", { name: "Review" }).click();
  await guest.getByRole("button", { name: "Trust…" }).click();
  await guest.getByLabel("Their safety code").fill(ownerWords);
  await guest.getByRole("button", { name: "Trust", exact: true }).click();
  await expect(guest.getByText(/You and opal are verified/)).toBeVisible(SLOW);
  await guest.getByRole("button", { name: "Close" }).click();
  await open(guest, "recipes");
  await searchUntil(guest, "tomato soup", "recipes/soup.txt");
  // What isn't shared never shows, though the search finds its best.
  const budget = await search(guest, "household budget");
  await expect(budget.getByRole("option").first().or(budget.getByText("Nothing found."))).toBeVisible(SLOW);
  await expect(budget).not.toContainText("Searching", SLOW);
  await expect(budget.getByRole("option").filter({ hasText: "budget.txt" })).toHaveCount(0);

  // The owner finds both, the shared folder's file at its place in family.
  await owner.getByText("My files").first().click();
  await searchUntil(owner, "tomato soup", "family/recipes/soup.txt");
  await searchUntil(owner, "household budget", "family/budget.txt");
  expect(problems).toEqual([]);
});

test("a big index is searched once this browser downloads it, and a new generation replaces it", async ({ browser }) => {
  // `raft5fs index` may first download its models, and the page reads the
  // index again only a minute after it last did.
  test.setTimeout(300_000);
  const context = await browser.newContext();
  const page = await context.newPage();
  const problems = watch(page);
  await enrol(page, "ola");
  await login(page, "ola");
  await addFolder(page, "big");
  await open(page, "big");
  await page.locator("input[type=file]").setInputFiles([
    { name: "zebra.txt", mimeType: "text/plain", buffer: Buffer.from("Notes on the zebras of the savanna.") },
    { name: "okapi.txt", mimeType: "text/plain", buffer: Buffer.from("The okapi lives in the forest.") },
  ]);
  await expect(item(page, "okapi.txt")).toBeVisible(SLOW);
  await nativeIndex("ola", "big", { compact: true });
  // Any index counts as big here, and downloads in the background.
  await page.evaluate(() => globalThis.raft5fsTest.setSearchLimits(1, 0));

  // Not downloaded: not searched, and the results say why.
  const none = await search(page, "zebras");
  await expect(none).toContainText(/Not searched here, its index not downloaded: big \(\d+ MB\)/, SLOW);
  await expect(none.getByText("Nothing found.")).toBeVisible(SLOW);
  await page.keyboard.press("Escape");

  // Asked to, this browser downloads it, then finds what is in it.
  await page.getByText("My files").first().click();
  await more(page, "big", "Search indexing");
  await page.getByLabel(/Download its index to search it in this browser/).check();
  await page.getByRole("button", { name: "Close" }).last().click();
  await open(page, "big");
  await searchUntil(page, "zebras", "big/zebra.txt");

  // A file added and the index compacted again: the new generation
  // downloads while the old one is searched, then has both.
  await page.locator("input[type=file]").setInputFiles([
    { name: "gnu.txt", mimeType: "text/plain", buffer: Buffer.from("A gnu crossed the river.") },
  ]);
  await expect(item(page, "gnu.txt")).toBeVisible(SLOW);
  await nativeIndex("ola", "big", { compact: true });
  await searchUntil(page, "gnu river", "big/gnu.txt");
  await searchUntil(page, "okapi", "big/okapi.txt");

  expect(problems).toEqual([]);
});

test("a phone asks before downloading the search model, and finds words meanwhile", async ({ browser }) => {
  // `raft5fs index` may first download its models, and the page reads the
  // index again only a minute after it last did.
  test.setTimeout(300_000);
  // A desktop indexes the folder.
  const computer = await browser.newContext();
  const desk = await computer.newPage();
  await enrol(desk, "mia");
  await login(desk, "mia");
  await addFolder(desk, "trips");
  await open(desk, "trips");
  const ride = "We rode our bikes on gravel roads through Vermont last summer, all week.";
  await desk.locator("input[type=file]").setInputFiles([
    { name: "ride.txt", mimeType: "text/plain", buffer: Buffer.from(ride) },
  ]);
  await expect(item(desk, "ride.txt")).toBeVisible(SLOW);
  await nativeIndex("mia", "trips");
  await searchUntil(desk, "gravel", "trips/ride.txt");
  await searchUntil(desk, "Fahrradtour", "trips/ride.txt");

  // The same account on a phone, which doesn't index.
  const phone = await browser.newContext({ isMobile: true, hasTouch: true, viewport: { width: 390, height: 800 } });
  await phone.addInitScript(() => {
    Object.defineProperty(navigator, "userAgentData", { value: { mobile: true }, configurable: true });
  });
  const page = await phone.newPage();
  const problems = watch(page);
  await page.goto("/");
  // A browser that never enrolled here: the filesystem is chosen by hand.
  await page.getByLabel("Filesystem").selectOption(localFsId());
  // Stays unlocked, to come back after a reload.
  await login(page, "mia", true);
  await open(page, "trips");

  // Words at once, and a question before the model downloads.
  const results = await search(page, "gravel");
  await expect(results.getByRole("option").first()).toContainText("trips/ride.txt", SLOW);
  await expect(results.getByText(/Also search by meaning/)).toBeVisible(SLOW);
  await results.getByRole("button", { name: "Not now" }).click();
  await expect(results.getByText(/Also search by meaning/)).toHaveCount(0);
  // Asked once only, this visit; a search by meaning alone finds nothing.
  const words = await search(page, "Fahrradtour");
  await expect(words.getByText("Nothing found.")).toBeVisible(SLOW);
  await expect(words.getByText(/Also search by meaning/)).toHaveCount(0);

  // Asked again on another visit; yes downloads it, and finds by meaning.
  await page.reload();
  await expect(accountButton(page)).toBeVisible(SLOW);
  const again = await search(page, "Fahrradtour");
  await again.getByRole("button", { name: "Download" }).click();
  await expect(again.getByRole("option").filter({ hasText: "trips/ride.txt" })).toBeVisible(SLOW);
  // And isn't asked again.
  const later = await search(page, "Radtour Vermont");
  await expect(later.getByRole("option").filter({ hasText: "trips/ride.txt" })).toBeVisible(SLOW);
  await expect(later.getByText(/Also search by meaning/)).toHaveCount(0);

  expect(problems).toEqual([]);
});

/// A GPX ride from `a` to `b` (latitude, longitude), a point every few
/// hundred metres.
function gpxRide(name, a, b) {
  const points = [];
  for (let i = 0; i <= 40; i++) {
    const t = i / 40;
    points.push(`<trkpt lat="${a[0] + (b[0] - a[0]) * t}" lon="${a[1] + (b[1] - a[1]) * t}"><ele>200</ele></trkpt>`);
  }
  return `<gpx><trk><name>${name}</name><type>cycling</type><trkseg>${points.join("")}</trkseg></trk></gpx>`;
}

test("the text in a picture of a receipt is read, and found by its words", async ({ browser }) => {
  // `raft5fs index` may first download its models.
  test.setTimeout(300_000);
  const context = await browser.newContext();
  const page = await context.newPage();
  const problems = watch(page);
  await enrol(page, "rex");
  await login(page, "rex");
  await addFolder(page, "papers");
  await open(page, "papers");
  await page.locator("input[type=file]").setInputFiles([
    { name: "receipt.png", mimeType: "image/png", buffer: fixture("receipt.png") },
    { name: "IMG_0412.jpg", mimeType: "image/jpeg", buffer: fixture("lisbon.jpg") },
  ]);
  await expect(item(page, "IMG_0412.jpg")).toBeVisible(SLOW);
  // Only the receipt looks like it holds text, so only it is read.
  const out = await nativeIndex("rex", "papers");
  expect(out).toContain("text read in 1 pictures");
  expect(cli("rex", ["index", "--texty-report", "papers"])).toMatch(/1 of 2 photos[^]*\/papers\/receipt\.png/);
  const found = await searchUntil(page, "invoice 4711", "papers/receipt.png");
  await expect(found.getByRole("option").first()).toContainText("papers/receipt.png");
  await expect(found.getByRole("option").filter({ hasText: "IMG_0412.jpg" })).toHaveCount(0);
  expect(problems).toEqual([]);
  await context.close();
});

test("photos are found by where and when they were taken, and rides by where they go", async ({ browser }) => {
  // `raft5fs index` may first download its models.
  test.setTimeout(300_000);
  const context = await browser.newContext();
  const page = await context.newPage();
  const problems = watch(page);
  await enrol(page, "ned");
  await login(page, "ned");
  await addFolder(page, "trips");
  await open(page, "trips");
  await page.locator("input[type=file]").setInputFiles([
    { name: "IMG_0412.jpg", mimeType: "image/jpeg", buffer: fixture("lisbon.jpg") },
    // 90 s, filmed in Lisbon in June 2024.
    { name: "IMG_0413.MOV", mimeType: "video/quicktime", buffer: fixture("lisbon.mov") },
    // Lyndonville to St. Johnsbury, Vermont; and Cape Cod, Massachusetts.
    { name: "morning.gpx", mimeType: "application/gpx+xml", buffer: Buffer.from(gpxRide("Morning loop", [44.5361, -72.0053], [44.4192, -72.0151])) },
    { name: "coast.gpx", mimeType: "application/gpx+xml", buffer: Buffer.from(gpxRide("Coast ride", [41.6, -70.6], [41.7, -70.5])) },
  ]);
  await expect(item(page, "coast.gpx")).toBeVisible(SLOW);
  await nativeIndex("ned", "trips");

  // The details pane shows what the index holds for a file, reading the
  // folder's index itself: no search has read it yet.
  await item(page, "IMG_0412.jpg").click();
  await page.getByRole("button", { name: /^Folder \(/ }).click();
  await page.getByRole("menuitemcheckbox", { name: "Show details" }).click();
  const details = page.locator(".wx-filemanager .wx-content > .wx-info");
  await expect(details).toContainText("Indexed as", SLOW);
  await expect(details).toContainText("Photo (type:photo)");
  await expect(details).toContainText("Lisbon, Lisbon, Lisboa, Portugal (PT)");
  await expect(details).toContainText("Apple iPhone 13");
  await expect(details).toContainText("Searchable by");
  await expect(details).toContainText("metadata, image contents");
  // One "Date": when it was taken. SVAR's own is its last change.
  await expect(details).toContainText("Modified");
  await expect(details.getByText("Date", { exact: true })).toHaveCount(1);
  await page.screenshot({ path: new URL("../test-results/filter-chips/details.png", import.meta.url).pathname });
  await page.getByRole("button", { name: /^Folder \(/ }).click();
  await page.getByRole("menuitemcheckbox", { name: "Show details" }).click();

  // A photo by its place and month, with its thumbnail.
  const photos = await searchUntil(page, "Lisbon 2024", "trips/IMG_0412.jpg");
  const photo = photos.getByRole("option").filter({ hasText: "trips/IMG_0412.jpg" });
  await expect(photo).toContainText("June 2024");
  await expect(photo.locator("img.thumb")).toBeVisible(SLOW);
  expect(await photo.locator("img.thumb").evaluate((img) => img.naturalWidth)).toBe(256);
  await expect(photos).toContainText(/trips: \d+ files, indexed .* by ned on /);
  await expect(photos).not.toContainText("Not indexed yet");

  // Rides by the places they go through.
  const rides = await searchUntil(page, "bike routes in vermont", "trips/morning.gpx");
  await expect(rides.getByRole("option").first()).toContainText("trips/morning.gpx");
  await expect(rides.getByRole("option").first()).toContainText(/Lyndonville|Vermont/);

  // The CLI shows what the index holds for one file.
  const shown = cli("ned", ["index", "--show", "/trips/IMG_0412.jpg"]);
  expect(shown).toContain("Indexed as: Photo (type:photo)");
  expect(shown).toContain("Place: Lisbon, Lisbon, Lisboa, Portugal (PT)");
  expect(shown).toContain("Camera: Apple iPhone 13");
  expect(shown).toContain("Date: 2024-06-12 09:15 UTC");
  expect(shown).toContain("Searchable by: metadata, image contents");
  // And how a result's score was made.
  const explained = cli("ned", ["search", "--explain", "lisbon"]);
  expect(explained).toMatch(/score \d\.\d{3} = names /);

  // Plain English is read as filters, shown as chips that turn off.
  const lisbon = await search(page, "photos from lisbon");
  const chips = lisbon.getByRole("group", { name: "Filters" });
  await expect(chips.getByRole("button", { name: "Remove filter: type:photo" })).toBeVisible(SLOW);
  await expect(chips.getByRole("button", { name: "Remove filter: place:Lisbon" })).toBeVisible();
  await expect(lisbon.getByRole("option")).toHaveCount(1);
  await expect(lisbon.getByRole("option")).toContainText("trips/IMG_0412.jpg");
  await expect(lisbon).toContainText("Every file these filters keep, newest first.");

  // With meaning, the query labeller reads what no rule covers: "shots"
  // for photos.
  const shots = await search(page, "shots from our trip to lisbon");
  await expect(shots.getByRole("button", { name: "Remove filter: type:photo" })).toBeVisible(SLOW);
  await expect(shots.getByRole("button", { name: "Remove filter: place:Lisbon" })).toBeVisible();
  await expect(shots.getByRole("option")).toContainText("trips/IMG_0412.jpg", SLOW);

  // What a query asks to be without isn't searched for, and says so.
  const without = await search(page, "photos from lisbon without cats");
  await expect(without).toContainText("Search can't leave out “cats” yet", SLOW);

  const vermont = await search(page, "rides in vermont");
  await expect(vermont.getByRole("option")).toHaveCount(1, SLOW);
  await expect(vermont.getByRole("option")).toContainText("trips/morning.gpx");
  // Without Vermont, every ride.
  await vermont.getByRole("button", { name: "Remove filter: place:Vermont" }).click();
  await expect(vermont.getByRole("button", { name: "Add filter: place:Vermont" })).toHaveAttribute("aria-pressed", "false");
  await expect(vermont.getByRole("option")).toHaveCount(2, SLOW);
  // And with it again.
  await vermont.getByRole("button", { name: "Add filter: place:Vermont" }).click();
  await expect(vermont.getByRole("option")).toHaveCount(1, SLOW);

  // Filters that keep nothing say so, with a way out.
  const none = await search(page, "photos from vermont");
  await expect(none).toContainText("Nothing matches these filters.", SLOW);
  await none.getByRole("button", { name: "Without type:photo" }).click();
  await expect(none.getByRole("option").filter({ hasText: "trips/morning.gpx" })).toBeVisible(SLOW);

  // Videos by their headers: where, and how long.
  const videos = await search(page, "videos from lisbon longer than 1 minute");
  await expect(videos.getByRole("button", { name: "Remove filter: type:video" })).toBeVisible(SLOW);
  await expect(videos.getByRole("option")).toHaveCount(1, SLOW);
  await expect(videos.getByRole("option")).toContainText("trips/IMG_0413.MOV");
  await expect(videos.getByRole("option")).toContainText("2 min");

  // Words no rule knows may suggest a type, with meaning: only applied
  // when tapped.
  const sheet = await search(page, "budget sheet");
  const only = sheet.getByRole("button", { name: "Suggested filter: type:spreadsheet" });
  await expect(only).toBeVisible(SLOW);
  await expect(only).toHaveAttribute("aria-pressed", "false");
  await only.click();
  await expect(sheet.getByRole("button", { name: "Remove filter: type:spreadsheet" })).toBeVisible(SLOW);
  await expect(sheet).toContainText("Nothing matches these filters.", SLOW);

  // On a phone the chips fit across the screen, and the page doesn't
  // scroll sideways.
  await page.setViewportSize({ width: 390, height: 800 });
  const phone = await search(page, "photos from lisbon");
  await expect(phone.getByRole("button", { name: "Remove filter: place:Lisbon" })).toBeVisible(SLOW);
  const wide = await page.evaluate(() => document.documentElement.scrollWidth);
  expect(wide).toBeLessThanOrEqual(390);
  await page.screenshot({ path: new URL("../test-results/filter-chips/phone.png", import.meta.url).pathname });

  expect(problems).toEqual([]);
});

test("there is one search box, and on a phone it leaves the folder menu room", async ({ browser }) => {
  const shots = new URL("../test-results/search-layout/", import.meta.url).pathname;
  const desk = await (await browser.newContext({ viewport: { width: 1280, height: 800 } })).newPage();
  await enrol(desk, "oli");
  await login(desk, "oli");
  await addFolder(desk, "notes");
  await open(desk, "notes");
  // SVAR's own search box is hidden: only the header's shows.
  await expect(desk.getByRole("searchbox", { name: "Search" })).toBeVisible();
  await expect(desk.locator(".wx-filemanager .wx-search-input")).toBeHidden();
  await expect(desk.locator("input:visible[placeholder*='Search']")).toHaveCount(1);
  await desk.screenshot({ path: `${shots}desktop.png` });

  const phone = await (
    await browser.newContext({ viewport: { width: 390, height: 800 }, isMobile: true, hasTouch: true })
  ).newPage();
  await phone.goto("/");
  await phone.getByLabel("Filesystem").selectOption(localFsId());
  await login(phone, "oli");
  await open(phone, "notes");
  // A button, beside the folder menu, not over it.
  const opener = phone.getByRole("button", { name: "Open search" });
  const folder = phone.getByRole("button", { name: /^Folder \(/ });
  await expect(opener).toBeVisible();
  await expect(folder).toBeVisible();
  await expect(phone.getByRole("searchbox", { name: "Search" })).toBeHidden();
  const [a, b] = [await opener.boundingBox(), await folder.boundingBox()];
  const overlap = a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height;
  expect(overlap).toBe(false);
  await phone.screenshot({ path: `${shots}phone.png` });
  // The bar opens across the header, and closes again.
  await opener.click();
  const box = phone.getByRole("searchbox", { name: "Search" });
  await expect(box).toBeFocused();
  expect((await box.boundingBox()).width).toBeGreaterThan(250);
  await box.fill("anything");
  await box.press("Enter");
  await expect(phone.getByRole("listbox", { name: "Search results" })).toBeVisible(SLOW);
  await phone.screenshot({ path: `${shots}phone-open.png` });
  await phone.getByRole("button", { name: "Close search" }).click();
  await expect(box).toBeHidden();
  await expect(folder).toBeVisible();
});

test("the details pane stays still while other previews load", async ({ page }) => {
  // A file's details read its preview. While that preview is queued, each
  // other preview that arrives must not draw the pane again: its rows
  // blinked once per preview in a big folder.
  const problems = watch(page);
  await enrol(page, "zed");
  await login(page, "zed");
  await addFolder(page, "pics");
  await open(page, "pics");
  await page.getByRole("button", { name: /^Folder \(/ }).click();
  await page.getByRole("menuitemcheckbox", { name: "Show details" }).click();
  const png = fixture("receipt.png");
  const files = Array.from({ length: 80 }, (_, i) => ({
    name: `p${String(i).padStart(2, "0")}.png`,
    mimeType: "image/png",
    buffer: png,
  }));
  for (const batch of [files.slice(0, 40), files.slice(40)]) {
    await page.locator("input[type=file]").setInputFiles(batch);
    await expect(item(page, batch.at(-1).name)).toBeAttached(SLOW);
  }
  const info = page.locator(".wx-filemanager .wx-content > .wx-info");
  const counted = info.evaluate(async (el) => {
    let removed = 0;
    const seen = new MutationObserver((list) => {
      for (const m of list) for (const n of m.removedNodes) if (n.classList?.contains("wx-name")) removed++;
    });
    seen.observe(el, { subtree: true, childList: true });
    await new Promise((r) => setTimeout(r, 10_000));
    seen.disconnect();
    return removed;
  });
  await item(page, "p79.png").click();
  // The last file's preview is still queued, so the test sees the pane
  // wait for it.
  expect(await info.locator("img[src^='blob:']").count()).toBe(0);
  await expect(info).toContainText("Not indexed yet", SLOW);
  // One redraw when its own preview arrives; none for the others.
  expect(await counted).toBeLessThanOrEqual(2);
  await expect(info.locator("img[src^='blob:']")).toHaveCount(1, SLOW);
  expect(problems).toEqual([]);
});

test("one bar: the folder menu sets the view, and a phone's tree button opens the tree", async ({ browser }) => {
  const desk = await (await browser.newContext({ viewport: { width: 1280, height: 800 } })).newPage();
  const problems = watch(desk);
  await enrol(desk, "lux");
  await login(desk, "lux");
  await addFolder(desk, "trips");
  await open(desk, "trips");
  await desk.locator("input[type=file]").setInputFiles([
    { name: "notes.txt", mimeType: "text/plain", buffer: Buffer.from("packing list") },
  ]);
  await expect(item(desk, "notes.txt")).toBeVisible(SLOW);
  // SVAR's toolbar is gone: its controls are in the folder menu.
  await expect(desk.locator(".wx-filemanager > .wx-toolbar")).toBeHidden();
  // A tap beside the breadcrumbs goes nowhere (SVAR would take it for a
  // folder called "body").
  const crumbs = desk.locator(".wx-filemanager .wx-breadcrumbs").first();
  const box = await crumbs.boundingBox();
  await desk.mouse.click(box.x + box.width - 5, box.y + box.height / 2);
  await expect(item(desk, "notes.txt")).toBeVisible();
  expect(desk.url()).toMatch(/#\/trips$/);
  const folder = desk.getByRole("button", { name: /^Folder \(/ });
  // SVAR opens in Grid.
  await folder.click();
  await expect(desk.getByRole("menuitemradio", { name: "Grid" })).toHaveAttribute("aria-checked", "true");
  await desk.getByRole("menuitemradio", { name: "List" }).click();
  await expect(desk.locator(".wx-filemanager .wx-cards")).toHaveCount(0);
  await folder.click();
  await expect(desk.getByRole("menuitemradio", { name: "List" })).toHaveAttribute("aria-checked", "true");
  await desk.getByRole("menuitemcheckbox", { name: "Show details" }).click();
  await expect(desk.locator(".wx-filemanager .wx-content > .wx-info")).toBeVisible();
  // Without a search first, details read the folder's index themselves:
  // this one has none yet.
  await item(desk, "notes.txt").click();
  await expect(desk.locator(".wx-filemanager .wx-content > .wx-info")).toContainText("Not indexed yet", SLOW);
  await folder.click();
  await desk.getByRole("menuitemradio", { name: "Grid" }).click();
  await expect(desk.locator(".wx-filemanager .wx-cards").first()).toBeVisible();
  // Outside a share the menu has only View.
  await desk.getByText("My files").first().click();
  await desk.getByRole("button", { name: /^Folder \(/ }).click();
  await expect(desk.getByRole("menuitemradio")).toHaveCount(3);
  await expect(desk.getByRole("menuitemcheckbox", { name: "Show deleted" })).toHaveCount(0);
  await desk.keyboard.press("Escape");
  // Wide, the tree always shows, so there is no tree button.
  await expect(desk.getByRole("button", { name: "Folders" })).toBeHidden();

  const phone = await (
    await browser.newContext({ viewport: { width: 390, height: 800 }, isMobile: true, hasTouch: true })
  ).newPage();
  await phone.goto("/");
  await phone.getByLabel("Filesystem").selectOption(localFsId());
  await login(phone, "lux");
  const tree = phone.locator(".wx-filemanager .wx-sidebar-visible");
  await expect(tree).toHaveCount(0);
  // SVAR makes its own tree button once it has measured the screen.
  await expect(phone.locator(".wx-filemanager .wx-sidebar-icon")).toHaveCount(1);
  await phone.getByRole("button", { name: "Folders" }).click();
  await expect(tree).toBeVisible();
  await phone.getByRole("button", { name: "Folders" }).click();
  await expect(tree).toHaveCount(0);
  // A phone has no details pane.
  await phone.getByRole("button", { name: /^Folder \(/ }).click();
  await expect(phone.getByRole("menuitemradio", { name: "Grid" })).toBeVisible();
  await expect(phone.getByRole("menuitemcheckbox", { name: "Show details" })).toBeHidden();
  await phone.keyboard.press("Escape");
  // A file's details are a page of their own, with its name and a way
  // back; Back goes back to the files too.
  await open(phone, "trips");
  const details = phone.locator(".wx-filemanager .wx-info-narrow");
  await menu(phone, "notes.txt", "Preview");
  await expect(details).toBeVisible();
  await expect(details.getByText("notes.txt")).toBeVisible();
  await phone.goBack();
  await expect(details).toHaveCount(0);
  await expect(item(phone, "notes.txt")).toBeVisible();
  await menu(phone, "notes.txt", "Preview");
  await details.locator(".wx-toolbar .wxi-close").click();
  await expect(details).toHaveCount(0);
  await expect(item(phone, "notes.txt")).toBeVisible();
  // Closing it took its history entry with it: Back goes to the folder
  // before.
  await phone.goBack();
  await expect(item(phone, "trips")).toBeVisible(SLOW);
  expect(problems).toEqual([]);
});

test("the app refuses to run in a frame", async ({ page }) => {
  // A page that frames the app. Chrome won't let a page from another
  // origin frame a local one at all, so this one is on the app's origin;
  // the app refuses any frame.
  await page.route("http://localhost:4173/framer.html", (route) =>
    route.fulfill({ contentType: "text/html", body: `<iframe src="/"></iframe>` }),
  );
  await page.goto("/framer.html");
  const frame = page.frameLocator("iframe");
  await expect(frame.locator("body")).toContainText("doesn't run inside a frame");
});

test("the search models' Worker ends once idle, though its state is asked", async ({ page }) => {
  await enrol(page, "pat");
  await login(page, "pat");
  await page.evaluate(() => globalThis.raft5fsTest.setEmbedIdle(1_500));
  // Asking its state starts the Worker.
  await page.evaluate(() => globalThis.raft5fsTest.modelState());
  expect((await page.evaluate(() => globalThis.raft5fsMemory())).embed).not.toBeNull();
  // Asking again and again isn't work: it ends all the same.
  const deadline = Date.now() + 6_000;
  let report;
  do {
    await page.waitForTimeout(500);
    report = await page.evaluate(() => globalThis.raft5fsMemory());
  } while (report.embed !== null && Date.now() < deadline);
  expect(report.embed).toBeNull();
});

/// Words for the memory test's corpus: a fixed, made-up vocabulary, so
/// files share some words and not others, as real ones do.
function corpusWords(count) {
  const syllables = ["ka", "lo", "mer", "tis", "an", "dre", "vo", "lu", "pen", "sa", "ri", "gol", "bas", "ne", "tor", "mi"];
  let seed = 7;
  // The high bits: a linear congruential generator's low bits repeat soon.
  const next = () => {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    return Math.floor(seed / 65536);
  };
  const words = [];
  for (let i = 0; i < count; i++) {
    let w = "";
    for (let n = 2 + (next() % 3); n > 0; n--) w += syllables[next() % syllables.length];
    words.push(w);
  }
  return { words, next };
}

/// The renderer processes' memory (Linux), largest first: {pid, pss, rss}
/// in MB, from /proc. The app's tab and its Workers share one renderer.
async function rendererMemory(browser) {
  const cdp = await browser.newBrowserCDPSession();
  const { processInfo } = await cdp.send("SystemInfo.getProcessInfo");
  await cdp.detach();
  const mb = (text, field) => Math.round(Number(new RegExp(`^${field}:\\s+(\\d+)`, "m").exec(text)?.[1] ?? 0) / 1024);
  return processInfo
    .filter((p) => p.type === "renderer")
    .map((p) => {
      try {
        const text = readFileSync(`/proc/${p.id}/smaps_rollup`, "utf8");
        return { pid: p.id, pss: mb(text, "Pss"), rss: mb(text, "Rss") };
      } catch {
        return { pid: p.id, pss: 0, rss: 0 };
      }
    })
    .sort((a, b) => b.pss - a.pss);
}

/// What a search by meaning costs in memory, on a fixed corpus: 2,000 text
/// files and 100 photos, indexed with vectors by `raft5fs index`. Prints
/// the numbers (and keeps them in test-results/memory.json) to compare
/// changes by, and checks budgets that catch regressions.
///
/// It takes over 10 minutes, so it runs only when asked:
/// MEMORY_TEST=1 npx playwright test -g memory
test("memory during a search, reported", async ({ browser }) => {
  test.skip(!process.env.MEMORY_TEST, "set MEMORY_TEST=1 to run it");
  test.setTimeout(60 * 60_000);
  const local = mkdtempSync(join(tmpdir(), "memory-corpus-"));
  const dir = join(local, "corpus");
  mkdirSync(dir);
  const { words, next } = corpusWords(3000);
  for (let f = 0; f < 2000; f++) {
    const text = [];
    for (let w = 0; w < 300; w++) text.push(words[next() % (w % 7 === 0 ? 50 : words.length)]);
    writeFileSync(join(dir, `note-${f}.txt`), text.join(" "));
  }
  for (let p = 0; p < 100; p++) writeFileSync(join(dir, `IMG_${p}.jpg`), fixture("lisbon.jpg"));

  const context = await browser.newContext();
  const page = await context.newPage();
  await enrol(page, "max");
  // Stays logged in, to come back after a reload.
  await login(page, "max", true);
  await addFolder(page, "corpus");
  await open(page, "corpus");
  const chooser = page.waitForEvent("filechooser");
  await page.getByText("Add New").click();
  await page.getByText("Upload folder").click();
  await (await chooser).setFiles(dir);
  await expect(page.getByText("Uploaded 2100 files.")).toBeVisible({ timeout: 10 * 60_000 });
  rmSync(local, { recursive: true, force: true });
  // 4,000 passages and 100 photos: minutes of model time.
  await nativeIndex("max", "corpus", { timeout: 40 * 60_000, threads: 8 });

  // A search by words and meaning, with photos: both models load.
  await page.reload();
  await expect(accountButton(page)).toBeVisible(SLOW);
  await open(page, "corpus");
  // The app open, before a search: what searching adds is the rest.
  await page.evaluate(() => globalThis.gc?.());
  const before = { renderers: await rendererMemory(browser) };
  await searchUntil(page, words[3], "corpus/note-");
  await expect
    .poll(async () => (await page.evaluate(() => globalThis.raft5fsMemory()))?.embed?.loaded?.length ?? 0, {
      timeout: 5 * 60_000,
    })
    .toBe(2);
  await page.evaluate(() => globalThis.gc?.());
  const during = {
    workers: await page.evaluate(() => globalThis.raft5fsMemory()),
    renderers: await rendererMemory(browser),
  };
  // A minute later, with nothing to do.
  await page.waitForTimeout(70_000);
  await page.evaluate(() => globalThis.gc?.());
  const idle = {
    workers: await page.evaluate(() => globalThis.raft5fsMemory()),
    renderers: await rendererMemory(browser),
  };
  // The embed Worker ends once idle, giving its models' memory back.
  expect(idle.workers.embed).toBeNull();
  const report = { before, during, idle };
  console.log(JSON.stringify(report, null, 2));
  mkdirSync(new URL("../test-results/", import.meta.url), { recursive: true });
  writeFileSync(new URL("../test-results/memory.json", import.meta.url), JSON.stringify(report, null, 2));
  // Budgets, with headroom over what was measured (2026-11-25: the models
  // 85 MB, the session's module 16–22 MB, the renderer about 360–400 MB
  // during a search; before this work, 1,180 MB). The query labeller adds
  // its layers to the models, about 8 MB (its file's size). A headless renderer's
  // whole-process numbers move by tens of MB between runs.
  const mb = (n) => n / 1048576;
  expect(mb(during.workers.embed.modelWasm)).toBeLessThan(110);
  expect(mb(during.workers.sessionWasm)).toBeLessThan(40);
  expect(during.renderers[0].pss).toBeLessThan(480);
});

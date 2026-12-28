# Installing HDFR on a FetchTV Mighty (M616T)

This guide takes a FetchTV box from stock firmware to **HDFR**, using a Windows PC
as the installer. It assumes you have never done this before.

The installer does **not** flash or jailbreak anything. It answers the DNS lookups
the box makes at boot, hands it a page, and lets that page stage a normal Linux
install. Everything it changes lives in `/root/HDFR` and one boot hook.

> **Time:** about 10 minutes, of which most is the box rebooting.
> **Risk:** low, but non-zero — use a box you are willing to lose. The first
> install on a new firmware version is always the risky one.

---

## What you need

| Item | Notes |
|---|---|
| FetchTV M616T box | The "Mighty" model. Other models are not supported. |
| Windows 10/11 PC | Administrator rights — the installer binds ports 53/80/443. |
| HDFetchRun installer | `HDFetchRun-Installer.exe`, a single file. |
| HDFR bundle | `hdfr-bundle-<version>.tar.gz`, produced by the HDFR project. |
| Network cable | The box must be using the LAN. Wi-Fi on the box is untested. |
| The box's remote | You may need to reach the network settings on the box. |

The installer and the bundle are separate files. The installer ships **no** bundle;
you load one into it (Step 2). That is deliberate: HDFR updates independently.

The latest installer is [here](https://github.com/fetchtv-info/HDFetchRun/releases/latest/download/HDFetchRun-Installer.exe).
You only need this for the initial install. 

The latest bundle is [here](https://github.com/fetchtv-info/fetchtv-mighty3-hardwre/releases/latest)

---

## Step 1 — Start the installer

Double-click `HDFetchRun-Installer.exe`.

1. Windows shows a **User Account Control** prompt — click **Yes**. Without
   administrator rights the installer cannot answer DNS or DHCP requests.
2. If Windows Firewall asks, **allow** the app on private networks.
3. A window opens showing **HDFetchRun Installer** and an address such as
   `192.168.1.50`. That is **this PC's address**, and the box will be told to
   use it as its DNS server.

<img src="docs/images/01-first-run.png" width="760" alt="Installer on first run: no bundle loaded, Arm install disabled">

*First run. No bundle yet, so **Arm install** is disabled — nothing can be
installed until you load one.*


<!-- EDITOR: confirm whether the window appears before or after the firewall
     prompt, and whether Windows 11 shows the "Windows protected your PC"
     SmartScreen dialog for an unsigned exe. Add a sentence if it does. -->

---

## Step 2 — Load the HDFR bundle

Drag `hdfr-bundle-<version>.tar.gz` onto the **Bundle** card, or click
**Choose bundle…** and pick the file.

<img src="docs/images/02-bundle-loaded.png" width="760" alt="Bundle loaded: version, size, md5 and vendor gate shown">

*Bundle added, ready to look for Fetch boxes*

The card turns green and shows the version, size, md5 and — importantly —
`vendor gate: 3 files`. That gate is what stops the installer writing to a box it
does not understand.

If the file is rejected, the card says why: not a tarball, not an HDFR bundle, or
a member that does not match its manifest (a damaged download).

---

## Step 3 — DHCP Mode - Discover the Fetch Box

Most people will set their Fetch boxes up to automatically get an IP address.
The installer will try to beat the normal DHCP server so the Fetch box sends
us its network queries.

This **requires** the Fetch box to be connected to the network using its
Ethernet cable, not WiFi. If that's how it is connected today then you're all set!

1. Turn the Fetch box off
2. Press "Discover Fetch Box" in the HDFetchRun Installer
3. Turn the Fetch box back on

When the Fetch box gets to "Checking Internet Connection", check the HDFetchRun
Installer window. We are looking for "DHCP lease won" and a Fetch Box to be shown.

<img src="docs/images/03-dhcp-found.png" width="760">

*Fetch box found, ready to proceed*

If a box is not found and you have tried a couple of times, you might need to
try the DNS method, later in this document.

---

## Step 4 - DHCP Mode - Perform the Installation

If you only have one Fetch box in the house, you should be good to go.

If you want to double-check - the Fetch box that was discovered shows its address.
Compare this address to the sticker on the bottom of the box - it should be **identical**.
If you have multiple Fetch boxes, you can use this identifier to make sure you are 
working on the box that you expect.

To continue with the installation:

1. Power off the Fetch box again
2. In the Installer, Click on the Fetch box that was discovered, and the Arm Install button will be enabled.
3. Power the Fetch box back on

<img src="docs/images/04-dhcp-armed.png" width="760">

*We found the box, selected it, and Armed the Installer*

If all goes to plan, you should see the successful stages, and the Fetch box will reboot.
Quit the installer, everything else is done using the remote control or web browser.
Refer to the [HDFetchRun instructions](https://github.com/fetchtv-info/fetchtv-mighty3-hardwre/blob/main/HDFetchRun/FIRST_RUN_AND_SETUP.md).

---

## DHCP DIDN'T WORK - Step 3 - DNS Mode

Use this method if you use a static IP on the Fetch box, or the DHCP mode never works.

This is a little fiddly. The box must use your PC as its DNS server so it
asks *us* where the FetchTV update pages are.

Run the HDFetchRun Installer and select **DNS Mode**

Roughly, on the box:

1. Unplug the network cable from the box (it otherwise jumps straight to
   "Activate" and skips the network settings).
2. Reboot the box and get into **Advanced → Manual** network settings.
3. Set the **DNS server** to the address shown as **Host for the box** in the
   installer (e.g. `192.168.1.50`). Leave the IP, mask and gateway as they are.
4. Save, then plug the cable back in.


<!-- EDITOR: add images of the box UI here: e.g. images/box-advanced.png,
     images/box-manual-dns.png -->

---

## Step 4 — Start listening

Click **Start listening**.

<img src="docs/images/03-listening.png" width="760" alt="Listening: DNS server running, nothing intercepted yet">

Nothing is intercepted in this state. It exists so you can see what the box asks
for before anything is served — the Events pane fills with DNS queries.

<img src="docs/images/04-events.png" width="760" alt="Events pane showing DNS queries from the box">

*You should see lines like `dns www.google.com` and `dns apis.fetchtv.com.au`
from the box's IP.*

If the pane stays empty while the box boots, the box is not using your PC as its
DNS server — go back to Step 3. Also check the Windows firewall rule.

---

## Step 5 — Arm the install

Click **Arm install**. The installer now serves:

- the injected page for `mw.fetchtv.com.au` (over HTTPS with a certificate it
  generates on the fly),
- `/__config` — the box's instructions,
- `/__bundle` — the bundle you loaded.

<img src="docs/images/05-running.png" width="760" alt="Running: the box has asked for the page and is installing">

---

## Step 6 — Reboot the box and watch

Power-cycle the box (or use the remote's reboot). Watch the installer, not the
TV.

The box should, in order:

1. ask for `mw.fetchtv.com.au` and get your PC's address,
2. fetch the page and the bundle (Events shows `sent bundle 3481561b`),
3. unpack, verify the checksums, check the vendor files,
4. install, harden, hand DNS back, and **reboot itself**.

<img src="docs/images/07-stages.png" width="760" alt="Stage strip: booted through to rebooting">

*Progress as it happens. Each stage is a real step on the box, not a timer.*

When it finishes, the badge reads **installed** and all four steps are ticked:

<img src="docs/images/06-installed.png" width="760" alt="Finished: badge reads installed, all steps ticked">

The box reboots into HDFR on its own. Do not unplug it during the install.

---

## If it stops

| What you see | What it means |
|---|---|
| No DNS queries at all | The box is not pointed at this PC, or the firewall is blocking port 53. |
| Queries arrive, nothing else | You are still in **listening**; press **Arm install**. |
| `booted → downloaded → bundle verified → unpacked` then nothing | The box stopped before installing. Check the Events pane for the last stage. |
| `refused` / "vendor files differ" | The box's firmware is not the one this bundle was built for. Nothing was changed. The installer has already asked the box to send its `play` binary so the difference can be read; **Copy diagnostics** keeps the detail. |
| `failed` | Something on the box returned an error. **Copy diagnostics** and **Log folder** hold everything needed to work out what. |

Two buttons exist for this: **Copy diagnostics** puts the full event log on the
clipboard, and **Log folder** opens `%LOCALAPPDATA%\HDFetchRun` where the log and
any collected files live.


---

## Afterwards

- The installer restores the box's DNS to the resolver it detected on this PC
  (falling back to the gateway), so the box keeps working once your PC is gone.
- To remove HDFR, use the uninstall option inside the HDFR menu on the box.
- Close the installer with **Quit** (or the window's close button). Both stop the
  DNS and web servers; nothing is left running in the background.

---

## Known limits

- **Windows only.** The installer is a Windows executable.
- **Administrator rights required.** Ports 53, 80 and 443 are privileged.
- **One box at a time**, and the box must be on the same LAN as the PC.
- **Firmware gate.** A box whose vendor files differ from the bundle's reference
  is *refused*, not half-installed. That is deliberate: the installer's
  structure offsets come from that specific `play` binary.
- **Unsigned executable.** Windows SmartScreen may warn on first run.

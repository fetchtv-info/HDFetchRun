# HDFetchRun Installer

## What is HDFetchRun

Mate. It just takes your old "obsolete" hardware and stops it going to landfill. It's got **four fricken tuners**. Don't bin it! 

But lets be real: HDFetchRun:
- Is what I think a PVR should be, and it changes depending on my mood
- It is sometimes good, sometimes ugly
- I'm proud of it, but that doesn't anybody but me like it
- Building it has taught me *so much* and that is why I keep messing with it
- I often go off on tangents because some thing or other interests me. Sometimes I don't finish what I sta
- TL;DR, and yes I know I used that wrong, you probably want [PhoenixDVR](https://github.com/smd81734/PhoenixDVR/) or [Freetvbox](https://github.com/furey/freetvbox). I'm just here for the ride. And sometimes, I have a useful idea and like to think it helps someone.

Due to extremely bad planning and misadventure, I keep having to repeat myself. Read [this](https://github.com/fetchtv-info/fetchtv-mighty3-hardwre/blob/main/HDFetchRun/OVERVIEW.md), I'm not gonna repeat it here. Oh, all right.

Here we go:

- Re-use an old FetchTV / Hybroad M616T Set Top Box.
- On-box surface means you can continue to use it to view/record live TV. All on-box, no back-end server needed. Just the box you have already is all you need to start.
- Also use as an IP Tuner if you want. Perfect to stream DVB-T TV over an IP Network. Send it to Plex, Jellyfin, Kodi, VLC - the options are considerable.
- Fast tuning, and multiple concurrent streams support - tested with 10 concurrent streams so far.
- Stream to VLC. Many VLCs.
- Add as an IP tuner to TVHeadEnd - all three on-box tuners available. Heck, add it to VLC, Plex AND TVHeadEnd at the same time. It's all good, we're all friends here.

- All of the above - mixed up, shared, use all or use one.

What is this NOT? It can't play youtube, Netflix, etc. Not today..

## What is HDFetchRun Installer (This repo)

- Installing HDFetchRun can be done manually but you need some technical know-how. 
- This makes it easier - it's a Windows installer. Build it yourself, or download the Release.
- Still have troubles? It can happen to the best of us. While demand is low, I can try and help. I am but one person. Add an issue please.
- You have an old firmware and this doesn't work? Or a newer one? Yell out. There are options. Probably.

## How do I use it?

- Download the [Release](https://github.com/fetchtv-info/HDFetchRun/releases)
- Download the HDFetchRun bundle from its [Release](https://github.com/fetchtv-info/fetchtv-mighty3-hardwre/releases) page

- Read the [Instructions](INSTALL.md)

Disclaimer:
The installer takes every care. It will check the status of the target, it'll not do anything if it's detected as incompatible.
But things happen, and while I've tested it here - I haven't tested every combination.

If you run the installer, and it reports that it can't install, feel free to send me the debug log and I'll try to help.

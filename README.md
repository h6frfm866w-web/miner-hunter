# ⛏ Miner Hunter

**Find hidden crypto miners on your Windows PC — with one button.**

> ⚠️ **Use at your own risk.** Miner Hunter only *looks* for signs of mining; a warning is not proof, and a clean scan is not a guarantee. Read [DISCLAIMER.md](DISCLAIMER.md) before using it.

[![Support on Ko-fi](https://img.shields.io/badge/Ko--fi-Support%20me-ff5e5b?logo=ko-fi&logoColor=white)](https://ko-fi.com/voltbench)

Miner Hunter checks whether something on your PC is quietly mining Bitcoin, Monero or other coins using your CPU and graphics card — the kind of thing that makes fans scream and PCs crawl while you are doing nothing.

![Findings](screenshots/findings-dark.png)

*(Screenshots use made-up demo data.)*

## Quick start

1. Install [Python 3.10 or newer](https://www.python.org/downloads/) (tick **Add Python to PATH**).
2. Download **`MinerHunter.pyw`** from this page.
3. Double-click it. The first time it installs one small helper (`psutil`) by itself.
4. Read and accept the short "Before you start" screen, then press **Scan my PC**.

Result colours: **green** all clear · **yellow** a few things to look at · **amber** suspicious · **red** likely miner.

It never asks for administrator rights.

## What it checks

- Known miner programs (XMRig, NBMiner, T-Rex, lolMiner and many more) and fake Windows names, like an `svchost.exe` that is not in the Windows folder
- Mining-pool addresses, wallet addresses and miner settings in program command lines
- Non-stop CPU use (sampled several times, so short bursts do not count) and heavy compute work on your graphics card
- Live connections to mining pools, using what your PC recently looked up
- Programs with no window, odd folders, and missing or broken digital signatures
- Everything that starts with Windows: Run keys, Startup folders, scheduled tasks, services and hidden WMI triggers
- Windows Defender detection history and suspicious exclusions

## What you can do with a result

Select a row to see the reasons in plain English, then: **Stop it**, **Open its folder**, **Check on VirusTotal**, **This is safe** (stop flagging it) or **Copy details**. Everything asks you to confirm first, refuses to stop core Windows programs, and logs startup changes so you can undo them.

| Everything running | Settings |
|---|---|
| ![Everything running](screenshots/everything-light.png) | ![Settings](screenshots/settings-dark.png) |

Also included: dark and light themes, Quick (about 8 s) and Deep (about 25 s) scans, a sensitivity setting, Watch mode (re-scan on a timer), a safe list, and a **Tips & warnings** tab.

![Tips and warnings](screenshots/tips-dark.png)

## Limits

- It can miss rootkits, miners that only run in short bursts, and protected Windows programs it is not allowed to open.
- It cannot tell which browser tab is mining. In Edge or Chrome press **Shift+Esc** to see which tab uses the CPU.
- Heavy but legitimate programs (games, video editors, AI tools, stress tests) can show up as "Worth a look" or "Suspicious". Use **This is safe** for programs you trust.

## Privacy

Everything runs on your PC and nothing is sent anywhere. Settings and the undo log live in `%LOCALAPPDATA%\MinerHunter`. **Check on VirusTotal** only opens your browser with the file's fingerprint; the file is not uploaded.

## Support

Miner Hunter is free. If it helped you, you can support more free tools here: **[ko-fi.com/voltbench](https://ko-fi.com/voltbench)**.

## License

[MIT](LICENSE) — free to use, share and change, with no warranty.

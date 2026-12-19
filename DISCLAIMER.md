# Disclaimer — please read

Miner Hunter is a free, open-source tool that **looks for signs** of hidden crypto-mining on a Windows PC. By using it you agree to the following:

1. **A warning is not proof.** A high score means "this looks like a miner". Games, video editors, local AI tools, compilers and stress tests can look the same. Read the reason before you act.
2. **You are in control, and responsible.** The tool never changes anything on its own. If you press *Stop*, *Remove from startup*, *Disable* or *This is safe*, that is your decision. Stopping a program loses its unsaved work. Removing a startup entry changes how your PC starts. Changes to startup items are written to `%LOCALAPPDATA%\MinerHunter\actions.log` so you can undo them.
3. **It cannot see everything.** It can miss rootkits, miners that only run in short bursts, which browser tab is mining, and protected Windows programs it is not allowed to open. A clean result is **not** a guarantee. Keep Windows Defender (or another real antivirus) switched on.
4. **No warranty.** The software is provided "as is" under the MIT licence, without warranty of any kind. The authors are not liable for any damage, data loss or other harm that results from using it.
5. **Privacy.** Miner Hunter runs entirely on your PC. It does not send anything anywhere. The only network action is when *you* press *Check on VirusTotal*, which opens VirusTotal in your browser with the file's SHA-256 fingerprint (the file itself is not uploaded).
6. **Not for spying.** Only scan computers you own or have permission to check.

If you do not agree, do not use Miner Hunter. The app shows a short version of this on first start and asks you to confirm.

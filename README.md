# Cybertech Security PC Inspector

See what's running on a Windows PC, who made it, and who it's talking to, explained in plain English.

![System Scan tab with made-up sample results](docs/system-scan.png)

It only looks. It doesn't remove malware, change your system or replace antivirus software.

## What it does

- **System Scan** checks the digital signature behind services, running programs, startup programs and scheduled tasks, and explains anything that stands out.
- **Network** runs netstat, names the program behind each connection, and checks IP addresses against public threat lists.
- **SHA Lookup** works out SHA-256, SHA-1 and MD5 for files you drop in, and looks them up on VirusTotal.
- **How To Use** has a narrated walkthrough and a written guide.

## Run it

Download the zip from Releases, extract it and open `CybertechInspector.exe`. It's made for Windows 10 and 11 with .NET Framework 4.8. The app isn't code signed yet, so Windows may warn you.

## Build it yourself

On Windows, run `build.bat`. It uses the C# compiler that comes with .NET Framework, so there's nothing to download. The app is saved in `build`.

On Linux, install `mono-devel` and `binutils-mingw-w64-x86-64`, then run `./build.sh`.

## What leaves your PC

- The system scan sends nothing.
- Checking an IP address sends it to rdap.org and your DNS provider, and to VirusTotal or AbuseIPDB if you add a key. Threat lists are downloaded and compared on your PC.
- Looking up a file sends its SHA-256 to VirusTotal, not the file.
- A file is uploaded only if you choose Upload file and confirm.
- API keys are encrypted for your Windows account and stored in `%AppData%\CybertechInspector`.

## Find your way around the code

| File | What's in it |
|---|---|
| `src/Scanner.cs` | Finds what to check, scores it and writes the explanations |
| `src/Signature.cs` | Asks Windows if a file's signature is genuine |
| `src/Knowledge.cs` | Trusted publishers, known files and ports |
| `src/Network.cs` | Netstat, IP checks and VirusTotal |
| `src/Hashes.cs` | File fingerprints |
| `src/Sys.cs` | Branding, settings and Windows helpers |
| `src/Pages.cs`, `src/Controls.cs`, `src/HowTo.cs`, `src/MainForm.cs` | The window and its tabs |
| `src/Demo.cs` | Made-up results, shown with `--demo` |
| `test/Tests.cs` | Logic tests |

## Why some antivirus engines flag it

We checked version 1.0.1 on VirusTotal on December 25, 2026:

| File | Flagged by | SHA-256 |
|---|---|---|
| `CybertechInspector.zip` | 3 of 68 engines | `5700ea64ae3c74f094de78a422cdd2e401dfbb4fc71ce0899787e933afd9971e` |
| `CybertechInspector.exe` | 6 of 69 engines | `b5f171905a59f74ec24a48f31c8514cb914e7ac4244479e82ce6de48b6588daa` |

The .exe was flagged by Arctic Wolf, DeepInstinct, Microsoft, SecureAge, Tamiza and Trapmine. Microsoft calls it `Trojan:Win32/Wacatac.B!ml`, so Microsoft Defender may block it. The `!ml` ending means a machine learning model made the call. We believe these are false positives, but don't turn off your antivirus to run this app. If yours blocks it, leave it blocked.

The app is new and unsigned, and it does things that malware also does:

| What it does | Why | Where to check |
|---|---|---|
| Lists services, programs, startup items and scheduled tasks | That's the system scan | `src/Scanner.cs` |
| Runs `netstat` and `schtasks` | To read connections and tasks | `src/Network.cs`, `src/Scanner.cs` |
| Contains text such as `downloadstring` and `mshta` | To spot those tricks in other programs. It never runs them | `src/Scanner.cs` |
| Can restart as administrator | Only if you choose it, for a fuller scan | `src/MainForm.cs` |
| Can upload a file to VirusTotal | Only if you choose it and confirm | `src/Pages.cs`, `src/Network.cs` |

Don't take our word for it. Read the code, build it yourself with `build.bat`, or try it in a virtual machine first. If you're not comfortable running it, don't.

## Limits

It doesn't check drivers, browser extensions or code hidden in another program's memory. A clean result isn't proof that a PC is safe.

## Credits

Threat data comes from The Spamhaus Project (DROP), abuse.ch (Feodo Tracker) and the Tor Project. Each service has its own terms. VirusTotal's free API key can't be used in commercial products or services.

## License

MIT. See [LICENSE](LICENSE).
